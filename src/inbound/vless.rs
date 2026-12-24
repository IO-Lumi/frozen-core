//! VLESS inbound: UUID authentication, request/response headers over the
//! reusable transport stack, TCP relay and UDP-over-TCP relay.
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::Inbound;
use crate::address::Destination;
use crate::connection::ConnectionGuard;
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::outbound::BoxStream;
use crate::protocol::vless::{
    read_request_header, read_udp_frame, write_response_header, write_udp_frame, VlessId, CMD_TCP, CMD_UDP,
};
use crate::router::{Network, RouteRequest};
use crate::tcp;
use crate::transport::{ServerTransport, StreamHandler};
use crate::udp::Datagram;

#[derive(Clone)]
pub struct VlessUser {
    pub name: String,
    pub id: String,
    /// Only the empty flow is supported. XTLS Vision is rejected.
    pub flow: Option<String>,
}

#[derive(Clone)]
pub struct VlessServerConfig {
    pub users: Vec<VlessUser>,
}

impl std::fmt::Debug for VlessServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessServerConfig").field("users", &self.users.len()).finish()
    }
}

impl VlessServerConfig {
    pub fn new(users: Vec<VlessUser>) -> Result<Self> {
        if users.is_empty() {
            return Err(Error::InvalidConfig("VLESS needs at least one user".into()));
        }
        let mut ids: Vec<VlessId> = Vec::new();
        for u in &users {
            if let Some(flow) = u.flow.as_deref() {
                if !flow.is_empty() {
                    return Err(Error::Unsupported("VLESS flow (XTLS Vision)"));
                }
            }
            let id = VlessId::parse(&u.id)?;
            if ids.iter().any(|x| x.ct_eq(&id)) {
                return Err(Error::InvalidConfig("duplicate VLESS user id".into()));
            }
            ids.push(id);
        }
        Ok(Self { users })
    }

    pub fn single(id: impl Into<String>) -> Result<Self> {
        Self::new(vec![VlessUser { name: "default".into(), id: id.into(), flow: None }])
    }
}

struct VlessCore {
    users: Vec<(String, VlessId)>,
}

impl VlessCore {
    fn find(&self, id: &VlessId) -> Option<&str> {
        // Compare against every user in constant time.
        let mut found: Option<&str> = None;
        for (name, known) in &self.users {
            if id.ct_eq(known) {
                found = Some(name.as_str());
            }
        }
        found
    }
}

pub struct VlessInbound {
    core: Arc<VlessCore>,
    transport: ServerTransport,
}

impl VlessInbound {
    pub fn new(config: VlessServerConfig) -> Result<Self> {
        let transport = ServerTransport::new(Default::default(), Default::default())?;
        Self::with_transport(config, transport)
    }

    pub fn with_transport(config: VlessServerConfig, transport: ServerTransport) -> Result<Self> {
        let users = config
            .users
            .iter()
            .map(|u| Ok((u.name.clone(), VlessId::parse(&u.id)?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { core: Arc::new(VlessCore { users }), transport })
    }
}

#[async_trait]
impl Inbound for VlessInbound {
    fn protocol(&self) -> &'static str {
        "vless"
    }

    async fn handle(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        stream: TcpStream,
        connection: &ConnectionGuard,
        source: SocketAddr,
    ) -> Result<()> {
        stream.set_nodelay(true)?;
        let timeout = engine.config.handshake_timeout;
        self.transport.serve(engine, tag, stream, connection, source, timeout, self.core.clone()).await
    }
}

#[async_trait]
impl StreamHandler for VlessCore {
    fn protocol(&self) -> &'static str {
        "vless"
    }

    async fn handle_stream(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        mut stream: BoxStream,
        connection: &ConnectionGuard,
        source: SocketAddr,
    ) -> Result<()> {
        let timeout = engine.config.handshake_timeout;
        let request = tokio::time::timeout(timeout, read_request_header(&mut stream)).await;
        let request = match request {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(Error::Timeout("vless handshake")),
        };
        let Some(user) = self.find(&request.id).map(str::to_owned) else {
            return Err(Error::Auth);
        };
        let destination = request.destination.ok_or(Error::Protocol("VLESS request has no destination"))?;
        write_response_header(&mut stream).await?;

        match request.command {
            CMD_TCP => {
                connection.set_route(Network::Tcp, Some(destination.clone()), None);
                let (outbound, remote) = engine
                    .dial(RouteRequest {
                        inbound_tag: &tag,
                        source,
                        destination: &destination,
                        network: Network::Tcp,
                        user: Some(&user),
                    })
                    .await?;
                connection.set_route(Network::Tcp, Some(destination), Some(outbound));
                tcp::relay(stream, remote, &engine.buffers, &connection.traffic, engine.config.relay, &connection.cancel).await
            }
            CMD_UDP => {
                connection.set_route(Network::Udp, Some(destination.clone()), None);
                relay_udp(engine, tag, stream, connection, source, user, destination).await
            }
            _ => Err(Error::Unsupported("VLESS command")),
        }
    }
}

async fn relay_udp(
    engine: Arc<Engine>,
    tag: Arc<str>,
    stream: BoxStream,
    connection: &ConnectionGuard,
    source: SocketAddr,
    user: String,
    destination: Destination,
) -> Result<()> {
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    let udp_cancel = connection.cancel.child_token();

    let outbound = engine.router.route(&RouteRequest {
        inbound_tag: &tag,
        source,
        destination: &destination,
        network: Network::Udp,
        user: Some(&user),
    });
    connection.set_route(Network::Udp, Some(destination.clone()), Some(outbound.clone()));
    let entry = engine.outbounds.get(&outbound)?;
    let (reply_tx, mut reply_rx) = mpsc::channel::<Datagram>(engine.udp.queue());
    let session_tx = engine.udp.open(
        entry,
        reply_tx,
        connection.traffic.clone(),
        udp_cancel.clone(),
        &engine.connections.tasks,
    )?;

    let task_writer = writer.clone();
    let task_cancel = udp_cancel.clone();
    let task_traffic = connection.traffic.clone();
    engine.connections.tasks.spawn(async move {
        loop {
            let reply = tokio::select! {
                r = reply_rx.recv() => r,
                _ = task_cancel.cancelled() => break,
            };
            let Some(d) = reply else { break };
            let mut w = task_writer.lock().await;
            if write_udp_frame(&mut *w, &d.data).await.is_err() {
                break;
            }
            task_traffic.downloaded.fetch_add(d.data.len() as u64, Relaxed);
        }
    });

    let result = loop {
        let frame = tokio::select! {
            r = read_udp_frame(&mut reader) => r,
            _ = connection.cancel.cancelled() => break Ok(()),
        };
        let data = match frame {
            Ok(Some(d)) => d,
            Ok(None) => break Ok(()),
            Err(e) => break Err(e),
        };
        if session_tx.try_send(Datagram { peer: destination.clone(), data }).is_err() {
            engine.udp.count_drop();
        }
    };
    udp_cancel.cancel();
    let _ = writer.lock().await.shutdown().await;
    result
}

