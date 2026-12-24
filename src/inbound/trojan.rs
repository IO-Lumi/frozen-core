//! Trojan inbound: password authentication over TLS/transport, TCP relay and
//! UDP-over-TCP relay.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::Inbound;
use crate::address::Destination;
use crate::auth::Secret;
use crate::connection::ConnectionGuard;
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::outbound::BoxStream;
use crate::protocol::trojan::{
    credential_key, read_request, read_udp_packet, write_udp_packet, AUTH_LEN, CMD_TCP, CMD_UDP,
};
use crate::router::{Network, RouteRequest};
use crate::tcp;
use crate::transport::{ServerTransport, StreamHandler};
use crate::udp::Datagram;

#[derive(Clone)]
pub struct TrojanUser {
    pub name: String,
    pub password: Secret,
}

impl std::fmt::Debug for TrojanUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrojanUser").field("name", &self.name).field("password", &self.password).finish()
    }
}

#[derive(Clone, Debug)]
pub struct TrojanServerConfig {
    pub users: Vec<TrojanUser>,
}

impl TrojanServerConfig {
    pub fn new(users: Vec<TrojanUser>) -> Result<Self> {
        if users.is_empty() {
            return Err(Error::InvalidConfig("Trojan needs at least one user".into()));
        }
        for u in &users {
            let p = u.password.expose();
            if p.is_empty() || p.len() > 1024 {
                return Err(Error::InvalidConfig("Trojan password must be 1..=1024 bytes".into()));
            }
        }
        Ok(Self { users })
    }

    pub fn single(password: impl Into<Vec<u8>>) -> Result<Self> {
        Self::new(vec![TrojanUser { name: "default".into(), password: Secret::new(password) }])
    }
}

struct TrojanCore {
    users: Vec<(String, [u8; AUTH_LEN])>,
}

pub struct TrojanInbound {
    config: TrojanServerConfig,
    core: Arc<TrojanCore>,
    transport: ServerTransport,
}

impl TrojanInbound {
    pub fn new(config: TrojanServerConfig) -> Result<Self> {
        let transport = ServerTransport::new(Default::default(), Default::default())?;
        Ok(Self::with_transport(config, transport)?)
    }

    pub fn with_transport(config: TrojanServerConfig, transport: ServerTransport) -> Result<Self> {
        let users = config
            .users
            .iter()
            .map(|u| (u.name.clone(), credential_key(u.password.expose())))
            .collect();
        Ok(Self { config, core: Arc::new(TrojanCore { users }), transport })
    }

    pub fn config(&self) -> &TrojanServerConfig {
        &self.config
    }
}

#[async_trait]
impl Inbound for TrojanInbound {
    fn protocol(&self) -> &'static str {
        "trojan"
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
impl StreamHandler for TrojanCore {
    fn protocol(&self) -> &'static str {
        "trojan"
    }

    async fn handle_stream(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        stream: BoxStream,
        connection: &ConnectionGuard,
        source: SocketAddr,
    ) -> Result<()> {
        let timeout = engine.config.handshake_timeout;
        let mut stream = stream;
        let (user, command, destination) = tokio::time::timeout(timeout, async {
            read_request(&mut stream, &self.users).await
        })
        .await
        .map_err(|_| Error::Timeout("trojan handshake"))??;
        match command {
            CMD_TCP => {
                connection.set_route(Network::Tcp, Some(destination.clone()), None);
                let request = RouteRequest {
                    inbound_tag: &tag,
                    source,
                    destination: &destination,
                    network: Network::Tcp,
                    user: Some(&user),
                };
                let (outbound, remote) = engine.dial(request).await?;
                connection.set_route(Network::Tcp, Some(destination), Some(outbound));
                tcp::relay(stream, remote, &engine.buffers, &connection.traffic, engine.config.relay, &connection.cancel).await
            }
            CMD_UDP => {
                connection.set_route(Network::Udp, None, None);
                relay_udp(engine, tag, stream, connection, source, user).await
            }
            _ => Err(Error::Unsupported("Trojan command")),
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
) -> Result<()> {
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    let udp_cancel = connection.cancel.child_token();
    let mut sessions: HashMap<Arc<str>, mpsc::Sender<Datagram>> = HashMap::new();
    let result = loop {
        let packet = tokio::select! {
            r = read_udp_packet(&mut reader) => r,
            _ = connection.cancel.cancelled() => break Ok(()),
        };
        let (peer, data) = match packet {
            Ok(v) => v,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => break Ok(()),
            Err(e) => break Err(e),
        };
        let outbound = engine.router.route(&RouteRequest {
            inbound_tag: &tag,
            source,
            destination: &peer,
            network: Network::Udp,
            user: Some(&user),
        });
        if sessions.get(&outbound).is_none_or(|s| s.is_closed()) {
            sessions.retain(|_, s| !s.is_closed());
            let entry = match engine.outbounds.get(&outbound) {
                Ok(e) => e,
                Err(e) => {
                    engine.udp.count_drop();
                    tracing::debug!(error = %e, "Trojan UDP outbound missing");
                    continue;
                }
            };
            let (reply_tx, mut reply_rx) = mpsc::channel::<Datagram>(engine.udp.queue());
            let session = match engine.udp.open(
                entry,
                reply_tx,
                connection.traffic.clone(),
                udp_cancel.child_token(),
                &engine.connections.tasks,
            ) {
                Ok(s) => s,
                Err(_) => {
                    engine.udp.count_drop();
                    continue;
                }
            };
            let writer = writer.clone();
            let traffic = connection.traffic.clone();
            let cancel = udp_cancel.clone();
            engine.connections.tasks.spawn(async move {
                loop {
                    let reply = tokio::select! {
                        r = reply_rx.recv() => r,
                        _ = cancel.cancelled() => break,
                    };
                    let Some(d) = reply else { break };
                    let mut w = writer.lock().await;
                    if write_udp_packet(&mut *w, &d.peer, &d.data).await.is_err() {
                        break;
                    }
                    traffic.downloaded.fetch_add(d.data.len() as u64, Relaxed);
                }
            });
            sessions.insert(outbound.clone(), session);
        }
        if sessions[&outbound].try_send(Datagram { peer, data }).is_err() {
            engine.udp.count_drop();
        }
    };
    udp_cancel.cancel();
    let _ = writer.lock().await.shutdown().await;
    result
}

// Keep AsyncReadExt/AsyncWriteExt used through trait methods on split halves.
#[allow(dead_code)]
fn _ext<R: AsyncReadExt, W: AsyncWriteExt>() {}
