//! VMess AEAD inbound: AuthID + request header authentication with replay
//! protection, response header/body over the reusable transport stack, TCP
//! relay and UDP relay (one destination per tunnel).
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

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
use crate::protocol::vmess::{
    cmd_key, decode_auth_id, encode_response_header, open_request_header, parse_request_plain, parse_uuid,
    read_auth_id, response_key_iv, unix_now, AuthIdReplayCache, BodyDecoder, BodyEncoder, SessionHistory,
    VmessRequestHeader, VmessStream, CMD_TCP, CMD_UDP,
};
use crate::router::{Network, RouteRequest};
use crate::tcp;
use crate::transport::{ServerTransport, StreamHandler};
use crate::udp::Datagram;

#[derive(Clone)]
pub struct VmessUser {
    pub name: String,
    /// Account UUID. Kept out of `Debug` output.
    pub id: String,
}

impl std::fmt::Debug for VmessUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessUser")
            .field("name", &self.name)
            .field("id", &"[redacted]")
            .finish()
    }
}

#[derive(Clone)]
pub struct VmessServerConfig {
    pub users: Vec<VmessUser>,
}

impl std::fmt::Debug for VmessServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessServerConfig").field("users", &self.users.len()).finish()
    }
}

impl VmessServerConfig {
    pub fn new(users: Vec<VmessUser>) -> Result<Self> {
        if users.is_empty() {
            return Err(Error::InvalidConfig("VMess needs at least one user".into()));
        }
        let mut ids: Vec<[u8; 16]> = Vec::with_capacity(users.len());
        for u in &users {
            let id = parse_uuid(&u.id)?;
            if ids.contains(&id) {
                return Err(Error::InvalidConfig("duplicate VMess user id".into()));
            }
            ids.push(id);
        }
        Ok(Self { users })
    }

    pub fn single(id: impl Into<String>) -> Result<Self> {
        Self::new(vec![VmessUser { name: "default".into(), id: id.into() }])
    }
}

struct Account {
    name: String,
    uuid: [u8; 16],
    cmd_key: [u8; 16],
}

struct VmessCore {
    users: Vec<Account>,
    auth_ids: AuthIdReplayCache,
    sessions: SessionHistory,
}

impl VmessCore {
    /// Finds the user whose command key decrypts `auth_id` with a valid CRC and
    /// timestamp. Every user is tried so that failure does not depend on order.
    fn find_user(&self, auth_id: &[u8; 16], now: i64) -> Option<&Account> {
        let mut found = None;
        for user in &self.users {
            if decode_auth_id(&user.cmd_key, auth_id, now).is_ok() {
                found = Some(user);
            }
        }
        found
    }
}

pub struct VmessInbound {
    config: VmessServerConfig,
    core: Arc<VmessCore>,
    transport: ServerTransport,
}

impl VmessInbound {
    pub fn new(config: VmessServerConfig) -> Result<Self> {
        let transport = ServerTransport::new(Default::default(), Default::default())?;
        Self::with_transport(config, transport)
    }

    pub fn with_transport(config: VmessServerConfig, transport: ServerTransport) -> Result<Self> {
        let users = config
            .users
            .iter()
            .map(|u| {
                let uuid = parse_uuid(&u.id)?;
                Ok(Account { name: u.name.clone(), uuid, cmd_key: cmd_key(&uuid) })
            })
            .collect::<Result<Vec<_>>>()?;
        let core = Arc::new(VmessCore {
            users,
            auth_ids: AuthIdReplayCache::new(),
            sessions: SessionHistory::new(),
        });
        Ok(Self { config, core, transport })
    }

    pub fn config(&self) -> &VmessServerConfig {
        &self.config
    }
}

#[async_trait]
impl Inbound for VmessInbound {
    fn protocol(&self) -> &'static str {
        "vmess"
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

struct Handshake {
    user: String,
    command: u8,
    destination: Destination,
    decoder: BodyDecoder,
    encoder: BodyEncoder,
}

#[async_trait]
impl StreamHandler for VmessCore {
    fn protocol(&self) -> &'static str {
        "vmess"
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
        let now = unix_now();
        let handshake = tokio::time::timeout(timeout, async {
            let auth_id = read_auth_id(&mut stream).await?;
            let Some(user) = self.find_user(&auth_id, now) else {
                return Err(Error::Auth);
            };
            if !self.auth_ids.check_and_insert(auth_id) {
                return Err(Error::Auth);
            }
            let plain = open_request_header(&mut stream, &user.cmd_key, &auth_id).await?;
            let request: VmessRequestHeader = parse_request_plain(&plain)?;
            let destination =
                request.destination.clone().ok_or(Error::Protocol("VMess request has no destination"))?;
            if !self.sessions.check_and_insert(user.uuid, request.body_key, request.body_iv) {
                return Err(Error::Protocol("duplicate VMess session"));
            }
            let (resp_key, resp_iv) = response_key_iv(&request.body_key, &request.body_iv);
            // Request chunks use the request key/IV for both body and
            // authenticated length; response chunks use the response key/IV
            // for the body and the request key/IV for authenticated lengths.
            let decoder = BodyDecoder::new(
                request.security,
                &request.body_key,
                &request.body_iv,
                request.option,
                &request.body_key,
                &request.body_iv,
            )?;
            let encoder = BodyEncoder::new(
                request.security,
                &resp_key,
                &resp_iv,
                request.option,
                &request.body_key,
                &request.body_iv,
            )?;
            let response_header = encode_response_header(request.response_header, &resp_key, &resp_iv)?;
            stream.write_all(&response_header).await?;
            stream.flush().await?;
            Ok(Handshake { user: user.name.clone(), command: request.command, destination, decoder, encoder })
        })
        .await
        .map_err(|_| Error::Timeout("vmess handshake"))??;

        let Handshake { user, command, destination, decoder, encoder } = handshake;
        match command {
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
                let stream = VmessStream::new(stream, decoder, encoder);
                tcp::relay(
                    stream,
                    remote,
                    &engine.buffers,
                    &connection.traffic,
                    engine.config.relay,
                    &connection.cancel,
                )
                .await
            }
            CMD_UDP => {
                connection.set_route(Network::Udp, Some(destination.clone()), None);
                relay_udp(engine, tag, stream, decoder, encoder, connection, source, user, destination).await
            }
            _ => Err(Error::Unsupported("VMess command")),
        }
    }
}

async fn relay_udp(
    engine: Arc<Engine>,
    tag: Arc<str>,
    stream: BoxStream,
    mut decoder: BodyDecoder,
    mut encoder: BodyEncoder,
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
    let writer_task = engine.connections.tasks.spawn(async move {
        loop {
            let reply = tokio::select! {
                r = reply_rx.recv() => r,
                _ = task_cancel.cancelled() => break,
            };
            let Some(d) = reply else { break };
            let Ok(sealed) = encoder.seal(&d.data) else { break };
            let mut w = task_writer.lock().await;
            let write = async {
                w.write_all(&sealed).await?;
                w.flush().await
            };
            let result = tokio::select! {
                r = write => r,
                _ = task_cancel.cancelled() => break,
            };
            if result.is_err() {
                break;
            }
            task_traffic.downloaded.fetch_add(d.data.len() as u64, Relaxed);
        }
        // An empty chunk marks a clean end of the packet stream. Bound the
        // flush so a peer that stopped reading cannot pin the task forever.
        let termination = async {
            let mut w = task_writer.lock().await;
            if let Ok(empty) = encoder.seal(&[]) {
                let _ = w.write_all(&empty).await;
            }
            let _ = w.flush().await;
            let _ = w.shutdown().await;
        };
        let _ = tokio::time::timeout(Duration::from_millis(500), termination).await;
    });

    let result = loop {
        let chunk = tokio::select! {
            r = decoder.read_chunk(&mut reader) => r,
            _ = connection.cancel.cancelled() => break Ok(()),
        };
        let data = match chunk {
            Ok(Some(d)) => d,
            Ok(None) => break Ok(()),
            Err(e) => break Err(e),
        };
        if session_tx.try_send(Datagram { peer: destination.clone(), data }).is_err() {
            engine.udp.count_drop();
        }
    };
    udp_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), writer_task).await;
    result
}
