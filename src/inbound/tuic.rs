//! TUIC v5 inbound: QUIC + TLS 1.3 server with UUID/token authentication,
//! multiplexed TCP Connect streams, UDP Packet sessions (datagram or
//! unidirectional stream replies) and per-connection heartbeats.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::AcqRel, Ordering::Relaxed};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::QuicInbound;
use crate::auth::Secret;
use crate::connection::{ConnectionGuard, Traffic};
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::protocol::tuic::{
    auth_token, decode_packet_message, encode_packet_message, fragment_udp_message, parse_auth_request,
    read_connect_header, read_dissociate_session, read_packet_message_body, verify_auth_token, TuicUuid,
    UdpMessage, UdpReassembler, AUTH_REQUEST_LEN, COMMAND_AUTHENTICATE, COMMAND_DISSOCIATE, COMMAND_HEARTBEAT,
    COMMAND_PACKET, DEFAULT_DATAGRAM_BUDGET, HEARTBEAT_MESSAGE, VERSION,
};
use crate::router::{Network, RouteRequest};
use crate::tcp;
use crate::transport::quic::{build_quic_server_config_with_alpn, QuicOptions, QuinnStream};
use crate::transport::tls::TlsServerConfig;
use crate::udp::Datagram;

const MAX_DATAGRAM_BUDGET: usize = 65_000;

#[derive(Clone)]
pub struct TuicUser {
    pub name: String,
    pub uuid: TuicUuid,
    pub password: Secret,
}

impl TuicUser {
    pub fn new(
        name: impl Into<String>,
        uuid: impl AsRef<str>,
        password: impl Into<Vec<u8>>,
    ) -> Result<Self> {
        let uuid = TuicUuid::parse(uuid.as_ref())?;
        Ok(Self { name: name.into(), uuid, password: Secret::new(password) })
    }

    pub fn from_uuid(name: impl Into<String>, uuid: TuicUuid, password: impl Into<Vec<u8>>) -> Self {
        Self { name: name.into(), uuid, password: Secret::new(password) }
    }
}

/// Server configuration for one TUIC endpoint. Passwords are redacted from
/// `Debug` output and only the user count is shown.
#[derive(Clone)]
pub struct TuicServerConfig {
    pub users: Vec<TuicUser>,
    pub tls: TlsServerConfig,
    pub quic: QuicOptions,
    pub auth_timeout: Duration,
    pub heartbeat: Duration,
    pub udp_enabled: bool,
    pub max_udp_sessions: usize,
    pub max_datagram_size: usize,
}

impl std::fmt::Debug for TuicServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicServerConfig")
            .field("users", &self.users.len())
            .field("tls", &self.tls)
            .field("quic", &self.quic)
            .field("auth_timeout", &self.auth_timeout)
            .field("heartbeat", &self.heartbeat)
            .field("udp_enabled", &self.udp_enabled)
            .field("max_udp_sessions", &self.max_udp_sessions)
            .field("max_datagram_size", &self.max_datagram_size)
            .finish()
    }
}

impl TuicServerConfig {
    pub fn new(users: Vec<TuicUser>, tls: TlsServerConfig) -> Self {
        Self {
            users,
            tls,
            quic: QuicOptions::default(),
            auth_timeout: Duration::from_secs(3),
            heartbeat: Duration::from_secs(10),
            udp_enabled: true,
            max_udp_sessions: 256,
            max_datagram_size: DEFAULT_DATAGRAM_BUDGET,
        }
    }

    pub fn auth_timeout(mut self, timeout: Duration) -> Self {
        self.auth_timeout = timeout;
        self
    }

    pub fn heartbeat(mut self, heartbeat: Duration) -> Self {
        self.heartbeat = heartbeat;
        self
    }

    pub fn udp_enabled(mut self, enabled: bool) -> Self {
        self.udp_enabled = enabled;
        self
    }

    pub fn max_udp_sessions(mut self, max: usize) -> Self {
        self.max_udp_sessions = max;
        self
    }

    pub fn max_datagram_size(mut self, size: usize) -> Self {
        self.max_datagram_size = size;
        self
    }

    fn validate(&self) -> Result<()> {
        if self.users.is_empty() {
            return Err(Error::InvalidConfig("TUIC needs at least one user".into()));
        }
        for (i, user) in self.users.iter().enumerate() {
            if user.password.expose().is_empty() {
                return Err(Error::InvalidConfig("TUIC user password is empty".into()));
            }
            for other in &self.users[i + 1..] {
                if user.uuid == other.uuid {
                    return Err(Error::InvalidConfig("duplicate TUIC UUID".into()));
                }
            }
        }
        if self.auth_timeout.is_zero() {
            return Err(Error::InvalidConfig("TUIC auth timeout must be positive".into()));
        }
        if self.heartbeat.is_zero() {
            return Err(Error::InvalidConfig("TUIC heartbeat must be positive".into()));
        }
        if self.max_udp_sessions == 0 {
            return Err(Error::InvalidConfig("max_udp_sessions must be positive".into()));
        }
        if self.max_datagram_size == 0 || self.max_datagram_size > MAX_DATAGRAM_BUDGET {
            return Err(Error::InvalidConfig("TUIC datagram size is out of range".into()));
        }
        Ok(())
    }
}

struct ServerUser {
    name: String,
    uuid: TuicUuid,
    password: Secret,
}

struct Core {
    users: Vec<ServerUser>,
    auth_timeout: Duration,
    heartbeat: Duration,
    udp_enabled: bool,
    max_udp_sessions: usize,
    max_datagram_size: usize,
}

pub struct TuicInbound {
    core: Arc<Core>,
    quic_config: quinn::ServerConfig,
}

impl TuicInbound {
    pub fn new(config: TuicServerConfig) -> Result<Self> {
        config.validate()?;
        let quic_config = build_quic_server_config_with_alpn(&config.tls, &config.quic, None)?;
        let users = config
            .users
            .iter()
            .map(|u| ServerUser { name: u.name.clone(), uuid: u.uuid, password: u.password.clone() })
            .collect();
        Ok(Self {
            core: Arc::new(Core {
                users,
                auth_timeout: config.auth_timeout,
                heartbeat: config.heartbeat,
                udp_enabled: config.udp_enabled,
                max_udp_sessions: config.max_udp_sessions,
                max_datagram_size: config.max_datagram_size,
            }),
            quic_config,
        })
    }
}

struct ServerUdpSession {
    tx: mpsc::Sender<Datagram>,
    reassembler: UdpReassembler,
    cancel: CancellationToken,
    generation: u64,
    _guard: ConnectionGuard,
}

type SessionMap = Arc<StdMutex<HashMap<u16, ServerUdpSession>>>;

#[derive(Clone)]
struct ConnCtx {
    core: Arc<Core>,
    engine: Arc<Engine>,
    tag: Arc<str>,
    source: SocketAddr,
    connection: quinn::Connection,
    stop: CancellationToken,
    auth_tx: watch::Sender<Option<Arc<str>>>,
    auth_rx: watch::Receiver<Option<Arc<str>>>,
    auth_flag: Arc<AtomicBool>,
    sessions: SessionMap,
    generation: Arc<AtomicU64>,
}

fn fail_connection(connection: &quinn::Connection, stop: &CancellationToken, reason: &'static [u8]) {
    stop.cancel();
    connection.close(quinn::VarInt::from_u32(0), reason);
}

async fn wait_for_auth(
    mut rx: watch::Receiver<Option<Arc<str>>>,
    stop: CancellationToken,
) -> Option<Arc<str>> {
    loop {
        let current = rx.borrow().clone();
        if let Some(user) = current {
            return Some(user);
        }
        tokio::select! {
            _ = stop.cancelled() => return None,
            changed = rx.changed() => {
                if changed.is_err() {
                    return None;
                }
            }
        }
    }
}

#[async_trait]
impl QuicInbound for TuicInbound {
    fn protocol(&self) -> &'static str {
        "tuic"
    }

    fn quic_server_config(&self) -> Result<quinn::ServerConfig> {
        Ok(self.quic_config.clone())
    }

    async fn handle_connection(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        connection: quinn::Connection,
        connection_guard: &ConnectionGuard,
        source: SocketAddr,
    ) -> Result<()> {
        let stop = connection_guard.cancel.child_token();
        let (auth_tx, auth_rx) = watch::channel::<Option<Arc<str>>>(None);
        let sessions: SessionMap = Arc::new(StdMutex::new(HashMap::new()));
        let ctx = ConnCtx {
            core: self.core.clone(),
            engine: engine.clone(),
            tag: tag.clone(),
            source,
            connection: connection.clone(),
            stop: stop.clone(),
            auth_tx,
            auth_rx,
            auth_flag: Arc::new(AtomicBool::new(false)),
            sessions: sessions.clone(),
            generation: Arc::new(AtomicU64::new(0)),
        };

        // Authentication timeout: close the connection if no valid auth stream
        // arrived within the configured window.
        {
            let timeout_ctx = ctx.clone();
            let auth_timeout = self.core.auth_timeout;
            engine.connections.tasks.spawn(async move {
                let mut rx = timeout_ctx.auth_rx.clone();
                let auth_done = async {
                    loop {
                        let done = { rx.borrow().clone().is_some() };
                        if done {
                            return;
                        }
                        if rx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                };
                tokio::select! {
                    _ = timeout_ctx.stop.cancelled() => {}
                    _ = auth_done => {}
                    _ = tokio::time::sleep(auth_timeout) => {
                        let done = { timeout_ctx.auth_rx.borrow().clone().is_some() };
                        if !done {
                            fail_connection(&timeout_ctx.connection, &timeout_ctx.stop, b"auth timeout");
                        }
                    }
                }
            });
        }

        // Server-initiated heartbeats keep the QUIC connection alive.
        {
            let hb_ctx = ctx.clone();
            let interval = self.core.heartbeat;
            engine.connections.tasks.spawn(async move {
                let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = hb_ctx.stop.cancelled() => break,
                        _ = ticker.tick() => {
                            if hb_ctx
                                .connection
                                .send_datagram(Bytes::from_static(&HEARTBEAT_MESSAGE))
                                .is_err()
                            {
                                fail_connection(&hb_ctx.connection, &hb_ctx.stop, b"heartbeat failed");
                                break;
                            }
                        }
                    }
                }
            });
        }

        let mut auth_finished = false;
        let mut auth_user: Option<Arc<str>> = None;
        let mut datagrams_open = true;

        let auth_wait_ctx = ctx.clone();
        let auth_wait = async move {
            wait_for_auth(auth_wait_ctx.auth_rx.clone(), auth_wait_ctx.stop.clone()).await
        };
        tokio::pin!(auth_wait);

        let result: Result<()> = loop {
            tokio::select! {
                _ = connection_guard.cancel.cancelled() => break Ok(()),
                _ = stop.cancelled() => break Ok(()),
                _ = connection.closed() => break Ok(()),
                user = &mut auth_wait, if !auth_finished => {
                    auth_finished = true;
                    if let Some(user) = user {
                        auth_user = Some(user);
                    }
                }
                accepted = connection.accept_uni() => match accepted {
                    Ok(recv) => {
                        let task_ctx = ctx.clone();
                        engine.connections.tasks.spawn(async move {
                            let result = tokio::select! {
                                _ = task_ctx.stop.cancelled() => Ok(()),
                                r = handle_uni_stream(recv, task_ctx.clone()) => r,
                            };
                            if let Err(e) = result {
                                if !task_ctx.stop.is_cancelled() {
                                    tracing::debug!(source = %task_ctx.source, error = %e, "TUIC uni stream rejected");
                                    fail_connection(&task_ctx.connection, &task_ctx.stop, b"protocol error");
                                }
                            }
                        });
                    }
                    Err(_) => break Ok(()),
                },
                accepted = connection.accept_bi() => match accepted {
                    Ok((send, recv)) => {
                        let task_ctx = ctx.clone();
                        engine.connections.tasks.spawn(async move {
                            let result = tokio::select! {
                                _ = task_ctx.stop.cancelled() => Ok(()),
                                r = handle_connect_stream(task_ctx.clone(), send, recv) => r,
                            };
                            if let Err(e) = result {
                                if !task_ctx.stop.is_cancelled() {
                                    tracing::debug!(source = %task_ctx.source, error = %e, "TUIC TCP stream rejected");
                                }
                            }
                        });
                    }
                    Err(_) => break Ok(()),
                },
                datagram = connection.read_datagram(), if auth_user.is_some() && datagrams_open => {
                    match datagram {
                        Ok(data) => {
                            let user = auth_user.clone().expect("checked authenticated user");
                            if let Err(e) = handle_server_datagram(&ctx, &user, &data) {
                                tracing::debug!(source = %source, error = %e, "TUIC datagram rejected");
                                fail_connection(&connection, &stop, b"protocol error");
                                break Ok(());
                            }
                        }
                        Err(_) => {
                            if connection.close_reason().is_some() || stop.is_cancelled() {
                                break Ok(());
                            }
                            datagrams_open = false;
                        }
                    }
                }
            }
        };

        stop.cancel();
        {
            let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
            for (_, session) in map.drain() {
                session.cancel.cancel();
            }
        }
        connection.close(quinn::VarInt::from_u32(0), b"closed");
        result
    }
}

async fn handle_uni_stream(mut recv: quinn::RecvStream, ctx: ConnCtx) -> Result<()> {
    let timeout = ctx.engine.config.handshake_timeout;
    let mut head = [0u8; 2];
    tokio::time::timeout(timeout, tokio::io::AsyncReadExt::read_exact(&mut recv, &mut head))
        .await
        .map_err(|_| Error::Timeout("tuic stream header"))??;
    if head[0] != VERSION {
        return Err(Error::Protocol("unknown TUIC version"));
    }
    match head[1] {
        COMMAND_AUTHENTICATE => {
            let mut rest = [0u8; AUTH_REQUEST_LEN - 2];
            tokio::time::timeout(timeout, tokio::io::AsyncReadExt::read_exact(&mut recv, &mut rest))
                .await
                .map_err(|_| Error::Timeout("tuic authentication"))??;
            let mut full = [0u8; AUTH_REQUEST_LEN];
            full[..2].copy_from_slice(&head);
            full[2..].copy_from_slice(&rest);
            let (uuid, given) = parse_auth_request(&full)?;
            let user = ctx
                .core
                .users
                .iter()
                .find(|u| u.uuid == uuid)
                .ok_or(Error::Auth)?;
            let expected = auth_token(&ctx.connection, &uuid, &user.password)?;
            if !verify_auth_token(&expected, &given) {
                return Err(Error::Auth);
            }
            if ctx.auth_flag.swap(true, AcqRel) {
                return Err(Error::Protocol("multiple TUIC authentication"));
            }
            ctx.auth_tx.send_replace(Some(Arc::from(user.name.as_str())));
            let _ = recv.stop(quinn::VarInt::from_u32(0));
            Ok(())
        }
        COMMAND_PACKET => {
            let user = wait_for_auth(ctx.auth_rx.clone(), ctx.stop.clone())
                .await
                .ok_or(Error::Auth)?;
            let message = tokio::time::timeout(timeout, read_packet_message_body(&mut recv))
                .await
                .map_err(|_| Error::Timeout("tuic packet stream"))??;
            let _ = recv.stop(quinn::VarInt::from_u32(0));
            handle_server_udp_message(&ctx, &user, message, true);
            Ok(())
        }
        COMMAND_DISSOCIATE => {
            let _user = wait_for_auth(ctx.auth_rx.clone(), ctx.stop.clone())
                .await
                .ok_or(Error::Auth)?;
            let session_id = tokio::time::timeout(timeout, read_dissociate_session(&mut recv))
                .await
                .map_err(|_| Error::Timeout("tuic dissociate"))??;
            let _ = recv.stop(quinn::VarInt::from_u32(0));
            let removed = {
                let mut map = ctx.sessions.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&session_id)
            };
            if let Some(session) = removed {
                session.cancel.cancel();
            }
            Ok(())
        }
        _ => Err(Error::Protocol("unknown TUIC uni stream command")),
    }
}

fn reset_stream(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream) {
    let _ = send.reset(quinn::VarInt::from_u32(0));
    let _ = recv.stop(quinn::VarInt::from_u32(0));
}

async fn handle_connect_stream(ctx: ConnCtx, mut send: quinn::SendStream, mut recv: quinn::RecvStream) -> Result<()> {
    let timeout = ctx.engine.config.handshake_timeout;
    let destination = tokio::select! {
        _ = ctx.stop.cancelled() => {
            reset_stream(&mut send, &mut recv);
            return Ok(());
        }
        r = tokio::time::timeout(timeout, read_connect_header(&mut recv)) => match r {
            Ok(Ok(destination)) => destination,
            Ok(Err(e)) => {
                reset_stream(&mut send, &mut recv);
                return Err(e);
            }
            Err(_) => {
                reset_stream(&mut send, &mut recv);
                return Err(Error::Timeout("tuic connect request"));
            }
        }
    };

    // Commands received before authentication wait until the auth stream
    // completes (matching the protocol flow).
    let Some(user) = wait_for_auth(ctx.auth_rx.clone(), ctx.stop.clone()).await else {
        reset_stream(&mut send, &mut recv);
        return Ok(());
    };

    let Ok(child) = ctx
        .engine
        .connections
        .register_child(ctx.tag.clone(), ctx.source, &ctx.stop)
    else {
        reset_stream(&mut send, &mut recv);
        return Ok(());
    };
    child.set_route(Network::Tcp, Some(destination.clone()), None);
    let dial = ctx
        .engine
        .dial(RouteRequest {
            inbound_tag: &ctx.tag,
            source: ctx.source,
            destination: &destination,
            network: Network::Tcp,
            user: Some(user.as_ref()),
        })
        .await;
    let (outbound, remote) = match dial {
        Ok(pair) => pair,
        Err(e) => {
            reset_stream(&mut send, &mut recv);
            return Err(e);
        }
    };
    child.set_route(Network::Tcp, Some(destination), Some(outbound));
    let stream = QuinnStream::new(send, recv);
    tcp::relay(
        stream,
        remote,
        &ctx.engine.buffers,
        &child.traffic,
        ctx.engine.config.relay,
        &child.cancel,
    )
    .await
}

fn handle_server_datagram(ctx: &ConnCtx, user: &Arc<str>, data: &[u8]) -> Result<()> {
    if data.len() < 2 {
        return Err(Error::Protocol("truncated TUIC message"));
    }
    if data[0] != VERSION {
        return Err(Error::Protocol("unknown TUIC version"));
    }
    match data[1] {
        COMMAND_PACKET => {
            let message = decode_packet_message(data)?;
            handle_server_udp_message(ctx, user, message, false);
            Ok(())
        }
        COMMAND_HEARTBEAT => Ok(()),
        _ => Err(Error::Protocol("unknown TUIC datagram command")),
    }
}

fn handle_server_udp_message(ctx: &ConnCtx, user: &Arc<str>, message: UdpMessage, udp_stream: bool) {
    if !ctx.core.udp_enabled {
        return;
    }
    let session_id = message.session_id;
    let mut map = ctx.sessions.lock().unwrap_or_else(|e| e.into_inner());
    // Drop sessions whose relay task has ended (idle timeout, outbound error).
    map.retain(|_, session| !session.tx.is_closed());

    if !map.contains_key(&session_id) {
        let Some(first_destination) = message.destination.clone() else { return };
        if map.len() >= ctx.core.max_udp_sessions {
            return;
        }
        let outbound_tag = ctx.engine.router.route(&RouteRequest {
            inbound_tag: &ctx.tag,
            source: ctx.source,
            destination: &first_destination,
            network: Network::Udp,
            user: Some(user.as_ref()),
        });
        let Ok(entry) = ctx.engine.outbounds.get(&outbound_tag) else { return };
        let Ok(child) = ctx
            .engine
            .connections
            .register_child(ctx.tag.clone(), ctx.source, &ctx.stop)
        else {
            return;
        };
        child.set_route(Network::Udp, Some(first_destination), Some(outbound_tag));
        let (reply_tx, mut reply_rx) = mpsc::channel::<Datagram>(ctx.engine.udp.queue());
        let session_cancel = child.cancel.clone();
        let Ok(session_tx) = ctx.engine.udp.open(
            entry,
            reply_tx,
            child.traffic.clone(),
            session_cancel.clone(),
            &ctx.engine.connections.tasks,
        ) else {
            return;
        };
        let generation = ctx.generation.fetch_add(1, Relaxed);
        let budget = ctx
            .connection
            .max_datagram_size()
            .map(|m| m.saturating_sub(3).min(ctx.core.max_datagram_size))
            .unwrap_or(ctx.core.max_datagram_size);
        let traffic: Arc<Traffic> = child.traffic.clone();
        let conn = ctx.connection.clone();
        let map_for_task = ctx.sessions.clone();
        let task_cancel = session_cancel.clone();
        let write_timeout = ctx.engine.config.handshake_timeout;
        ctx.engine.connections.tasks.spawn(async move {
            let mut packet_id: u16 = 0;
            loop {
                let reply = tokio::select! {
                    r = reply_rx.recv() => r,
                    _ = task_cancel.cancelled() => break,
                };
                let Some(datagram) = reply else { break };
                packet_id = packet_id.wrapping_add(1);
                let payload_len = datagram.data.len();
                let message = UdpMessage {
                    session_id,
                    packet_id,
                    fragment_total: 1,
                    fragment_id: 0,
                    destination: Some(datagram.peer),
                    payload: datagram.data,
                };
                let sent = if udp_stream {
                    send_stream_packet(&conn, &message, write_timeout, &task_cancel).await
                } else {
                    send_datagram_packets(&conn, message, budget)
                };
                if !sent {
                    break;
                }
                traffic.downloaded.fetch_add(payload_len as u64, Relaxed);
            }
            let mut map = map_for_task.lock().unwrap_or_else(|e| e.into_inner());
            if map.get(&session_id).is_some_and(|s| s.generation == generation) {
                if let Some(session) = map.remove(&session_id) {
                    session.cancel.cancel();
                }
            }
        });
        map.insert(
            session_id,
            ServerUdpSession {
                tx: session_tx,
                reassembler: UdpReassembler::new(),
                cancel: session_cancel,
                generation,
                _guard: child,
            },
        );
    }

    if let Some(entry) = map.get_mut(&session_id) {
        if let Some(completed) = entry.reassembler.push(message) {
            let datagram = Datagram { peer: completed.destination, data: completed.payload };
            if entry.tx.try_send(datagram).is_err() {
                ctx.engine.udp.count_drop();
            }
        }
    }
}

fn send_datagram_packets(conn: &quinn::Connection, message: UdpMessage, budget: usize) -> bool {
    let Ok(fragments) = fragment_udp_message(message, budget) else { return false };
    for fragment in fragments {
        let Ok(encoded) = encode_packet_message(&fragment) else { return false };
        if conn.send_datagram(Bytes::from(encoded)).is_err() {
            return false;
        }
    }
    true
}

async fn send_stream_packet(
    conn: &quinn::Connection,
    message: &UdpMessage,
    timeout: Duration,
    cancel: &CancellationToken,
) -> bool {
    let Ok(encoded) = encode_packet_message(message) else { return false };
    let work = async {
        let mut send = conn.open_uni().await.ok()?;
        send.write_all(&encoded).await.ok()?;
        send.finish().ok()?;
        Some(())
    };
    tokio::select! {
        _ = cancel.cancelled() => false,
        r = tokio::time::timeout(timeout, work) => matches!(r, Ok(Some(()))),
    }
}
