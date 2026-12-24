//! Hysteria2 inbound: QUIC/HTTP3 authentication with masquerade fallback,
//! raw `0x401` TCP streams sharing the same connection and per-session UDP
//! datagram relays.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::{QuicInbound, UdpInbound};
use crate::address::Destination;
use crate::auth::Secret;
use crate::connection::{ConnectionGuard, Traffic};
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::protocol::hysteria2::{
    auth_padding, auth_response_headers, decode_address_string, decode_udp_message, encode_udp_message,
    fragment_udp_message, parse_auth_request, read_tcp_request_body, tcp_response_padding, verify_auth,
    write_tcp_response, AuthRx, UdpMessage, UdpReassembler, DEFAULT_UDP_BUDGET, STATUS_AUTH_OK,
};
use crate::router::{Network, RouteRequest};
use crate::tcp;
use crate::transport::quic::{
    build_quic_server_config, classify_bidi_streams, H3QuicConnection, QuicOptions, QuinnStream,
};
use crate::transport::tls::TlsServerConfig;
use crate::udp::Datagram;

const H3_STREAM_QUEUE: usize = 64;
const RAW_STREAM_QUEUE: usize = 64;
const MAX_MASQUERADE_BODY: usize = 1024 * 1024;

#[derive(Clone)]
pub struct Hysteria2User {
    pub name: String,
    pub password: Secret,
}

impl Hysteria2User {
    pub fn new(name: impl Into<String>, password: impl Into<Vec<u8>>) -> Self {
        Self { name: name.into(), password: Secret::new(password) }
    }
}

/// Server configuration for one Hysteria2 endpoint. Passwords and
/// obfuscation keys are redacted from `Debug` output.
#[derive(Clone)]
pub struct Hysteria2ServerConfig {
    pub users: Vec<Hysteria2User>,
    pub tls: TlsServerConfig,
    pub obfs_password: Option<Secret>,
    pub quic: QuicOptions,
    pub udp_enabled: bool,
    /// Value sent in `Hysteria-CC-RX` (`Auto` or a numeric hint).
    pub cc_rx: AuthRx,
    pub masquerade_status: u16,
    pub masquerade_body: Vec<u8>,
    pub max_udp_sessions: usize,
    pub max_datagram_size: usize,
}

impl std::fmt::Debug for Hysteria2ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2ServerConfig")
            .field("users", &self.users.len())
            .field("tls", &self.tls)
            .field("obfs_password", &self.obfs_password.as_ref().map(|_| "[redacted]"))
            .field("quic", &self.quic)
            .field("udp_enabled", &self.udp_enabled)
            .field("cc_rx", &self.cc_rx)
            .field("masquerade_status", &self.masquerade_status)
            .field("masquerade_body_len", &self.masquerade_body.len())
            .field("max_udp_sessions", &self.max_udp_sessions)
            .field("max_datagram_size", &self.max_datagram_size)
            .finish()
    }
}

impl Hysteria2ServerConfig {
    pub fn new(users: Vec<Hysteria2User>, tls: TlsServerConfig) -> Self {
        Self {
            users,
            tls,
            obfs_password: None,
            quic: QuicOptions::default(),
            udp_enabled: true,
            cc_rx: AuthRx::Auto,
            masquerade_status: 404,
            masquerade_body: b"Not Found".to_vec(),
            max_udp_sessions: 256,
            max_datagram_size: DEFAULT_UDP_BUDGET,
        }
    }

    pub fn obfs_password(mut self, password: impl Into<Vec<u8>>) -> Self {
        self.obfs_password = Some(Secret::new(password));
        self
    }

    pub fn udp_enabled(mut self, enabled: bool) -> Self {
        self.udp_enabled = enabled;
        self
    }

    fn validate(&self) -> Result<()> {
        if self.users.is_empty() {
            return Err(Error::InvalidConfig("Hysteria2 needs at least one user".into()));
        }
        for (i, user) in self.users.iter().enumerate() {
            if user.password.expose().is_empty() {
                return Err(Error::InvalidConfig("Hysteria2 user password is empty".into()));
            }
            for other in &self.users[i + 1..] {
                if bool::from(user.password.expose().ct_eq(other.password.expose())) {
                    return Err(Error::InvalidConfig("duplicate Hysteria2 password".into()));
                }
            }
        }
        if let Some(obfs) = &self.obfs_password {
            if obfs.expose().is_empty() {
                return Err(Error::InvalidConfig("Salamander password is empty".into()));
            }
        }
        StatusCode::from_u16(self.masquerade_status)
            .map_err(|_| Error::InvalidConfig("invalid masquerade status".into()))?;
        if self.masquerade_body.len() > MAX_MASQUERADE_BODY {
            return Err(Error::InvalidConfig("masquerade body too large".into()));
        }
        if self.max_udp_sessions == 0 {
            return Err(Error::InvalidConfig("max_udp_sessions must be positive".into()));
        }
        if self.max_datagram_size == 0 || self.max_datagram_size > 65_000 {
            return Err(Error::InvalidConfig("Hysteria2 datagram size is out of range".into()));
        }
        Ok(())
    }
}

struct Core {
    users: Vec<(String, Secret)>,
    udp_enabled: bool,
    cc_rx: AuthRx,
    masquerade: StatusCode,
    masquerade_body: Bytes,
    max_udp_sessions: usize,
    max_datagram_size: usize,
}

pub struct Hysteria2Inbound {
    core: Arc<Core>,
    quic_config: quinn::ServerConfig,
    obfs_password: Option<Secret>,
}

impl Hysteria2Inbound {
    pub fn new(config: Hysteria2ServerConfig) -> Result<Self> {
        config.validate()?;
        let quic_config = build_quic_server_config(&config.tls, &config.quic)?;
        let users = config
            .users
            .iter()
            .map(|u| (u.name.clone(), u.password.clone()))
            .collect();
        let masquerade = StatusCode::from_u16(config.masquerade_status)
            .map_err(|_| Error::InvalidConfig("invalid masquerade status".into()))?;
        Ok(Self {
            core: Arc::new(Core {
                users,
                udp_enabled: config.udp_enabled,
                cc_rx: config.cc_rx,
                masquerade,
                masquerade_body: Bytes::from(config.masquerade_body),
                max_udp_sessions: config.max_udp_sessions,
                max_datagram_size: config.max_datagram_size,
            }),
            quic_config,
            obfs_password: config.obfs_password,
        })
    }
}

struct ServerSession {
    tx: mpsc::Sender<Datagram>,
    reassembler: UdpReassembler,
    cancel: CancellationToken,
    generation: u64,
    _guard: ConnectionGuard,
}

type SessionMap = Arc<StdMutex<HashMap<u32, ServerSession>>>;

#[async_trait]
impl QuicInbound for Hysteria2Inbound {
    fn protocol(&self) -> &'static str {
        "hysteria2"
    }

    fn quic_server_config(&self) -> Result<quinn::ServerConfig> {
        Ok(self.quic_config.clone())
    }

    fn quic_obfuscation(&self) -> Option<Secret> {
        self.obfs_password.clone()
    }

    async fn handle_connection(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        connection: quinn::Connection,
        connection_guard: &ConnectionGuard,
        source: SocketAddr,
    ) -> Result<()> {
        let core = self.core.clone();
        let session_cancel = connection_guard.cancel.child_token();
        let (h3_tx, h3_rx) = mpsc::channel(H3_STREAM_QUEUE);
        let (raw_tx, mut raw_rx) = mpsc::channel(RAW_STREAM_QUEUE);

        let classifier_conn = connection.clone();
        let classifier_timeout = engine.config.handshake_timeout;
        tokio::spawn(classify_bidi_streams(
            classifier_conn,
            h3_tx,
            raw_tx,
            classifier_timeout,
        ));

        let h3_conn = H3QuicConnection::new(connection.clone(), h3_rx);
        let mut http3 = match h3::server::builder().build(h3_conn).await {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(%source, error = %e, "HTTP/3 server setup failed");
                return Err(Error::Protocol("HTTP/3 setup failed"));
            }
        };

        let (auth_tx, _auth_rx) = watch::channel::<Option<Arc<str>>>(None);
        let sessions: SessionMap = Arc::new(StdMutex::new(HashMap::new()));
        let generation = Arc::new(AtomicU64::new(0));
        let tasks = engine.connections.tasks.clone();

        let mut datagrams_open = true;
        let result: Result<()> = loop {
            tokio::select! {
                _ = connection_guard.cancel.cancelled() => break Ok(()),
                _ = connection.closed() => break Ok(()),
                accepted = http3.accept() => {
                    match accepted {
                        Ok(Some(resolver)) => {
                            let core = core.clone();
                            let auth_tx = auth_tx.clone();
                            let cancel = session_cancel.clone();
                            let timeout = engine.config.handshake_timeout;
                            tasks.spawn(async move {
                                handle_h3_request(core, resolver, auth_tx, timeout, cancel).await;
                            });
                        }
                        Ok(None) => break Ok(()),
                        Err(e) => {
                            tracing::debug!(%source, error = %e, "HTTP/3 accept ended");
                            break Ok(());
                        }
                    }
                }
                raw = raw_rx.recv() => {
                    match raw {
                        Some((send, recv)) => {
                            let current_user = auth_tx.borrow().clone();
                            let Some(user) = current_user else {
                                reject_stream(send, recv);
                                continue;
                            };
                            let Ok(child) = engine.connections.register_child(tag.clone(), source, &connection_guard.cancel) else {
                                reject_stream(send, recv);
                                continue;
                            };
                            let engine = engine.clone();
                            let tag = tag.clone();
                            let core = core.clone();
                            tasks.spawn(async move {
                                if let Err(e) = handle_tcp_stream(&core, engine, tag, source, user, send, recv, child).await {
                                    tracing::debug!(%source, error = %e, "Hysteria2 TCP stream ended");
                                }
                            });
                        }
                        None => break Ok(()),
                    }
                }
                datagram = connection.read_datagram(), if datagrams_open => {
                    match datagram {
                        Ok(data) => {
                            let current_user = auth_tx.borrow().clone();
                            let Some(user) = current_user else { continue };
                            if !core.udp_enabled {
                                continue;
                            }
                            handle_server_datagram(
                                &core,
                                &engine,
                                &tag,
                                source,
                                connection_guard,
                                &connection,
                                user,
                                data,
                                &sessions,
                                &generation,
                            );
                        }
                        Err(e) => {
                            if connection.close_reason().is_some() {
                                break Ok(());
                            }
                            tracing::debug!(%source, error = %e, "Hysteria2 datagrams unavailable");
                            datagrams_open = false;
                        }
                    }
                }
            }
        };

        session_cancel.cancel();
        let drained: Vec<ServerSession> = {
            let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, s)| s).collect()
        };
        for session in drained {
            session.cancel.cancel();
        }
        connection.close(quinn::VarInt::from_u32(0), b"closed");
        result
    }
}

fn reject_stream(mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
    let _ = send.reset(quinn::VarInt::from_u32(0));
    let _ = recv.stop(quinn::VarInt::from_u32(0));
}

async fn send_h3_response<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<(), h3::error::StreamError>
where
    S: h3::quic::SendStream<Bytes>,
{
    let mut response = Response::builder()
        .status(status)
        .body(())
        .expect("valid HTTP/3 response builder");
    *response.headers_mut() = headers;
    stream.send_response(response).await?;
    if !body.is_empty() {
        stream.send_data(body).await?;
    }
    stream.finish().await?;
    Ok(())
}

async fn handle_h3_request<S>(
    core: Arc<Core>,
    resolver: h3::server::RequestResolver<S, Bytes>,
    auth_tx: watch::Sender<Option<Arc<str>>>,
    timeout: Duration,
    cancel: CancellationToken,
) where
    S: h3::quic::Connection<Bytes> + Send,
    S::BidiStream: h3::quic::SendStream<Bytes> + h3::quic::RecvStream + Send,
{
    let work = async {
        let Ok((request, mut stream)) = resolver.resolve_request().await else { return };
        let route_ok = request.method() == http::Method::POST
            && request.uri().path() == "/auth"
            && request.uri().host() == Some("hysteria");

        if route_ok && auth_tx.borrow().is_some() {
            let headers = match auth_response_headers(core.udp_enabled, core.cc_rx, &auth_padding()) {
                Ok(h) => h,
                Err(_) => return,
            };
            let ok = StatusCode::from_u16(STATUS_AUTH_OK).unwrap_or(StatusCode::OK);
            let _ = send_h3_response(&mut stream, ok, headers, Bytes::new()).await;
            return;
        }

        if route_ok {
            if let Ok(auth) = parse_auth_request(request.headers()) {
                if let Some(user) = verify_auth(&core.users, &auth) {
                    auth_tx.send_replace(Some(Arc::from(user)));
                    let headers = match auth_response_headers(core.udp_enabled, core.cc_rx, &auth_padding()) {
                        Ok(h) => h,
                        Err(_) => return,
                    };
                    let ok = StatusCode::from_u16(STATUS_AUTH_OK).unwrap_or(StatusCode::OK);
                    let _ = send_h3_response(&mut stream, ok, headers, Bytes::new()).await;
                    return;
                }
            }
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_str(&core.masquerade_body.len().to_string())
                .unwrap_or_else(|_| http::HeaderValue::from_static("0")),
        );
        let _ = send_h3_response(&mut stream, core.masquerade, headers, core.masquerade_body.clone()).await;
    };
    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = timeout_at(timeout, work) => {}
    }
}

async fn timeout_at<F: std::future::Future>(timeout: Duration, future: F) {
    let _ = tokio::time::timeout(timeout, future).await;
}

fn _response_import_marker(_: Response<()>) {}

async fn handle_tcp_stream(
    _core: &Core,
    engine: Arc<Engine>,
    tag: Arc<str>,
    source: SocketAddr,
    user: Arc<str>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    guard: ConnectionGuard,
) -> Result<()> {
    let timeout = engine.config.handshake_timeout;
    let address = tokio::select! {
        r = tokio::time::timeout(timeout, read_tcp_request_body(&mut recv)) => match r {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(Error::Timeout("hysteria2 tcp request")),
        },
        _ = guard.cancel.cancelled() => return Ok(()),
    };
    let destination = decode_address_string(&address)?;
    guard.set_route(Network::Tcp, Some(destination.clone()), None);
    let user = user.as_ref();
    let dial = engine
        .dial(RouteRequest {
            inbound_tag: &tag,
            source,
            destination: &destination,
            network: Network::Tcp,
            user: Some(user),
        })
        .await;
    let (outbound, remote) = match dial {
        Ok(pair) => pair,
        Err(e) => {
            let (msg, status) = match &e {
                Error::Blocked => ("blocked", 1),
                Error::Timeout(_) => ("timeout", 2),
                Error::Limit(_) => ("limit", 3),
                _ => ("connect failed", 0),
            };
            let _ = status;
            let _ = write_tcp_response(&mut send, false, msg, &tcp_response_padding()).await;
            let _ = send.finish();
            return Err(e);
        }
    };
    guard.set_route(Network::Tcp, Some(destination), Some(outbound));
    write_tcp_response(&mut send, true, "", &tcp_response_padding()).await?;
    let stream = QuinnStream::new(send, recv);
    tcp::relay(stream, remote, &engine.buffers, &guard.traffic, engine.config.relay, &guard.cancel).await
}

#[allow(clippy::too_many_arguments)]
fn handle_server_datagram(
    core: &Core,
    engine: &Arc<Engine>,
    tag: &Arc<str>,
    source: SocketAddr,
    connection_guard: &ConnectionGuard,
    connection: &quinn::Connection,
    user: Arc<str>,
    data: Bytes,
    sessions: &SessionMap,
    generation: &Arc<AtomicU64>,
) {
    let Ok(message) = decode_udp_message(&data) else { return };
    let session_id = message.session_id;
    let Ok(first_destination) = decode_address_string(&message.destination) else { return };

    let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
    // Drop sessions whose relay task has ended (idle timeout, outbound error).
    map.retain(|_, session| !session.tx.is_closed());

    if !map.contains_key(&session_id) {
        if map.len() >= core.max_udp_sessions {
            return;
        }
        let outbound_tag = engine.router.route(&RouteRequest {
            inbound_tag: tag,
            source,
            destination: &first_destination,
            network: Network::Udp,
            user: Some(user.as_ref()),
        });
        let Ok(entry) = engine.outbounds.get(&outbound_tag) else { return };
        let Ok(child) = engine.connections.register_child(tag.clone(), source, &connection_guard.cancel) else {
            return;
        };
        child.set_route(Network::Udp, Some(first_destination.clone()), Some(outbound_tag));
        let (reply_tx, mut reply_rx) = mpsc::channel::<Datagram>(engine.udp.queue());
        let session_cancel = child.cancel.clone();
        let Ok(session_tx) = engine.udp.open(
            entry,
            reply_tx,
            child.traffic.clone(),
            session_cancel.clone(),
            &engine.connections.tasks,
        ) else {
            return;
        };
        let gen = generation.fetch_add(1, Relaxed);
        let Some(max) = connection.max_datagram_size() else { return };
        let budget = max.saturating_sub(3).min(core.max_datagram_size);
        let traffic: Arc<Traffic> = child.traffic.clone();
        let conn = connection.clone();
        let map_for_task = sessions.clone();
        let task_cancel = session_cancel.clone();
        engine.connections.tasks.spawn(async move {
            let mut packet_id: u16 = 0;
            loop {
                let reply = tokio::select! {
                    r = reply_rx.recv() => r,
                    _ = task_cancel.cancelled() => break,
                };
                let Some(datagram) = reply else { break };
                packet_id = packet_id.wrapping_add(1);
                let message = UdpMessage {
                    session_id,
                    packet_id,
                    fragment_id: 0,
                    fragment_total: 1,
                    destination: datagram.peer.to_string(),
                    payload: datagram.data.clone(),
                };
                let Ok(fragments) = fragment_udp_message(message, budget) else { break };
                let mut sent = true;
                for fragment in fragments {
                    let Ok(encoded) = encode_udp_message(&fragment) else {
                        sent = false;
                        break;
                    };
                    if conn.send_datagram(Bytes::from(encoded)).is_err() {
                        sent = false;
                        break;
                    }
                }
                if !sent {
                    break;
                }
                traffic.downloaded.fetch_add(datagram.data.len() as u64, Relaxed);
            }
            let mut map = map_for_task.lock().unwrap_or_else(|e| e.into_inner());
            if map.get(&session_id).is_some_and(|s| s.generation == gen) {
                if let Some(session) = map.remove(&session_id) {
                    session.cancel.cancel();
                }
            }
        });
        map.insert(
            session_id,
            ServerSession {
                tx: session_tx,
                reassembler: UdpReassembler::new(),
                cancel: session_cancel,
                generation: gen,
                _guard: child,
            },
        );
    }

    let entry = map.get_mut(&session_id).expect("session was inserted above");
    if let Some(completed) = entry.reassembler.push(message) {
        let Ok(destination) = decode_address_string(&completed.destination) else { return };
        let datagram = Datagram { peer: destination, data: completed.payload };
        if entry.tx.try_send(datagram).is_err() {
            engine.udp.count_drop();
        }
    }
}

// Keep the UdpInbound trait import referenced for documentation links without
// exposing a fake UDP listener on this QUIC inbound.
#[allow(dead_code)]
fn _udp_inbound_marker<T: UdpInbound>() {}
