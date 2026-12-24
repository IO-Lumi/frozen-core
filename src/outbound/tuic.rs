//! TUIC v5 outbound: one lazily authenticated QUIC connection shared by TCP
//! streams and UDP sessions. TCP uses QUIC bidi streams with a `Connect`
//! header; UDP uses either QUIC DATAGRAM frames (with bounded fragmentation)
//! or one unidirectional QUIC stream per packet (`udp_stream`).
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

use super::{BoxStream, Outbound, PacketSocket, Resolver};
use crate::address::{Destination, Host};
use crate::auth::Secret;
use crate::error::{Error, Result};
use crate::protocol::tuic::{
    auth_token, build_auth_request, decode_packet_message, encode_connect_header, encode_dissociate,
    encode_packet_message, fragment_udp_message, read_packet_message_body, TuicUuid, UdpMessage,
    UdpReassembler, COMMAND_PACKET, DEFAULT_DATAGRAM_BUDGET, HEARTBEAT_MESSAGE, MAX_UDP_SIZE, VERSION,
};
use crate::transport::quic::{build_quic_client_config_with_alpn, QuicOptions, QuinnStream};
use crate::transport::tls::TlsClientConfig;

const UDP_QUEUE: usize = 64;
const MAX_SUBSCRIBERS: usize = 1024;
const MAX_DATAGRAM_BUDGET: usize = 65_000;

/// Client configuration for one TUIC v5 server. Password and UUID are
/// redacted from `Debug` output.
#[derive(Clone)]
pub struct TuicOutboundConfig {
    pub server: Destination,
    pub uuid: TuicUuid,
    /// TUIC password. Hidden from `Debug`.
    pub password: Secret,
    /// TLS verification, SNI and trust roots. Verification stays on unless
    /// `allow_insecure` is explicitly set by the caller.
    pub tls: TlsClientConfig,
    pub quic: QuicOptions,
    pub timeout: Duration,
    pub heartbeat: Duration,
    pub udp: bool,
    /// Send UDP packets over unidirectional streams instead of QUIC datagrams.
    pub udp_stream: bool,
    /// Upper bound for one encoded datagram or streamless packet (header included).
    pub max_datagram_size: usize,
}

impl fmt::Debug for TuicOutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicOutboundConfig")
            .field("server", &self.server)
            .field("uuid", &self.uuid)
            .field("password", &self.password)
            .field("tls", &self.tls)
            .field("quic", &self.quic)
            .field("timeout", &self.timeout)
            .field("heartbeat", &self.heartbeat)
            .field("udp", &self.udp)
            .field("udp_stream", &self.udp_stream)
            .field("max_datagram_size", &self.max_datagram_size)
            .finish()
    }
}

impl TuicOutboundConfig {
    pub fn new(server: Destination, uuid: impl AsRef<str>, password: impl Into<Vec<u8>>) -> Result<Self> {
        let uuid = TuicUuid::parse(uuid.as_ref())?;
        Ok(Self {
            server,
            uuid,
            password: Secret::new(password),
            tls: TlsClientConfig::new(""),
            quic: QuicOptions::default(),
            timeout: Duration::from_secs(10),
            heartbeat: Duration::from_secs(10),
            udp: true,
            udp_stream: false,
            max_datagram_size: DEFAULT_DATAGRAM_BUDGET,
        })
    }

    pub fn from_uuid(server: Destination, uuid: TuicUuid, password: impl Into<Vec<u8>>) -> Self {
        Self {
            server,
            uuid,
            password: Secret::new(password),
            tls: TlsClientConfig::new(""),
            quic: QuicOptions::default(),
            timeout: Duration::from_secs(10),
            heartbeat: Duration::from_secs(10),
            udp: true,
            udp_stream: false,
            max_datagram_size: DEFAULT_DATAGRAM_BUDGET,
        }
    }

    pub fn tls(mut self, tls: TlsClientConfig) -> Self {
        self.tls = tls;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn heartbeat(mut self, heartbeat: Duration) -> Self {
        self.heartbeat = heartbeat;
        self
    }

    pub fn udp(mut self, enabled: bool) -> Self {
        self.udp = enabled;
        self
    }

    pub fn udp_over_stream(mut self, enabled: bool) -> Self {
        self.udp_stream = enabled;
        self
    }

    pub fn max_datagram_size(mut self, size: usize) -> Self {
        self.max_datagram_size = size;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.password.expose().is_empty() {
            return Err(Error::InvalidConfig("TUIC password is empty".into()));
        }
        if self.timeout.is_zero() {
            return Err(Error::InvalidConfig("TUIC timeout must be positive".into()));
        }
        if self.heartbeat.is_zero() {
            return Err(Error::InvalidConfig("TUIC heartbeat must be positive".into()));
        }
        if self.max_datagram_size == 0 || self.max_datagram_size > MAX_DATAGRAM_BUDGET {
            return Err(Error::InvalidConfig("TUIC datagram size is out of range".into()));
        }
        Ok(())
    }
}

struct ConnState {
    conn: quinn::Connection,
    udp_budget: usize,
    datagram_capable: bool,
    cancel: CancellationToken,
    _endpoint: quinn::Endpoint,
}

impl Drop for ConnState {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct Shared {
    tag: String,
    config: TuicOutboundConfig,
    resolver: Arc<dyn Resolver>,
    state: Mutex<Option<Arc<ConnState>>>,
    subscribers: StdMutex<HashMap<u16, mpsc::Sender<UdpMessage>>>,
    next_session: AtomicU32,
}

impl Shared {
    fn server_name(&self) -> String {
        if !self.config.tls.server_name.is_empty() {
            return self.config.tls.server_name.clone();
        }
        match &self.config.server.host {
            Host::Ip(ip) => ip.to_string(),
            Host::Domain(d) => d.clone(),
        }
    }

    async fn resolve_server(&self) -> Result<Vec<SocketAddr>> {
        let ips: Vec<IpAddr> = match &self.config.server.host {
            Host::Ip(ip) => vec![*ip],
            Host::Domain(domain) => self.resolver.resolve(domain).await?,
        };
        if ips.is_empty() {
            return Err(Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "no addresses")));
        }
        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, self.config.server.port)).collect())
    }

    fn alloc_session_locked(&self, subscribers: &HashMap<u16, mpsc::Sender<UdpMessage>>) -> Result<u16> {
        if subscribers.len() >= MAX_SUBSCRIBERS {
            return Err(Error::Limit("TUIC UDP sessions"));
        }
        // At most len entries are occupied, so len+1 candidates guarantees a
        // free id when a slot is available.
        for _ in 0..=subscribers.len() {
            let candidate = (self.next_session.fetch_add(1, Relaxed) & 0xffff) as u16;
            if !subscribers.contains_key(&candidate) {
                return Ok(candidate);
            }
        }
        Err(Error::Limit("TUIC UDP sessions"))
    }

    async fn ensure(self: &Arc<Self>) -> Result<Arc<ConnState>> {
        let mut guard = self.state.lock().await;
        if let Some(existing) = guard.as_ref() {
            if existing.conn.close_reason().is_none() {
                return Ok(existing.clone());
            }
            guard.take();
        }
        let timeout = self.config.timeout;
        let established = tokio::time::timeout(timeout, self.establish())
            .await
            .map_err(|_| Error::Timeout("tuic connect"))??;
        *guard = Some(established.clone());
        Ok(established)
    }

    async fn establish(self: &Arc<Self>) -> Result<Arc<ConnState>> {
        let addresses = self.resolve_server().await?;
        let server_name = self.server_name();
        let quic_config = build_quic_client_config_with_alpn(&self.config.tls, &self.config.quic, None)?;

        let mut last_error: Option<Error> = None;
        for remote in addresses {
            let local = if remote.is_ipv6() {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            };
            let endpoint = match quinn::Endpoint::client(local) {
                Ok(endpoint) => endpoint,
                Err(e) => {
                    last_error = Some(e.into());
                    continue;
                }
            };
            let connecting = match endpoint.connect_with(quic_config.clone(), remote, &server_name) {
                Ok(connecting) => connecting,
                Err(e) => {
                    last_error = Some(Error::Transport(format!("TUIC connect: {e}")));
                    continue;
                }
            };
            let connection = match connecting.await {
                Ok(connection) => connection,
                Err(e) => {
                    last_error = Some(Error::Transport(format!("TUIC handshake: {e}")));
                    continue;
                }
            };
            let max_datagram = connection.max_datagram_size();
            let datagram_capable = max_datagram.is_some();
            let udp_budget = max_datagram
                .map(|m| m.saturating_sub(3).min(self.config.max_datagram_size))
                .unwrap_or(self.config.max_datagram_size);

            // Authenticate: open a unidirectional stream, send the version,
            // UUID and TLS-exporter token, then finish the stream.
            let auth_result: Result<()> = async {
                let token = auth_token(&connection, &self.config.uuid, &self.config.password)?;
                let request = build_auth_request(&self.config.uuid, &token);
                let mut send = connection
                    .open_uni()
                    .await
                    .map_err(|e| Error::Transport(format!("TUIC auth stream: {e}")))?;
                send.write_all(&request)
                    .await
                    .map_err(|e| Error::Transport(format!("TUIC auth write: {e}")))?;
                send.finish().map_err(|_| Error::Transport("TUIC auth finish failed".into()))?;
                Ok(())
            }
            .await;
            if let Err(e) = auth_result {
                connection.close(quinn::VarInt::from_u32(0), b"auth failed");
                last_error = Some(e);
                continue;
            }

            let cancel = CancellationToken::new();

            // Periodic heartbeat datagrams keep the QUIC connection alive and
            // mirror the reference behavior (errors close the connection).
            let heartbeat_conn = connection.clone();
            let heartbeat_cancel = cancel.clone();
            let heartbeat = self.config.heartbeat;
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + heartbeat, heartbeat);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = heartbeat_cancel.cancelled() => break,
                        _ = ticker.tick() => {
                            if heartbeat_conn.send_datagram(Bytes::from_static(&HEARTBEAT_MESSAGE)).is_err() {
                                heartbeat_cancel.cancel();
                                heartbeat_conn.close(quinn::VarInt::from_u32(0), b"heartbeat failed");
                                break;
                            }
                        }
                    }
                }
            });

            // Datagram responses to UDP sessions.
            let reader_conn = connection.clone();
            let reader_cancel = cancel.clone();
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    let data = tokio::select! {
                        d = reader_conn.read_datagram() => match d {
                            Ok(data) => data,
                            Err(_) => break,
                        },
                        _ = reader_cancel.cancelled() => break,
                    };
                    if let Err(e) = dispatch_client_datagram(&weak, &data) {
                        tracing::debug!(error = %e, "TUIC client datagram rejected");
                        reader_cancel.cancel();
                        reader_conn.close(quinn::VarInt::from_u32(0), b"protocol error");
                        break;
                    }
                }
            });

            // Unidirectional stream responses when UDP-over-stream is enabled.
            if self.config.udp && self.config.udp_stream {
                let uni_conn = connection.clone();
                let uni_cancel = cancel.clone();
                let weak = Arc::downgrade(self);
                let read_timeout = self.config.timeout;
                tokio::spawn(async move {
                    loop {
                        let mut recv = tokio::select! {
                            accepted = uni_conn.accept_uni() => match accepted {
                                Ok(recv) => recv,
                                Err(_) => break,
                            },
                            _ = uni_cancel.cancelled() => break,
                        };
                        let weak = weak.clone();
                        let task_cancel = uni_cancel.clone();
                        let task_conn = uni_conn.clone();
                        tokio::spawn(async move {
                            let work = async {
                                let mut head = [0u8; 2];
                                tokio::io::AsyncReadExt::read_exact(&mut recv, &mut head).await?;
                                if head[0] != VERSION {
                                    return Err(Error::Protocol("unknown TUIC version"));
                                }
                                if head[1] != COMMAND_PACKET {
                                    return Err(Error::Protocol("unknown TUIC stream command"));
                                }
                                let message = read_packet_message_body(&mut recv).await?;
                                if let Some(shared) = weak.upgrade() {
                                    let tx = {
                                        let subscribers = shared.subscribers.lock().unwrap_or_else(|e| e.into_inner());
                                        subscribers.get(&message.session_id).cloned()
                                    };
                                    if let Some(tx) = tx {
                                        let _ = tx.try_send(message);
                                    }
                                }
                                Ok::<(), Error>(())
                            };
                            let result = tokio::select! {
                                _ = task_cancel.cancelled() => Ok(()),
                                r = tokio::time::timeout(read_timeout, work) => match r {
                                    Ok(r) => r,
                                    Err(_) => Err(Error::Timeout("tuic stream packet")),
                                },
                            };
                            if let Err(e) = result {
                                if !task_cancel.is_cancelled() {
                                    tracing::debug!(error = %e, "TUIC stream packet rejected");
                                    task_cancel.cancel();
                                    task_conn.close(quinn::VarInt::from_u32(0), b"protocol error");
                                }
                            }
                        });
                    }
                });
            }

            return Ok(Arc::new(ConnState {
                conn: connection,
                udp_budget,
                datagram_capable,
                cancel,
                _endpoint: endpoint,
            }));
        }
        Err(last_error.unwrap_or_else(|| Error::Transport("TUIC connect failed".into())))
    }
}

fn dispatch_client_datagram(weak: &Weak<Shared>, data: &[u8]) -> Result<()> {
    if data.len() < 2 {
        return Err(Error::Protocol("truncated TUIC message"));
    }
    if data[0] != VERSION {
        return Err(Error::Protocol("unknown TUIC version"));
    }
    match data[1] {
        COMMAND_PACKET => {
            let message = decode_packet_message(data)?;
            let Some(shared) = weak.upgrade() else { return Ok(()) };
            let tx = {
                let subscribers = shared.subscribers.lock().unwrap_or_else(|e| e.into_inner());
                subscribers.get(&message.session_id).cloned()
            };
            if let Some(tx) = tx {
                let _ = tx.try_send(message);
            }
            Ok(())
        }
        crate::protocol::tuic::COMMAND_HEARTBEAT => Ok(()),
        _ => Err(Error::Protocol("unknown TUIC datagram command")),
    }
}

pub struct TuicOutbound {
    shared: Arc<Shared>,
}

impl TuicOutbound {
    pub fn new(tag: impl Into<String>, config: TuicOutboundConfig, resolver: Arc<dyn Resolver>) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            shared: Arc::new(Shared {
                tag: tag.into(),
                config,
                resolver,
                state: Mutex::new(None),
                subscribers: StdMutex::new(HashMap::new()),
                next_session: AtomicU32::new(rand::random::<u32>()),
            }),
        })
    }
}

#[async_trait]
impl Outbound for TuicOutbound {
    fn tag(&self) -> &str {
        &self.shared.tag
    }

    fn protocol(&self) -> &'static str {
        "tuic"
    }

    async fn connect_tcp(&self, destination: &Destination) -> Result<BoxStream> {
        let header = encode_connect_header(destination)?;
        let timeout = self.shared.config.timeout;
        let shared = self.shared.clone();
        tokio::time::timeout(timeout, async move {
            let conn = shared.ensure().await?;
            let (mut send, recv) = conn
                .conn
                .open_bi()
                .await
                .map_err(|e| Error::Transport(format!("TUIC open stream: {e}")))?;
            send.write_all(&header)
                .await
                .map_err(|e| Error::Transport(format!("TUIC connect request: {e}")))?;
            Ok(Box::new(QuinnStream::new(send, recv)) as BoxStream)
        })
        .await
        .map_err(|_| Error::Timeout("tuic connect"))?
    }

    async fn bind_udp(&self) -> Result<Box<dyn PacketSocket>> {
        if !self.shared.config.udp {
            return Err(Error::Unsupported("TUIC UDP"));
        }
        let conn = self.shared.ensure().await?;
        if !self.shared.config.udp_stream && !conn.datagram_capable {
            return Err(Error::Unsupported("TUIC UDP datagrams"));
        }
        let (tx, rx) = mpsc::channel(UDP_QUEUE);
        let session_id = {
            let mut subscribers = self.shared.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            let id = self.shared.alloc_session_locked(&subscribers)?;
            subscribers.insert(id, tx);
            id
        };
        Ok(Box::new(TuicUdpSocket {
            shared: self.shared.clone(),
            session_id,
            incoming: Mutex::new((rx, UdpReassembler::new())),
            packet_id: AtomicU32::new(0),
        }))
    }
}

struct TuicUdpSocket {
    shared: Arc<Shared>,
    session_id: u16,
    incoming: Mutex<(mpsc::Receiver<UdpMessage>, UdpReassembler)>,
    packet_id: AtomicU32,
}

impl Drop for TuicUdpSocket {
    fn drop(&mut self) {
        {
            let mut subscribers = self.shared.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            subscribers.remove(&self.session_id);
        }
        // Best-effort Dissociate on the already-established connection; never
        // start a new connection just to tear a session down.
        let conn = self
            .shared
            .state
            .try_lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|state| state.conn.clone()));
        let Some(conn) = conn else { return };
        let Ok(handle) = tokio::runtime::Handle::try_current() else { return };
        let session_id = self.session_id;
        handle.spawn(async move {
            let Ok(mut send) = conn.open_uni().await else { return };
            let bytes = encode_dissociate(session_id);
            if send.write_all(&bytes).await.is_ok() {
                let _ = send.finish();
            }
        });
    }
}

#[async_trait]
impl PacketSocket for TuicUdpSocket {
    async fn send_to(&self, data: &[u8], destination: &Destination) -> Result<()> {
        if data.len() > MAX_UDP_SIZE {
            return Err(Error::Protocol("TUIC UDP payload too large"));
        }
        let packet_id = (self.packet_id.fetch_add(1, Relaxed) & 0xffff) as u16;
        let message = UdpMessage {
            session_id: self.session_id,
            packet_id,
            fragment_total: 1,
            fragment_id: 0,
            destination: Some(destination.clone()),
            payload: data.to_vec(),
        };
        let conn = self.shared.ensure().await?;
        if self.shared.config.udp_stream {
            let encoded = encode_packet_message(&message)?;
            let timeout = self.shared.config.timeout;
            tokio::time::timeout(timeout, async {
                let mut send = conn
                    .conn
                    .open_uni()
                    .await
                    .map_err(|e| Error::Transport(format!("TUIC UDP stream: {e}")))?;
                send.write_all(&encoded)
                    .await
                    .map_err(|e| Error::Transport(format!("TUIC UDP stream write: {e}")))?;
                send.finish().map_err(|_| Error::Transport("TUIC UDP stream finish failed".into()))?;
                Ok::<(), Error>(())
            })
            .await
            .map_err(|_| Error::Timeout("tuic udp stream"))??;
            Ok(())
        } else {
            if !conn.datagram_capable {
                return Err(Error::Unsupported("TUIC UDP datagrams"));
            }
            let fragments = fragment_udp_message(message, conn.udp_budget)?;
            for fragment in fragments {
                let encoded = encode_packet_message(&fragment)?;
                conn.conn.send_datagram(Bytes::from(encoded)).map_err(map_send_datagram)?;
            }
            Ok(())
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination)> {
        let mut guard = self.incoming.lock().await;
        let (rx, reassembler) = &mut *guard;
        loop {
            let message = rx.recv().await.ok_or_else(|| {
                Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "TUIC UDP closed"))
            })?;
            let Some(completed) = reassembler.push(message) else { continue };
            if completed.payload.len() > buf.len() {
                return Err(Error::Protocol("TUIC UDP payload does not fit receive buffer"));
            }
            buf[..completed.payload.len()].copy_from_slice(&completed.payload);
            return Ok((completed.payload.len(), completed.destination));
        }
    }
}

fn map_send_datagram(e: quinn::SendDatagramError) -> Error {
    match e {
        quinn::SendDatagramError::UnsupportedByPeer | quinn::SendDatagramError::Disabled => {
            Error::Unsupported("TUIC UDP")
        }
        quinn::SendDatagramError::TooLarge => Error::Protocol("TUIC UDP datagram too large"),
        quinn::SendDatagramError::ConnectionLost(_) => Error::Transport("TUIC connection lost".into()),
    }
}
