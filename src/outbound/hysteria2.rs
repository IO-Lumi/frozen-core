//! Hysteria2 outbound: one lazily authenticated QUIC/HTTP3 connection shared
//! by TCP streams and UDP datagram sessions. TCP uses raw QUIC bidi streams
//! with the `0x401` request; UDP uses QUIC DATAGRAM frames with bounded
//! fragmentation and reassembly.
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

use super::{BoxStream, Outbound, PacketSocket, Resolver};
use crate::address::{Destination, Host};
use crate::auth::Secret;
use crate::error::{Error, Result};
use crate::protocol::hysteria2::{
    auth_padding, build_auth_request, decode_address_string, decode_udp_message, encode_address_string,
    encode_udp_message, fragment_udp_message, parse_auth_response, read_tcp_response, tcp_request_padding,
    write_tcp_request, UdpMessage, UdpReassembler, DEFAULT_UDP_BUDGET, MAX_UDP_SIZE, STATUS_AUTH_OK,
};
use crate::transport::quic::{
    build_quic_client_config, obfuscated_endpoint_config, QuicOptions, QuinnStream, SalamanderSocket,
};
use crate::transport::tls::TlsClientConfig;
use crate::udp::Datagram;

const UDP_QUEUE: usize = 64;
const MAX_SUBSCRIBERS: usize = 1024;
const MAX_DATAGRAM_BUDGET: usize = 65_000;

/// Client configuration for one Hysteria2 server.
#[derive(Clone)]
pub struct Hysteria2OutboundConfig {
    pub server: Destination,
    /// Hysteria2 authentication password. Hidden from `Debug`.
    pub password: Secret,
    /// TLS verification, SNI and trust roots. Verification stays on unless
    /// `allow_insecure` is explicitly set by the caller.
    pub tls: TlsClientConfig,
    /// Optional Salamander obfuscation password.
    pub obfs_password: Option<Secret>,
    pub quic: QuicOptions,
    /// Value sent in the `Hysteria-CC-RX` request header (`0` = unknown).
    pub rx: u64,
    pub timeout: Duration,
    /// Allows binding UDP sessions. The server must also advertise UDP.
    pub udp: bool,
    /// Upper bound for one fragmented QUIC datagram, header included.
    pub max_datagram_size: usize,
}

impl fmt::Debug for Hysteria2OutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2OutboundConfig")
            .field("server", &self.server)
            .field("password", &self.password)
            .field("tls", &self.tls)
            .field("obfs_password", &self.obfs_password.as_ref().map(|_| "[redacted]"))
            .field("quic", &self.quic)
            .field("rx", &self.rx)
            .field("timeout", &self.timeout)
            .field("udp", &self.udp)
            .field("max_datagram_size", &self.max_datagram_size)
            .finish()
    }
}

impl Hysteria2OutboundConfig {
    pub fn new(server: Destination, password: impl Into<Vec<u8>>) -> Self {
        Self {
            server,
            password: Secret::new(password),
            tls: TlsClientConfig::new(""),
            obfs_password: None,
            quic: QuicOptions::default(),
            rx: 0,
            timeout: Duration::from_secs(10),
            udp: true,
            max_datagram_size: DEFAULT_UDP_BUDGET,
        }
    }

    pub fn tls(mut self, tls: TlsClientConfig) -> Self {
        self.tls = tls;
        self
    }

    pub fn obfs_password(mut self, password: impl Into<Vec<u8>>) -> Self {
        self.obfs_password = Some(Secret::new(password));
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.password.expose().is_empty() {
            return Err(Error::InvalidConfig("Hysteria2 password is empty".into()));
        }
        if self.max_datagram_size == 0 || self.max_datagram_size > MAX_DATAGRAM_BUDGET {
            return Err(Error::InvalidConfig("Hysteria2 datagram size is out of range".into()));
        }
        if let Some(obfs) = &self.obfs_password {
            if obfs.expose().is_empty() {
                return Err(Error::InvalidConfig("Salamander password is empty".into()));
            }
        }
        Ok(())
    }
}

struct ConnState {
    conn: quinn::Connection,
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    udp_enabled: bool,
    udp_budget: usize,
    cancel: CancellationToken,
    _endpoint: quinn::Endpoint,
}

impl Drop for ConnState {
    fn drop(&mut self) {
        // Stop the H3 driver, datagram reader and endpoint tasks. QUIC streams
        // already handed to callers keep the connection alive independently.
        self.cancel.cancel();
    }
}

struct Shared {
    tag: String,
    config: Hysteria2OutboundConfig,
    resolver: Arc<dyn Resolver>,
    state: Mutex<Option<Arc<ConnState>>>,
    subscribers: StdMutex<HashMap<u32, mpsc::Sender<Datagram>>>,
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
            Host::Domain(d) => self.resolver.resolve(d).await?,
        };
        if ips.is_empty() {
            return Err(Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "no addresses")));
        }
        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, self.config.server.port)).collect())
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
            .map_err(|_| Error::Timeout("hysteria2 connect"))??;
        *guard = Some(established.clone());
        Ok(established)
    }

    async fn establish(self: &Arc<Self>) -> Result<Arc<ConnState>> {
        let addresses = self.resolve_server().await?;
        let server_name = self.server_name();
        let quic_config = build_quic_client_config(&self.config.tls, &self.config.quic)?;

        let mut last_error: Option<Error> = None;
        let mut connected: Option<(quinn::Connection, quinn::Endpoint, usize)> = None;
        for remote in addresses {
            let local = if remote.is_ipv6() {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            };
            let endpoint = match &self.config.obfs_password {
                Some(password) => {
                    let socket = Arc::new(SalamanderSocket::bind(local, password.clone())?);
                    match quinn::Endpoint::new_with_abstract_socket(
                        obfuscated_endpoint_config(),
                        None,
                        socket as Arc<dyn quinn::AsyncUdpSocket>,
                        Arc::new(quinn::TokioRuntime),
                    ) {
                        Ok(e) => e,
                        Err(e) => {
                            last_error = Some(e.into());
                            continue;
                        }
                    }
                }
                None => match quinn::Endpoint::client(local) {
                    Ok(e) => e,
                    Err(e) => {
                        last_error = Some(e.into());
                        continue;
                    }
                },
            };
            let connecting = match endpoint.connect_with(quic_config.clone(), remote, &server_name) {
                Ok(c) => c,
                Err(e) => {
                    last_error = Some(Error::Transport(format!("Hysteria2 connect: {e}")));
                    continue;
                }
            };
            match connecting.await {
                Ok(connection) => {
                    let budget = connection
                        .max_datagram_size()
                        .map(|m| m.saturating_sub(3).min(self.config.max_datagram_size))
                        .unwrap_or(self.config.max_datagram_size);
                    if self.config.udp && connection.max_datagram_size().is_none() {
                        // Peer did not negotiate datagrams; keep the connection
                        // for TCP, but report UDP as unavailable below.
                    }
                    connected = Some((connection, endpoint, budget));
                    break;
                }
                Err(e) => {
                    last_error = Some(Error::Transport(format!("Hysteria2 handshake: {e}")));
                }
            }
        }
        let (connection, endpoint, udp_budget) =
            connected.ok_or_else(|| last_error.unwrap_or(Error::Transport("Hysteria2 connect failed".into())))?;

        let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(|e| Error::Transport(format!("HTTP/3 setup: {e}")))?;

        let request = build_auth_request(&self.config.password, self.config.rx, &auth_padding())?;
        let mut request_stream = send_request
            .send_request(request)
            .await
            .map_err(|e| Error::Transport(format!("Hysteria2 auth request: {e}")))?;
        request_stream
            .finish()
            .await
            .map_err(|e| Error::Transport(format!("Hysteria2 auth finish: {e}")))?;
        let response = request_stream
            .recv_response()
            .await
            .map_err(|e| Error::Transport(format!("Hysteria2 auth response: {e}")))?;
        if response.status().as_u16() != STATUS_AUTH_OK {
            return Err(Error::Auth);
        }
        let auth = parse_auth_response(response.headers());
        drop(request_stream);

        let cancel = CancellationToken::new();
        let driver_cancel = cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = driver.wait_idle() => {}
                _ = driver_cancel.cancelled() => {}
            }
        });

        let state = Arc::new(ConnState {
            conn: connection.clone(),
            send_request,
            udp_enabled: auth.udp_enabled && connection.max_datagram_size().is_some(),
            udp_budget,
            cancel: cancel.clone(),
            _endpoint: endpoint,
        });

        // The auth response's RX hint is accepted but this client deliberately
        // uses standard QUIC congestion controllers, not Hysteria2's Brutal.
        let _ = auth;

        let reader_conn = connection;
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut reassembler = UdpReassembler::new();
            loop {
                let data = tokio::select! {
                    d = reader_conn.read_datagram() => match d {
                        Ok(d) => d,
                        Err(_) => break,
                    },
                    _ = cancel.cancelled() => break,
                };
                let Ok(message) = decode_udp_message(&data) else { continue };
                let Some(completed) = reassembler.push(message) else { continue };
                let Ok(destination) = decode_address_string(&completed.destination) else { continue };
                let Some(shared) = weak.upgrade() else { continue };
                let tx = {
                    let subscribers = shared.subscribers.lock().unwrap_or_else(|e| e.into_inner());
                    subscribers.get(&completed.session_id).cloned()
                };
                if let Some(tx) = tx {
                    let _ = tx.try_send(Datagram { peer: destination, data: completed.payload });
                }
            }
        });

        Ok(state)
    }

    fn next_session_id(&self) -> Result<u32> {
        let subscribers = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        if subscribers.len() >= MAX_SUBSCRIBERS {
            return Err(Error::Limit("Hysteria2 UDP sessions"));
        }
        for _ in 0..8 {
            let id = self.next_session.fetch_add(1, Relaxed);
            let candidate = if id == 0 { 1 } else { id };
            if !subscribers.contains_key(&candidate) {
                return Ok(candidate);
            }
        }
        Err(Error::Limit("Hysteria2 UDP sessions"))
    }
}

pub struct Hysteria2Outbound {
    shared: Arc<Shared>,
}

impl Hysteria2Outbound {
    pub fn new(
        tag: impl Into<String>,
        config: Hysteria2OutboundConfig,
        resolver: Arc<dyn Resolver>,
    ) -> Result<Self> {
        config.validate()?;
        let next_session = rand::random::<u32>();
        Ok(Self {
            shared: Arc::new(Shared {
                tag: tag.into(),
                config,
                resolver,
                state: Mutex::new(None),
                subscribers: StdMutex::new(HashMap::new()),
                next_session: AtomicU32::new(next_session),
            }),
        })
    }
}

#[async_trait]
impl Outbound for Hysteria2Outbound {
    fn tag(&self) -> &str {
        &self.shared.tag
    }

    fn protocol(&self) -> &'static str {
        "hysteria2"
    }

    async fn connect_tcp(&self, destination: &Destination) -> Result<BoxStream> {
        let address = encode_address_string(destination);
        let timeout = self.shared.config.timeout;
        let shared = self.shared.clone();
        tokio::time::timeout(timeout, async move {
            let conn = shared.ensure().await?;
            let (mut send, mut recv) = conn
                .conn
                .open_bi()
                .await
                .map_err(|e| Error::Transport(format!("Hysteria2 open stream: {e}")))?;
            write_tcp_request(&mut send, &address, &tcp_request_padding()).await?;
            let (ok, message) = read_tcp_response(&mut recv).await?;
            if !ok {
                return Err(Error::Transport(if message.is_empty() {
                    "Hysteria2 TCP request failed".into()
                } else {
                    format!("Hysteria2 TCP request failed: {message}")
                }));
            }
            Ok(Box::new(QuinnStream::new(send, recv)) as BoxStream)
        })
        .await
        .map_err(|_| Error::Timeout("hysteria2 connect"))?
    }

    async fn bind_udp(&self) -> Result<Box<dyn PacketSocket>> {
        if !self.shared.config.udp {
            return Err(Error::Unsupported("Hysteria2 UDP"));
        }
        let conn = self.shared.ensure().await?;
        if !conn.udp_enabled {
            return Err(Error::Unsupported("Hysteria2 UDP disabled by server"));
        }
        let session_id = self.shared.next_session_id()?;
        let (tx, rx) = mpsc::channel(UDP_QUEUE);
        {
            let mut subscribers = self.shared.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            if subscribers.len() >= MAX_SUBSCRIBERS {
                return Err(Error::Limit("Hysteria2 UDP sessions"));
            }
            subscribers.insert(session_id, tx);
        }
        Ok(Box::new(Hysteria2UdpSocket {
            shared: self.shared.clone(),
            session_id,
            incoming: Mutex::new(rx),
            packet_id: AtomicU64::new(0),
        }))
    }
}

struct Hysteria2UdpSocket {
    shared: Arc<Shared>,
    session_id: u32,
    incoming: Mutex<mpsc::Receiver<Datagram>>,
    packet_id: AtomicU64,
}

impl Drop for Hysteria2UdpSocket {
    fn drop(&mut self) {
        let mut subscribers = self.shared.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        subscribers.remove(&self.session_id);
    }
}

#[async_trait]
impl PacketSocket for Hysteria2UdpSocket {
    async fn send_to(&self, data: &[u8], destination: &Destination) -> Result<()> {
        if data.len() > MAX_UDP_SIZE {
            return Err(Error::Protocol("Hysteria2 UDP payload too large"));
        }
        let conn = self.shared.ensure().await?;
        if !conn.udp_enabled {
            return Err(Error::Unsupported("Hysteria2 UDP disabled by server"));
        }
        let destination = encode_address_string(destination);
        let message = UdpMessage {
            session_id: self.session_id,
            packet_id: self.packet_id.fetch_add(1, Relaxed) as u16,
            fragment_id: 0,
            fragment_total: 1,
            destination,
            payload: data.to_vec(),
        };
        let fragments = fragment_udp_message(message, conn.udp_budget)?;
        for fragment in fragments {
            let encoded = encode_udp_message(&fragment)?;
            conn.conn.send_datagram(Bytes::from(encoded)).map_err(map_send_datagram)?;
        }
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination)> {
        let mut incoming = self.incoming.lock().await;
        let datagram = incoming
            .recv()
            .await
            .ok_or_else(|| Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "Hysteria2 UDP closed")))?;
        if datagram.data.len() > buf.len() {
            return Err(Error::Protocol("Hysteria2 UDP payload does not fit receive buffer"));
        }
        buf[..datagram.data.len()].copy_from_slice(&datagram.data);
        Ok((datagram.data.len(), datagram.peer))
    }
}

fn map_send_datagram(e: quinn::SendDatagramError) -> Error {
    match e {
        quinn::SendDatagramError::UnsupportedByPeer | quinn::SendDatagramError::Disabled => {
            Error::Unsupported("Hysteria2 UDP")
        }
        quinn::SendDatagramError::TooLarge => Error::Protocol("Hysteria2 UDP datagram too large"),
        quinn::SendDatagramError::ConnectionLost(_) => Error::Transport("Hysteria2 connection lost".into()),
    }
}

