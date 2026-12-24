//! QUIC transport helpers shared by Hysteria2 and TUIC: rustls-backed QUIC
//! configuration, optional Salamander packet obfuscation and the HTTP/3
//! server-side stream adapter used to share a Hysteria2 connection between
//! HTTP/3 authentication requests and raw `0x401` TCP streams.
//!
//! QUIC always negotiates TLS 1.3. Certificate verification follows
//! [`TlsClientConfig`] and is only disabled by an explicit opt-in.
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use futures_util::stream::{self, Stream, StreamExt};
use h3::error::Code;
use h3::quic::{
    self, Connection as _, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf,
};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::ReusableBoxFuture;

use crate::auth::Secret;
use crate::error::{Error, Result};
use crate::transport::tls::{build_client_config, build_server_config, TlsClientConfig, TlsServerConfig};

/// Congestion controller available to QUIC connections. Hysteria2's optional
/// Brutal controller is intentionally not implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuicCongestion {
    #[default]
    Cubic,
    Bbr,
    NewReno,
}

#[derive(Debug, Clone)]
pub struct QuicOptions {
    pub idle_timeout: Duration,
    pub keep_alive: Option<Duration>,
    pub max_concurrent_bidi: u32,
    pub max_concurrent_uni: u32,
    pub datagram_receive_buffer: usize,
    pub congestion: QuicCongestion,
}

impl Default for QuicOptions {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(60),
            keep_alive: Some(Duration::from_secs(10)),
            max_concurrent_bidi: 256,
            max_concurrent_uni: 256,
            datagram_receive_buffer: 4 * 1024 * 1024,
            congestion: QuicCongestion::Bbr,
        }
    }
}

impl QuicOptions {
    pub fn build_transport(&self) -> Result<quinn::TransportConfig> {
        let mut transport = quinn::TransportConfig::default();
        let idle = quinn::IdleTimeout::try_from(self.idle_timeout)
            .map_err(|_| Error::InvalidConfig("QUIC idle timeout is out of range".into()))?;
        transport.max_idle_timeout(Some(idle));
        transport.keep_alive_interval(self.keep_alive);
        transport.max_concurrent_bidi_streams(self.max_concurrent_bidi.into());
        transport.max_concurrent_uni_streams(self.max_concurrent_uni.into());
        transport.datagram_receive_buffer_size(Some(self.datagram_receive_buffer));
        transport.datagram_send_buffer_size(self.datagram_receive_buffer);
        match self.congestion {
            QuicCongestion::Cubic => {
                transport.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
            }
            QuicCongestion::Bbr => {
                transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
            }
            QuicCongestion::NewReno => {
                transport.congestion_controller_factory(Arc::new(quinn::congestion::NewRenoConfig::default()));
            }
        }
        Ok(transport)
    }
}

fn quic_tls_client_config(cfg: &TlsClientConfig, default_alpn: Option<&[u8]>) -> Result<rustls::ClientConfig> {
    let mut cfg = cfg.clone();
    // QUIC mandates TLS 1.3.
    cfg.tls12 = false;
    if cfg.alpn.is_empty() {
        if let Some(alpn) = default_alpn {
            cfg.alpn.push(alpn.to_vec());
        }
    }
    build_client_config(&cfg)
}

fn quic_tls_server_config(cfg: &TlsServerConfig, default_alpn: Option<&[u8]>) -> Result<rustls::ServerConfig> {
    let mut cfg = cfg.clone();
    cfg.tls12 = false;
    if cfg.alpn.is_empty() {
        if let Some(alpn) = default_alpn {
            cfg.alpn.push(alpn.to_vec());
        }
    }
    build_server_config(&cfg)
}

/// Builds QUIC client TLS configuration, adding `default_alpn` only when the
/// caller did not configure any ALPN. Hysteria2 defaults to `h3`; TUIC leaves
/// ALPN unset unless explicitly configured.
pub fn build_quic_client_config_with_alpn(
    cfg: &TlsClientConfig,
    options: &QuicOptions,
    default_alpn: Option<&[u8]>,
) -> Result<quinn::ClientConfig> {
    let rustls = quic_tls_client_config(cfg, default_alpn)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls)
        .map_err(|e| Error::Tls(format!("QUIC TLS client config: {e}")))?;
    let mut out = quinn::ClientConfig::new(Arc::new(crypto));
    out.transport_config(Arc::new(options.build_transport()?));
    Ok(out)
}

/// Builds QUIC server TLS configuration, adding `default_alpn` only when the
/// caller did not configure any ALPN.
pub fn build_quic_server_config_with_alpn(
    cfg: &TlsServerConfig,
    options: &QuicOptions,
    default_alpn: Option<&[u8]>,
) -> Result<quinn::ServerConfig> {
    let rustls = quic_tls_server_config(cfg, default_alpn)?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls)
        .map_err(|e| Error::Tls(format!("QUIC TLS server config: {e}")))?;
    let mut out = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    out.transport_config(Arc::new(options.build_transport()?));
    Ok(out)
}

pub fn build_quic_client_config(cfg: &TlsClientConfig, options: &QuicOptions) -> Result<quinn::ClientConfig> {
    build_quic_client_config_with_alpn(cfg, options, Some(b"h3"))
}

pub fn build_quic_server_config(cfg: &TlsServerConfig, options: &QuicOptions) -> Result<quinn::ServerConfig> {
    build_quic_server_config_with_alpn(cfg, options, Some(b"h3"))
}

// ---------- Salamander packet obfuscation ----------

const SALAMANDER_SALT_LEN: usize = 8;

fn salamander_key(password: &[u8], salt: &[u8]) -> [u8; 32] {
    use blake2::digest::{Update, VariableOutput};
    use blake2::Blake2bVar;
    // Hysteria2 Salamander uses unkeyed BLAKE2b-256 over password || salt.
    let mut hasher = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    hasher.update(password);
    hasher.update(salt);
    let mut key = [0u8; 32];
    hasher.finalize_variable(&mut key).expect("output size matches");
    key
}

fn salamander_xor(data: &mut [u8], key: &[u8; 32]) {
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % key.len()];
    }
}

/// Encodes one UDP packet with Salamander: random 8-byte salt followed by the
/// original datagram XORed with BLAKE2b-256(password || salt).
pub fn salamander_encode(password: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let key = salamander_key(password, &salt);
    let mut out = Vec::with_capacity(payload.len() + SALAMANDER_SALT_LEN);
    out.extend_from_slice(&salt);
    out.extend_from_slice(payload);
    salamander_xor(&mut out[SALAMANDER_SALT_LEN..], &key);
    out
}

/// Decodes one Salamander packet in place. Returns `None` for packets too
/// short to contain the salt; callers drop those instead of failing.
pub fn salamander_decode_in_place<'a>(password: &[u8], packet: &'a mut [u8]) -> Option<&'a mut [u8]> {
    if packet.len() <= SALAMANDER_SALT_LEN {
        return None;
    }
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    salt.copy_from_slice(&packet[..SALAMANDER_SALT_LEN]);
    let key = salamander_key(password, &salt);
    let payload = &mut packet[SALAMANDER_SALT_LEN..];
    salamander_xor(payload, &key);
    Some(payload)
}

/// Decodes a Salamander packet and moves the plaintext to the start of the
/// receive buffer so the caller can hand `buf[..len]` directly to QUIC.
fn decode_salamander_into_start(password: &[u8], packet: &mut [u8]) -> Option<usize> {
    let len = {
        let decoded = salamander_decode_in_place(password, packet)?;
        decoded.len()
    };
    packet.copy_within(SALAMANDER_SALT_LEN..SALAMANDER_SALT_LEN + len, 0);
    Some(len)
}

/// A `quinn::AsyncUdpSocket` that applies Salamander obfuscation to every
/// datagram. GSO/GRO is intentionally disabled (one datagram per call).
pub struct SalamanderSocket {
    io: UdpSocket,
    password: Secret,
}

impl std::fmt::Debug for SalamanderSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderSocket").field("password", &"[redacted]").finish()
    }
}

impl SalamanderSocket {
    pub fn bind(addr: SocketAddr, password: Secret) -> io::Result<Self> {
        if password.expose().is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty Salamander password"));
        }
        let std_socket = std::net::UdpSocket::bind(addr)?;
        std_socket.set_nonblocking(true)?;
        Ok(Self { io: UdpSocket::from_std(std_socket)?, password })
    }
}

/// Binds a Salamander-obfuscated UDP socket for use with `Endpoint::new_with_abstract_socket`.
pub fn salamander_socket(addr: SocketAddr, password: Secret) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
    Ok(Arc::new(SalamanderSocket::bind(addr, password)?))
}

/// Endpoint configuration for obfuscated QUIC sockets. The extra 8-byte salt
/// per packet requires a larger receive buffer than quinn's 1472-byte default.
pub fn obfuscated_endpoint_config() -> quinn::EndpointConfig {
    let mut config = quinn::EndpointConfig::default();
    let _ = config.max_udp_payload_size(4096);
    config
}

#[derive(Debug)]
struct SendPoller(Arc<SalamanderSocket>);

impl quinn::UdpPoller for SendPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

impl quinn::AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(SendPoller(self))
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let encoded = salamander_encode(self.password.expose(), transmit.contents);
        match self.io.try_send_to(&encoded, transmit.destination) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            // UDP send errors are non-fatal to QUIC; mirror quinn's own socket
            // behaviour and report success after logging once.
            Err(e) => {
                tracing::debug!(error = %e, "Salamander UDP send failed");
                Ok(())
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            let buf = &mut bufs[0];
            match self.io.try_recv_from(buf) {
                Ok((n, addr)) => {
                    let Some(len) = decode_salamander_into_start(self.password.expose(), &mut buf[..n]) else {
                        continue;
                    };
                    meta[0] = quinn::udp::RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

// ---------- HTTP/3 server-side stream adapter ----------

fn convert_connection_error(e: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match e {
        quinn::ConnectionError::ApplicationClosed(close) => ConnectionErrorIncoming::ApplicationClose {
            error_code: close.error_code.into(),
        },
        quinn::ConnectionError::ConnectionClosed(close) => ConnectionErrorIncoming::ConnectionClosed {
            error_code: close.error_code.into(),
        },
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other => ConnectionErrorIncoming::Undefined(Arc::new(other)),
    }
}

fn convert_read_error(e: quinn::ReadError) -> StreamErrorIncoming {
    match e {
        quinn::ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::ReadError::ConnectionLost(e) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_connection_error(e),
        },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}

fn convert_write_error(e: quinn::WriteError) -> StreamErrorIncoming {
    match e {
        quinn::WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::WriteError::ConnectionLost(e) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_connection_error(e),
        },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}

pub struct QuicRecvStream {
    stream: Option<quinn::RecvStream>,
    prefix: Bytes,
    read_fut: ReusableBoxFuture<'static, (quinn::RecvStream, std::result::Result<Option<quinn::Chunk>, quinn::ReadError>)>,
    id: StreamId,
    pending_stop: Option<quinn::VarInt>,
}

impl QuicRecvStream {
    fn new(stream: quinn::RecvStream, prefix: Vec<u8>) -> Self {
        let id = u64::from(stream.id()).try_into().expect("valid QUIC stream id");
        Self {
            stream: Some(stream),
            prefix: Bytes::from(prefix),
            read_fut: ReusableBoxFuture::new(async { unreachable!("read future is set before polling") }),
            id,
            pending_stop: None,
        }
    }
}

impl quic::RecvStream for QuicRecvStream {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if !self.prefix.is_empty() {
            return Poll::Ready(Ok(Some(std::mem::take(&mut self.prefix))));
        }
        if let Some(mut stream) = self.stream.take() {
            self.read_fut.set(async move {
                let chunk = stream.read_chunk(usize::MAX, true).await;
                (stream, chunk)
            });
        }
        let (mut stream, chunk) = ready!(self.read_fut.poll(cx));
        if let Some(code) = self.pending_stop.take() {
            let _ = stream.stop(code);
        }
        self.stream = Some(stream);
        Poll::Ready(chunk.map_err(convert_read_error).map(|chunk| chunk.map(|c| c.bytes)))
    }

    fn stop_sending(&mut self, error_code: u64) {
        let code = quinn::VarInt::from_u64(error_code).unwrap_or(quinn::VarInt::MAX);
        if let Some(stream) = self.stream.as_mut() {
            let _ = stream.stop(code);
        } else {
            self.pending_stop = Some(code);
        }
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

pub struct QuicSendStream<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
}

impl<B: Buf> QuicSendStream<B> {
    fn new(stream: quinn::SendStream) -> Self {
        Self { stream, writing: None }
    }
}

impl<B: Buf> quic::SendStream<B> for QuicSendStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), StreamErrorIncoming>> {
        if let Some(data) = self.writing.as_mut() {
            while data.has_remaining() {
                let written = ready!(Pin::new(&mut self.stream).poll_write(cx, data.chunk())).map_err(convert_write_error)?;
                if written == 0 {
                    return Poll::Ready(Err(StreamErrorIncoming::Unknown(Box::new(io::Error::from(io::ErrorKind::WriteZero)))));
                }
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> std::result::Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError("HTTP/3 send stream not ready".into()),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        Poll::Ready(self.stream.finish().map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))))
    }

    fn reset(&mut self, reset_code: u64) {
        let _ = self.stream.reset(quinn::VarInt::from_u64(reset_code).unwrap_or(quinn::VarInt::MAX));
    }

    fn send_id(&self) -> StreamId {
        u64::from(self.stream.id()).try_into().expect("valid QUIC stream id")
    }
}

pub struct QuicBidiStream<B: Buf> {
    send: QuicSendStream<B>,
    recv: QuicRecvStream,
}

impl<B: Buf> quic::RecvStream for QuicBidiStream<B> {
    type Buf = Bytes;
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }
    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code)
    }
    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl<B: Buf> quic::SendStream<B> for QuicBidiStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }
    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> std::result::Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }
    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }
    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code)
    }
    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl<B: Buf> quic::BidiStream<B> for QuicBidiStream<B> {
    type SendStream = QuicSendStream<B>;
    type RecvStream = QuicRecvStream;
    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

type BoxStreamSync<'a, T> = Pin<Box<dyn Stream<Item = T> + Sync + Send + 'a>>;
type OpenBiOutput = std::result::Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>;
type OpenUniOutput = std::result::Result<quinn::SendStream, quinn::ConnectionError>;
type AcceptUniOutput = std::result::Result<quinn::RecvStream, quinn::ConnectionError>;

/// Opener for HTTP/3 server connections backed directly by quinn.
pub struct H3OpenStreams {
    conn: quinn::Connection,
    opening_bi: Option<BoxStreamSync<'static, OpenBiOutput>>,
    opening_uni: Option<BoxStreamSync<'static, OpenUniOutput>>,
}

impl Clone for H3OpenStreams {
    fn clone(&self) -> Self {
        Self { conn: self.conn.clone(), opening_bi: None, opening_uni: None }
    }
}

impl<B: Buf> quic::OpenStreams<B> for H3OpenStreams {
    type BidiStream = QuicBidiStream<B>;
    type SendStream = QuicSendStream<B>;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async move {
                let r = async {
                    let (send, recv) = conn.open_bi().await?;
                    Ok((send, recv))
                }
                .await;
                Some((r, conn))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("unfold stream never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming { connection_error: convert_connection_error(e) })?;
        Poll::Ready(Ok(QuicBidiStream { send: QuicSendStream::new(send), recv: QuicRecvStream::new(recv, Vec::new()) }))
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async move {
                let r = async {
                    let send = conn.open_uni().await?;
                    Ok(send)
                }
                .await;
                Some((r, conn))
            }))
        });
        let send = ready!(uni.poll_next_unpin(cx))
            .expect("unfold stream never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming { connection_error: convert_connection_error(e) })?;
        Poll::Ready(Ok(QuicSendStream::new(send)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(quinn::VarInt::from_u64(code.value()).unwrap_or(quinn::VarInt::MAX), reason);
    }
}

/// A quinn-backed HTTP/3 connection whose incoming bidirectional streams are
/// supplied by a classifier channel. Unidirectional streams are accepted
/// directly from the QUIC connection.
pub struct H3QuicConnection {
    conn: quinn::Connection,
    bidi_rx: mpsc::Receiver<(quinn::SendStream, quinn::RecvStream, Vec<u8>)>,
    incoming_uni: BoxStreamSync<'static, AcceptUniOutput>,
}

impl H3QuicConnection {
    pub fn new(
        conn: quinn::Connection,
        bidi_rx: mpsc::Receiver<(quinn::SendStream, quinn::RecvStream, Vec<u8>)>,
    ) -> Self {
        let incoming_uni = Box::pin(stream::unfold(conn.clone(), |conn| async move {
            let r = async { conn.accept_uni().await }.await;
            Some((r, conn))
        }));
        Self { conn, bidi_rx, incoming_uni }
    }
}

impl quic::OpenStreams<Bytes> for H3QuicConnection {
    type BidiStream = QuicBidiStream<Bytes>;
    type SendStream = QuicSendStream<Bytes>;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<Self::BidiStream, StreamErrorIncoming>> {
        let mut opener = self.opener();
        opener.poll_open_bidi(cx)
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<Self::SendStream, StreamErrorIncoming>> {
        let mut opener = self.opener();
        opener.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(quinn::VarInt::from_u64(code.value()).unwrap_or(quinn::VarInt::MAX), reason)
    }
}

impl quic::Connection<Bytes> for H3QuicConnection {
    type RecvStream = QuicRecvStream;
    type OpenStreams = H3OpenStreams;

    fn poll_accept_recv(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let recv = ready!(self.incoming_uni.poll_next_unpin(cx))
            .expect("unfold stream never ends")
            .map_err(convert_connection_error)?;
        Poll::Ready(Ok(QuicRecvStream::new(recv, Vec::new())))
    }

    fn poll_accept_bidi(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<Self::BidiStream, ConnectionErrorIncoming>> {
        match self.bidi_rx.poll_recv(cx) {
            Poll::Ready(Some((send, recv, prefix))) => {
                Poll::Ready(Ok(QuicBidiStream { send: QuicSendStream::new(send), recv: QuicRecvStream::new(recv, prefix) }))
            }
            Poll::Ready(None) => Poll::Ready(Err(ConnectionErrorIncoming::InternalError("stream classifier closed".into()))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn opener(&self) -> Self::OpenStreams {
        H3OpenStreams { conn: self.conn.clone(), opening_bi: None, opening_uni: None }
    }
}

/// Splits incoming bidirectional QUIC streams into HTTP/3 streams and
/// Hysteria2 raw `0x401` TCP request streams. Only the first two bytes are
/// inspected; `0x44 0x01` is the two-byte QUIC varint encoding of `0x401`.
/// A stalled stream never blocks acceptance of other streams.
pub async fn classify_bidi_streams(
    conn: quinn::Connection,
    h3_tx: mpsc::Sender<(quinn::SendStream, quinn::RecvStream, Vec<u8>)>,
    raw_tx: mpsc::Sender<(quinn::SendStream, quinn::RecvStream)>,
    first_bytes_timeout: Duration,
) {
    loop {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else { break };
        let h3_tx = h3_tx.clone();
        let raw_tx = raw_tx.clone();
        tokio::spawn(async move {
            let mut first = [0u8; 2];
            let read = tokio::time::timeout(first_bytes_timeout, recv.read_exact(&mut first)).await;
            let is_raw = match read {
                Ok(Ok(())) => first == [0x44, 0x01],
                _ => {
                    let _ = recv.stop(quinn::VarInt::from_u32(0));
                    let _ = send.reset(quinn::VarInt::from_u32(0));
                    return;
                }
            };
            if is_raw {
                if raw_tx.send((send, recv)).await.is_err() {
                    // Receiver gone: stream is dropped and reset by quinn cleanup.
                }
            } else {
                let _ = h3_tx.send((send, recv, first.to_vec())).await;
            }
        });
    }
}


/// A bidirectional QUIC stream exposed as a single `AsyncRead + AsyncWrite`
/// object, shared by the Hysteria2 and TUIC TCP relays.
pub struct QuinnStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl QuinnStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self { send, recv }
    }
}

impl AsyncRead for QuinnStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuinnStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(AsyncWrite::poll_flush(Pin::new(&mut self.send), cx))?;
        match self.send.finish() {
            Ok(()) | Err(quinn::ClosedStream { .. }) => Poll::Ready(Ok(())),
        }
    }
}
