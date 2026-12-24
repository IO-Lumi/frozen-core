//! WebSocket transport (RFC 6455), binary frames carrying the proxy stream.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::{Sink, Stream};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::handshake::server::ErrorResponse;
use tokio_tungstenite::tungstenite::http::Request as HttpRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::error::{Error, Result};
use crate::outbound::BoxStream;

const MAX_WRITE_FRAME: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct WsClientConfig {
    pub path: String,
    /// Value of the HTTP Host header. Empty means the endpoint host.
    pub host: Option<String>,
    /// Extra HTTP headers for the upgrade request.
    pub headers: Vec<(String, String)>,
    pub max_message_size: usize,
}

impl Default for WsClientConfig {
    fn default() -> Self {
        Self { path: "/".into(), host: None, headers: Vec::new(), max_message_size: 16 << 20 }
    }
}

impl WsClientConfig {
    pub fn new(path: impl Into<String>) -> Self {
        let mut p = path.into();
        if !p.starts_with('/') {
            p.insert(0, '/');
        }
        Self { path: p, ..Default::default() }
    }

    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

#[derive(Debug, Clone)]
pub struct WsServerConfig {
    pub path: String,
    pub max_message_size: usize,
}

impl Default for WsServerConfig {
    fn default() -> Self {
        Self { path: "/".into(), max_message_size: 16 << 20 }
    }
}

impl WsServerConfig {
    pub fn new(path: impl Into<String>) -> Self {
        let mut p = path.into();
        if !p.starts_with('/') {
            p.insert(0, '/');
        }
        Self { path: p, ..Default::default() }
    }
}

fn ws_config(max_message_size: usize) -> WebSocketConfig {
    let max = max_message_size.clamp(1024, 64 << 20);
    WebSocketConfig::default()
        .max_message_size(Some(max))
        .max_frame_size(Some(max))
        .max_write_buffer_size(max.saturating_mul(2))
}

fn authority(host: &str, port: u16) -> String {
    let h = host.trim();
    if h.starts_with('[') || h.matches(':').count() == 1 {
        h.to_owned()
    } else if h.contains(':') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

/// Establishes a WebSocket client stream over `stream`.
pub async fn connect(stream: BoxStream, cfg: &WsClientConfig, fallback_host: &str, port: u16) -> Result<BoxStream> {
    let host = cfg.host.clone().filter(|h| !h.is_empty()).unwrap_or_else(|| fallback_host.to_owned());
    if host.bytes().any(|b| b <= b' ' || b == 0x7f) || cfg.path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(Error::InvalidConfig("invalid WebSocket host or path".into()));
    }
    let uri = format!("ws://{}{}", authority(&host, port), cfg.path);
    let mut key = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key);
    use base64::Engine;
    let key = base64::engine::general_purpose::STANDARD.encode(key);
    let mut builder = HttpRequest::builder()
        .method("GET")
        .uri(&uri)
        .header("Host", &host)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", key);
    for (name, value) in &cfg.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "connection" | "upgrade" | "sec-websocket-key" | "sec-websocket-version"
        ) {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    let request = builder.body(()).map_err(|e| Error::InvalidConfig(format!("WebSocket request: {e}")))?;
    let (ws, _response) = tokio_tungstenite::client_async_with_config(request, stream, Some(ws_config(cfg.max_message_size)))
        .await
        .map_err(|e| Error::Transport(format!("websocket handshake: {e}")))?;
    Ok(Box::new(WsStream::new(ws)))
}

fn reject(status: u16, body: &'static str) -> ErrorResponse {
    tokio_tungstenite::tungstenite::http::Response::builder()
        .status(status)
        .body(Some(body.to_owned()))
        .expect("static response")
}

/// Accepts a WebSocket server stream, checking the configured path.
pub async fn accept(stream: BoxStream, cfg: &WsServerConfig) -> Result<WsStream<BoxStream>> {
    let config = ws_config(cfg.max_message_size);
    let expected = cfg.path.clone();
    let ws = tokio_tungstenite::accept_hdr_async_with_config(
        stream,
        move |request: &HttpRequest<()>, response: tokio_tungstenite::tungstenite::handshake::server::Response| {
            if request.method() != "GET" {
                return Err(reject(405, "method not allowed"));
            }
            if request.uri().path() != expected {
                return Err(reject(404, "not found"));
            }
            Ok(response)
        },
        Some(config),
    )
    .await
    .map_err(|e| Error::Transport(format!("websocket handshake: {e}")))?;
    Ok(WsStream::new(ws))
}

/// Presents a WebSocket message stream as a byte stream (binary frames).
pub struct WsStream<S> {
    inner: WebSocketStream<S>,
    read_buf: Bytes,
    pending_write: Option<usize>,
    read_eof: bool,
    closed: bool,
}

impl<S> WsStream<S> {
    fn new(inner: WebSocketStream<S>) -> Self {
        Self { inner, read_buf: Bytes::new(), pending_write: None, read_eof: false, closed: false }
    }
}

fn io_err(e: tokio_tungstenite::tungstenite::Error) -> io::Error {
    use tokio_tungstenite::tungstenite::Error as E;
    match e {
        E::Io(e) => e,
        E::ConnectionClosed | E::AlreadyClosed => io::Error::new(io::ErrorKind::UnexpectedEof, "websocket closed"),
        other => io::Error::new(io::ErrorKind::Other, other.to_string()),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..n]);
                let _ = self.read_buf.split_to(n);
                return Poll::Ready(Ok(()));
            }
            if buf.remaining() == 0 || self.read_eof {
                return Poll::Ready(Ok(()));
            }
            match futures_util::ready!(Stream::poll_next(Pin::new(&mut self.inner), cx)) {
                Some(Ok(Message::Binary(data))) => {
                    if !data.is_empty() {
                        self.read_buf = data;
                    }
                }
                Some(Ok(Message::Text(text))) => {
                    // Xray uses binary frames; accepting text keeps compatibility with
                    // simple test endpoints that write strings.
                    if !text.is_empty() {
                        self.read_buf = Bytes::copy_from_slice(text.as_bytes());
                    }
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Close(_))) => {
                    // tungstenite queues the automatic close reply when it reads a
                    // close frame; flush it so the peer sees a clean handshake.
                    futures_util::ready!(self.poll_flush_inner(cx))?;
                    self.read_eof = true;
                    self.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Some(Ok(Message::Frame(_))) => {}
                Some(Err(e)) => return Poll::Ready(Err(io_err(e))),
                None => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx).map_err(io_err)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "websocket closed")));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(n) = self.pending_write {
            futures_util::ready!(self.poll_flush_inner(cx))?;
            self.pending_write = None;
            return Poll::Ready(Ok(n));
        }
        futures_util::ready!(Pin::new(&mut self.inner).poll_ready(cx).map_err(io_err))?;
        let n = buf.len().min(MAX_WRITE_FRAME);
        Pin::new(&mut self.inner)
            .start_send(Message::Binary(Bytes::copy_from_slice(&buf[..n])))
            .map_err(io_err)?;
        self.pending_write = Some(n);
        futures_util::ready!(self.poll_flush_inner(cx))?;
        self.pending_write = None;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_inner(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.inner).poll_close(cx) {
            Poll::Ready(r) => {
                self.closed = true;
                Poll::Ready(r.map_err(io_err))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

// Silence the unused alias import while keeping the type documentation clear.
#[allow(dead_code)]
type _Ws = WebSocketStream<BoxStream>;
