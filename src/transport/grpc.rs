//! gRPC and plain HTTP/2 stream transports over `h2`.
//!
//! gRPC messages carry the standard 5-byte prefix (`compressed` + big-endian
//! length). Xray's `Tun` method is a bidirectional streaming RPC, so every
//! call maps to one HTTP/2 stream and any chunk of bytes can be sent in a
//! message. Server-side HTTP/2 connections are multiplexed: every accepted
//! stream gets its own registered connection and protocol handler invocation.
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h2::{RecvStream, SendStream};
use http::{HeaderMap, Request, Response};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;

use crate::connection::ConnectionGuard;
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::outbound::BoxStream;
use crate::transport::StreamHandler;

const MAX_MESSAGE: usize = 16 << 20;
const WRITE_CHUNK: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct GrpcClientConfig {
    /// gRPC service name (defaults to Xray's service).
    pub service: String,
    /// Streaming method name (defaults to `Tun`).
    pub tun: String,
    pub max_message_size: usize,
}

impl Default for GrpcClientConfig {
    fn default() -> Self {
        Self {
            service: "xray.transport.internet.grpc.encoding.GRPCService".into(),
            tun: "Tun".into(),
            max_message_size: MAX_MESSAGE,
        }
    }
}

impl GrpcClientConfig {
    pub fn path(&self) -> String {
        if self.service.starts_with('/') {
            // Xray custom path form: "/prefix/Service|Tun", or a complete path.
            if let Some((base, last)) = self.service.rsplit_once('/') {
                let tun = last.split('|').next().unwrap_or(&self.tun);
                return format!("/{}/{}", base.trim_matches('/'), tun.trim_matches('/'));
            }
        }
        format!("/{}/{}", self.service.trim_matches('/'), self.tun.trim_matches('/'))
    }
}

#[derive(Debug, Clone)]
pub struct GrpcServerConfig {
    pub service: String,
    pub tun: String,
    pub max_message_size: usize,
}

impl Default for GrpcServerConfig {
    fn default() -> Self {
        Self {
            service: "xray.transport.internet.grpc.encoding.GRPCService".into(),
            tun: "Tun".into(),
            max_message_size: MAX_MESSAGE,
        }
    }
}

impl GrpcServerConfig {
    pub fn path(&self) -> String {
        GrpcClientConfig { service: self.service.clone(), tun: self.tun.clone(), max_message_size: self.max_message_size }.path()
    }
}

#[derive(Debug, Clone)]
pub struct H2ClientConfig {
    pub path: String,
    pub max_message_size: usize,
}

impl Default for H2ClientConfig {
    fn default() -> Self {
        Self { path: "/".into(), max_message_size: MAX_MESSAGE }
    }
}

#[derive(Debug, Clone)]
pub struct H2ServerConfig {
    pub path: String,
    pub max_message_size: usize,
}

impl Default for H2ServerConfig {
    fn default() -> Self {
        Self { path: "/".into(), max_message_size: MAX_MESSAGE }
    }
}

fn h2_io(e: h2::Error) -> io::Error {
    io::Error::new(io::ErrorKind::Other, format!("h2: {e}"))
}

fn h2_config() -> h2::client::Builder {
    h2::client::Builder::new()
}

/// Opens a gRPC streaming call over `stream`.
pub async fn connect_grpc(stream: BoxStream, cfg: &GrpcClientConfig) -> Result<BoxStream> {
    let path = cfg.path();
    connect_inner(stream, &path, true, cfg.max_message_size).await
}

/// Opens a raw HTTP/2 streaming call over `stream`.
pub async fn connect_h2(stream: BoxStream, cfg: &H2ClientConfig) -> Result<BoxStream> {
    connect_inner(stream, &cfg.path, false, cfg.max_message_size).await
}

async fn connect_inner(stream: BoxStream, path: &str, grpc: bool, max_message: usize) -> Result<BoxStream> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(Error::InvalidConfig("HTTP/2 path must start with '/'".into()));
    }
    let (send_request, connection) =
        h2_config().handshake::<_, Bytes>(stream).await.map_err(|e| Error::Transport(format!("h2 handshake: {e}")))?;
    let driver = tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::debug!(error = %e, "h2 client connection ended");
        }
    });
    let mut req = Request::builder()
        .method("POST")
        .uri(format!("https://localhost{path}"));
    if grpc {
        req = req
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("user-agent", "frozen-core/0.1");
    }
    let request = req.body(()).map_err(|e| Error::Transport(format!("h2 request: {e}")))?;
    let mut ready = send_request.ready().await.map_err(|e| Error::Transport(format!("h2 ready: {e}")))?;
    let (response_fut, send) =
        ready.send_request(request, false).map_err(|e| Error::Transport(format!("h2 request: {e}")))?;
    let response = match response_fut.await {
        Ok(r) => r,
        Err(e) => {
            driver.abort();
            return Err(Error::Transport(format!("h2 response: {e}")));
        }
    };
    if response.status() != http::StatusCode::OK {
        driver.abort();
        return Err(Error::Transport(format!("HTTP/2 endpoint returned status {}", response.status())));
    }
    if grpc {
        let ct = response.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
        if !ct.to_ascii_lowercase().starts_with("application/grpc") {
            driver.abort();
            return Err(Error::Transport("gRPC response has wrong content-type".into()));
        }
    }
    let recv = response.into_body();
    Ok(Box::new(H2Stream::new(recv, send, grpc, false, max_message, Some(driver))))
}

/// Serves one HTTP/2 connection, accepting gRPC (`Tun`) or raw H2 streams.
async fn serve_inner(
    stream: BoxStream,
    path: &str,
    grpc: bool,
    handshake_timeout: Duration,
    engine: Arc<Engine>,
    tag: Arc<str>,
    connection: &ConnectionGuard,
    source: std::net::SocketAddr,
    handler: Arc<dyn StreamHandler>,
) -> Result<()> {
    let handshake = h2::server::handshake(stream);
    let mut conn = match tokio::time::timeout(handshake_timeout, handshake).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return Err(Error::Transport(format!("h2 server handshake: {e}"))),
        Err(_) => return Err(Error::Timeout("h2 handshake")),
    };
    let parent_cancel = connection.cancel.clone();
    loop {
        let accepted = tokio::select! {
            a = conn.accept() => a,
            _ = parent_cancel.cancelled() => break,
        };
        let Some(item) = accepted else { break };
        let (request, mut respond) = match item {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "h2 accept failed");
                break;
            }
        };
        if request.method() != http::Method::POST || request.uri().path() != path {
            let response = Response::builder().status(404).body(()).expect("static response");
            if let Ok(mut send) = respond.send_response(response, true) {
                let _ = send.send_data(Bytes::new(), true);
            }
            continue;
        }
        if grpc {
            let ct = request.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
            if !ct.to_ascii_lowercase().starts_with("application/grpc") {
                let response = Response::builder().status(415).body(()).expect("static response");
                if let Ok(mut send) = respond.send_response(response, true) {
                    let _ = send.send_data(Bytes::new(), true);
                }
                continue;
            }
        }
        let head = Response::builder()
            .status(200)
            .header("content-type", if grpc { "application/grpc" } else { "application/octet-stream" })
            .body(())
            .expect("static response");
        let send = match respond.send_response(head, false) {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(error = %e, "h2 response failed");
                continue;
            }
        };
        let recv = request.into_body();
        let h2stream = H2Stream::new(recv, send, grpc, true, MAX_MESSAGE, None);

        let Ok(child) = engine.connections.register_child(tag.clone(), source, &parent_cancel) else {
            drop(h2stream);
            continue;
        };
        let engine2 = engine.clone();
        let tag2 = tag.clone();
        let handler2 = handler.clone();
        engine.connections.tasks.spawn(async move {
            let cancel = child.cancel.clone();
            let mut boxed: BoxStream = Box::new(h2stream);
            tokio::select! {
                r = handler2.handle_stream(engine2, tag2, boxed, &child, source) => {
                    if let Err(e) = r {
                        tracing::debug!(error = %e, "h2 stream ended");
                    }
                }
                _ = cancel.cancelled() => {}
            }
        });
    }
    Ok(())
}

pub async fn serve_grpc(
    stream: BoxStream,
    cfg: &GrpcServerConfig,
    handshake_timeout: Duration,
    engine: Arc<Engine>,
    tag: Arc<str>,
    connection: &ConnectionGuard,
    source: std::net::SocketAddr,
    handler: Arc<dyn StreamHandler>,
) -> Result<()> {
    serve_inner(stream, &cfg.path(), true, handshake_timeout, engine, tag, connection, source, handler).await
}

pub async fn serve_h2(
    stream: BoxStream,
    cfg: &H2ServerConfig,
    handshake_timeout: Duration,
    engine: Arc<Engine>,
    tag: Arc<str>,
    connection: &ConnectionGuard,
    source: std::net::SocketAddr,
    handler: Arc<dyn StreamHandler>,
) -> Result<()> {
    serve_inner(stream, &cfg.path, false, handshake_timeout, engine, tag, connection, source, handler).await
}

/// A byte stream over one HTTP/2 stream, optionally framed as gRPC messages.
struct H2Stream {
    recv: RecvStream,
    send: SendStream<Bytes>,
    grpc: bool,
    server: bool,
    max_message: usize,
    // Reading state
    h2_data: Bytes,
    header: [u8; 5],
    header_have: usize,
    payload_remaining: usize,
    recv_eof: bool,
    trailers_checked: bool,
    // Writing state
    out: Vec<u8>,
    out_pos: usize,
    pending_write: Option<usize>,
    eof_sent: bool,
    // Keeps the client connection driver alive and gives it a short grace period.
    driver: Option<JoinHandle<()>>,
}

impl H2Stream {
    fn new(
        recv: RecvStream,
        send: SendStream<Bytes>,
        grpc: bool,
        server: bool,
        max_message: usize,
        driver: Option<JoinHandle<()>>,
    ) -> Self {
        Self {
            recv,
            send,
            grpc,
            server,
            max_message: max_message.clamp(1024, 64 << 20),
            h2_data: Bytes::new(),
            header: [0; 5],
            header_have: 0,
            payload_remaining: 0,
            recv_eof: false,
            trailers_checked: false,
            out: Vec::new(),
            out_pos: 0,
            pending_write: None,
            eof_sent: false,
            driver,
        }
    }

    /// Polls the next raw HTTP/2 data chunk. Returns `Ok(false)` on clean EOF.
    fn poll_next_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.recv_eof {
            return Poll::Ready(Ok(false));
        }
        loop {
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    let len = data.len();
                    let _ = self.recv.flow_control().release_capacity(len);
                    self.h2_data = data;
                    return Poll::Ready(Ok(true));
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(h2_io(e))),
                Poll::Ready(None) => {
                    self.recv_eof = true;
                    if self.grpc && !self.trailers_checked {
                        match self.recv.poll_trailers(cx) {
                            Poll::Pending => {
                                self.recv_eof = false;
                                return Poll::Pending;
                            }
                            Poll::Ready(Ok(Some(map))) => {
                                self.trailers_checked = true;
                                if let Some(status) = map.get("grpc-status") {
                                    if status.as_bytes() != b"0" {
                                        let msg = map
                                            .get("grpc-message")
                                            .and_then(|v| v.to_str().ok())
                                            .unwrap_or("gRPC error");
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::Other,
                                            format!("gRPC status {}: {msg}", status.to_str().unwrap_or("?")),
                                        )));
                                    }
                                }
                            }
                            Poll::Ready(Ok(None)) => self.trailers_checked = true,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(h2_io(e))),
                        }
                    }
                    return Poll::Ready(Ok(false));
                }
            }
        }
    }

    /// Drains queued outgoing bytes into the h2 send stream respecting flow control.
    fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let rem = self.out.len() - self.out_pos;
            if self.send.capacity() == 0 {
                self.send.reserve_capacity(rem.min(WRITE_CHUNK));
                match self.send.poll_capacity(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Ok(_))) => {}
                    Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(h2_io(e))),
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "h2 stream closed")))
                    }
                }
            }
            let cap = self.send.capacity();
            if cap == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = rem.min(cap).min(WRITE_CHUNK);
            let data = Bytes::copy_from_slice(&self.out[self.out_pos..self.out_pos + n]);
            self.send.send_data(data, false).map_err(h2_io)?;
            self.out_pos += n;
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        if let Some(handle) = self.driver.take() {
            if handle.is_finished() {
                return;
            }
            // Give the connection driver a moment to flush the final frames
            // (shutdown trailers / end-of-stream) before aborting it.
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let mut handle = handle;
                    tokio::select! {
                        _ = &mut handle => {}
                        _ = tokio::time::sleep(Duration::from_millis(500)) => handle.abort(),
                    }
                });
            } else {
                handle.abort();
            }
        }
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.grpc {
            loop {
                if !self.h2_data.is_empty() {
                    let n = self.h2_data.len().min(buf.remaining());
                    buf.put_slice(&self.h2_data[..n]);
                    self.h2_data.advance(n);
                    return Poll::Ready(Ok(()));
                }
                match futures_util::ready!(self.poll_next_chunk(cx))? {
                    true => {}
                    false => return Poll::Ready(Ok(())),
                }
            }
        }
        loop {
            if self.payload_remaining == 0 {
                // Fetch a 5-byte gRPC message header.
                while self.header_have < 5 {
                    if self.h2_data.is_empty() {
                        match futures_util::ready!(self.poll_next_chunk(cx))? {
                            true => {}
                            false => {
                                if self.header_have == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated gRPC header",
                                )));
                            }
                        }
                    }
                    let have = self.header_have;
                    let take = (5 - have).min(self.h2_data.len());
                    let mut piece = [0u8; 5];
                    piece[..take].copy_from_slice(&self.h2_data[..take]);
                    self.header[have..have + take].copy_from_slice(&piece[..take]);
                    self.h2_data.advance(take);
                    self.header_have = have + take;
                }
                self.header_have = 0;
                let h = self.header;
                if h[0] != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "compressed gRPC messages are not supported",
                    )));
                }
                let len = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
                if len > self.max_message {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "gRPC message too large")));
                }
                self.payload_remaining = len;
                if len == 0 {
                    continue;
                }
            }
            let mut wrote = 0usize;
            while self.payload_remaining > 0 && buf.remaining() > 0 {
                if self.h2_data.is_empty() {
                    // Do not propagate `Pending` after bytes have been placed in
                    // `buf`: a `Pending` read must not expose partial output, so
                    // return the bytes already decoded instead.
                    match self.poll_next_chunk(cx) {
                        Poll::Pending => {
                            if wrote > 0 || buf.remaining() == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(true)) => {}
                        Poll::Ready(Ok(false)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated gRPC message",
                            )));
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    }
                }
                let n = self.h2_data.len().min(self.payload_remaining).min(buf.remaining());
                if n == 0 {
                    break;
                }
                buf.put_slice(&self.h2_data[..n]);
                self.h2_data.advance(n);
                self.payload_remaining -= n;
                wrote += n;
            }
            if wrote > 0 || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.eof_sent {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "h2 stream closed")));
        }
        if let Some(n) = self.pending_write {
            futures_util::ready!(self.poll_drain_out(cx))?;
            self.pending_write = None;
            return Poll::Ready(Ok(n));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.out_pos < self.out.len() {
            futures_util::ready!(self.poll_drain_out(cx))?;
        }
        let n = buf.len().min(WRITE_CHUNK);
        self.out.clear();
        self.out_pos = 0;
        if self.grpc {
            let len = u32::try_from(n).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "chunk too large"))?;
            self.out.push(0);
            self.out.extend_from_slice(&len.to_be_bytes());
        }
        self.out.extend_from_slice(&buf[..n]);
        self.pending_write = Some(n);
        match self.poll_drain_out(cx) {
            Poll::Ready(Ok(())) => {
                self.pending_write = None;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                self.pending_write = None;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_drain_out(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_util::ready!(self.poll_drain_out(cx))?;
        if self.eof_sent {
            return Poll::Ready(Ok(()));
        }
        let res = if self.grpc {
            let mut trailers = HeaderMap::new();
            if self.server {
                trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            }
            self.send.send_trailers(trailers)
        } else {
            self.send.send_data(Bytes::new(), true)
        };
        res.map_err(h2_io)?;
        self.eof_sent = true;
        Poll::Ready(Ok(()))
    }
}
