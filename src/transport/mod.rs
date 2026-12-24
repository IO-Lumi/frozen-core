//! Reusable stream transports: TCP dialing, TLS/REALITY security and
//! WebSocket / HTTPUpgrade / gRPC / HTTP/2 framing.
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::address::{Destination, Host};
use crate::connection::ConnectionGuard;
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::mux::{MuxConfig, MuxSession, MuxSupport, MuxTransportKind};
use crate::outbound::{BoxStream, Resolver};
use crate::transport::reality::{RealityClient, RealityClientConfig, RealityServer, RealityServerConfig};
use crate::transport::tls::{TlsClient, TlsClientConfig, TlsServer, TlsServerConfig};

pub mod grpc;
pub mod httpupgrade;
pub mod quic;
pub mod reality;
pub mod tls;
pub mod websocket;

pub use grpc::{GrpcClientConfig, GrpcServerConfig, H2ClientConfig, H2ServerConfig};
pub use httpupgrade::{HttpUpgradeClientConfig, HttpUpgradeServerConfig};
pub use websocket::{WsClientConfig, WsServerConfig};

/// Raises the TCP connection's handshake timeout around a transport handshake.
pub(crate) async fn handshake_timeout<F, T>(limit: Duration, what: &'static str, f: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    match tokio::time::timeout(limit, f).await {
        Ok(r) => r,
        Err(_) => Err(Error::Timeout(what)),
    }
}

/// A stream with a few bytes already read from the underlying transport.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self { prefix, pos: 0, inner }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A protocol handler consuming a single upgraded stream.
#[async_trait]
pub trait StreamHandler: Send + Sync {
    fn protocol(&self) -> &'static str;
    async fn handle_stream(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        stream: BoxStream,
        connection: &ConnectionGuard,
        source: SocketAddr,
    ) -> Result<()>;
}

// ---------- client side ----------

#[derive(Clone)]
pub enum ClientSecurityConfig {
    None,
    Tls(TlsClientConfig),
    Reality(RealityClientConfig),
}

impl std::fmt::Debug for ClientSecurityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Tls(c) => c.fmt(f),
            Self::Reality(c) => c.fmt(f),
        }
    }
}

impl Default for ClientSecurityConfig {
    fn default() -> Self {
        Self::None
    }
}

#[derive(Clone, Debug)]
pub enum ClientFramingConfig {
    Raw,
    WebSocket(WsClientConfig),
    HttpUpgrade(HttpUpgradeClientConfig),
    Grpc(GrpcClientConfig),
    Http2(H2ClientConfig),
}

impl Default for ClientFramingConfig {
    fn default() -> Self {
        Self::Raw
    }
}

impl ClientFramingConfig {
    fn default_alpn(&self) -> Option<&'static [u8]> {
        match self {
            Self::Grpc(_) | Self::Http2(_) => Some(b"h2"),
            Self::WebSocket(_) | Self::HttpUpgrade(_) => Some(b"http/1.1"),
            Self::Raw => None,
        }
    }
}

#[derive(Clone)]
enum PreparedSecurity {
    None,
    Tls(TlsClient),
    Reality(RealityClient),
}

/// Security + framing stack for outbound proxy connections.
#[derive(Clone)]
pub struct ClientTransport {
    security: PreparedSecurity,
    framing: ClientFramingConfig,
}

impl std::fmt::Debug for ClientTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientTransport").field("framing", &self.framing).finish()
    }
}

impl ClientTransport {
    pub fn new(security: ClientSecurityConfig, framing: ClientFramingConfig) -> Result<Self> {
        let security = match security {
            ClientSecurityConfig::None => PreparedSecurity::None,
            ClientSecurityConfig::Tls(mut cfg) => {
                if cfg.alpn.is_empty() {
                    if let Some(a) = framing.default_alpn() {
                        cfg.alpn.push(a.to_vec());
                    }
                }
                PreparedSecurity::Tls(TlsClient::new(cfg)?)
            }
            ClientSecurityConfig::Reality(mut cfg) => {
                if cfg.alpn.is_empty() {
                    if let Some(a) = framing.default_alpn() {
                        cfg.alpn.push(a.to_vec());
                    }
                }
                PreparedSecurity::Reality(RealityClient::new(cfg)?)
            }
        };
        Ok(Self { security, framing })
    }

    pub fn plain() -> Self {
        Self { security: PreparedSecurity::None, framing: ClientFramingConfig::Raw }
    }

    /// Applies security and framing to an already connected stream to the proxy server.
    pub async fn connect(&self, base: BoxStream, destination: &Destination) -> Result<BoxStream> {
        let fallback = match &destination.host {
            Host::Ip(ip) => ip.to_string(),
            Host::Domain(d) => d.clone(),
        };
        let stream = match &self.security {
            PreparedSecurity::None => base,
            PreparedSecurity::Tls(tls) => tls.connect(base, &fallback).await?,
            PreparedSecurity::Reality(reality) => reality.connect(base).await?,
        };
        match &self.framing {
            ClientFramingConfig::Raw => Ok(stream),
            ClientFramingConfig::WebSocket(cfg) => {
                websocket::connect(stream, cfg, &fallback, destination.port).await
            }
            ClientFramingConfig::HttpUpgrade(cfg) => {
                httpupgrade::connect(stream, cfg, &fallback, destination.port).await
            }
            ClientFramingConfig::Grpc(cfg) => grpc::connect_grpc(stream, cfg).await,
            ClientFramingConfig::Http2(cfg) => grpc::connect_h2(stream, cfg).await,
        }
    }

    /// Resolves and connects to the proxy server, then applies security and framing.
    pub async fn connect_server(&self, server: &Destination, resolver: &dyn Resolver) -> Result<BoxStream> {
        let tcp = dial_tcp(server, resolver).await?;
        tcp.set_nodelay(true)?;
        self.connect(Box::new(tcp), server).await
    }

    /// Underlying transport stack classification used by the mux policy.
    pub fn transport_kind(&self) -> MuxTransportKind {
        match &self.framing {
            ClientFramingConfig::Raw => match &self.security {
                PreparedSecurity::None => MuxTransportKind::TcpRaw,
                PreparedSecurity::Tls(_) => MuxTransportKind::Tls,
                PreparedSecurity::Reality(_) => MuxTransportKind::Reality,
            },
            ClientFramingConfig::WebSocket(_) => MuxTransportKind::WebSocket,
            ClientFramingConfig::HttpUpgrade(_) => MuxTransportKind::HttpUpgrade,
            ClientFramingConfig::Grpc(_) => MuxTransportKind::Grpc,
            ClientFramingConfig::Http2(_) => MuxTransportKind::Http2,
        }
    }

    /// Reports whether generic stream multiplexing may be layered on top of
    /// this transport stack. Framed transports and HTTP/2 are rejected.
    pub fn mux_support(&self) -> MuxSupport {
        MuxSupport::for_transport(self.transport_kind())
    }

    /// Wraps an already-established compatible stream in a client Yamux
    /// session. Fails with [`Error::Unsupported`] when the stack is unsuitable.
    pub fn open_mux_session<T>(&self, io: T, config: MuxConfig) -> Result<MuxSession>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.mux_support().ensure()?;
        MuxSession::client(io, config)
    }
}

/// Resolves `destination` and opens one TCP connection.
pub(crate) async fn dial_tcp(destination: &Destination, resolver: &dyn Resolver) -> Result<TcpStream> {
    let ips = match &destination.host {
        Host::Ip(ip) => vec![*ip],
        Host::Domain(d) => resolver.resolve(d).await?,
    };
    if ips.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no addresses").into());
    }
    let mut last = Error::Timeout("connect");
    for ip in ips {
        let addr = SocketAddr::new(ip, destination.port);
        match TcpStream::connect(addr).await {
            Ok(s) => return Ok(s),
            Err(e) => last = e.into(),
        }
    }
    Err(last)
}

// ---------- server side ----------

#[derive(Clone)]
pub enum ServerSecurityConfig {
    None,
    Tls(TlsServerConfig),
    Reality(RealityServerConfig),
}

impl std::fmt::Debug for ServerSecurityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Tls(c) => c.fmt(f),
            Self::Reality(c) => c.fmt(f),
        }
    }
}

impl Default for ServerSecurityConfig {
    fn default() -> Self {
        Self::None
    }
}

#[derive(Clone, Debug, Default)]
pub enum ServerFramingConfig {
    #[default]
    Raw,
    WebSocket(WsServerConfig),
    HttpUpgrade(HttpUpgradeServerConfig),
    Grpc(GrpcServerConfig),
    Http2(H2ServerConfig),
}

impl ServerFramingConfig {
    fn default_alpn(&self) -> Option<&'static [u8]> {
        match self {
            Self::Grpc(_) | Self::Http2(_) => Some(b"h2"),
            Self::WebSocket(_) | Self::HttpUpgrade(_) => Some(b"http/1.1"),
            Self::Raw => None,
        }
    }
}

#[derive(Clone)]
enum PreparedServerSecurity {
    None,
    Tls(TlsServer),
    Reality(RealityServer),
}

/// Security + framing stack for inbound protocol servers.
#[derive(Clone)]
pub struct ServerTransport {
    security: PreparedServerSecurity,
    framing: ServerFramingConfig,
}

impl std::fmt::Debug for ServerTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerTransport").field("framing", &self.framing).finish()
    }
}

impl ServerTransport {
    pub fn new(security: ServerSecurityConfig, framing: ServerFramingConfig) -> Result<Self> {
        let security = match security {
            ServerSecurityConfig::None => PreparedServerSecurity::None,
            ServerSecurityConfig::Tls(mut cfg) => {
                if cfg.alpn.is_empty() {
                    if let Some(a) = framing.default_alpn() {
                        cfg.alpn.push(a.to_vec());
                    }
                }
                PreparedServerSecurity::Tls(TlsServer::new(cfg)?)
            }
            ServerSecurityConfig::Reality(config) => {
                let mut config = config;
                if config.alpn.is_empty() {
                    if let Some(a) = framing.default_alpn() {
                        config.alpn.push(a.to_vec());
                    }
                }
                PreparedServerSecurity::Reality(RealityServer::new(&config)?)
            }
        };
        Ok(Self { security, framing })
    }

    pub fn plain() -> Self {
        Self { security: PreparedServerSecurity::None, framing: ServerFramingConfig::Raw }
    }

    /// Underlying transport stack classification used by the mux policy.
    pub fn transport_kind(&self) -> MuxTransportKind {
        match &self.framing {
            ServerFramingConfig::Raw => match &self.security {
                PreparedServerSecurity::None => MuxTransportKind::TcpRaw,
                PreparedServerSecurity::Tls(_) => MuxTransportKind::Tls,
                PreparedServerSecurity::Reality(_) => MuxTransportKind::Reality,
            },
            ServerFramingConfig::WebSocket(_) => MuxTransportKind::WebSocket,
            ServerFramingConfig::HttpUpgrade(_) => MuxTransportKind::HttpUpgrade,
            ServerFramingConfig::Grpc(_) => MuxTransportKind::Grpc,
            ServerFramingConfig::Http2(_) => MuxTransportKind::Http2,
        }
    }

    /// Reports whether generic stream multiplexing may be layered on top of
    /// this transport stack. Framed transports and HTTP/2 are rejected.
    pub fn mux_support(&self) -> MuxSupport {
        MuxSupport::for_transport(self.transport_kind())
    }

    /// Wraps an already-upgraded compatible stream in a server Yamux session.
    /// Fails with [`Error::Unsupported`] when the stack is unsuitable.
    pub fn accept_mux_session<T>(&self, io: T, config: MuxConfig) -> Result<MuxSession>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.mux_support().ensure()?;
        MuxSession::server(io, config)
    }

    /// Runs the transport handshake on an accepted TCP connection and dispatches
    /// one or more protocol streams to `handler`.
    pub async fn serve(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        tcp: TcpStream,
        connection: &ConnectionGuard,
        source: SocketAddr,
        hs_timeout: Duration,
        handler: Arc<dyn StreamHandler>,
    ) -> Result<()> {
        let base: BoxStream = Box::new(tcp);
        let stream = match &self.security {
            PreparedServerSecurity::None => base,
            PreparedServerSecurity::Tls(tls) => {
                handshake_timeout(hs_timeout, "tls handshake", tls.accept(base)).await?
            }
            PreparedServerSecurity::Reality(reality) => {
                handshake_timeout(hs_timeout, "reality handshake", reality.accept(base)).await?
            }
        };
        match &self.framing {
            ServerFramingConfig::Raw => handler.handle_stream(engine, tag, stream, connection, source).await,
            ServerFramingConfig::WebSocket(cfg) => {
                let ws = handshake_timeout(hs_timeout, "ws handshake", websocket::accept(stream, cfg)).await?;
                handler.handle_stream(engine, tag, Box::new(ws), connection, source).await
            }
            ServerFramingConfig::HttpUpgrade(cfg) => {
                let upgraded =
                    handshake_timeout(hs_timeout, "httpupgrade handshake", httpupgrade::accept(stream, cfg)).await?;
                handler.handle_stream(engine, tag, Box::new(upgraded), connection, source).await
            }
            ServerFramingConfig::Grpc(cfg) => {
                grpc::serve_grpc(stream, cfg, hs_timeout, engine, tag, connection, source, handler).await
            }
            ServerFramingConfig::Http2(cfg) => {
                grpc::serve_h2(stream, cfg, hs_timeout, engine, tag, connection, source, handler).await
            }
        }
    }
}
