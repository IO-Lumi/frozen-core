pub mod hysteria2;
pub mod http;
pub mod mixed;
pub mod shadowsocks;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;
pub mod socks5;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use async_trait::async_trait;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::auth::Secret;
use crate::connection::ConnectionGuard;
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::transport::quic::SalamanderSocket;
use crate::tun::TunInbound;
use crate::udp::MAX_DATAGRAM;

/// Protocol handler. Listening, limits and lifecycle live in [`InboundManager`].
#[async_trait]
pub trait Inbound: Send + Sync {
    fn protocol(&self) -> &'static str;
    async fn handle(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        stream: TcpStream,
        connection: &ConnectionGuard,
        source: SocketAddr,
    ) -> Result<()>;

    /// Optional datagram listener bound to the same address as the TCP listener.
    fn udp(&self) -> Option<Arc<dyn UdpInbound>> {
        None
    }
}

/// A UDP inbound receives datagrams from a socket owned by the inbound manager.
/// Implementations must return quickly: long-lived relay sessions belong in
/// tasks tracked by [`Engine::connections`].
#[async_trait]
pub trait UdpInbound: Send + Sync {
    async fn handle_datagram(
        &self,
        engine: &Arc<Engine>,
        tag: &Arc<str>,
        source: SocketAddr,
        data: &[u8],
        socket: &Arc<UdpSocket>,
    );
}

/// A QUIC-based inbound (Hysteria2, TUIC). The manager owns the UDP socket and
/// endpoint; the handler owns per-connection authentication and relaying.
#[async_trait]
pub trait QuicInbound: Send + Sync {
    fn protocol(&self) -> &'static str;

    /// QUIC/TLS 1.3 server configuration (certificate, ALPN, transport limits).
    fn quic_server_config(&self) -> Result<quinn::ServerConfig>;

    /// Optional Salamander packet-obfuscation password.
    fn quic_obfuscation(&self) -> Option<Secret> {
        None
    }

    async fn handle_connection(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        connection: quinn::Connection,
        connection_guard: &ConnectionGuard,
        source: SocketAddr,
    ) -> Result<()>;
}

#[derive(Debug, Clone)]
pub struct InboundInfo {
    pub id: u64,
    pub tag: Arc<str>,
    pub protocol: &'static str,
    pub listen: SocketAddr,
    pub udp: bool,
}

struct Running {
    info: InboundInfo,
    stop: CancellationToken,
    acceptor: TaskTracker,
}

#[derive(Default)]
pub struct InboundManager {
    running: Mutex<HashMap<Arc<str>, Running>>,
    next_id: AtomicU64,
}

impl InboundManager {
    fn running(&self) -> MutexGuard<'_, HashMap<Arc<str>, Running>> {
        self.running.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub async fn start(
        &self,
        engine: &Arc<Engine>,
        tag: &str,
        listen: SocketAddr,
        handler: Arc<dyn Inbound>,
    ) -> Result<InboundInfo> {
        let listener = TcpListener::bind(listen).await?;
        let bound = listener.local_addr()?;
        let udp = handler.udp();
        // Bind UDP before publishing the inbound, so a failure leaves nothing behind.
        let udp_socket = match udp {
            Some(_) => Some(Arc::new(UdpSocket::bind(bound).await.map_err(|e| {
                Error::Io(std::io::Error::new(e.kind(), format!("cannot bind UDP on {bound}: {e}")))
            })?)),
            None => None,
        };
        let mut running = self.running();
        let tag: Arc<str> = tag.into();
        if running.contains_key(&tag) {
            return Err(Error::DuplicateTag(tag.to_string()));
        }
        let info = InboundInfo {
            id: self.next_id.fetch_add(1, Relaxed) + 1,
            tag: tag.clone(),
            protocol: handler.protocol(),
            listen: bound,
            udp: udp_socket.is_some(),
        };
        let stop = CancellationToken::new();
        let acceptor = TaskTracker::new();
        // Weak: the accept loop must not keep a dropped engine alive.
        acceptor.spawn(accept_loop(Arc::downgrade(engine), tag.clone(), listener, handler.clone(), stop.clone()));
        if let (Some(udp), Some(socket)) = (udp, udp_socket) {
            acceptor.spawn(udp_loop(
                Arc::downgrade(engine),
                tag.clone(),
                socket,
                udp,
                stop.clone(),
            ));
        }
        acceptor.close();
        running.insert(tag, Running { info: info.clone(), stop, acceptor });
        Ok(info)
    }

    /// Binds a QUIC/UDP endpoint and starts accepting connections.
    pub async fn start_quic(
        &self,
        engine: &Arc<Engine>,
        tag: &str,
        listen: SocketAddr,
        handler: Arc<dyn QuicInbound>,
    ) -> Result<InboundInfo> {
        let server_config = handler.quic_server_config()?;
        let endpoint = match handler.quic_obfuscation() {
            Some(password) => {
                let socket = Arc::new(SalamanderSocket::bind(listen, password)?);
                quinn::Endpoint::new_with_abstract_socket(
                    crate::transport::quic::obfuscated_endpoint_config(),
                    Some(server_config),
                    socket as Arc<dyn quinn::AsyncUdpSocket>,
                    Arc::new(quinn::TokioRuntime),
                )?
            }
            None => quinn::Endpoint::server(server_config, listen)?,
        };
        let bound = endpoint.local_addr()?;
        let mut running = self.running();
        let tag: Arc<str> = tag.into();
        if running.contains_key(&tag) {
            return Err(Error::DuplicateTag(tag.to_string()));
        }
        let info = InboundInfo {
            id: self.next_id.fetch_add(1, Relaxed) + 1,
            tag: tag.clone(),
            protocol: handler.protocol(),
            listen: bound,
            udp: true,
        };
        let stop = CancellationToken::new();
        let acceptor = TaskTracker::new();
        acceptor.spawn(quic_accept_loop(
            Arc::downgrade(engine),
            tag.clone(),
            endpoint,
            handler,
            stop.clone(),
        ));
        acceptor.close();
        running.insert(tag, Running { info: info.clone(), stop, acceptor });
        Ok(info)
    }

    /// Opens the OS TUN device and starts a TUN inbound.
    ///
    /// The returned `InboundInfo.listen` is the configured TUN address with
    /// port 0 (or `0.0.0.0:0` when no address was configured). Real TUN
    /// devices require `/dev/net/tun` and normally root/`CAP_NET_ADMIN`.
    pub async fn start_tun(
        &self,
        engine: &Arc<Engine>,
        tag: &str,
        handler: Arc<TunInbound>,
    ) -> Result<InboundInfo> {
        let device = handler.open_device()?;
        self.start_tun_with_io(engine, tag, handler, device).await
    }

    /// Starts a TUN inbound on a caller-provided packet-oriented I/O object.
    /// Each read must produce one IP packet and each write must consume one;
    /// this is the injection point for tests and embedded TUN devices.
    pub async fn start_tun_with_io<I>(
        &self,
        engine: &Arc<Engine>,
        tag: &str,
        handler: Arc<TunInbound>,
        io: I,
    ) -> Result<InboundInfo>
    where
        I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let tag: Arc<str> = tag.into();
        let mut running = self.running();
        if running.contains_key(&tag) {
            return Err(Error::DuplicateTag(tag.to_string()));
        }
        let bridge = handler.start_bridge(engine.clone(), tag.clone(), io)?;
        let info = InboundInfo {
            id: self.next_id.fetch_add(1, Relaxed) + 1,
            tag: tag.clone(),
            protocol: handler.protocol(),
            listen: handler.config().listen_addr(),
            udp: handler.config().udp,
        };
        running.insert(
            tag,
            Running { info: info.clone(), stop: bridge.stop, acceptor: bridge.tasks },
        );
        Ok(info)
    }

    /// Closes the listener. Established connections keep running.
    pub async fn stop(&self, tag: &str) -> bool {
        let Some(r) = self.running().remove(tag) else { return false };
        r.stop.cancel();
        r.acceptor.wait().await;
        true
    }

    pub async fn stop_all(&self) {
        let tags: Vec<_> = self.running().keys().cloned().collect();
        for tag in tags {
            self.stop(&tag).await;
        }
    }

    pub fn list(&self) -> Vec<InboundInfo> {
        self.running().values().map(|r| r.info.clone()).collect()
    }
}

async fn accept_loop(
    engine: Weak<Engine>,
    tag: Arc<str>,
    listener: TcpListener,
    handler: Arc<dyn Inbound>,
    stop: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            _ = stop.cancelled() => break,
        };
        let Some(engine) = engine.upgrade() else { break };
        let (stream, source) = match accepted {
            Ok(a) => a,
            Err(e) => {
                // For example out of file descriptors: back off instead of spinning.
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        // Over the limit: the stream is dropped, which closes it.
        let Ok(guard) = engine.connections.register(tag.clone(), source) else { continue };
        let (handler, tag) = (handler.clone(), tag.clone());
        let tasks = engine.connections.tasks.clone();
        tasks.spawn(async move {
            let cancel = guard.cancel.clone();
            tokio::select! {
                r = handler.handle(engine, tag, stream, &guard, source) => {
                    if let Err(e) = r {
                        tracing::debug!(id = guard.id, %source, error = %e, "connection ended");
                    }
                }
                _ = cancel.cancelled() => {}
            }
        });
    }
}

/// Receives datagrams and dispatches them to the handler. The engine is
/// upgraded per datagram so the listener never keeps a dropped engine alive.
async fn udp_loop(
    engine: Weak<Engine>,
    tag: Arc<str>,
    socket: Arc<UdpSocket>,
    handler: Arc<dyn UdpInbound>,
    stop: CancellationToken,
) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let received = tokio::select! {
            r = socket.recv_from(&mut buf) => r,
            _ = stop.cancelled() => break,
        };
        let (n, source) = match received {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "UDP receive failed");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        if let Some(engine) = engine.upgrade() {
            handler.handle_datagram(&engine, &tag, source, &buf[..n], &socket).await;
        } else {
            break;
        }
    }
}


/// Accepts QUIC connections. The endpoint stays alive as long as any accepted
/// connection exists; stopping the inbound only closes the listener.
async fn quic_accept_loop(
    engine: Weak<Engine>,
    tag: Arc<str>,
    endpoint: quinn::Endpoint,
    handler: Arc<dyn QuicInbound>,
    stop: CancellationToken,
) {
    loop {
        let incoming = tokio::select! {
            i = endpoint.accept() => i,
            _ = stop.cancelled() => break,
        };
        let Some(incoming) = incoming else { break };
        let Some(engine) = engine.upgrade() else {
            incoming.refuse();
            break;
        };
        let source = incoming.remote_address();
        let Ok(guard) = engine.connections.register(tag.clone(), source) else {
            incoming.refuse();
            continue;
        };
        let handler = handler.clone();
        let tag = tag.clone();
        let hs_timeout = engine.config.handshake_timeout;
        let tasks = engine.connections.tasks.clone();
        tasks.spawn(async move {
            let cancel = guard.cancel.clone();
            let connecting = tokio::select! {
                r = tokio::time::timeout(hs_timeout, incoming) => match r {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => {
                        tracing::debug!(%source, error = %e, "QUIC handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%source, "QUIC handshake timed out");
                        return;
                    }
                },
                _ = cancel.cancelled() => return,
            };
            tokio::select! {
                r = handler.handle_connection(engine, tag, connecting.clone(), &guard, source) => {
                    if let Err(e) = r {
                        tracing::debug!(id = guard.id, %source, error = %e, "QUIC connection ended");
                    }
                }
                _ = cancel.cancelled() => {}
            }
            connecting.close(quinn::VarInt::from_u32(0), b"closed");
        });
    }
}
