//! Shadowsocks AEAD inbound: TCP stream relay and UDP datagram relay.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

use super::{Inbound, UdpInbound};
use crate::address::Destination;
use crate::auth::Secret;
use crate::connection::{ConnectionGuard, Traffic};
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::outbound::BoxStream;
use crate::protocol::shadowsocks::{decrypt_udp, encrypt_udp, CipherKind, ShadowsocksConfig, SsStream};
use crate::router::{Network, RouteRequest};
use crate::tcp;
use crate::transport::{ServerTransport, StreamHandler};
use crate::udp::Datagram;

const MAX_UDP_SESSIONS: usize = 1024;

struct ShadowsocksCore {
    kind: CipherKind,
    master: Vec<u8>,
    udp_sessions: Mutex<HashMap<(SocketAddr, Arc<str>), mpsc::Sender<Datagram>>>,
}

impl ShadowsocksCore {
    fn new(config: &ShadowsocksConfig) -> Self {
        Self {
            kind: config.cipher,
            master: config.master_key(),
            udp_sessions: Mutex::default(),
        }
    }
}

pub struct ShadowsocksInbound {
    config: ShadowsocksConfig,
    core: Arc<ShadowsocksCore>,
    transport: ServerTransport,
}

impl ShadowsocksInbound {
    pub fn new(config: ShadowsocksConfig) -> Result<Self> {
        let transport = ServerTransport::new(Default::default(), Default::default())?;
        Ok(Self { core: Arc::new(ShadowsocksCore::new(&config)), config, transport })
    }

    pub fn with_transport(config: ShadowsocksConfig, transport: ServerTransport) -> Result<Self> {
        Ok(Self { core: Arc::new(ShadowsocksCore::new(&config)), config, transport })
    }

    pub fn config(&self) -> &ShadowsocksConfig {
        &self.config
    }
}

#[async_trait]
impl Inbound for ShadowsocksInbound {
    fn protocol(&self) -> &'static str {
        "shadowsocks"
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

    fn udp(&self) -> Option<Arc<dyn UdpInbound>> {
        Some(self.core.clone())
    }
}

#[async_trait]
impl StreamHandler for ShadowsocksCore {
    fn protocol(&self) -> &'static str {
        "shadowsocks"
    }

    async fn handle_stream(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        stream: BoxStream,
        connection: &ConnectionGuard,
        source: SocketAddr,
    ) -> Result<()> {
        let timeout = engine.config.handshake_timeout;
        let (ss, destination) = tokio::time::timeout(timeout, async {
            let mut ss = SsStream::server(stream, self.kind, &self.master)?;
            let destination = Destination::read_socks(&mut ss).await?;
            Ok::<_, Error>((ss, destination))
        })
        .await
        .map_err(|_| Error::Timeout("shadowsocks handshake"))??;
        connection.set_route(Network::Tcp, Some(destination.clone()), None);
        let request = RouteRequest {
            inbound_tag: &tag,
            source,
            destination: &destination,
            network: Network::Tcp,
            user: None,
        };
        let (outbound, remote) = engine.dial(request).await?;
        connection.set_route(Network::Tcp, Some(destination), Some(outbound));
        tcp::relay(ss, remote, &engine.buffers, &connection.traffic, engine.config.relay, &connection.cancel).await
    }
}

#[async_trait]
impl UdpInbound for ShadowsocksCore {
    async fn handle_datagram(
        &self,
        engine: &Arc<Engine>,
        tag: &Arc<str>,
        source: SocketAddr,
        data: &[u8],
        socket: &Arc<UdpSocket>,
    ) {
        let Ok(plain) = decrypt_udp(self.kind, &self.master, data) else {
            engine.udp.count_drop();
            return;
        };
        let mut rest = plain.as_slice();
        let Ok(peer) = Destination::read_socks(&mut rest).await else {
            engine.udp.count_drop();
            return;
        };
        let payload = rest.to_vec();
        let outbound = engine.router.route(&RouteRequest {
            inbound_tag: tag,
            source,
            destination: &peer,
            network: Network::Udp,
            user: None,
        });
        let key = (source, outbound.clone());

        let sender = {
            let mut sessions = self.udp_sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.retain(|_, tx| !tx.is_closed());
            if let Some(tx) = sessions.get(&key) {
                tx.clone()
            } else {
                if sessions.len() >= MAX_UDP_SESSIONS {
                    engine.udp.count_drop();
                    return;
                }
                let entry = match engine.outbounds.get(&outbound) {
                    Ok(e) => e,
                    Err(_) => {
                        engine.udp.count_drop();
                        return;
                    }
                };
                let (reply_tx, mut reply_rx) = mpsc::channel::<Datagram>(engine.udp.queue());
                let session_tx = match engine.udp.open(
                    entry,
                    reply_tx,
                    Arc::new(Traffic::default()),
                    engine.connections.shutdown_token(),
                    &engine.connections.tasks,
                ) {
                    Ok(tx) => tx,
                    Err(_) => {
                        engine.udp.count_drop();
                        return;
                    }
                };
                let socket = socket.clone();
                let kind = self.kind;
                let master = self.master.clone();
                // Forward replies from the outbound session back to the client.
                engine.connections.tasks.spawn(async move {
                    while let Some(d) = reply_rx.recv().await {
                        let mut plain = Vec::with_capacity(32 + d.data.len());
                        if d.peer.write_socks(&mut plain).is_err() {
                            continue;
                        }
                        plain.extend_from_slice(&d.data);
                        if let Ok(packet) = encrypt_udp(kind, &master, &plain) {
                            let _ = socket.send_to(&packet, source).await;
                        }
                    }
                });
                sessions.insert(key, session_tx.clone());
                session_tx
            }
        };
        if sender.try_send(Datagram { peer, data: payload }).is_err() {
            engine.udp.count_drop();
        }
    }
}

// Keep Secret referenced in public API docs/type inference helpers.
#[allow(dead_code)]
fn _secret(_: Secret) {}

#[allow(dead_code)]
fn _relaxed() -> std::sync::atomic::Ordering {
    Relaxed
}
