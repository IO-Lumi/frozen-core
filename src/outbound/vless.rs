//! VLESS outbound: request header + response header over the reusable
//! transport stack; TCP tunnel and UDP-over-TCP tunnels per destination.
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;

use super::{BoxStream, Outbound, PacketSocket, Resolver};
use crate::address::Destination;
use crate::error::{Error, Result};
use crate::protocol::vless::{
    read_response_header, read_udp_frame, write_request_header, write_udp_frame, VlessId, CMD_TCP, CMD_UDP,
};
use crate::transport::{ClientFramingConfig, ClientSecurityConfig, ClientTransport};
use crate::udp::Datagram;

const MAX_UDP_DESTINATIONS: usize = 64;
const UDP_QUEUE: usize = 64;

#[derive(Clone)]
struct Dialer {
    tag: String,
    server: Destination,
    id: VlessId,
    resolver: Arc<dyn Resolver>,
    transport: ClientTransport,
    timeout: Duration,
}

impl Dialer {
    async fn open(&self, command: u8, destination: &Destination) -> Result<BoxStream> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, async {
            let mut stream = self.transport.connect_server(&self.server, &*self.resolver).await?;
            write_request_header(&mut stream, &self.id, command, Some(destination)).await?;
            read_response_header(&mut stream).await?;
            Ok(stream)
        })
        .await
        .map_err(|_| Error::Timeout("vless connect"))?
    }
}

pub struct VlessOutbound {
    dialer: Arc<Dialer>,
}

impl VlessOutbound {
    pub fn new(
        tag: impl Into<String>,
        server: Destination,
        uuid: impl AsRef<str>,
        resolver: Arc<dyn Resolver>,
    ) -> Result<Self> {
        let id = VlessId::parse(uuid.as_ref())?;
        Self::with_id(tag, server, id, resolver)
    }

    pub fn with_id(
        tag: impl Into<String>,
        server: Destination,
        id: VlessId,
        resolver: Arc<dyn Resolver>,
    ) -> Result<Self> {
        let transport = ClientTransport::new(ClientSecurityConfig::None, ClientFramingConfig::Raw)?;
        Ok(Self {
            dialer: Arc::new(Dialer {
                tag: tag.into(),
                server,
                id,
                resolver,
                transport,
                timeout: Duration::from_secs(10),
            }),
        })
    }

    pub fn with_transport(mut self, transport: ClientTransport) -> Self {
        let d = Arc::make_mut(&mut self.dialer);
        d.transport = transport;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        Arc::make_mut(&mut self.dialer).timeout = timeout;
        self
    }
}

#[async_trait]
impl Outbound for VlessOutbound {
    fn tag(&self) -> &str {
        &self.dialer.tag
    }

    fn protocol(&self) -> &'static str {
        "vless"
    }

    async fn connect_tcp(&self, destination: &Destination) -> Result<BoxStream> {
        self.dialer.open(CMD_TCP, destination).await
    }

    async fn bind_udp(&self) -> Result<Box<dyn PacketSocket>> {
        let dialer = self.dialer.clone();
        let (tx, rx) = mpsc::channel(UDP_QUEUE);
        Ok(Box::new(VlessUdpSocket {
            dialer,
            tunnels: Mutex::new(HashMap::new()),
            incoming: Mutex::new(rx),
            inject: tx,
            tasks: std::sync::Mutex::new(Vec::new()),
        }))
    }
}

struct VlessUdpSocket {
    dialer: Arc<Dialer>,
    tunnels: Mutex<HashMap<Destination, mpsc::Sender<Vec<u8>>>>,
    incoming: Mutex<mpsc::Receiver<Datagram>>,
    inject: mpsc::Sender<Datagram>,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for VlessUdpSocket {
    fn drop(&mut self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            for h in tasks.drain(..) {
                h.abort();
            }
        }
    }
}

impl VlessUdpSocket {
    fn spawn_tunnel(&self, dest: &Destination, stream: BoxStream) -> mpsc::Sender<Vec<u8>> {
        let (reader, mut writer) = tokio::io::split(stream);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());

        let write_task = tokio::spawn(async move {
            while let Some(data) = out_rx.recv().await {
                if write_udp_frame(&mut writer, &data).await.is_err() {
                    break;
                }
            }
        });
        tasks.push(write_task);

        let inject = self.inject.clone();
        let peer = dest.clone();
        let read_task = tokio::spawn(async move {
            let mut reader = reader;
            loop {
                match read_udp_frame(&mut reader).await {
                    Ok(Some(data)) => {
                        let d = Datagram { peer: peer.clone(), data };
                        if inject.try_send(d).is_err() {
                            // Queue full or socket dropped: drop the datagram.
                            if inject.is_closed() {
                                break;
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
        });
        tasks.push(read_task);
        out_tx
    }

    async fn tunnel_for(&self, dest: &Destination) -> Result<mpsc::Sender<Vec<u8>>> {
        let mut tunnels = self.tunnels.lock().await;
        if let Some(tx) = tunnels.get(dest) {
            if !tx.is_closed() {
                return Ok(tx.clone());
            }
            tunnels.remove(dest);
        }
        if tunnels.len() >= MAX_UDP_DESTINATIONS {
            return Err(Error::Limit("VLESS UDP destinations"));
        }
        let stream = self.dialer.open(CMD_UDP, dest).await?;
        let tx = self.spawn_tunnel(dest, stream);
        tunnels.insert(dest.clone(), tx.clone());
        Ok(tx)
    }
}

#[async_trait]
impl PacketSocket for VlessUdpSocket {
    async fn send_to(&self, data: &[u8], destination: &Destination) -> Result<()> {
        if data.len() > u16::MAX as usize {
            return Err(Error::Protocol("VLESS UDP datagram too large"));
        }
        let mut attempts = 0;
        loop {
            let tx = self.tunnel_for(destination).await?;
            match tx.try_send(data.to_vec()) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) if attempts == 0 => {
                    self.tunnels.lock().await.remove(destination);
                    attempts += 1;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(Error::Io(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "VLESS UDP tunnel closed")))
                }
                Err(mpsc::error::TrySendError::Full(_)) => return Err(Error::Limit("VLESS UDP queue")),
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination)> {
        let mut incoming = self.incoming.lock().await;
        let d = incoming
            .recv()
            .await
            .ok_or_else(|| Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "VLESS UDP closed")))?;
        if d.data.len() > buf.len() {
            return Err(Error::Protocol("VLESS UDP payload does not fit receive buffer"));
        }
        buf[..d.data.len()].copy_from_slice(&d.data);
        Ok((d.data.len(), d.peer))
    }
}
