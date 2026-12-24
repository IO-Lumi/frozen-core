//! VMess AEAD outbound: request header + response header over the reusable
//! transport stack; TCP stream tunnel and UDP tunnels (one per destination).
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::{BoxStream, Outbound, PacketSocket, Resolver};
use crate::address::Destination;
use crate::error::{Error, Result};
use crate::protocol::vmess::{
    cmd_key, default_option, encode_request_header, max_payload_for_option, parse_uuid, response_key_iv,
    BodyDecoder, BodyEncoder, ResponseHeaderKeys, VmessRequestHeader, VmessSecurity, VmessStream, CMD_TCP,
    CMD_UDP,
};
use crate::transport::{ClientFramingConfig, ClientSecurityConfig, ClientTransport};
use crate::udp::Datagram;

const MAX_UDP_DESTINATIONS: usize = 64;
const UDP_QUEUE: usize = 64;

/// Client configuration for a single VMess server and account.
#[derive(Clone)]
pub struct VmessOutboundConfig {
    pub server: Destination,
    /// Account UUID. Kept out of `Debug` output.
    pub id: String,
    pub security: VmessSecurity,
    /// Enables the Xray authenticated-length experiment (option bit `0x10`).
    pub authenticated_length: bool,
    pub timeout: Duration,
}

impl fmt::Debug for VmessOutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmessOutboundConfig")
            .field("server", &self.server)
            .field("id", &"[redacted]")
            .field("security", &self.security)
            .field("authenticated_length", &self.authenticated_length)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl VmessOutboundConfig {
    pub fn new(server: Destination, id: impl Into<String>, security: VmessSecurity) -> Self {
        Self {
            server,
            id: id.into(),
            security,
            authenticated_length: false,
            timeout: Duration::from_secs(10),
        }
    }

    pub fn authenticated_length(mut self, enabled: bool) -> Self {
        self.authenticated_length = enabled;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[derive(Clone)]
struct Dialer {
    tag: String,
    server: Destination,
    cmd_key: [u8; 16],
    security: VmessSecurity,
    option: u8,
    max_payload: usize,
    resolver: Arc<dyn Resolver>,
    transport: ClientTransport,
    timeout: Duration,
}

struct Opened {
    stream: BoxStream,
    encoder: BodyEncoder,
    decoder: BodyDecoder,
    response_keys: ResponseHeaderKeys,
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

impl Dialer {
    async fn open(&self, command: u8, destination: &Destination) -> Result<Opened> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, async {
            let mut stream = self.transport.connect_server(&self.server, &*self.resolver).await?;
            let body_iv = random_bytes::<16>();
            let body_key = random_bytes::<16>();
            let response_header = random_bytes::<1>()[0];
            let request = VmessRequestHeader {
                body_iv,
                body_key,
                response_header,
                option: self.option,
                security: self.security,
                command,
                destination: Some(destination.clone()),
            };
            let header = encode_request_header(&self.cmd_key, &request)?;
            stream.write_all(&header).await?;
            stream.flush().await?;
            let encoder =
                BodyEncoder::new(self.security, &body_key, &body_iv, self.option, &body_key, &body_iv)?;
            let (resp_key, resp_iv) = response_key_iv(&body_key, &body_iv);
            // Response chunks use the response key/IV for the body, while
            // authenticated lengths keep the request key/IV like Xray.
            let decoder =
                BodyDecoder::new(self.security, &resp_key, &resp_iv, self.option, &body_key, &body_iv)?;
            let response_keys = ResponseHeaderKeys::new(response_header, &resp_key, &resp_iv);
            Ok(Opened { stream, encoder, decoder, response_keys })
        })
        .await
        .map_err(|_| Error::Timeout("vmess connect"))?
    }
}

pub struct VmessOutbound {
    dialer: Arc<Dialer>,
}

impl VmessOutbound {
    pub fn new(tag: impl Into<String>, config: VmessOutboundConfig, resolver: Arc<dyn Resolver>) -> Result<Self> {
        let uuid = parse_uuid(&config.id)?;
        let cmd_key = cmd_key(&uuid);
        let security = config.security.resolve();
        let option = default_option(config.authenticated_length);
        let max_payload = max_payload_for_option(option)?;
        let transport = ClientTransport::new(ClientSecurityConfig::None, ClientFramingConfig::Raw)?;
        Ok(Self {
            dialer: Arc::new(Dialer {
                tag: tag.into(),
                server: config.server,
                cmd_key,
                security,
                option,
                max_payload,
                resolver,
                transport,
                timeout: config.timeout,
            }),
        })
    }

    pub fn with_transport(mut self, transport: ClientTransport) -> Self {
        Arc::make_mut(&mut self.dialer).transport = transport;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        Arc::make_mut(&mut self.dialer).timeout = timeout;
        self
    }
}

#[async_trait]
impl Outbound for VmessOutbound {
    fn tag(&self) -> &str {
        &self.dialer.tag
    }

    fn protocol(&self) -> &'static str {
        "vmess"
    }

    async fn connect_tcp(&self, destination: &Destination) -> Result<BoxStream> {
        let opened = self.dialer.open(CMD_TCP, destination).await?;
        let stream = VmessStream::client(opened.stream, opened.decoder, opened.encoder, opened.response_keys);
        Ok(Box::new(stream))
    }

    async fn bind_udp(&self) -> Result<Box<dyn PacketSocket>> {
        let dialer = self.dialer.clone();
        let (tx, rx) = mpsc::channel(UDP_QUEUE);
        Ok(Box::new(VmessUdpSocket {
            dialer,
            tunnels: Mutex::new(HashMap::new()),
            incoming: Mutex::new(rx),
            inject: tx,
            tasks: std::sync::Mutex::new(Vec::new()),
        }))
    }
}

struct Tunnel {
    tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
}

struct VmessUdpSocket {
    dialer: Arc<Dialer>,
    tunnels: Mutex<HashMap<Destination, Tunnel>>,
    incoming: Mutex<mpsc::Receiver<Datagram>>,
    inject: mpsc::Sender<Datagram>,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for VmessUdpSocket {
    fn drop(&mut self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            for h in tasks.drain(..) {
                h.abort();
            }
        }
    }
}

impl VmessUdpSocket {
    fn spawn_tunnel(&self, dest: &Destination, opened: Opened) -> Tunnel {
        let Opened { stream, mut encoder, mut decoder, response_keys } = opened;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
        let cancel = CancellationToken::new();
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        tasks.retain(|h| !h.is_finished());

        let write_cancel = cancel.clone();
        let write_task = tokio::spawn(async move {
            loop {
                let data = tokio::select! {
                    d = out_rx.recv() => match d {
                        Some(d) => d,
                        None => break,
                    },
                    _ = write_cancel.cancelled() => break,
                };
                let Ok(sealed) = encoder.seal(&data) else { break };
                if writer.write_all(&sealed).await.is_err() {
                    break;
                }
                if writer.flush().await.is_err() {
                    break;
                }
            }
            // Best-effort empty chunk + shutdown so the peer sees a clean end.
            if let Ok(empty) = encoder.seal(&[]) {
                let _ = writer.write_all(&empty).await;
            }
            let _ = writer.flush().await;
            let _ = writer.shutdown().await;
            write_cancel.cancel();
        });
        tasks.push(write_task);

        let inject = self.inject.clone();
        let peer = dest.clone();
        let read_cancel = cancel.clone();
        let read_task = tokio::spawn(async move {
            let header = tokio::select! {
                r = response_keys.decode(&mut reader) => r,
                _ = read_cancel.cancelled() => return,
            };
            if header.is_err() {
                read_cancel.cancel();
                return;
            }
            loop {
                let chunk = tokio::select! {
                    r = decoder.read_chunk(&mut reader) => r,
                    _ = read_cancel.cancelled() => break,
                };
                match chunk {
                    Ok(Some(data)) => {
                        let d = Datagram { peer: peer.clone(), data };
                        if inject.try_send(d).is_err() && inject.is_closed() {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            read_cancel.cancel();
        });
        tasks.push(read_task);
        Tunnel { tx: out_tx, cancel }
    }

    async fn tunnel_for(&self, dest: &Destination) -> Result<Tunnel> {
        let mut tunnels = self.tunnels.lock().await;
        if let Some(t) = tunnels.get(dest) {
            if !t.tx.is_closed() && !t.cancel.is_cancelled() {
                return Ok(Tunnel { tx: t.tx.clone(), cancel: t.cancel.clone() });
            }
            tunnels.remove(dest);
        }
        if tunnels.len() >= MAX_UDP_DESTINATIONS {
            return Err(Error::Limit("VMess UDP destinations"));
        }
        let opened = self.dialer.open(CMD_UDP, dest).await?;
        let tunnel = self.spawn_tunnel(dest, opened);
        tunnels.insert(dest.clone(), Tunnel { tx: tunnel.tx.clone(), cancel: tunnel.cancel.clone() });
        Ok(tunnel)
    }
}

#[async_trait]
impl PacketSocket for VmessUdpSocket {
    async fn send_to(&self, data: &[u8], destination: &Destination) -> Result<()> {
        if data.len() > self.dialer.max_payload {
            return Err(Error::Protocol("VMess UDP datagram too large"));
        }
        let mut attempts = 0;
        loop {
            let tunnel = self.tunnel_for(destination).await?;
            match tunnel.tx.try_send(data.to_vec()) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) if attempts == 0 => {
                    tunnel.cancel.cancel();
                    self.tunnels.lock().await.remove(destination);
                    attempts += 1;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "VMess UDP tunnel closed",
                    )))
                }
                Err(mpsc::error::TrySendError::Full(_)) => return Err(Error::Limit("VMess UDP queue")),
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination)> {
        let mut incoming = self.incoming.lock().await;
        let d = incoming
            .recv()
            .await
            .ok_or_else(|| Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "VMess UDP closed")))?;
        if d.data.len() > buf.len() {
            return Err(Error::Protocol("VMess UDP payload does not fit receive buffer"));
        }
        buf[..d.data.len()].copy_from_slice(&d.data);
        Ok((d.data.len(), d.peer))
    }
}
