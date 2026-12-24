//! SOCKS5 outbound client: RFC 1928 CONNECT and UDP ASSOCIATE, RFC 1929 auth.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::{BoxStream, Outbound, PacketSocket, Resolver};
use crate::address::{Destination, Host};
use crate::auth::Secret;
use crate::error::{Error, Result};
use crate::transport::{ClientFramingConfig, ClientSecurityConfig, ClientTransport};

const VERSION: u8 = 0x05;
const METHOD_NONE: u8 = 0x00;
const METHOD_PASSWORD: u8 = 0x02;
const METHOD_REJECT: u8 = 0xff;
const CMD_CONNECT: u8 = 1;
const CMD_UDP_ASSOCIATE: u8 = 3;
const MAX_UDP_PAYLOAD: usize = 65_507;

pub struct Socks5Outbound {
    tag: String,
    server: Destination,
    credentials: Option<(String, Secret)>,
    resolver: Arc<dyn Resolver>,
    transport: ClientTransport,
    timeout: Duration,
}

impl Socks5Outbound {
    pub fn new(tag: impl Into<String>, server: Destination, resolver: Arc<dyn Resolver>) -> Self {
        Self {
            tag: tag.into(),
            server,
            credentials: None,
            resolver,
            transport: ClientTransport::new(ClientSecurityConfig::None, ClientFramingConfig::Raw)
                .expect("plain transport"),
            timeout: Duration::from_secs(10),
        }
    }

    pub fn with_credentials(mut self, username: impl Into<String>, password: impl Into<Vec<u8>>) -> Self {
        self.credentials = Some((username.into(), Secret::new(password)));
        self
    }

    pub fn with_transport(mut self, transport: ClientTransport) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    async fn open_control(&self) -> Result<BoxStream> {
        self.transport.connect_server(&self.server, &*self.resolver).await
    }

    async fn negotiate(&self, s: &mut BoxStream) -> Result<()> {
        let (offered, wanted) = match &self.credentials {
            Some((name, _)) => {
                if name.is_empty() || name.len() > 255 {
                    return Err(Error::InvalidConfig("SOCKS5 username must be 1..=255 bytes".into()));
                }
                (METHOD_PASSWORD, METHOD_PASSWORD)
            }
            None => (METHOD_NONE, METHOD_NONE),
        };
        s.write_all(&[VERSION, 1, offered]).await?;
        s.flush().await?;
        let mut reply = [0u8; 2];
        s.read_exact(&mut reply).await?;
        if reply[0] != VERSION {
            return Err(Error::Protocol("bad SOCKS5 greeting reply"));
        }
        if reply[1] == METHOD_REJECT {
            return Err(Error::Auth);
        }
        if reply[1] != wanted {
            return Err(Error::Auth);
        }
        if wanted == METHOD_PASSWORD {
            let (name, password) = self.credentials.as_ref().expect("checked");
            let pw = password.expose();
            if pw.len() > 255 {
                return Err(Error::InvalidConfig("SOCKS5 password is longer than 255 bytes".into()));
            }
            let mut msg = Vec::with_capacity(3 + name.len() + pw.len());
            msg.push(1);
            msg.push(name.len() as u8);
            msg.extend_from_slice(name.as_bytes());
            msg.push(pw.len() as u8);
            msg.extend_from_slice(pw);
            s.write_all(&msg).await?;
            s.flush().await?;
            let mut status = [0u8; 2];
            s.read_exact(&mut status).await?;
            if status[0] != 1 || status[1] != 0 {
                return Err(Error::Auth);
            }
        }
        Ok(())
    }

    async fn read_reply(s: &mut BoxStream) -> Result<Destination> {
        let mut head = [0u8; 3];
        s.read_exact(&mut head).await?;
        if head[0] != VERSION || head[2] != 0 {
            return Err(Error::Protocol("bad SOCKS5 reply"));
        }
        let bound = Destination::read_socks(s).await?;
        if head[1] != 0 {
            return Err(match head[1] {
                2 => Error::Blocked,
                3 => Error::Io(std::io::Error::new(std::io::ErrorKind::NetworkUnreachable, "SOCKS5 network unreachable")),
                4 => Error::Io(std::io::Error::new(std::io::ErrorKind::HostUnreachable, "SOCKS5 host unreachable")),
                5 => Error::Io(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "SOCKS5 connection refused")),
                6 => Error::Timeout("SOCKS5 connect"),
                7 => Error::Unsupported("SOCKS5 command"),
                8 => Error::Unsupported("SOCKS5 address type"),
                _ => Error::Io(std::io::Error::new(std::io::ErrorKind::Other, "SOCKS5 request failed")),
            });
        }
        Ok(bound)
    }
}

#[async_trait]
impl Outbound for Socks5Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "socks5"
    }

    async fn connect_tcp(&self, destination: &Destination) -> Result<BoxStream> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, async {
            let mut s = self.open_control().await?;
            self.negotiate(&mut s).await?;
            let mut req = vec![VERSION, CMD_CONNECT, 0];
            destination.write_socks(&mut req)?;
            s.write_all(&req).await?;
            s.flush().await?;
            let _bound = Self::read_reply(&mut s).await?;
            Ok(s)
        })
        .await
        .map_err(|_| Error::Timeout("socks5 connect"))?
    }

    async fn bind_udp(&self) -> Result<Box<dyn PacketSocket>> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, async {
            let mut control = self.open_control().await?;
            self.negotiate(&mut control).await?;
            let any = Destination { host: Host::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), port: 0 };
            let mut req = vec![VERSION, CMD_UDP_ASSOCIATE, 0];
            any.write_socks(&mut req)?;
            control.write_all(&req).await?;
            control.flush().await?;
            let bound = Self::read_reply(&mut control).await?;
            if bound.port == 0 {
                return Err(Error::Protocol("SOCKS5 server returned zero UDP relay port"));
            }

            // If the relay address is unspecified, use the proxy server address.
            let relay_host = match bound.host {
                Host::Ip(ip) if !ip.is_unspecified() => Host::Ip(ip.to_canonical()),
                _ => self.server.host.clone(),
            };
            let relay_ip: IpAddr = match &relay_host {
                Host::Ip(ip) => *ip,
                Host::Domain(d) => self
                    .resolver
                    .resolve(d)
                    .await?
                    .into_iter()
                    .next()
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "cannot resolve SOCKS5 server"))?
                    .to_canonical(),
            };
            let relay = SocketAddr::new(relay_ip, bound.port);
            let bind: SocketAddr = if relay_ip.is_ipv4() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            };
            let udp = UdpSocket::bind(bind).await?;

            // Hold the TCP control connection open. When it closes, the UDP
            // association is over and pending operations fail.
            let (closed_tx, closed_rx) = watch::channel(false);
            let handle = tokio::spawn(async move {
                let mut buf = [0u8; 64];
                loop {
                    match control.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                let _ = closed_tx.send(true);
            });
            Ok(Box::new(Socks5UdpSocket { udp, relay, closed: closed_rx, control: Some(handle) }) as Box<dyn PacketSocket>)
        })
        .await
        .map_err(|_| Error::Timeout("socks5 udp associate"))?
    }
}

struct Socks5UdpSocket {
    udp: UdpSocket,
    relay: SocketAddr,
    closed: watch::Receiver<bool>,
    control: Option<JoinHandle<()>>,
}

impl Drop for Socks5UdpSocket {
    fn drop(&mut self) {
        if let Some(h) = self.control.take() {
            h.abort();
        }
    }
}

impl Socks5UdpSocket {
    fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }
}

#[async_trait]
impl PacketSocket for Socks5UdpSocket {
    async fn send_to(&self, data: &[u8], destination: &Destination) -> Result<()> {
        if self.is_closed() {
            return Err(Error::Io(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "UDP association closed")));
        }
        let mut packet = Vec::with_capacity(3 + 1 + 16 + 2 + data.len());
        packet.extend_from_slice(&[0, 0, 0]); // RSV RSV FRAG
        destination.write_socks(&mut packet)?;
        if packet.len() + data.len() > MAX_UDP_PAYLOAD {
            return Err(Error::Protocol("SOCKS5 UDP datagram too large"));
        }
        packet.extend_from_slice(data);
        self.udp.send_to(&packet, self.relay).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination)> {
        let mut closed = self.closed.clone();
        let mut tmp = vec![0u8; MAX_UDP_PAYLOAD];
        loop {
            if *closed.borrow() {
                return Err(Error::Io(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "UDP association closed")));
            }
            let (n, from) = tokio::select! {
                r = self.udp.recv_from(&mut tmp) => r?,
                _ = closed.changed() => continue,
            };
            if from != self.relay {
                continue;
            }
            let packet = &tmp[..n];
            if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
                continue; // malformed or fragmented datagrams are dropped
            }
            let mut rest = &packet[3..];
            let Ok(dest) = Destination::read_socks(&mut rest).await else { continue };
            let data = rest;
            if data.len() > buf.len() {
                return Err(Error::Protocol("SOCKS5 UDP payload does not fit receive buffer"));
            }
            buf[..data.len()].copy_from_slice(data);
            return Ok((data.len(), dest));
        }
    }
}
