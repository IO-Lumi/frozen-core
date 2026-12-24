//! Shadowsocks AEAD outbound (TCP + UDP).
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::{BoxStream, Outbound, PacketSocket, Resolver};
use crate::address::{Destination, Host};
use crate::error::{Error, Result};
use crate::protocol::shadowsocks::{
    decrypt_udp, encrypt_udp, CipherKind, ShadowsocksConfig, SsStream, MAX_UDP_PACKET,
};
use crate::transport::{ClientFramingConfig, ClientSecurityConfig, ClientTransport};

pub struct ShadowsocksOutbound {
    tag: String,
    server: Destination,
    config: ShadowsocksConfig,
    master: Vec<u8>,
    resolver: Arc<dyn Resolver>,
    transport: ClientTransport,
    timeout: Duration,
}

impl ShadowsocksOutbound {
    pub fn new(
        tag: impl Into<String>,
        server: Destination,
        config: ShadowsocksConfig,
        resolver: Arc<dyn Resolver>,
    ) -> Result<Self> {
        let master = config.master_key();
        let transport = ClientTransport::new(ClientSecurityConfig::None, ClientFramingConfig::Raw)?;
        Ok(Self { tag: tag.into(), server, config, master, resolver, transport, timeout: Duration::from_secs(10) })
    }

    pub fn with_transport(mut self, transport: ClientTransport) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    async fn proxy_ip(&self) -> Result<IpAddr> {
        match &self.server.host {
            Host::Ip(ip) => Ok(ip.to_canonical()),
            Host::Domain(d) => self
                .resolver
                .resolve(d)
                .await?
                .into_iter()
                .next()
                .map(|ip| ip.to_canonical())
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "cannot resolve Shadowsocks server").into()),
        }
    }
}

#[async_trait]
impl Outbound for ShadowsocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "shadowsocks"
    }

    async fn connect_tcp(&self, destination: &Destination) -> Result<BoxStream> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, async {
            let base = self.transport.connect_server(&self.server, &*self.resolver).await?;
            let mut ss = SsStream::client(base, self.config.cipher, &self.master)?;
            let mut header = Vec::with_capacity(32);
            destination.write_socks(&mut header)?;
            ss.write_all(&header).await?;
            ss.flush().await?;
            Ok(Box::new(ss) as BoxStream)
        })
        .await
        .map_err(|_| Error::Timeout("shadowsocks connect"))?
    }

    async fn bind_udp(&self) -> Result<Box<dyn PacketSocket>> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, async {
            let ip = self.proxy_ip().await?;
            let bind: SocketAddr = if ip.is_ipv4() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            };
            let socket = UdpSocket::bind(bind).await?;
            socket.connect(SocketAddr::new(ip, self.server.port)).await?;
            Ok(Box::new(ShadowsocksUdpSocket {
                socket,
                kind: self.config.cipher,
                master: self.master.clone(),
            }) as Box<dyn PacketSocket>)
        })
        .await
        .map_err(|_| Error::Timeout("shadowsocks udp"))?
    }
}

struct ShadowsocksUdpSocket {
    socket: UdpSocket,
    kind: CipherKind,
    master: Vec<u8>,
}

#[async_trait]
impl PacketSocket for ShadowsocksUdpSocket {
    async fn send_to(&self, data: &[u8], destination: &Destination) -> Result<()> {
        let mut plain = Vec::with_capacity(32 + data.len());
        destination.write_socks(&mut plain)?;
        plain.extend_from_slice(data);
        let packet = encrypt_udp(self.kind, &self.master, &plain)?;
        if packet.len() > MAX_UDP_PACKET {
            return Err(Error::Protocol("Shadowsocks UDP datagram too large"));
        }
        self.socket.send(&packet).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination)> {
        let mut tmp = vec![0u8; MAX_UDP_PACKET];
        loop {
            let n = self.socket.recv(&mut tmp).await?;
            let Ok(plain) = decrypt_udp(self.kind, &self.master, &tmp[..n]) else {
                continue; // forged/malformed packets are dropped
            };
            let mut rest = plain.as_slice();
            let Ok(dest) = Destination::read_socks(&mut rest).await else {
                continue;
            };
            if rest.len() > buf.len() {
                return Err(Error::Protocol("Shadowsocks UDP payload does not fit receive buffer"));
            }
            buf[..rest.len()].copy_from_slice(rest);
            return Ok((rest.len(), dest));
        }
    }
}
