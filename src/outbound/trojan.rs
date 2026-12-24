//! Trojan outbound: TCP tunnel and UDP-over-TCP PacketSocket.
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use super::{BoxStream, Outbound, PacketSocket, Resolver};
use crate::address::{Destination, Host};
use crate::auth::Secret;
use crate::error::{Error, Result};
use crate::protocol::trojan::{
    credential_key, read_udp_packet, write_request_header, write_udp_packet, CMD_TCP, CMD_UDP,
};
use crate::transport::{ClientFramingConfig, ClientSecurityConfig, ClientTransport};

pub struct TrojanOutbound {
    tag: String,
    server: Destination,
    key: [u8; 56],
    resolver: Arc<dyn Resolver>,
    transport: ClientTransport,
    timeout: Duration,
}

impl TrojanOutbound {
    pub fn new(
        tag: impl Into<String>,
        server: Destination,
        password: impl Into<Vec<u8>>,
        resolver: Arc<dyn Resolver>,
    ) -> Result<Self> {
        let password: Vec<u8> = password.into();
        if password.is_empty() || password.len() > 1024 {
            return Err(Error::InvalidConfig("Trojan password must be 1..=1024 bytes".into()));
        }
        let transport = ClientTransport::new(ClientSecurityConfig::None, ClientFramingConfig::Raw)?;
        Ok(Self {
            tag: tag.into(),
            server,
            key: credential_key(&password),
            resolver,
            transport,
            timeout: Duration::from_secs(10),
        })
    }

    pub fn with_transport(mut self, transport: ClientTransport) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    async fn open(&self) -> Result<BoxStream> {
        self.transport.connect_server(&self.server, &*self.resolver).await
    }
}

#[async_trait]
impl Outbound for TrojanOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "trojan"
    }

    async fn connect_tcp(&self, destination: &Destination) -> Result<BoxStream> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, async {
            let mut stream = self.open().await?;
            write_request_header(&mut stream, &self.key, CMD_TCP, destination).await?;
            Ok(stream)
        })
        .await
        .map_err(|_| Error::Timeout("trojan connect"))?
    }

    async fn bind_udp(&self) -> Result<Box<dyn PacketSocket>> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, async {
            let mut stream = self.open().await?;
            let any = Destination { host: Host::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)), port: 0 };
            write_request_header(&mut stream, &self.key, CMD_UDP, &any).await?;
            let (reader, writer) = tokio::io::split(stream);
            Ok(Box::new(TrojanUdpSocket { reader: Mutex::new(reader), writer: Mutex::new(writer) }) as Box<dyn PacketSocket>)
        })
        .await
        .map_err(|_| Error::Timeout("trojan udp"))?
    }
}

struct TrojanUdpSocket {
    reader: Mutex<ReadHalf<BoxStream>>,
    writer: Mutex<WriteHalf<BoxStream>>,
}

#[async_trait]
impl PacketSocket for TrojanUdpSocket {
    async fn send_to(&self, data: &[u8], destination: &Destination) -> Result<()> {
        let mut w = self.writer.lock().await;
        write_udp_packet(&mut *w, destination, data).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination)> {
        let mut r = self.reader.lock().await;
        let (destination, payload) = read_udp_packet(&mut *r).await?;
        if payload.len() > buf.len() {
            return Err(Error::Protocol("Trojan UDP payload does not fit receive buffer"));
        }
        buf[..payload.len()].copy_from_slice(&payload);
        Ok((payload.len(), destination))
    }
}

// Keep imports referenced by public docs.
#[allow(dead_code)]
fn _w<W: AsyncWriteExt>(_: W) {}
#[allow(dead_code)]
fn _secret(_: Secret) {}
