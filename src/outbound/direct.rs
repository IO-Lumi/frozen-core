use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::{TcpStream, UdpSocket};

use super::{BoxStream, Outbound, PacketSocket};
use crate::address::{Destination, Host};
use crate::error::{Error, Result};

/// Integration point for the frozen-core DNS Engine.
#[async_trait]
pub trait Resolver: Send + Sync {
    async fn resolve(&self, domain: &str) -> Result<Vec<IpAddr>>;
}

pub struct SystemResolver;

#[async_trait]
impl Resolver for SystemResolver {
    async fn resolve(&self, domain: &str) -> Result<Vec<IpAddr>> {
        Ok(tokio::net::lookup_host((domain, 0)).await?.map(|a| a.ip()).collect())
    }
}

pub struct Direct {
    tag: String,
    resolver: Arc<dyn Resolver>,
    attempt_timeout: Duration,
}

impl Direct {
    pub fn new(tag: impl Into<String>, resolver: Arc<dyn Resolver>) -> Self {
        Self { tag: tag.into(), resolver, attempt_timeout: Duration::from_secs(4) }
    }
}

async fn resolve(resolver: &dyn Resolver, host: &Host) -> Result<Vec<IpAddr>> {
    let ips = match host {
        Host::Ip(ip) => vec![*ip],
        Host::Domain(d) => resolver.resolve(d).await?,
    };
    if ips.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no addresses").into());
    }
    Ok(ips)
}

#[async_trait]
impl Outbound for Direct {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "direct"
    }

    async fn connect_tcp(&self, destination: &Destination) -> Result<BoxStream> {
        let mut last = Error::Timeout("connect");
        for ip in resolve(&*self.resolver, &destination.host).await? {
            let addr = SocketAddr::new(ip, destination.port);
            match tokio::time::timeout(self.attempt_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    stream.set_nodelay(true)?;
                    return Ok(Box::new(stream));
                }
                Ok(Err(e)) => last = e.into(),
                Err(_) => last = Error::Timeout("connect"),
            }
        }
        Err(last)
    }

    async fn bind_udp(&self) -> Result<Box<dyn PacketSocket>> {
        let v4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok();
        let v6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.ok();
        if v4.is_none() && v6.is_none() {
            return Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable).into());
        }
        Ok(Box::new(DirectPacket { v4, v6, resolver: self.resolver.clone(), cache: Mutex::default() }))
    }
}

struct DirectPacket {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    resolver: Arc<dyn Resolver>,
    /// Keeps one domain on one address for the life of the session.
    cache: Mutex<HashMap<String, IpAddr>>,
}

const DNS_CACHE_LIMIT: usize = 256;

async fn readable(socket: &Option<UdpSocket>) -> std::io::Result<()> {
    match socket {
        Some(s) => s.readable().await,
        None => std::future::pending().await,
    }
}

#[async_trait]
impl PacketSocket for DirectPacket {
    async fn send_to(&self, data: &[u8], destination: &Destination) -> Result<()> {
        let ip = match &destination.host {
            Host::Ip(ip) => *ip,
            Host::Domain(d) => {
                let hit = self.cache.lock().unwrap_or_else(|e| e.into_inner()).get(d).copied();
                match hit {
                    Some(ip) => ip,
                    None => {
                        let ips = resolve(&*self.resolver, &destination.host).await?;
                        let ip = ips
                            .into_iter()
                            .find(|ip| if ip.is_ipv4() { self.v4.is_some() } else { self.v6.is_some() })
                            .ok_or(Error::Unsupported("no usable address family"))?;
                        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                        if cache.len() >= DNS_CACHE_LIMIT {
                            cache.clear();
                        }
                        cache.insert(d.clone(), ip);
                        ip
                    }
                }
            }
        };
        let socket = if ip.is_ipv4() { &self.v4 } else { &self.v6 };
        let socket = socket.as_ref().ok_or(Error::Unsupported("address family"))?;
        socket.send_to(data, (ip, destination.port)).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination)> {
        loop {
            let socket = tokio::select! {
                r = readable(&self.v4) => { r?; &self.v4 }
                r = readable(&self.v6) => { r?; &self.v6 }
            };
            let Some(socket) = socket else { continue };
            match socket.try_recv_from(buf) {
                Ok((n, from)) => return Ok((n, from.into())),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}
