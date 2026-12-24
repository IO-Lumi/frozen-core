mod direct;
mod hysteria2;
mod shadowsocks;
mod trojan;
mod tuic;
mod vless;
mod vmess;
mod socks5;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::address::Destination;
use crate::error::{Error, Result};

pub use direct::{Direct, Resolver, SystemResolver};
pub use hysteria2::{Hysteria2Outbound, Hysteria2OutboundConfig};
pub use shadowsocks::ShadowsocksOutbound;
pub use trojan::TrojanOutbound;
pub use tuic::{TuicOutbound, TuicOutboundConfig};
pub use vless::VlessOutbound;
pub use vmess::{VmessOutbound, VmessOutboundConfig};
pub use socks5::Socks5Outbound;
pub type Socks5Client = Socks5Outbound;

pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for T {}
pub type BoxStream = Box<dyn ProxyStream>;

#[async_trait]
pub trait PacketSocket: Send + Sync {
    async fn send_to(&self, data: &[u8], destination: &Destination) -> Result<()>;
    /// Must be cancel safe.
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination)>;
}

#[async_trait]
pub trait Outbound: Send + Sync {
    fn tag(&self) -> &str;
    fn protocol(&self) -> &'static str;
    async fn connect_tcp(&self, destination: &Destination) -> Result<BoxStream>;
    async fn bind_udp(&self) -> Result<Box<dyn PacketSocket>> {
        Err(Error::Unsupported("UDP on this outbound"))
    }
}

pub struct Block(pub String);

#[async_trait]
impl Outbound for Block {
    fn tag(&self) -> &str {
        &self.0
    }
    fn protocol(&self) -> &'static str {
        "block"
    }
    async fn connect_tcp(&self, _: &Destination) -> Result<BoxStream> {
        Err(Error::Blocked)
    }
    async fn bind_udp(&self) -> Result<Box<dyn PacketSocket>> {
        Err(Error::Blocked)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Unknown,
    Healthy,
    Failing,
}

#[derive(Default)]
struct State {
    attempts: AtomicU64,
    failures: AtomicU64,
    consecutive_failures: AtomicU32,
}

#[derive(Debug, Clone, Copy)]
pub struct OutboundStats {
    pub attempts: u64,
    pub failures: u64,
    pub health: Health,
}

#[derive(Clone)]
pub struct Entry {
    pub outbound: Arc<dyn Outbound>,
    state: Arc<State>,
}

impl Entry {
    pub fn record(&self, ok: bool) {
        self.state.attempts.fetch_add(1, Relaxed);
        if ok {
            self.state.consecutive_failures.store(0, Relaxed);
        } else {
            self.state.failures.fetch_add(1, Relaxed);
            self.state.consecutive_failures.fetch_add(1, Relaxed);
        }
    }
}

/// Outbounds can be added and removed while the engine runs.
/// Removing one does not cut connections that already use it.
#[derive(Default)]
pub struct OutboundManager(RwLock<HashMap<String, Entry>>);

impl OutboundManager {
    pub fn add(&self, outbound: Arc<dyn Outbound>) -> Result<()> {
        let mut map = self.0.write().unwrap_or_else(|e| e.into_inner());
        let tag = outbound.tag().to_owned();
        if map.contains_key(&tag) {
            return Err(Error::DuplicateTag(tag));
        }
        map.insert(tag, Entry { outbound, state: Arc::default() });
        Ok(())
    }

    pub fn remove(&self, tag: &str) -> bool {
        self.0.write().unwrap_or_else(|e| e.into_inner()).remove(tag).is_some()
    }

    pub fn get(&self, tag: &str) -> Result<Entry> {
        let map = self.0.read().unwrap_or_else(|e| e.into_inner());
        map.get(tag).cloned().ok_or_else(|| Error::UnknownOutbound(tag.to_owned()))
    }

    pub fn stats(&self, tag: &str) -> Result<OutboundStats> {
        let map = self.0.read().unwrap_or_else(|e| e.into_inner());
        let entry = map.get(tag).ok_or_else(|| Error::UnknownOutbound(tag.to_owned()))?;
        Ok(stats_of(&entry.state))
    }

    /// Returns a deterministic snapshot of all registered outbounds.
    pub fn list(&self) -> Vec<(String, &'static str, OutboundStats)> {
        let map = self.0.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<_> = map
            .iter()
            .map(|(tag, entry)| (tag.clone(), entry.outbound.protocol(), stats_of(&entry.state)))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

fn stats_of(s: &State) -> OutboundStats {
    let attempts = s.attempts.load(Relaxed);
    let health = match (attempts, s.consecutive_failures.load(Relaxed)) {
        (0, _) => Health::Unknown,
        (_, 0..=2) => Health::Healthy,
        _ => Health::Failing,
    };
    OutboundStats { attempts, failures: s.failures.load(Relaxed), health }
}
