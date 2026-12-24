use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use crate::address::Destination;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
}

pub struct RouteRequest<'a> {
    pub inbound_tag: &'a str,
    pub source: SocketAddr,
    pub destination: &'a Destination,
    pub network: Network,
    pub user: Option<&'a str>,
}

/// Integration point for the frozen-core Routing Engine. Returns an outbound tag.
/// Called for every TCP connection and every UDP datagram, so it must not block.
pub trait Router: Send + Sync {
    fn route(&self, request: &RouteRequest<'_>) -> Arc<str>;
}

/// Sends everything to one outbound, switchable at runtime.
pub struct StaticRouter(RwLock<Arc<str>>);

impl StaticRouter {
    pub fn new(tag: &str) -> Self {
        Self(RwLock::new(tag.into()))
    }

    pub fn select(&self, tag: &str) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = tag.into();
    }

    pub fn current(&self) -> Arc<str> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Router for StaticRouter {
    fn route(&self, _: &RouteRequest<'_>) -> Arc<str> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}
