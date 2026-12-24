use std::sync::Arc;
use std::time::Duration;

use crate::address::Destination;
use crate::connection::ConnectionManager;
use crate::error::{Error, Result};
use crate::inbound::InboundManager;
use crate::outbound::{BoxStream, OutboundManager};
use crate::router::{RouteRequest, Router};
use crate::tcp::{BufferPool, RelayTimeouts};
use crate::udp::{UdpConfig, UdpSessionManager};

#[derive(Debug, Clone, Copy)]
pub struct EngineConfig {
    pub max_connections: usize,
    pub handshake_timeout: Duration,
    pub connect_timeout: Duration,
    pub relay: RelayTimeouts,
    pub buffer_size: usize,
    pub udp: UdpConfig,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_connections: 4096,
            handshake_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            relay: RelayTimeouts { idle: Duration::from_secs(300), half_closed: Duration::from_secs(30) },
            buffer_size: 16 * 1024,
            udp: UdpConfig::default(),
        }
    }
}

pub struct Engine {
    pub config: EngineConfig,
    pub router: Arc<dyn Router>,
    pub outbounds: OutboundManager,
    pub inbounds: InboundManager,
    pub connections: Arc<ConnectionManager>,
    pub udp: UdpSessionManager,
    pub(crate) buffers: BufferPool,
}

impl Engine {
    pub fn new(config: EngineConfig, router: Arc<dyn Router>) -> Arc<Self> {
        Arc::new(Self {
            router,
            outbounds: OutboundManager::default(),
            inbounds: InboundManager::default(),
            connections: ConnectionManager::new(config.max_connections),
            udp: UdpSessionManager::new(config.udp),
            buffers: BufferPool::new(config.buffer_size, 256),
            config,
        })
    }

    /// Routes a TCP request and connects. Inbounds use this so that routing cannot be skipped.
    pub async fn dial(&self, request: RouteRequest<'_>) -> Result<(Arc<str>, BoxStream)> {
        let tag = self.router.route(&request);
        let entry = self.outbounds.get(&tag)?;
        let destination: &Destination = request.destination;
        let result = tokio::time::timeout(self.config.connect_timeout, entry.outbound.connect_tcp(destination))
            .await
            .unwrap_or(Err(Error::Timeout("connect")));
        // A block is a routing decision, not a sign of bad health.
        if !matches!(result, Err(Error::Blocked)) {
            entry.record(result.is_ok());
        }
        Ok((tag, result?))
    }

    /// Stops accepting, waits up to `grace` for connections to finish, then cuts the rest.
    pub async fn shutdown(&self, grace: Duration) {
        self.inbounds.stop_all().await;
        self.connections.tasks.close();
        if tokio::time::timeout(grace, self.connections.tasks.wait()).await.is_err() {
            self.connections.close_all();
            self.connections.tasks.wait().await;
        }
    }
}
