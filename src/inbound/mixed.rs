//! Mixed inbound: SOCKS5 when the first byte is 0x05, HTTP proxy otherwise.
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::net::TcpStream;

use super::http::HttpInbound;
use super::socks5::Socks5;
use super::Inbound;
use crate::auth::Authenticator;
use crate::connection::ConnectionGuard;
use crate::engine::Engine;
use crate::error::{Error, Result};

pub struct MixedInbound {
    socks: Socks5,
    http: HttpInbound,
}

impl MixedInbound {
    pub fn new(auth: Authenticator) -> Self {
        Self { socks: Socks5 { auth: auth.clone() }, http: HttpInbound::new(auth) }
    }
}

impl Default for MixedInbound {
    fn default() -> Self {
        Self::new(Authenticator::default())
    }
}

#[async_trait]
impl Inbound for MixedInbound {
    fn protocol(&self) -> &'static str {
        "mixed"
    }

    async fn handle(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        stream: TcpStream,
        connection: &ConnectionGuard,
        source: SocketAddr,
    ) -> Result<()> {
        let mut first = [0u8; 1];
        let n = tokio::time::timeout(engine.config.handshake_timeout, stream.peek(&mut first))
            .await
            .map_err(|_| Error::Timeout("mixed handshake"))??;
        if n == 0 {
            return Err(Error::Protocol("empty mixed request"));
        }
        if first[0] == 0x05 {
            self.socks.handle(engine, tag, stream, connection, source).await
        } else {
            self.http.handle(engine, tag, stream, connection, source).await
        }
    }
}
