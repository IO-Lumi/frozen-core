//! cargo run --example socks5_server -- 127.0.0.1:1080
use std::sync::Arc;

use frozen_proxy::inbound::socks5::Socks5;
use frozen_proxy::outbound::{Direct, SystemResolver};
use frozen_proxy::router::StaticRouter;
use frozen_proxy::{Engine, EngineConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().init();
    let listen = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:1080".into()).parse()?;
    let engine = Engine::new(EngineConfig::default(), Arc::new(StaticRouter::new("direct")));
    engine.outbounds.add(Arc::new(Direct::new("direct", Arc::new(SystemResolver))))?;
    let info = engine.inbounds.start(&engine, "socks-in", listen, Arc::new(Socks5::default())).await?;
    println!("SOCKS5 on {}", info.listen);
    tokio::signal::ctrl_c().await?;
    engine.shutdown(std::time::Duration::from_secs(5)).await;
    Ok(())
}
