use scale0_agent::{AgentEngine, spawn_agent_server};
use std::net::SocketAddr;
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let raw_addr = std::env::var("SCALE0_AGENT_ADDR").unwrap_or_else(|_| "127.0.0.1:50051".into());
    let addr: SocketAddr = raw_addr.parse()?;

    let engine = AgentEngine::new()?;
    let cancel = CancellationToken::new();
    let (bound, handle) = spawn_agent_server(addr, engine, cancel.clone()).await?;
    tracing::info!(addr = %bound, "scale0-agent listening");

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down scale0-agent");
    cancel.cancel();
    let _ = handle.await;
    Ok(())
}
