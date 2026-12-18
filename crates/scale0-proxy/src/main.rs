use scale0_proxy::{
    AcmeChallengeStore, ActivityTracker, AgentGrpcBackend, ProxyConfig, ReverseProxy, RouterState,
    spawn_http_proxy, spawn_idle_reaper,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let bind_raw = std::env::var("SCALE0_PROXY_ADDR").unwrap_or_else(|_| "0.0.0.0:80".into());
    let agent_url =
        std::env::var("SCALE0_AGENT_URL").unwrap_or_else(|_| "http://127.0.0.1:50051".into());
    let bind_addr: SocketAddr = bind_raw.parse()?;

    let router = RouterState::new();
    let tracker = Arc::new(ActivityTracker::new());
    let backend = Arc::new(AgentGrpcBackend::new(agent_url));
    let acme = AcmeChallengeStore::new();
    let proxy = Arc::new(ReverseProxy::new(
        router.clone(),
        Arc::clone(&tracker),
        backend.clone(),
        acme,
        ProxyConfig::default(),
    ));

    let cancel = CancellationToken::new();
    let reaper_handle = spawn_idle_reaper(
        router,
        tracker,
        backend,
        Duration::from_secs(1),
        cancel.clone(),
    );
    let (bound, proxy_handle) = spawn_http_proxy(bind_addr, proxy, cancel.clone()).await?;
    tracing::info!(addr = %bound, "scale0-proxy listening");

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down scale0-proxy");
    cancel.cancel();
    let _ = proxy_handle.await;
    let _ = reaper_handle.await;
    Ok(())
}
