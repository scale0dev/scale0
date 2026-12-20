// SPDX-License-Identifier: BUSL-1.1
//! `scale0-host-agent`: runs on every AWS host. Applies the provider's channel objects with the
//! Docker provider, serves the proxy on port 80 and wakes sleeping workloads.
#![allow(clippy::print_stderr)]

use scale0_agent::sync::{RouteSink, run_sync, sync_once};
use scale0_agent::{Agent, AgentConfig, NetProbe, Scope};
use scale0_provider_aws::channel::HostConfig;
use scale0_provider_aws::hostagent::HostAgent;
use scale0_provider_docker::BollardBackend;
use scale0_provider_docker::backend::ContainerBackend;
use scale0_proxy::auto::{AutoTls, SelfProbe};
use scale0_proxy::tls::{AcmeConfig, DirCertStore, SniResolver, install_crypto_provider};
use scale0_proxy::{Proxy, ProxyConfig, Waker};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

fn main() {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cannot start the runtime: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = rt.block_on(run()) {
        eprintln!("scale0-host-agent: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: scale0-host-agent <host.json> [acme-directory-url]")?;
    let raw = tokio::fs::read(&path)
        .await
        .map_err(|e| format!("{path}: {e}"))?;
    install_crypto_provider();
    let cfg: HostConfig = serde_json::from_slice(&raw).map_err(|e| format!("{path}: {e}"))?;
    let aws = scale0_provider_aws::connect::ambient_for_agent(&cfg.region).await;
    let s3 = aws_sdk_s3::Client::new(&aws);
    let backend = Arc::new(BollardBackend::connect().map_err(|e| e.to_string())?);
    let dyn_backend: Arc<dyn ContainerBackend> = backend;

    let agent = Arc::new(Agent::new(
        dyn_backend.clone(),
        Arc::new(NetProbe),
        AgentConfig {
            scope: Scope {
                org: Some(cfg.org_id.clone()),
                stack: Some(cfg.stack_id.clone()),
                env: Some(cfg.env.clone()),
            },
            grace_secs: 10,
            ..AgentConfig::default()
        },
    ));
    let waker: Arc<dyn Waker> = agent.clone();
    // An instance's public DNS name reaches the only public service (AWS-027).
    let proxy = Proxy::new(
        waker,
        ProxyConfig {
            sole_service_suffixes: &[
                ".compute.amazonaws.com",
                ".compute-1.amazonaws.com",
                // Names scale0 gives apps (ENG-06 section 15).
                ".scale0.app",
            ],
            ..ProxyConfig::default()
        },
    );
    let listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], 80)))
        .await
        .map_err(|e| format!("binding port 80: {e}"))?;
    let cancel = CancellationToken::new();
    let mut last = None;
    let sink: &dyn RouteSink = &proxy;
    let _ = sync_once(&agent, sink, &mut last).await;
    let p = proxy.clone();
    let c = cancel.clone();
    tokio::spawn(async move { p.serve(listener, false, c).await });
    serve_https(&proxy, cancel.clone()).await?;
    proxy.spawn_reaper(Duration::from_secs(1), cancel.clone());
    let (a, p, c) = (agent.clone(), proxy.clone(), cancel.clone());
    tokio::spawn(async move { run_sync(&a, &p, Duration::from_secs(1), c).await });

    let host = HostAgent::start(cfg, s3, dyn_backend)
        .await
        .map_err(|e| e.to_string())?;
    let c = cancel.clone();
    let task = tokio::spawn(async move { host.run(c).await });
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| e.to_string())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    cancel.cancel();
    let _ = task.await;
    Ok(())
}

/// HTTPS on 443 with certificates obtained for the app names that reach this host (DOM-004).
/// The host's own cloud name gets none: no public CA issues for it.
async fn serve_https(proxy: &Proxy, cancel: CancellationToken) -> Result<(), String> {
    let listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], 443)))
        .await
        .map_err(|e| format!("binding port 443: {e}"))?;
    let resolver = Arc::new(SniResolver::new());
    // A second argument points at another CA (Let's Encrypt staging, a test CA).
    let directory = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "https://acme-v02.api.letsencrypt.org/directory".into());
    let auto = AutoTls {
        acme: AcmeConfig::new(directory),
        store: Arc::new(DirCertStore::new("/var/lib/scale0/certs")),
        resolver: resolver.clone(),
        reachable: Arc::new(SelfProbe),
    };
    let (p, c) = (proxy.clone(), cancel.clone());
    tokio::spawn(async move {
        if let Err(e) = p.serve_tls(listener, resolver, c).await {
            eprintln!("scale0-host-agent: https: {e}");
        }
    });
    tokio::spawn(auto.run(proxy.clone(), cancel));
    Ok(())
}
