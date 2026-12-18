pub mod proxy;
pub mod reaper;
pub mod routing;
pub mod tls;

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

pub use proxy::{AgentGrpcBackend, MetricsSnapshot, ProxyConfig, ReverseProxy, WakeSleepBackend};
pub use reaper::{ActiveStreamGuard, ActivityTracker, spawn_idle_reaper};
pub use routing::{RouteState, RouterState, RoutingTable, ServiceRoute};
pub use tls::{AcmeChallengeStore, CertMaterial, TlsManager};

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("bind/io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("wake/sleep backend error: {0}")]
    WakeFailed(String),
    #[error("tls/acme error: {0}")]
    Tls(String),
}

/// Spawns the `hyper` HTTP/1.1 + HTTP/2 reverse proxy listener (with WebSocket upgrade support).
pub async fn spawn_http_proxy(
    addr: SocketAddr,
    proxy: Arc<ReverseProxy>,
    cancel: CancellationToken,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), ProxyError> {
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { continue };
                    let proxy_ref = Arc::clone(&proxy);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let p = Arc::clone(&proxy_ref);
                            async move { Ok::<_, std::convert::Infallible>(p.handle(req).await) }
                        });
                        if let Err(err) = Builder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(io, svc)
                            .await
                        {
                            tracing::debug!(error = %err, "proxy connection closed");
                        }
                    });
                }
            }
        }
    });

    Ok((bound, handle))
}

/// Spawns an HTTPS TLS reverse proxy listener using `tokio-rustls` + `TlsAcceptor`.
pub async fn spawn_https_proxy(
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    proxy: Arc<ReverseProxy>,
    cancel: CancellationToken,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), ProxyError> {
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { continue };
                    let acc = acceptor.clone();
                    let proxy_ref = Arc::clone(&proxy);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acc.accept(stream).await else { return };
                        let io = TokioIo::new(tls_stream);
                        let svc = service_fn(move |req| {
                            let p = Arc::clone(&proxy_ref);
                            async move { Ok::<_, std::convert::Infallible>(p.handle(req).await) }
                        });
                        if let Err(err) = Builder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(io, svc)
                            .await
                        {
                            tracing::debug!(error = %err, "tls proxy connection closed");
                        }
                    });
                }
            }
        }
    });

    Ok((bound, handle))
}
