// SPDX-License-Identifier: BUSL-1.1
//! Pushing the routing table to the proxy (RT-002, RT-011).

use crate::agent::Agent;
use async_trait::async_trait;
use scale0_proxy::{Proxy, RouteSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

/// Where route tables go.
#[async_trait]
pub trait RouteSink: Send + Sync {
    /// Replace the proxy's table.
    async fn push(&self, set: &RouteSet) -> Result<(), String>;
}

#[async_trait]
impl RouteSink for Proxy {
    async fn push(&self, set: &RouteSet) -> Result<(), String> {
        self.set_routes(set).map_err(|e| e.to_string())
    }
}

/// Pushes through the proxy's loopback admin API (split-process deployments).
pub struct HttpRouteSink {
    client: reqwest::Client,
    url: String,
}

impl HttpRouteSink {
    /// `base` is like `http://127.0.0.1:9901`.
    #[must_use]
    pub fn new(base: &str) -> Self {
        Self {
            client: reqwest::Client::new(),
            url: format!("{}/v1/routes", base.trim_end_matches('/')),
        }
    }
}

#[async_trait]
impl RouteSink for HttpRouteSink {
    async fn push(&self, set: &RouteSet) -> Result<(), String> {
        let resp = self
            .client
            .put(&self.url)
            .header("x-scale0-proto", "1.0")
            .json(set)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(format!("proxy answered {}", resp.status()))
        }
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Rebuild the table from the engine and push it whenever its content changed. Generations are
/// wall-clock milliseconds, so a restarted agent always supersedes the previous one.
///
/// # Errors
/// Engine failures building the table.
pub async fn sync_once(
    agent: &Agent,
    sink: &dyn RouteSink,
    last: &mut Option<RouteSet>,
) -> Result<bool, String> {
    let mut set = agent.route_set().await.map_err(|e| e.to_string())?;
    if last
        .as_ref()
        .is_some_and(|l| l.routes == set.routes && l.services == set.services)
    {
        return Ok(false);
    }
    set.generation = now_millis().max(last.as_ref().map_or(0, |l| l.generation + 1));
    sink.push(&set).await?;
    *last = Some(set);
    Ok(true)
}

/// Keep the proxy's table in step with the engine until `cancel` fires.
pub async fn run_sync(
    agent: &Agent,
    sink: &dyn RouteSink,
    interval: Duration,
    cancel: CancellationToken,
) {
    let mut last = None;
    loop {
        if let Err(e) = sync_once(agent, sink, &mut last).await {
            tracing::warn!(error = %e, "route sync failed; will retry");
        }
        tokio::select! {
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(interval) => {}
        }
    }
}
