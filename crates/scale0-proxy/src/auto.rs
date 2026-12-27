// SPDX-License-Identifier: BUSL-1.1
//! Certificates for the names a host is reached under, without being told what they are
//!. A name is noted when the proxy serves it through a suffix rule; before
//! the CA is asked, the name has to lead back to this proxy, so a forged `Host` header cannot
//! spend the CA's rate limits.

use crate::server::Proxy;
use crate::tls::{AcmeConfig, CertStore, SniResolver, ensure_certificate};
use async_trait::async_trait;
use http_body_util::{BodyExt as _, Empty, Limited};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Whether requests for `name` arrive at this proxy.
#[async_trait]
pub trait Reachable: Send + Sync {
    async fn reaches(&self, name: &str, proxy: &Proxy) -> bool;
}

/// Fetch a one-off token through the name itself.
pub struct SelfProbe;

#[async_trait]
impl Reachable for SelfProbe {
    async fn reaches(&self, name: &str, proxy: &Proxy) -> bool {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let token = format!("scale0-probe-{nanos:x}");
        proxy.challenges().set(&token, &token);
        let ok = tokio::time::timeout(Duration::from_secs(5), fetch(name, &token))
            .await
            .is_ok_and(|body| body.is_some_and(|b| b == token.as_bytes()));
        proxy.challenges().remove(&token);
        ok
    }
}

async fn fetch(name: &str, token: &str) -> Option<bytes::Bytes> {
    let client: Client<HttpConnector, Empty<bytes::Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let uri = format!("http://{name}/.well-known/acme-challenge/{token}");
    let res = client.get(uri.parse().ok()?).await.ok()?;
    let body = Limited::new(res.into_body(), 1024).collect().await.ok()?;
    Some(body.to_bytes())
}

/// Keeps the noted names certified and renewed.
pub struct AutoTls {
    pub acme: AcmeConfig,
    pub store: Arc<dyn CertStore>,
    pub resolver: Arc<SniResolver>,
    pub reachable: Arc<dyn Reachable>,
}

/// How often a certified name is looked at again (renewal).
const RECHECK: Duration = Duration::from_secs(12 * 3600);
const FIRST_RETRY: Duration = Duration::from_secs(20);
const MAX_RETRY: Duration = Duration::from_secs(3600);
/// A name that does not lead here yet costs the CA nothing to ask about, and it is usually DNS
/// still spreading: look again soon.
const MAX_UNREACHABLE_RETRY: Duration = Duration::from_secs(60);

impl AutoTls {
    /// One pass over `names`. `due` remembers when each name is looked at next.
    pub async fn pass(&self, proxy: &Proxy, due: &mut HashMap<String, (Instant, Duration)>) {
        for name in proxy.named_hosts() {
            let wait = match due.get(&name) {
                Some((at, _)) if *at > Instant::now() => continue,
                Some((_, wait)) => *wait,
                None => FIRST_RETRY,
            };
            // A stored certificate needs no proof; a new one does.
            let stored = self.store.load(&name).await.ok().flatten().is_some();
            let (result, longest) = if stored || self.reachable.reaches(&name, proxy).await {
                let ordered = ensure_certificate(
                    &self.acme,
                    &name,
                    self.store.as_ref(),
                    proxy.challenges(),
                    &self.resolver,
                )
                .await
                .map(drop)
                .map_err(|e| e.to_string());
                (ordered, MAX_RETRY)
            } else {
                let error = "the name does not reach this host yet".to_string();
                (Err(error), MAX_UNREACHABLE_RETRY)
            };
            let next = match result {
                Ok(()) => (Instant::now() + RECHECK, FIRST_RETRY),
                Err(error) => {
                    tracing::warn!(%name, %error, "no certificate yet");
                    let wait = wait.min(longest);
                    (Instant::now() + wait, (wait * 2).min(longest))
                }
            };
            due.insert(name, next);
        }
    }

    pub async fn run(self, proxy: Proxy, cancel: CancellationToken) {
        let mut due = HashMap::new();
        loop {
            self.pass(&proxy, &mut due).await;
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
    }
}
