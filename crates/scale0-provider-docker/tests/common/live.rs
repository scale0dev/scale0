// SPDX-License-Identifier: BUSL-1.1
//! Live harness: the Docker provider over a real engine, with the test image substituted.
#![allow(dead_code, clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::connection;
use async_trait::async_trait;
use scale0_provider_conformance::ProviderHarness;
use scale0_provider_docker::backend::{ContainerBackend, ObjKind};
use scale0_provider_docker::{BollardBackend, DockerConfig, DockerProvider};
use scale0_provider_sdk::{
    ApiVersion, ApplyOutcome, ApplyRequest, Capabilities, Connection, CostEstimate, CostRequest,
    Discovered, DiscoveryScope, ImageSource, Lifecycle, Observed, OpContext, OrgId,
    PreflightReport, PreflightRequest, Provider, ProviderError, ProviderId, ResourceRef,
    ResourceSpec, Session,
};
use std::process::Command;
use std::sync::Arc;

/// A small image that is certainly local or cheap to pull and has `busybox httpd`.
pub const TEST_IMAGE: &str = "alpine:latest";

/// Wraps a provider so every plain image reference is replaced by [`TEST_IMAGE`].
pub struct ImageSwap {
    pub inner: Arc<dyn Provider>,
}

struct SwapSession(Box<dyn Session>);

fn swap(req: &ApplyRequest) -> ApplyRequest {
    let mut r = req.clone();
    if let ResourceSpec::Workload(w) = &mut r.spec
        && matches!(w.image, ImageSource::Image { .. })
    {
        w.image = ImageSource::Image {
            reference: TEST_IMAGE.into(),
        };
    }
    r
}

#[async_trait]
impl Provider for ImageSwap {
    fn id(&self) -> ProviderId {
        self.inner.id()
    }
    fn api_version(&self) -> ApiVersion {
        self.inner.api_version()
    }
    fn capabilities(&self) -> &Capabilities {
        self.inner.capabilities()
    }
    fn provider_data_version(&self) -> u32 {
        self.inner.provider_data_version()
    }
    async fn connect(
        &self,
        conn: &Connection,
        op: &OpContext,
    ) -> Result<Box<dyn Session>, ProviderError> {
        Ok(Box::new(SwapSession(self.inner.connect(conn, op).await?)))
    }
}

#[async_trait]
impl Session for SwapSession {
    async fn preflight(
        &self,
        req: &PreflightRequest,
        op: &OpContext,
    ) -> Result<PreflightReport, ProviderError> {
        self.0.preflight(req, op).await
    }
    async fn observe(
        &self,
        r: &ResourceRef,
        op: &OpContext,
    ) -> Result<Option<Observed>, ProviderError> {
        self.0.observe(r, op).await
    }
    async fn apply(
        &self,
        req: &ApplyRequest,
        op: &OpContext,
    ) -> Result<ApplyOutcome, ProviderError> {
        self.0.apply(&swap(req), op).await
    }
    async fn delete(&self, r: &ResourceRef, op: &OpContext) -> Result<(), ProviderError> {
        self.0.delete(r, op).await
    }
    async fn discover(
        &self,
        scope: &DiscoveryScope,
        op: &OpContext,
    ) -> Result<Vec<Discovered>, ProviderError> {
        self.0.discover(scope, op).await
    }
    async fn lifecycle(
        &self,
        r: &ResourceRef,
        a: Lifecycle,
        op: &OpContext,
    ) -> Result<Observed, ProviderError> {
        self.0.lifecycle(r, a, op).await
    }
    async fn estimate_cost(
        &self,
        req: &CostRequest,
        op: &OpContext,
    ) -> Result<CostEstimate, ProviderError> {
        self.0.estimate_cost(req, op).await
    }
}

/// Real-engine harness. Fault injection and latency are not available, so those cases are
/// skipped and listed (DOK-002).
pub struct LiveHarness {
    pub backend: Arc<BollardBackend>,
}

impl LiveHarness {
    /// `None` when no engine is reachable.
    pub async fn connect() -> Option<Self> {
        let backend = BollardBackend::connect().ok()?;
        backend.ping().await.ok()?;
        Some(Self {
            backend: Arc::new(backend),
        })
    }

    fn make(&self) -> Arc<dyn Provider> {
        let backend: Arc<dyn ContainerBackend> = self.backend.clone();
        let inner: Arc<dyn Provider> =
            Arc::new(DockerProvider::new(backend, DockerConfig::default()));
        Arc::new(ImageSwap { inner })
    }

    /// Remove everything the conformance suite's synthetic tenants (`org-N`) left behind.
    pub async fn cleanup_suite_objects(&self) {
        for kind in [
            ObjKind::Container,
            ObjKind::Network,
            ObjKind::Volume,
            ObjKind::Image,
        ] {
            let found = self
                .backend
                .list(kind, &[("scale0.managed_by", "scale0")])
                .await
                .unwrap_or_default();
            for o in found {
                let org = o.labels.get("scale0.org_id").cloned().unwrap_or_default();
                if org.starts_with("org-") {
                    let _ = self.backend.remove(kind, &o.name).await;
                }
            }
        }
        let _ = Command::new("docker")
            .args(["network", "rm", "scale0-ext-net-1"])
            .output();
    }
}

impl ProviderHarness for LiveHarness {
    fn provider(&self) -> Arc<dyn Provider> {
        self.make()
    }
    fn fresh_provider(&self) -> Arc<dyn Provider> {
        self.make()
    }
    fn connection(&self, _org: &OrgId) -> Connection {
        connection(false)
    }
    fn hosted_ambient_connection(&self) -> Option<Connection> {
        Some(connection(true))
    }
    fn poll_interval(&self) -> std::time::Duration {
        std::time::Duration::from_millis(250)
    }
    fn mutation_count(&self) -> Option<u64> {
        Some(self.backend.mutations())
    }
    fn seed_external_network(&self) -> Option<String> {
        let _ = Command::new("docker")
            .args(["network", "rm", "scale0-ext-net-1"])
            .output();
        let out = Command::new("docker")
            .args(["network", "create", "scale0-ext-net-1"])
            .output()
            .ok()?;
        out.status.success().then(|| "scale0-ext-net-1".to_string())
    }
    fn external_exists(&self, id: &str) -> bool {
        Command::new("docker")
            .args(["network", "inspect", id])
            .output()
            .is_ok_and(|o| o.status.success())
    }
}
