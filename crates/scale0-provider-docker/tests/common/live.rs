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

// ------------------------------------------------------------------ fault injection

use super::{make_hook, scenario_kind};
use scale0_provider_conformance::{FaultInjector, Scenario};
use scale0_provider_docker::BackendError;
use scale0_provider_docker::backend::{
    ContainerSpec, Filter, Labels, LogStream, NetworkDef, ObjInfo,
};
use scale0_provider_docker::memory::{Fault, FaultHook};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

/// A decorator over the real engine that injects the conformance suite's faults and latency
/// around every call. The engine does the real work; only the outcome seen by the provider is
/// altered (`FailBefore`: the call never happens, `FailAfter`: it happens and the answer is lost).
pub struct FaultyBackend {
    inner: Arc<BollardBackend>,
    hook: Mutex<Option<FaultHook>>,
    latency: Mutex<Duration>,
}

impl FaultyBackend {
    pub fn new(inner: Arc<BollardBackend>) -> Self {
        Self {
            inner,
            hook: Mutex::new(None),
            latency: Mutex::new(Duration::ZERO),
        }
    }

    pub fn set_hook(&self, hook: Option<FaultHook>) {
        *self.hook.lock().unwrap() = hook;
    }

    pub fn set_latency(&self, d: Duration) {
        *self.latency.lock().unwrap() = d;
    }

    async fn enter(&self) -> Result<Fault, BackendError> {
        let d = *self.latency.lock().unwrap();
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
        let hook = self.hook.lock().unwrap().clone();
        match hook.map_or(Fault::Proceed, |h| h()) {
            Fault::FailBefore(e) => Err(e),
            other => Ok(other),
        }
    }

    fn leave<T>(fault: Fault, result: Result<T, BackendError>) -> Result<T, BackendError> {
        match (fault, result) {
            (Fault::FailAfter(e), Ok(_)) => Err(e),
            (_, r) => r,
        }
    }
}

#[async_trait]
impl ContainerBackend for FaultyBackend {
    async fn ping(&self) -> Result<(), BackendError> {
        self.inner.ping().await
    }
    async fn list(&self, kind: ObjKind, filter: Filter<'_>) -> Result<Vec<ObjInfo>, BackendError> {
        let f = self.enter().await?;
        Self::leave(f, self.inner.list(kind, filter).await)
    }
    async fn get(&self, kind: ObjKind, name: &str) -> Result<Option<ObjInfo>, BackendError> {
        let f = self.enter().await?;
        Self::leave(f, self.inner.get(kind, name).await)
    }
    async fn create_network(&self, def: &NetworkDef) -> Result<ObjInfo, BackendError> {
        let f = self.enter().await?;
        Self::leave(f, self.inner.create_network(def).await)
    }
    async fn create_volume(&self, name: &str, labels: &Labels) -> Result<ObjInfo, BackendError> {
        let f = self.enter().await?;
        Self::leave(f, self.inner.create_volume(name, labels).await)
    }
    async fn create_container(&self, spec: &ContainerSpec) -> Result<ObjInfo, BackendError> {
        let f = self.enter().await?;
        Self::leave(f, self.inner.create_container(spec).await)
    }
    async fn start(&self, name: &str) -> Result<(), BackendError> {
        let f = self.enter().await?;
        Self::leave(f, self.inner.start(name).await)
    }
    async fn stop(&self, name: &str, grace_secs: u64) -> Result<(), BackendError> {
        let f = self.enter().await?;
        Self::leave(f, self.inner.stop(name, grace_secs).await)
    }
    async fn remove(&self, kind: ObjKind, name: &str) -> Result<(), BackendError> {
        let f = self.enter().await?;
        Self::leave(f, self.inner.remove(kind, name).await)
    }
    async fn ensure_image(&self, reference: &str) -> Result<(), BackendError> {
        let f = self.enter().await?;
        Self::leave(f, self.inner.ensure_image(reference).await)
    }
    async fn build_image(
        &self,
        context: PathBuf,
        tag: &str,
        labels: &Labels,
    ) -> Result<(), BackendError> {
        let f = self.enter().await?;
        Self::leave(f, self.inner.build_image(context, tag, labels).await)
    }
    async fn container_env(&self, name: &str) -> Result<BTreeMap<String, String>, BackendError> {
        let f = self.enter().await?;
        Self::leave(f, self.inner.container_env(name).await)
    }
    async fn logs(&self, name: &str, tail: usize, follow: bool) -> Result<LogStream, BackendError> {
        self.inner.logs(name, tail, follow).await
    }
    fn mutations(&self) -> u64 {
        self.inner.mutations()
    }
}

/// The live harness with the suite's fault injection, simulated latency and armed scenarios
/// applied through [`FaultyBackend`]: every conformance case runs against real Docker.
pub struct FaultyLiveHarness {
    pub live: LiveHarness,
    pub backend: Arc<FaultyBackend>,
    injector: FaultInjector,
    scenario: Arc<Mutex<Option<scale0_provider_sdk::ErrorKind>>>,
}

impl FaultyLiveHarness {
    pub async fn connect() -> Option<Self> {
        let live = LiveHarness::connect().await?;
        let backend = Arc::new(FaultyBackend::new(live.backend.clone()));
        let injector = FaultInjector::new();
        let scenario = Arc::new(Mutex::new(None));
        backend.set_hook(Some(make_hook(injector.clone(), Arc::clone(&scenario))));
        Some(Self {
            live,
            backend,
            injector,
            scenario,
        })
    }

    fn make(&self) -> Arc<dyn Provider> {
        let backend: Arc<dyn ContainerBackend> = self.backend.clone();
        let inner: Arc<dyn Provider> =
            Arc::new(DockerProvider::new(backend, DockerConfig::default()));
        Arc::new(ImageSwap { inner })
    }
}

impl ProviderHarness for FaultyLiveHarness {
    fn provider(&self) -> Arc<dyn Provider> {
        self.make()
    }
    fn fresh_provider(&self) -> Arc<dyn Provider> {
        self.make()
    }
    fn connection(&self, org: &OrgId) -> Connection {
        self.live.connection(org)
    }
    fn hosted_ambient_connection(&self) -> Option<Connection> {
        self.live.hosted_ambient_connection()
    }
    fn poll_interval(&self) -> Duration {
        self.live.poll_interval()
    }
    fn faults(&self) -> Option<&FaultInjector> {
        Some(&self.injector)
    }
    fn mutation_count(&self) -> Option<u64> {
        Some(self.backend.mutations())
    }
    fn set_latency(&self, latency: Duration) -> bool {
        self.backend.set_latency(latency);
        true
    }
    fn arm_scenario(&self, scenario: Scenario) -> bool {
        *self.scenario.lock().unwrap() = Some(scenario_kind(scenario));
        true
    }
    fn seed_external_network(&self) -> Option<String> {
        self.live.seed_external_network()
    }
    fn between_runs(&self) {
        remove_suite_objects_sync();
    }
    fn external_exists(&self, id: &str) -> bool {
        self.live.external_exists(id)
    }
}

/// Remove every object of the suite's synthetic tenants (`org-N`) through the docker CLI. Only
/// objects that carry scale0's own label *and* such an org are touched.
pub fn remove_suite_objects_sync() {
    fn rows(args: &[&str]) -> Vec<(String, String)> {
        let Ok(out) = Command::new("docker").args(args).output() else {
            return Vec::new();
        };
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let (id, org) = l.split_once('|')?;
                Some((id.to_string(), org.to_string()))
            })
            .collect()
    }
    let label = "label=scale0.managed_by=scale0";
    let org = r#"{{.Label "scale0.org_id"}}"#;
    for (kind, list, fmt, rm) in [
        (
            "c",
            vec!["ps", "-a", "--filter", label],
            format!("{{{{.ID}}}}|{org}"),
            vec!["rm", "-f"],
        ),
        (
            "n",
            vec!["network", "ls", "--filter", label],
            format!("{{{{.ID}}}}|{org}"),
            vec!["network", "rm"],
        ),
        (
            "v",
            vec!["volume", "ls", "--filter", label],
            format!("{{{{.Name}}}}|{org}"),
            vec!["volume", "rm", "-f"],
        ),
    ] {
        let _ = kind;
        let mut args = list;
        args.push("--format");
        args.push(&fmt);
        for (id, o) in rows(&args) {
            if o.starts_with("org-") {
                let mut a = rm.clone();
                a.push(&id);
                let _ = Command::new("docker").args(&a).output();
            }
        }
    }
}
