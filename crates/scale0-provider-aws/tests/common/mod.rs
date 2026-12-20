// SPDX-License-Identifier: BUSL-1.1
//! Live-test plumbing: refuse to run outside the sandbox, bind credentials through `connect`.
#![allow(dead_code, clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use scale0_provider_aws::connect::{Bound, bind};
use scale0_provider_sdk::{
    AuthSpec, Connection, MarkerBase, OpContext, OrgId, ProviderId, StackId, TraceFields,
};
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub const REGION: &str = "us-east-1";

pub struct Live {
    pub bound: Bound,
    pub clients: scale0_provider_aws::connect::Clients,
    pub bucket: String,
}

pub fn op() -> OpContext {
    OpContext {
        cancel: CancellationToken::new(),
        deadline: Instant::now() + Duration::from_secs(120),
        trace: TraceFields {
            stack_id: "live".into(),
            provider: "aws".into(),
            region: REGION.into(),
            op_id: "live-test".into(),
        },
        marker: MarkerBase {
            org_id: OrgId::new("org-live"),
            stack_id: StackId::new("stk-live"),
            env: "default".into(),
        },
        idempotency_token: "live".into(),
    }
}

pub fn connection() -> Connection {
    Connection {
        provider: ProviderId::new("aws"),
        region: REGION.into(),
        auth: AuthSpec::Ambient,
        hosted: false,
    }
}

/// Connect, and refuse unless the identity is the sandbox deployer (the account itself is never
/// hard-coded in the repository).
pub async fn live() -> Live {
    let bucket = std::env::var("SCALE0_SANDBOX_BUCKET")
        .expect("SCALE0_SANDBOX_BUCKET must name the sandbox state bucket (scale0-sandbox-*)");
    assert!(
        bucket.starts_with("scale0-sandbox-"),
        "bucket must be scale0-sandbox-*"
    );
    let bound = bind(&connection(), &op()).await.expect("connect");
    assert!(
        bound.identity.arn.ends_with(":user/scale0-sandbox"),
        "live tests only run as the scale0-sandbox user, not {}",
        bound.identity.arn.split(':').next_back().unwrap_or("?")
    );
    let clients = bound.clients.clone();
    Live {
        bound,
        clients,
        bucket,
    }
}

/// Delete every object under `prefix` (all versions), so tests leave the bucket as they found it.
pub async fn purge_prefix(live: &Live, prefix: &str) {
    let mut token = None;
    loop {
        let out = live
            .clients
            .s3
            .list_object_versions()
            .bucket(&live.bucket)
            .prefix(prefix)
            .set_key_marker(token.take())
            .send()
            .await
            .unwrap();
        let mut ids = Vec::new();
        for v in out.versions() {
            ids.push((
                v.key().unwrap_or_default().to_string(),
                v.version_id().unwrap_or_default().to_string(),
            ));
        }
        for m in out.delete_markers() {
            ids.push((
                m.key().unwrap_or_default().to_string(),
                m.version_id().unwrap_or_default().to_string(),
            ));
        }
        for (k, v) in ids {
            live.clients
                .s3
                .delete_object()
                .bucket(&live.bucket)
                .key(k)
                .version_id(v)
                .send()
                .await
                .unwrap();
        }
        if out.is_truncated() == Some(true) {
            token = out.next_key_marker().map(str::to_string);
        } else {
            break;
        }
    }
}

// ------------------------------------------------------------------ live conformance harness

use scale0_provider_aws::gate::{Fault, FaultHook};
use scale0_provider_aws::{AwsOptions, AwsProvider};
use scale0_provider_conformance::{Decision, FaultInjector, ProviderHarness, Scenario};
use scale0_provider_sdk::{ErrorKind, ImageSource, ProviderError, ResourceSpec};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};

/// Public image the suite substitutes for its placeholder image references.
pub const TEST_IMAGE: &str = "public.ecr.aws/docker/library/alpine:latest";

pub struct AwsLiveHarness {
    pub live: Arc<Live>,
    pub injector: FaultInjector,
    scenario: Arc<Mutex<Option<ErrorKind>>>,
    latency_us: Arc<AtomicU64>,
    pub prefix: String,
    pub agent_binary: Option<std::path::PathBuf>,
    pub boundary: Option<String>,
    /// `None` = every fault point; `Some(n)` = about `n` evenly spread points per mode.
    pub sweep_points: Option<usize>,
}

impl AwsLiveHarness {
    pub async fn connect(prefix: &str) -> Self {
        let live = Arc::new(live().await);
        let boundary = Some(
            std::env::var("SCALE0_SANDBOX_BOUNDARY_ARN").unwrap_or_else(|_| {
                format!(
                    "arn:aws:iam::{}:policy/scale0-sandbox-boundary",
                    live.bound.identity.account
                )
            }),
        );
        let agent_binary = std::env::var("SCALE0_HOST_AGENT").ok().map(Into::into);
        let sweep_points = match std::env::var("SCALE0_FULL_SWEEP").ok().as_deref() {
            Some("1") => None,
            _ => Some(
                std::env::var("SCALE0_SWEEP_POINTS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(12),
            ),
        };
        Self {
            live,
            injector: FaultInjector::new(),
            scenario: Arc::new(Mutex::new(None)),
            latency_us: Arc::new(AtomicU64::new(0)),
            prefix: prefix.to_string(),
            agent_binary,
            boundary,
            sweep_points,
        }
    }

    fn hook(&self) -> FaultHook {
        let injector = self.injector.clone();
        let scenario = self.scenario.clone();
        Arc::new(move |write: bool| {
            if let Some(kind) = scenario
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                return Fault::FailBefore(ProviderError::new(kind, "armed scenario"));
            }
            if !write {
                return Fault::Proceed;
            }
            match injector.next() {
                Decision::Proceed => Fault::Proceed,
                Decision::FailBefore(e) => Fault::FailBefore(e),
                Decision::FailAfter(e) => Fault::FailAfter(e),
            }
        })
    }

    fn make(&self) -> Arc<dyn scale0_provider_sdk::Provider> {
        let inner = Arc::new(AwsProvider::new(AwsOptions {
            fault_hook: Some(self.hook()),
            latency_us: self.latency_us.clone(),
            permissions_boundary: self.boundary.clone(),
            agent_binary: self.agent_binary.clone(),
            channel_bucket: Some(self.live.bucket.clone()),
            channel_prefix: self.prefix.clone(),
            capabilities: None,
            ..AwsOptions::default()
        }));
        Arc::new(ImageSwap { inner })
    }
}

/// Replaces the suite's placeholder image with a real public one.
struct ImageSwap {
    inner: Arc<AwsProvider>,
}

struct SwapSession(Box<dyn scale0_provider_sdk::Session>);

fn swap(req: &scale0_provider_sdk::ApplyRequest) -> scale0_provider_sdk::ApplyRequest {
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

#[async_trait::async_trait]
impl scale0_provider_sdk::Provider for ImageSwap {
    fn id(&self) -> scale0_provider_sdk::ProviderId {
        self.inner.id()
    }
    fn api_version(&self) -> scale0_provider_sdk::ApiVersion {
        self.inner.api_version()
    }
    fn capabilities(&self) -> &scale0_provider_sdk::Capabilities {
        self.inner.capabilities()
    }
    fn provider_data_version(&self) -> u32 {
        self.inner.provider_data_version()
    }
    async fn connect(
        &self,
        conn: &Connection,
        op: &OpContext,
    ) -> Result<Box<dyn scale0_provider_sdk::Session>, ProviderError> {
        Ok(Box::new(SwapSession(self.inner.connect(conn, op).await?)))
    }
}

#[async_trait::async_trait]
impl scale0_provider_sdk::Session for SwapSession {
    async fn preflight(
        &self,
        r: &scale0_provider_sdk::PreflightRequest,
        op: &OpContext,
    ) -> Result<scale0_provider_sdk::PreflightReport, ProviderError> {
        self.0.preflight(r, op).await
    }
    async fn observe(
        &self,
        r: &scale0_provider_sdk::ResourceRef,
        op: &OpContext,
    ) -> Result<Option<scale0_provider_sdk::Observed>, ProviderError> {
        self.0.observe(r, op).await
    }
    async fn apply(
        &self,
        r: &scale0_provider_sdk::ApplyRequest,
        op: &OpContext,
    ) -> Result<scale0_provider_sdk::ApplyOutcome, ProviderError> {
        self.0.apply(&swap(r), op).await
    }
    async fn delete(
        &self,
        r: &scale0_provider_sdk::ResourceRef,
        op: &OpContext,
    ) -> Result<(), ProviderError> {
        self.0.delete(r, op).await
    }
    async fn discover(
        &self,
        s: &scale0_provider_sdk::DiscoveryScope,
        op: &OpContext,
    ) -> Result<Vec<scale0_provider_sdk::Discovered>, ProviderError> {
        self.0.discover(s, op).await
    }
    async fn lifecycle(
        &self,
        r: &scale0_provider_sdk::ResourceRef,
        a: scale0_provider_sdk::Lifecycle,
        op: &OpContext,
    ) -> Result<scale0_provider_sdk::Observed, ProviderError> {
        self.0.lifecycle(r, a, op).await
    }
    async fn estimate_cost(
        &self,
        r: &scale0_provider_sdk::CostRequest,
        op: &OpContext,
    ) -> Result<scale0_provider_sdk::CostEstimate, ProviderError> {
        self.0.estimate_cost(r, op).await
    }
}

impl ProviderHarness for AwsLiveHarness {
    fn provider(&self) -> Arc<dyn scale0_provider_sdk::Provider> {
        self.make()
    }
    fn fresh_provider(&self) -> Arc<dyn scale0_provider_sdk::Provider> {
        self.make()
    }
    fn connection(&self, _org: &scale0_provider_sdk::OrgId) -> Connection {
        connection()
    }
    fn hosted_ambient_connection(&self) -> Option<Connection> {
        Some(Connection {
            hosted: true,
            ..connection()
        })
    }
    fn invalid_connection(&self, _org: &scale0_provider_sdk::OrgId) -> Option<Connection> {
        Some(Connection {
            auth: AuthSpec::AssumeRole {
                role: format!("arn:aws:iam::{}:role/scale0-does-not-exist", "0".repeat(12)),
                external_id: "nope".into(),
            },
            ..connection()
        })
    }
    fn faults(&self) -> Option<&FaultInjector> {
        Some(&self.injector)
    }
    fn mutation_count(&self) -> Option<u64> {
        None
    }
    fn set_latency(&self, latency: Duration) -> bool {
        self.latency_us.store(
            u64::try_from(latency.as_micros()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::SeqCst,
        );
        true
    }
    fn arm_scenario(&self, scenario: Scenario) -> bool {
        let kind = match scenario {
            Scenario::Throttle => ErrorKind::Throttled,
            Scenario::QuotaExceeded => ErrorKind::QuotaExceeded {
                quota: "vpcs".into(),
                hint_url: None,
            },
            Scenario::PermissionDenied => ErrorKind::PermissionDenied {
                missing: vec!["ec2:CreateVpc".into()],
            },
            Scenario::CapacityUnavailable => ErrorKind::CapacityUnavailable,
        };
        *self.scenario.lock().unwrap_or_else(PoisonError::into_inner) = Some(kind);
        true
    }
    fn poll_interval(&self) -> Duration {
        Duration::from_secs(3)
    }
    fn between_runs(&self) {
        let live = self.live.clone();
        let prefix = self.prefix.clone();
        let boundary = self.boundary.clone();
        let agent = self.agent_binary.clone();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                sweep_suite_tenants(&live, boundary, agent, &prefix).await;
            });
        });
    }
    fn crash_points(&self, total: u64) -> Vec<u64> {
        match self.sweep_points {
            None => (1..=total).collect(),
            Some(n) if (n as u64) >= total => (1..=total).collect(),
            Some(n) => {
                let n = n.max(2) as u64;
                let mut v: Vec<u64> = (0..n).map(|i| 1 + i * (total - 1) / (n - 1)).collect();
                v.dedup();
                v
            }
        }
    }
}

/// Sweep every object of the suite's synthetic tenants (`org-N`), nothing else.
async fn sweep_once(
    live: &Live,
    boundary: Option<String>,
    agent: Option<std::path::PathBuf>,
    prefix: &str,
) -> Result<(), String> {
    let provider = AwsProvider::new(AwsOptions {
        permissions_boundary: boundary,
        agent_binary: agent,
        channel_bucket: Some(live.bucket.clone()),
        channel_prefix: prefix.to_string(),
        ..AwsOptions::default()
    });
    let mut op = op();
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(900);
    let session = provider
        .connect_aws(&connection(), &op)
        .await
        .map_err(|e| e.to_string())?;
    let report = session
        .sweep(&op, &|m| m.org_id.as_str().starts_with("org-"))
        .await
        .map_err(|e| e.to_string())?;
    if report.leaked.is_empty() && report.errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "suite sweep left objects: leaked={:?} errors={:?}",
            report
                .leaked
                .iter()
                .map(|d| d.resource.key.to_string())
                .collect::<Vec<_>>(),
            report.errors
        ))
    }
}

pub async fn sweep_suite_tenants(
    live: &Live,
    boundary: Option<String>,
    agent: Option<std::path::PathBuf>,
    prefix: &str,
) {
    // A leftover must never be ignored, but one dropped connection must not fail a case.
    let mut last = String::new();
    for attempt in 0..24u64 {
        match sweep_once(live, boundary.clone(), agent.clone(), prefix).await {
            Ok(()) => return,
            Err(e) => last = e,
        }
        tokio::time::sleep(Duration::from_secs((5 * (attempt + 1)).min(30))).await;
    }
    panic!("{last}");
}
