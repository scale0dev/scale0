// SPDX-License-Identifier: Apache-2.0
//! `FakeCloud`: an in-memory provider that is the executable definition of the contract.
//!
//! It behaves like an eventually-consistent cloud (objects take polls to become ready or to
//! disappear), supports fault injection, and can be given deliberate [`Defect`]s so the
//! conformance suite can be proven to catch broken providers.

use crate::fault::{Decision, FaultInjector};
use async_trait::async_trait;
use scale0_provider_sdk::{
    AccountInfo, ApiVersion, ApplyOutcome, ApplyRequest, AuthSpec, Backup, Branching, Capabilities,
    ColdStartClass, Confidence, Connection, CostEstimate, CostLine, CostRequest, Discovered,
    DiscoveryScope, ErrorKind, Exposure, GeneratedSecret, GpuSupport, IngressSupport, Lifecycle,
    LogLine, NetworkSupport, Observed, OpContext, OrgId, Outputs, OwnershipMarker, PreflightCheck,
    PreflightReport, PreflightRequest, Provider, ProviderData, ProviderError, ProviderId,
    ResourceKey, ResourceKind, ResourceRef, ResourceSpec, ScaleToZero, SecretValue, Session,
    StackId, Status, StoreSupport,
};
use scale0_spec::{ComputeModel, GpuTier, MachineSize, StoreKind};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// Provider id of the fake.
pub const FAKE_PROVIDER_ID: &str = "fake";
const DATA_VERSION: u32 = 1;

/// Deliberate bugs, used to prove the conformance suite has teeth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Defect {
    /// Created objects carry no ownership marker.
    NoMarker,
    /// `apply` never finds an existing object and always creates another.
    DuplicateOnReapply,
    /// `delete` reports success but leaves the object behind.
    DeleteLeaks,
    /// `discover` returns other tenants' objects.
    CrossTenantDiscover,
    /// A generated secret is logged and stored in `ProviderData`.
    SecretLeak,
    /// `apply` blocks for ten simulated minutes.
    BlocksUntilReady,
    /// Calls ignore the cancellation token.
    IgnoresCancel,
    /// Ambient credentials are accepted in hosted mode.
    AmbientInHosted,
    /// Deleting an adopted resource deletes the external object.
    MutatesAdopted,
    /// Shared objects are deleted by the first owner.
    NoSharedRefcount,
    /// All provider errors are reported as `Internal`.
    UnclassifiedErrors,
    /// Declares support for a store it cannot create.
    ClaimsUnsupported,
    /// Reports a wrong `spec_hash` (policy check target).
    WrongSpecHash,
    /// Reports stores as publicly reachable (policy check target).
    ExposesStores,
}

/// Behaviour knobs.
#[derive(Debug, Clone)]
pub struct FakeConfig {
    /// Observes before a host/store becomes `Ready`.
    pub creation_polls: u32,
    /// Observes before a deleting object disappears.
    pub deletion_polls: u32,
    /// Reject deleting objects that others depend on.
    pub enforce_dependencies: bool,
    /// Maximum number of objects (quota).
    pub max_objects: Option<usize>,
    pub defects: BTreeSet<Defect>,
}

impl Default for FakeConfig {
    fn default() -> Self {
        Self {
            creation_polls: 2,
            deletion_polls: 1,
            enforce_dependencies: true,
            max_objects: None,
            defects: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct Obj {
    id: String,
    key: ResourceKey,
    owner_org: OrgId,
    owner_stack: StackId,
    marker: Option<OwnershipMarker>,
    spec_hash: String,
    status: Status,
    polls_left: u32,
    exposure: Exposure,
    outputs: Outputs,
    depends_on: Vec<ResourceKey>,
    extra: serde_json::Value,
}

#[derive(Debug, Default)]
struct Cloud {
    objects: BTreeMap<String, Obj>,
    externals: BTreeSet<String>,
    next_id: u64,
    mutations: u64,
    scripted: VecDeque<ErrorKind>,
    /// Restore points by store key, oldest first.
    backups: BTreeMap<String, Vec<String>>,
    /// Restores in progress, to need a second call.
    restoring: BTreeSet<String>,
    refuse_backups: bool,
    /// What workloads wrote, by key, oldest first.
    logs: BTreeMap<String, Vec<String>>,
    /// Restore points, restores and workload applies, in the order they happened.
    history: Vec<String>,
}

struct Inner {
    cloud: Mutex<Cloud>,
    faults: FaultInjector,
    latency: Mutex<Duration>,
    config: FakeConfig,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The fake provider. [`FakeCloud::handle`] yields a new provider instance over the same cloud,
/// modelling a restarted process.
#[derive(Clone)]
pub struct FakeCloud {
    inner: Arc<Inner>,
    caps: Arc<Capabilities>,
}

/// Capabilities of a cloud that supports everything.
#[must_use]
pub fn full_capabilities() -> Capabilities {
    let mut stores = BTreeMap::new();
    for k in [
        StoreKind::Postgres,
        StoreKind::Redis,
        StoreKind::Queue,
        StoreKind::Storage,
    ] {
        stores.insert(k, StoreSupport::Both);
    }
    let mut immutable = BTreeMap::new();
    immutable.insert(
        ResourceKind::Store,
        ["kind", "bucket"].into_iter().map(String::from).collect(),
    );
    immutable.insert(
        ResourceKind::Network,
        ["cidr"].into_iter().map(String::from).collect(),
    );
    Capabilities {
        compute_models: [ComputeModel::HostAgent, ComputeModel::ManagedContainer].into(),
        stores,
        gpu: Some(GpuSupport {
            tiers: [
                GpuTier::T4,
                GpuTier::L4,
                GpuTier::A10g,
                GpuTier::A100,
                GpuTier::H100,
            ]
            .into(),
        }),
        spot: true,
        network: NetworkSupport {
            isolated: true,
            shared_mesh: true,
            adopt_existing: true,
            multi_zone: true,
        },
        ingress: IngressSupport::Both,
        volumes: true,
        password: true,
        registry: true,
        scale_to_zero: ScaleToZero::ContainerLevel,
        cold_start: ColdStartClass::SubSecond,
        ownership: BTreeMap::new(),
        db_branching: Branching::CopyOnWrite,
        regions: None,
        max_concurrent_ops: 8,
        immutable_fields: immutable,
    }
}

impl Default for FakeCloud {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeCloud {
    /// A fake that supports everything and has no defects.
    #[must_use]
    pub fn new() -> Self {
        Self::with(FakeConfig::default(), full_capabilities())
    }

    /// A fake with the given defects.
    #[must_use]
    pub fn with_defects(defects: impl IntoIterator<Item = Defect>) -> Self {
        let config = FakeConfig {
            defects: defects.into_iter().collect(),
            ..FakeConfig::default()
        };
        Self::with(config, full_capabilities())
    }

    /// A fake with explicit configuration and capabilities.
    #[must_use]
    pub fn with(config: FakeConfig, caps: Capabilities) -> Self {
        Self {
            inner: Arc::new(Inner {
                cloud: Mutex::new(Cloud::default()),
                faults: FaultInjector::new(),
                latency: Mutex::new(Duration::ZERO),
                config,
            }),
            caps: Arc::new(caps),
        }
    }

    /// A new provider instance over the same cloud (a "restarted process").
    #[must_use]
    pub fn handle(&self) -> Self {
        self.clone()
    }

    /// The fault injector shared by every handle.
    #[must_use]
    pub fn faults(&self) -> &FaultInjector {
        &self.inner.faults
    }

    /// Set the simulated latency of every call.
    pub fn set_latency(&self, latency: Duration) {
        *lock(&self.inner.latency) = latency;
    }

    /// Make the next `apply` fail with `kind`.
    pub fn script_error(&self, kind: ErrorKind) {
        lock(&self.inner.cloud).scripted.push_back(kind);
    }

    /// Number of state-changing operations performed so far.
    #[must_use]
    pub fn mutation_count(&self) -> u64 {
        lock(&self.inner.cloud).mutations
    }

    /// Create a pre-existing, unmanaged network and return its id.
    #[must_use]
    pub fn seed_external_network(&self, id: &str) -> String {
        lock(&self.inner.cloud).externals.insert(id.to_string());
        id.to_string()
    }

    /// Whether an external (adopted) object still exists.
    #[must_use]
    pub fn external_exists(&self, id: &str) -> bool {
        lock(&self.inner.cloud).externals.contains(id)
    }

    /// Live objects of `stack` as `(key, external id, status)`.
    #[must_use]
    pub fn objects_of(&self, stack: &StackId) -> Vec<(ResourceKey, String, Status)> {
        lock(&self.inner.cloud)
            .objects
            .values()
            .filter(|o| &o.owner_stack == stack)
            .map(|o| (o.key.clone(), o.id.clone(), o.status.clone()))
            .collect()
    }

    /// Total live objects in the whole cloud.
    #[must_use]
    pub fn total_objects(&self) -> usize {
        lock(&self.inner.cloud).objects.len()
    }

    /// The most objects any single `(stack, key)` has (must be 1; more means a duplicate).
    #[must_use]
    pub fn max_duplicates(&self) -> usize {
        let cloud = lock(&self.inner.cloud);
        let mut counts: BTreeMap<(StackId, ResourceKey), usize> = BTreeMap::new();
        for o in cloud.objects.values() {
            *counts
                .entry((o.owner_stack.clone(), o.key.clone()))
                .or_default() += 1;
        }
        counts.values().copied().max().unwrap_or(0)
    }

    fn has(&self, d: Defect) -> bool {
        self.inner.config.defects.contains(&d)
    }

    async fn delay(&self, op: &OpContext) -> Result<(), ProviderError> {
        let latency = *lock(&self.inner.latency);
        if latency.is_zero() {
            return op.check();
        }
        if self.has(Defect::IgnoresCancel) {
            tokio::time::sleep(latency).await;
            return Ok(());
        }
        op.guard(async {
            tokio::time::sleep(latency).await;
            Ok(())
        })
        .await
    }
}

fn classify(unclassified: bool, e: ProviderError) -> ProviderError {
    if unclassified {
        ProviderError::internal(e.message)
    } else {
        e
    }
}

#[async_trait]
impl Provider for FakeCloud {
    fn id(&self) -> ProviderId {
        ProviderId::new(FAKE_PROVIDER_ID)
    }

    fn api_version(&self) -> ApiVersion {
        scale0_provider_sdk::API_VERSION
    }

    fn capabilities(&self) -> &Capabilities {
        &self.caps
    }

    fn provider_data_version(&self) -> u32 {
        DATA_VERSION
    }

    async fn connect(
        &self,
        conn: &Connection,
        op: &OpContext,
    ) -> Result<Box<dyn Session>, ProviderError> {
        match self.inner.faults.next() {
            Decision::Proceed => {}
            Decision::FailBefore(e) | Decision::FailAfter(e) => return Err(e),
        }
        self.delay(op).await?;
        if conn.provider.as_str() != FAKE_PROVIDER_ID {
            return Err(ProviderError::new(
                ErrorKind::InvalidSpec,
                "connection is for a different provider",
            ));
        }
        let org = op.marker.org_id.clone();
        match &conn.auth {
            AuthSpec::Ambient => {
                if conn.hosted && !self.has(Defect::AmbientInHosted) {
                    return Err(ProviderError::new(
                        ErrorKind::Unauthenticated,
                        "ambient credentials are not allowed in hosted mode",
                    ));
                }
            }
            AuthSpec::ApiToken { token } => {
                let expected = format!("fake-token:{org}");
                if !token.ct_eq(&SecretValue::new(expected)) {
                    return Err(ProviderError::new(
                        ErrorKind::Unauthenticated,
                        "invalid API token",
                    ));
                }
            }
            AuthSpec::AssumeRole { role, external_id } => {
                if role != &format!("fake-role:{org}") || external_id.is_empty() {
                    return Err(ProviderError::new(
                        ErrorKind::Unauthenticated,
                        "role cannot be assumed",
                    ));
                }
            }
            _ => {
                return Err(ProviderError::new(
                    ErrorKind::Unsupported,
                    "unsupported authentication method",
                ));
            }
        }
        tracing::info!(
            provider = FAKE_PROVIDER_ID,
            stack_id = %op.trace.stack_id,
            region = %op.trace.region,
            op_id = %op.trace.op_id,
            "connected"
        );
        Ok(Box::new(FakeSession {
            cloud: self.clone(),
            org,
        }))
    }
}

/// Session bound to one tenant.
pub struct FakeSession {
    cloud: FakeCloud,
    org: OrgId,
}

fn exposure_of(spec: &ResourceSpec, expose_stores: bool) -> Exposure {
    match spec {
        ResourceSpec::Store(_) if expose_stores => Exposure::public(vec![5432]),
        ResourceSpec::Workload(w) => w.exposure.clone(),
        ResourceSpec::Host(h) if h.public => Exposure::public(vec![80, 443]),
        ResourceSpec::Ingress(i) => Exposure::public(if i.tls { vec![80, 443] } else { vec![80] }),
        _ => Exposure::Private,
    }
}

fn env_name(name: &str) -> String {
    name.to_uppercase().replace('-', "_")
}

fn outputs_of(spec: &ResourceSpec, key: &ResourceKey) -> Outputs {
    let mut out = Outputs::default();
    let host = format!("{}.internal", key.name());
    out.endpoints.insert("internal".into(), host.clone());
    if matches!(spec, ResourceSpec::Store(_)) {
        out.env.insert(
            format!("{}_URL", env_name(key.name())),
            format!("fake://{host}"),
        );
    }
    out
}

impl FakeSession {
    fn observed_of(&self, o: &Obj) -> Observed {
        Observed {
            key: o.key.clone(),
            external_id: o.id.clone(),
            status: o.status.clone(),
            spec_hash: if self.cloud.has(Defect::WrongSpecHash) {
                "stale-hash".into()
            } else {
                o.spec_hash.clone()
            },
            exposure: o.exposure.clone(),
            outputs: o.outputs.clone(),
            provider_data: ProviderData {
                schema_version: DATA_VERSION,
                value: o.extra.clone(),
            },
            marker: o.marker.clone(),
        }
    }

    fn find(
        &self,
        cloud: &Cloud,
        stack: &StackId,
        key: &ResourceKey,
        shared_ok: bool,
    ) -> Option<String> {
        cloud
            .objects
            .values()
            .find(|o| {
                let visible = match &o.marker {
                    Some(m) if !m.shared_by.is_empty() => m.shared_by.contains(stack) || shared_ok,
                    _ => &o.owner_stack == stack,
                };
                o.key == *key && o.owner_org == self.org && visible
            })
            .map(|o| o.id.clone())
    }

    fn check_tenant(&self, op: &OpContext) -> Result<(), ProviderError> {
        if op.marker.org_id == self.org {
            Ok(())
        } else {
            Err(ProviderError::new(
                ErrorKind::PermissionDenied {
                    missing: vec!["fake:AccessOtherTenant".into()],
                },
                "session is scoped to a different organization",
            ))
        }
    }

    /// Count the call, apply latency, and report whether an after-effect failure is pending.
    async fn begin(&self, op: &OpContext) -> Result<Option<ProviderError>, ProviderError> {
        match self.cloud.inner.faults.next() {
            Decision::Proceed => {
                self.cloud.delay(op).await?;
                Ok(None)
            }
            Decision::FailBefore(e) => Err(e),
            Decision::FailAfter(e) => {
                self.cloud.delay(op).await?;
                Ok(Some(e))
            }
        }
    }

    fn finish<T>(after: Option<ProviderError>, value: T) -> Result<T, ProviderError> {
        match after {
            Some(e) => Err(e),
            None => Ok(value),
        }
    }
}

impl FakeCloud {
    /// Make every further restore point fail.
    pub fn refuse_backups(&self) {
        lock(&self.inner.cloud).refuse_backups = true;
    }

    /// Pretend the workload `key` (as written by `ResourceKey`'s `Display`) wrote `line`.
    pub fn write_log(&self, key: &str, line: &str) {
        lock(&self.inner.cloud)
            .logs
            .entry(key.to_string())
            .or_default()
            .push(line.to_string());
    }

    /// Restore points, restores and workload applies, in order.
    #[must_use]
    pub fn history(&self) -> Vec<String> {
        lock(&self.inner.cloud).history.clone()
    }
}

impl FakeSession {
    fn store_of(&self, resource: &ResourceRef) -> Result<String, ProviderError> {
        if resource.key.kind() != ResourceKind::Store {
            return Err(ProviderError::new(
                ErrorKind::InvalidSpec,
                "only stores have restore points",
            ));
        }
        Ok(resource.key.to_string())
    }
}

#[async_trait]
impl Session for FakeSession {
    async fn back_up(
        &self,
        resource: &ResourceRef,
        op: &OpContext,
    ) -> Result<Backup, ProviderError> {
        self.check_tenant(op)?;
        let store = self.store_of(resource)?;
        let mut cloud = lock(&self.cloud.inner.cloud);
        if cloud.refuse_backups {
            return Err(ProviderError::new(
                ErrorKind::QuotaExceeded {
                    quota: "restore points".into(),
                    hint_url: None,
                },
                "no room for another restore point",
            ));
        }
        let all = cloud.backups.entry(store.clone()).or_default();
        let id = format!("{}-{}", store.replace('/', "-"), all.len() + 1);
        all.push(id.clone());
        cloud.history.push(format!("backup {store}"));
        Ok(Backup {
            id,
            created_at: String::new(),
            complete: false,
        })
    }

    async fn logs(
        &self,
        resource: &ResourceRef,
        lines: u32,
        op: &OpContext,
    ) -> Result<Vec<LogLine>, ProviderError> {
        self.check_tenant(op)?;
        let cloud = lock(&self.cloud.inner.cloud);
        let all = cloud
            .logs
            .get(&resource.key.to_string())
            .map(Vec::as_slice)
            .unwrap_or_default();
        let skip = all
            .len()
            .saturating_sub(usize::try_from(lines).unwrap_or(usize::MAX));
        Ok(all
            .iter()
            .enumerate()
            .skip(skip)
            .map(|(i, text)| LogLine {
                at_ms: 1_700_000_000_000 + i64::try_from(i).unwrap_or(0),
                text: text.clone(),
            })
            .collect())
    }

    async fn backups(
        &self,
        resource: &ResourceRef,
        op: &OpContext,
    ) -> Result<Vec<Backup>, ProviderError> {
        self.check_tenant(op)?;
        let store = self.store_of(resource)?;
        let cloud = lock(&self.cloud.inner.cloud);
        Ok(cloud
            .backups
            .get(&store)
            .into_iter()
            .flatten()
            .rev()
            .map(|id| Backup {
                id: id.clone(),
                created_at: String::new(),
                complete: true,
            })
            .collect())
    }

    async fn restore(
        &self,
        resource: &ResourceRef,
        backup: &str,
        op: &OpContext,
    ) -> Result<bool, ProviderError> {
        self.check_tenant(op)?;
        let store = self.store_of(resource)?;
        let mut cloud = lock(&self.cloud.inner.cloud);
        if !cloud
            .backups
            .get(&store)
            .is_some_and(|all| all.iter().any(|id| id == backup))
        {
            return Err(ProviderError::new(
                ErrorKind::NotFound,
                format!("{store} has no restore point {backup}"),
            ));
        }
        if cloud.restoring.insert(store.clone()) {
            return Ok(false);
        }
        cloud.restoring.remove(&store);
        cloud.history.push(format!("restore {store} {backup}"));
        Ok(true)
    }

    async fn preflight(
        &self,
        req: &PreflightRequest,
        op: &OpContext,
    ) -> Result<PreflightReport, ProviderError> {
        let after = self.begin(op).await?;
        self.check_tenant(op)?;
        let count = lock(&self.cloud.inner.cloud).objects.len();
        let mut checks = vec![PreflightCheck {
            name: "identity".into(),
            passed: true,
            message: None,
        }];
        let quota_ok = self
            .cloud
            .inner
            .config
            .max_objects
            .is_none_or(|max| count + req.specs.len() <= max);
        checks.push(PreflightCheck {
            name: "quota".into(),
            passed: quota_ok,
            message: (!quota_ok).then(|| "object quota would be exceeded".to_string()),
        });
        for spec in &req.specs {
            if let Err(reason) = self.cloud.caps.check(spec) {
                checks.push(PreflightCheck {
                    name: format!("capability:{}", spec.kind().as_str()),
                    passed: false,
                    message: Some(reason),
                });
            }
        }
        Self::finish(
            after,
            PreflightReport {
                account: AccountInfo {
                    provider: ProviderId::new(FAKE_PROVIDER_ID),
                    account: self.org.to_string(),
                    identity: format!("fake-identity:{}", self.org),
                },
                checks,
            },
        )
    }

    async fn observe(
        &self,
        resource: &ResourceRef,
        op: &OpContext,
    ) -> Result<Option<Observed>, ProviderError> {
        let after = self.begin(op).await?;
        self.check_tenant(op)?;
        if resource.adopted {
            let id = resource.external_id.clone().unwrap_or_default();
            let exists = lock(&self.cloud.inner.cloud).externals.contains(&id);
            let observed = exists.then(|| Observed {
                key: resource.key.clone(),
                external_id: id,
                status: Status::Ready,
                spec_hash: String::new(),
                exposure: Exposure::Private,
                outputs: Outputs::default(),
                provider_data: ProviderData::empty(DATA_VERSION),
                marker: None,
            });
            return Self::finish(after, observed);
        }
        let mut cloud = lock(&self.cloud.inner.cloud);
        let Some(id) = self.find(&cloud, &op.marker.stack_id, &resource.key, false) else {
            drop(cloud);
            return Self::finish(after, None);
        };
        let mut remove = false;
        let mut observed = None;
        if let Some(o) = cloud.objects.get_mut(&id) {
            match o.status {
                Status::Creating => {
                    o.polls_left = o.polls_left.saturating_sub(1);
                    if o.polls_left == 0 {
                        o.status = Status::Ready;
                    }
                }
                Status::Deleting => {
                    o.polls_left = o.polls_left.saturating_sub(1);
                    if o.polls_left == 0 {
                        remove = true;
                    }
                }
                _ => {}
            }
            if !remove {
                observed = Some(self.observed_of(o));
            }
        }
        if remove {
            cloud.objects.remove(&id);
            cloud.mutations += 1;
        }
        drop(cloud);
        Self::finish(after, observed)
    }

    #[allow(clippy::too_many_lines)]
    async fn apply(
        &self,
        req: &ApplyRequest,
        op: &OpContext,
    ) -> Result<ApplyOutcome, ProviderError> {
        let after = self.begin(op).await?;
        self.check_tenant(op)?;
        if matches!(req.spec, ResourceSpec::Workload(_)) {
            lock(&self.cloud.inner.cloud)
                .history
                .push(format!("apply {}", req.key));
        }
        if let ResourceSpec::Store(store) = &req.spec
            && let Some(point) = &store.seed_from
        {
            lock(&self.cloud.inner.cloud)
                .history
                .push(format!("seed {} {point}", req.key));
        }
        let unclassified = self.cloud.has(Defect::UnclassifiedErrors);
        if self.cloud.has(Defect::BlocksUntilReady)
            && matches!(req.spec, ResourceSpec::Host(_) | ResourceSpec::Store(_))
        {
            tokio::time::sleep(Duration::from_secs(600)).await;
        }
        let scripted = lock(&self.cloud.inner.cloud).scripted.pop_front();
        if let Some(kind) = scripted {
            return Err(classify(
                unclassified,
                ProviderError::new(kind, "scripted failure").for_resource(&req.key),
            ));
        }
        tracing::info!(
            provider = FAKE_PROVIDER_ID,
            stack_id = %op.trace.stack_id,
            region = %op.trace.region,
            op_id = %op.trace.op_id,
            resource = %req.key,
            "apply"
        );

        if let Err(reason) = self.cloud.caps.check(&req.spec) {
            return Err(ProviderError::new(ErrorKind::Unsupported, reason).for_resource(&req.key));
        }
        if self.cloud.has(Defect::ClaimsUnsupported)
            && matches!(&req.spec, ResourceSpec::Store(s) if s.kind == StoreKind::Redis)
        {
            return Err(
                ProviderError::new(ErrorKind::Unsupported, "redis is not implemented")
                    .for_resource(&req.key),
            );
        }
        let deps = req.spec.dependencies();
        for dep in &deps {
            if !req.dependencies.contains_key(dep) {
                return Err(ProviderError::new(
                    ErrorKind::InvalidSpec,
                    format!("dependency {dep} was not provided"),
                )
                .for_resource(&req.key));
            }
        }

        // Adopted (bring-your-own) resources are never created.
        if let Some(external) = req.spec.adopted_id() {
            let exists = lock(&self.cloud.inner.cloud).externals.contains(external);
            if !exists {
                return Err(ProviderError::new(
                    ErrorKind::NotFound,
                    format!("external network `{external}` does not exist"),
                )
                .for_resource(&req.key));
            }
            return Self::finish(
                after,
                ApplyOutcome::new(Observed {
                    key: req.key.clone(),
                    external_id: external.to_string(),
                    status: Status::Ready,
                    spec_hash: req.spec_hash.clone(),
                    exposure: Exposure::Private,
                    outputs: outputs_of(&req.spec, &req.key),
                    provider_data: ProviderData {
                        schema_version: DATA_VERSION,
                        value: serde_json::json!({"adopted": true}),
                    },
                    marker: None,
                }),
            );
        }

        let shared = !req.marker.shared_by.is_empty();
        let expose_stores = self.cloud.has(Defect::ExposesStores);
        let mut cloud = lock(&self.cloud.inner.cloud);
        let existing = if self.cloud.has(Defect::DuplicateOnReapply) {
            None
        } else {
            self.find(&cloud, &op.marker.stack_id, &req.key, shared)
        };

        if let Some(id) = existing {
            let mut mutated = false;
            let mut deleting = false;
            if let Some(o) = cloud.objects.get_mut(&id) {
                if o.status == Status::Deleting {
                    deleting = true;
                } else {
                    if let Some(m) = o.marker.as_mut() {
                        for s in &req.marker.shared_by {
                            if !m.shared_by.contains(s) {
                                m.shared_by.push(s.clone());
                                mutated = true;
                            }
                        }
                    }
                    if o.spec_hash != req.spec_hash {
                        o.spec_hash.clone_from(&req.spec_hash);
                        o.exposure = exposure_of(&req.spec, expose_stores);
                        o.depends_on.clone_from(&deps);
                        if o.status == Status::Stopped {
                            o.status = Status::Ready;
                        }
                        mutated = true;
                    }
                }
            }
            if deleting {
                return Err(classify(
                    unclassified,
                    ProviderError::new(ErrorKind::Transient, "resource is still being deleted")
                        .for_resource(&req.key),
                ));
            }
            if mutated {
                cloud.mutations += 1;
            }
            let observed = cloud.objects.get(&id).map(|o| self.observed_of(o));
            drop(cloud);
            return match observed {
                Some(observed) => Self::finish(after, ApplyOutcome::new(observed)),
                None => Err(ProviderError::internal("object vanished during apply")),
            };
        }

        if self
            .cloud
            .inner
            .config
            .max_objects
            .is_some_and(|max| cloud.objects.len() >= max)
        {
            return Err(classify(
                unclassified,
                ProviderError::new(
                    ErrorKind::QuotaExceeded {
                        quota: "objects".into(),
                        hint_url: None,
                    },
                    "object quota reached",
                )
                .for_resource(&req.key),
            ));
        }

        cloud.next_id += 1;
        let id = format!("fake-{:05}", cloud.next_id);
        let slow = matches!(req.spec, ResourceSpec::Host(_) | ResourceSpec::Store(_))
            && self.cloud.inner.config.creation_polls > 0;
        let mut extra = serde_json::json!({ "id": id });
        let mut secrets = Vec::new();
        let mut outputs = outputs_of(&req.spec, &req.key);
        if matches!(req.spec, ResourceSpec::Store(_)) {
            let mut raw = [0u8; 16];
            getrandom::fill(&mut raw)
                .map_err(|e| ProviderError::internal(format!("entropy unavailable: {e}")))?;
            let password = hex::encode(raw);
            if self.cloud.has(Defect::SecretLeak) {
                tracing::info!(resource = %req.key, password = %password, "generated store password");
                extra["password"] = serde_json::Value::String(password.clone());
            }
            secrets.push(GeneratedSecret {
                name: "password".into(),
                value: SecretValue::new(password),
            });
            outputs.secret_names.push("password".into());
        }
        let marker = (!self.cloud.has(Defect::NoMarker)).then(|| req.marker.clone());
        let obj = Obj {
            id: id.clone(),
            key: req.key.clone(),
            owner_org: self.org.clone(),
            owner_stack: op.marker.stack_id.clone(),
            marker,
            spec_hash: req.spec_hash.clone(),
            status: if slow {
                Status::Creating
            } else {
                Status::Ready
            },
            polls_left: if slow {
                self.cloud.inner.config.creation_polls
            } else {
                0
            },
            exposure: exposure_of(&req.spec, expose_stores),
            outputs,
            depends_on: deps,
            extra,
        };
        let observed = self.observed_of(&obj);
        cloud.objects.insert(id, obj);
        cloud.mutations += 1;
        drop(cloud);
        Self::finish(after, ApplyOutcome { observed, secrets })
    }

    async fn delete(&self, resource: &ResourceRef, op: &OpContext) -> Result<(), ProviderError> {
        let after = self.begin(op).await?;
        self.check_tenant(op)?;
        if resource.adopted {
            if self.cloud.has(Defect::MutatesAdopted) {
                let id = resource.external_id.clone().unwrap_or_default();
                let mut cloud = lock(&self.cloud.inner.cloud);
                if cloud.externals.remove(&id) {
                    cloud.mutations += 1;
                }
            }
            return Self::finish(after, ());
        }
        let mut cloud = lock(&self.cloud.inner.cloud);
        let Some(id) = self.find(&cloud, &op.marker.stack_id, &resource.key, false) else {
            drop(cloud);
            return Self::finish(after, ());
        };
        if self.cloud.has(Defect::DeleteLeaks) {
            drop(cloud);
            return Self::finish(after, ());
        }
        if cloud
            .objects
            .get(&id)
            .is_some_and(|o| o.status == Status::Deleting)
        {
            drop(cloud);
            return Self::finish(after, ());
        }
        if self.cloud.inner.config.enforce_dependencies {
            let blocked = cloud.objects.values().any(|other| {
                other.id != id
                    && other.owner_stack == op.marker.stack_id
                    && other.status != Status::Deleting
                    && other.depends_on.contains(&resource.key)
            });
            if blocked {
                return Err(classify(
                    self.cloud.has(Defect::UnclassifiedErrors),
                    ProviderError::new(
                        ErrorKind::DependencyViolation,
                        "other resources still depend on this one",
                    )
                    .for_resource(&resource.key),
                ));
            }
        }
        let mut keep = false;
        let mut released = false;
        if let Some(o) = cloud.objects.get_mut(&id)
            && !self.cloud.has(Defect::NoSharedRefcount)
            && let Some(m) = o.marker.as_mut()
            && m.shared_by.contains(&op.marker.stack_id)
        {
            m.shared_by.retain(|s| s != &op.marker.stack_id);
            released = true;
            keep = !m.shared_by.is_empty();
        }
        if keep {
            cloud.mutations += u64::from(released);
            drop(cloud);
            return Self::finish(after, ());
        }
        // A shared object whose last owner leaves is invisible to everyone, so it cannot linger
        // in `Deleting`: remove it at once.
        let polls = if released {
            0
        } else {
            self.cloud.inner.config.deletion_polls
        };
        if polls == 0 {
            cloud.objects.remove(&id);
        } else if let Some(o) = cloud.objects.get_mut(&id) {
            o.status = Status::Deleting;
            o.polls_left = polls;
        }
        cloud.mutations += 1;
        drop(cloud);
        Self::finish(after, ())
    }

    async fn discover(
        &self,
        scope: &DiscoveryScope,
        op: &OpContext,
    ) -> Result<Vec<Discovered>, ProviderError> {
        let after = self.begin(op).await?;
        let cross = self.cloud.has(Defect::CrossTenantDiscover);
        if !cross && scope.org_id != self.org {
            return Err(ProviderError::new(
                ErrorKind::PermissionDenied {
                    missing: vec!["fake:DiscoverOtherTenant".into()],
                },
                "session is scoped to a different organization",
            ));
        }
        let cloud = lock(&self.cloud.inner.cloud);
        let found: Vec<Discovered> = cloud
            .objects
            .values()
            .filter_map(|o| {
                let marker = o.marker.clone()?;
                if !cross && marker.org_id != scope.org_id {
                    return None;
                }
                if let Some(stack) = &scope.stack_id
                    && &marker.stack_id != stack
                    && !marker.shared_by.contains(stack)
                {
                    return None;
                }
                if let Some(env) = &scope.env
                    && &marker.env != env
                {
                    return None;
                }
                Some(Discovered {
                    resource: ResourceRef {
                        key: o.key.clone(),
                        external_id: Some(o.id.clone()),
                        adopted: false,
                        provider_data: Some(ProviderData {
                            schema_version: DATA_VERSION,
                            value: o.extra.clone(),
                        }),
                    },
                    marker,
                    external_id: o.id.clone(),
                    status: o.status.clone(),
                })
            })
            .collect();
        drop(cloud);
        Self::finish(after, found)
    }

    async fn lifecycle(
        &self,
        resource: &ResourceRef,
        action: Lifecycle,
        op: &OpContext,
    ) -> Result<Observed, ProviderError> {
        let after = self.begin(op).await?;
        self.check_tenant(op)?;
        if !matches!(
            resource.key.kind(),
            ResourceKind::Host | ResourceKind::Workload
        ) {
            return Err(ProviderError::new(
                ErrorKind::Unsupported,
                "only hosts and workloads have a lifecycle",
            )
            .for_resource(&resource.key));
        }
        let mut cloud = lock(&self.cloud.inner.cloud);
        let Some(id) = self.find(&cloud, &op.marker.stack_id, &resource.key, false) else {
            return Err(
                ProviderError::new(ErrorKind::NotFound, "resource not found")
                    .for_resource(&resource.key),
            );
        };
        let mut mutated = false;
        let mut observed = None;
        if let Some(o) = cloud.objects.get_mut(&id) {
            let target = match action {
                Lifecycle::Stop => Status::Stopped,
                Lifecycle::Start | Lifecycle::Restart => Status::Ready,
            };
            if o.status != target || action == Lifecycle::Restart {
                o.status = target;
                mutated = true;
            }
            observed = Some(self.observed_of(o));
        }
        cloud.mutations += u64::from(mutated);
        drop(cloud);
        match observed {
            Some(o) => Self::finish(after, o),
            None => Err(ProviderError::internal("object vanished")),
        }
    }

    async fn estimate_cost(
        &self,
        req: &CostRequest,
        op: &OpContext,
    ) -> Result<CostEstimate, ProviderError> {
        let after = self.begin(op).await?;
        let lines = req
            .specs
            .iter()
            .map(|(key, spec)| CostLine {
                key: key.clone(),
                hourly_micro_usd: match spec {
                    ResourceSpec::Host(h) => micro_for_size(h.size),
                    ResourceSpec::Workload(w)
                        if w.compute_model == ComputeModel::ManagedContainer =>
                    {
                        micro_for_size(w.size)
                    }
                    ResourceSpec::Store(s) => micro_for_size(s.size) / 2,
                    _ => 0,
                },
                note: "fake price".into(),
            })
            .collect();
        Self::finish(
            after,
            CostEstimate {
                lines,
                assumptions: vec!["prices are fictional".into()],
                confidence: Confidence::Low,
                price_source: "fake".into(),
            },
        )
    }
}

fn micro_for_size(size: MachineSize) -> u64 {
    u64::from(size.resources().0) * 10
}
