// SPDX-License-Identifier: BUSL-1.1
//! `AwsProvider` and its `Session` (ENG-03 AWS).

use crate::common::{PROVIDER_DATA_VERSION, Scope};
use crate::connect::{Bound, bind};
use crate::{balancer, chanres, containers, database, discover, host, network, registry};
use async_trait::async_trait;
use scale0_provider_sdk::{
    API_VERSION, AccountInfo, ApiVersion, ApplyOutcome, ApplyRequest, Backup, Branching,
    Capabilities, ColdStartClass, Connection, CostEstimate, CostRequest, Discovered,
    DiscoveryScope, ErrorKind, IngressSupport, Lifecycle, LogLine, NetworkSupport, Observed,
    OpContext, OwnershipMode, PreflightCheck, PreflightReport, PreflightRequest, Provider,
    ProviderError, ProviderId, ResourceKey, ResourceKind, ResourceRef, ResourceSpec, ScaleToZero,
    Session, StorePlacement, StoreSupport,
};
use scale0_spec::{ComputeModel, StoreKind};
use std::collections::BTreeMap;
use std::sync::Arc;

pub const AWS_PROVIDER_ID: &str = "aws";

/// Static configuration of the provider (not credentials).
#[derive(Clone, Default)]
pub struct AwsOptions {
    /// Permissions boundary attached to every role created (required by hardened accounts).
    pub permissions_boundary: Option<String>,
    /// Linux x86_64 host agent binary uploaded (content-addressed) to the channel bucket.
    pub agent_binary: Option<std::path::PathBuf>,
    /// Test seam: decides a fault for every SDK call (live conformance only).
    pub fault_hook: Option<crate::gate::FaultHook>,
    /// Test seam: simulated latency added to every SDK call.
    pub latency_us: Arc<std::sync::atomic::AtomicU64>,
    /// Bucket carrying the host channel (ENG-03 AWS §6).
    pub channel_bucket: Option<String>,
    /// Key prefix inside the channel bucket.
    pub channel_prefix: String,
    /// Host names, besides the config's own domains, that a public service answers to.
    pub public_names: Vec<String>,
    /// Writes certificate proofs where we hold the zone.
    pub dns: Option<Arc<dyn scale0_provider_sdk::DnsPublisher>>,
    /// Directory local build contexts are relative to (managed builds upload them).
    pub context_root: Option<std::path::PathBuf>,
    /// Capabilities the customer granted (`None`: not restricted). A stack that needs one that is
    /// missing fails the preflight with an actionable message (ENG-03 AWS section 10).
    pub capabilities: Option<std::collections::BTreeSet<String>>,
}

#[must_use]
pub fn capabilities() -> Capabilities {
    let mut immutable = BTreeMap::new();
    immutable.insert(
        ResourceKind::Network,
        ["cidr", "shared", "adopt"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    immutable.insert(
        ResourceKind::Host,
        [
            "size",
            "instance",
            "disk_mb",
            "spot",
            "gpu",
            "gpu_count",
            "network",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    );
    immutable.insert(
        ResourceKind::Volume,
        ["name", "size_mb", "attach_to"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    immutable.insert(
        ResourceKind::Store,
        ["kind"].into_iter().map(String::from).collect(),
    );
    let mut stores = BTreeMap::new();
    stores.insert(StoreKind::Postgres, StoreSupport::Both);
    stores.insert(StoreKind::Redis, StoreSupport::SelfHostedOnHost);
    let mut ownership = BTreeMap::new();
    for k in [
        ResourceKind::Network,
        ResourceKind::Registry,
        ResourceKind::Host,
        ResourceKind::Workload,
        ResourceKind::Store,
        ResourceKind::Volume,
        ResourceKind::Ingress,
    ] {
        ownership.insert(k, OwnershipMode::Tags);
    }
    Capabilities {
        compute_models: [ComputeModel::HostAgent, ComputeModel::ManagedContainer].into(),
        stores,
        gpu: None,
        spot: false,
        network: NetworkSupport {
            isolated: true,
            shared_mesh: false,
            adopt_existing: false,
            multi_zone: true,
        },
        ingress: IngressSupport::Both,
        volumes: true,
        registry: true,
        scale_to_zero: ScaleToZero::ContainerLevel,
        cold_start: ColdStartClass::Seconds,
        ownership,
        db_branching: Branching::SnapshotRestore,
        regions: None,
        max_concurrent_ops: 4,
        immutable_fields: immutable,
    }
}

#[derive(Clone)]
pub struct AwsProvider {
    caps: Arc<Capabilities>,
    opts: Arc<AwsOptions>,
}

impl AwsProvider {
    /// Like [`Provider::connect`] but returns the concrete session (sweeps, leak reports).
    pub async fn connect_aws(
        &self,
        conn: &Connection,
        op: &OpContext,
    ) -> Result<AwsSession, ProviderError> {
        if conn.provider.as_str() != AWS_PROVIDER_ID {
            return Err(ProviderError::new(
                ErrorKind::InvalidSpec,
                "connection is not for the aws provider",
            ));
        }
        let bound = bind(conn, op).await?;
        bound.gate.set_fault_hook(self.opts.fault_hook.clone());
        bound.gate.share_latency(self.opts.latency_us.clone());
        tracing::info!(
            provider = AWS_PROVIDER_ID,
            stack_id = %op.trace.stack_id,
            region = %op.trace.region,
            op_id = %op.trace.op_id,
            "connected"
        );
        Ok(AwsSession {
            bound,
            org: op.marker.org_id.clone(),
            caps: self.caps.clone(),
            opts: self.opts.clone(),
        })
    }

    #[must_use]
    pub fn new(opts: AwsOptions) -> Self {
        Self {
            caps: Arc::new(capabilities()),
            opts: Arc::new(opts),
        }
    }
}

#[async_trait]
impl Provider for AwsProvider {
    fn id(&self) -> ProviderId {
        ProviderId::new(AWS_PROVIDER_ID)
    }

    fn api_version(&self) -> ApiVersion {
        API_VERSION
    }

    fn capabilities(&self) -> &Capabilities {
        &self.caps
    }

    fn provider_data_version(&self) -> u32 {
        PROVIDER_DATA_VERSION
    }

    async fn connect(
        &self,
        conn: &Connection,
        op: &OpContext,
    ) -> Result<Box<dyn Session>, ProviderError> {
        Ok(Box::new(self.connect_aws(conn, op).await?))
    }
}

pub struct AwsSession {
    bound: Bound,
    /// The organization this session was opened for; discovery never crosses it (PRV-018).
    org: scale0_provider_sdk::OrgId,
    caps: Arc<Capabilities>,
    opts: Arc<AwsOptions>,
}

impl AwsSession {
    /// All scale0-managed objects of the account and region, in every channel.
    pub async fn discover_everything(
        &self,
        op: &OpContext,
    ) -> Result<Vec<Discovered>, ProviderError> {
        let mut found =
            Box::pin(discover::discover_all(&self.bound, op, self.has_registry())).await?;
        if self.has_containers() {
            let every = Scope::default();
            let managed = Box::pin(crate::managed::objects(&self.bound, op, &every));
            found.extend(discover::group(managed.await?));
        }
        found.extend(Box::pin(chanres::discover_all(&self.bound, op, &self.opts)).await?);
        Ok(dedupe(found))
    }

    fn has_registry(&self) -> bool {
        crate::capability::granted(self.opts.capabilities.as_ref(), "registry")
    }

    fn has_containers(&self) -> bool {
        crate::capability::granted(self.opts.capabilities.as_ref(), "containers")
    }

    /// The bound clients (live measurement tests read the channel through them).
    #[must_use]
    pub fn bound(&self) -> &Bound {
        &self.bound
    }

    /// The call gate, for fault injection in live tests.
    #[must_use]
    pub fn gate(&self) -> &Arc<crate::gate::Gate> {
        &self.bound.gate
    }
}

/// One entry per tenant resource, whichever channel found it first.
fn dedupe(found: Vec<Discovered>) -> Vec<Discovered> {
    let mut seen = std::collections::BTreeSet::new();
    found
        .into_iter()
        .filter(|d| {
            seen.insert((
                d.marker.org_id.as_str().to_string(),
                d.marker.stack_id.as_str().to_string(),
                d.marker.env.clone(),
                d.resource.key.clone(),
            ))
        })
        .collect()
}

impl AwsSession {
    async fn observe_managed(
        &self,
        key: &ResourceKey,
        op: &OpContext,
    ) -> Result<Option<Observed>, ProviderError> {
        let b = &self.bound;
        match key.kind() {
            ResourceKind::Workload => containers::observe(b, op, key).await,
            ResourceKind::Store => database::observe(b, op, key).await,
            ResourceKind::Ingress => balancer::observe(b, op, key).await,
            _ => Ok(None),
        }
    }

    /// Removes the managed side of a resource, including leftovers of a failed `apply`.
    async fn delete_managed(&self, key: &ResourceKey, op: &OpContext) -> Result<(), ProviderError> {
        let b = &self.bound;
        match key.kind() {
            ResourceKind::Workload => containers::delete(b, op, key).await,
            ResourceKind::Store => database::delete(b, op, key).await,
            ResourceKind::Ingress => balancer::delete(b, op, &self.opts, key).await,
            _ => Ok(()),
        }
    }
}

impl AwsSession {
    /// Restore points exist for managed databases only.
    fn managed_store(&self, resource: &ResourceRef) -> Result<(), ProviderError> {
        if resource.key.kind() == ResourceKind::Store && self.has_containers() {
            return Ok(());
        }
        Err(ProviderError::new(
            ErrorKind::Unsupported,
            format!("{} has no restore points", resource.key),
        ))
    }
}

fn unsupported(kind: ResourceKind) -> ProviderError {
    ProviderError::new(
        ErrorKind::Unsupported,
        format!("the aws provider does not support {kind:?} resources"),
    )
}

#[async_trait]
impl Session for AwsSession {
    async fn preflight(
        &self,
        req: &PreflightRequest,
        op: &OpContext,
    ) -> Result<PreflightReport, ProviderError> {
        let b = &self.bound;
        let mut checks = vec![PreflightCheck {
            name: "identity".into(),
            passed: true,
            message: None,
        }];
        for spec in &req.specs {
            for cap in crate::capability::missing(self.opts.capabilities.as_ref(), [spec]) {
                checks.push(PreflightCheck {
                    name: format!("capability:{cap}"),
                    passed: false,
                    message: Some(crate::capability::remediation(cap)),
                });
            }
            if let Err(m) = self.caps.check(spec) {
                checks.push(PreflightCheck {
                    name: format!("support:{:?}", spec.kind()),
                    passed: false,
                    message: Some(m),
                });
            }
        }
        let mut probe = |name: &str, r: Result<(), ProviderError>| {
            checks.push(PreflightCheck {
                name: name.to_string(),
                passed: r.is_ok(),
                message: r.err().map(|e| e.to_string()),
            });
        };
        probe(
            "ec2:read",
            b.gate
                .read(
                    op,
                    "ec2:DescribeAvailabilityZones",
                    b.clients.ec2.describe_availability_zones().send(),
                )
                .await
                .map(|_| ()),
        );
        // Only probe what was granted: a connection without `registry` has no ECR permissions.
        if crate::capability::granted(self.opts.capabilities.as_ref(), "registry") {
            probe(
                "ecr:read",
                b.gate
                    .read(
                        op,
                        "ecr:DescribeRepositories",
                        // Scoped to the `s0-*` repositories the access role is allowed to see; a missing
                        // repository still proves the permission.
                        b.clients
                            .ecr
                            .describe_repositories()
                            .repository_names("s0-preflight-probe")
                            .send(),
                    )
                    .await
                    .map(|_| ())
                    .or_else(|e| {
                        if matches!(e.kind, scale0_provider_sdk::ErrorKind::NotFound) {
                            Ok(())
                        } else {
                            Err(e)
                        }
                    }),
            );
        }
        Ok(PreflightReport {
            account: AccountInfo {
                provider: ProviderId::new(AWS_PROVIDER_ID),
                account: b.identity.account.clone(),
                identity: b.identity.arn.clone(),
            },
            checks,
        })
    }

    async fn observe(
        &self,
        resource: &ResourceRef,
        op: &OpContext,
    ) -> Result<Option<Observed>, ProviderError> {
        let b = &self.bound;
        match resource.key.kind() {
            ResourceKind::Network => {
                network::observe(b, op, &Scope::of(&op.marker, &resource.key), &resource.key).await
            }
            ResourceKind::Registry => {
                registry::observe(b, op, &resource.key, resource.key.name()).await
            }
            ResourceKind::Host => {
                host::observe(
                    b,
                    op,
                    &self.opts,
                    &Scope::of(&op.marker, &resource.key),
                    &resource.key,
                )
                .await
            }
            ResourceKind::Workload
            | ResourceKind::Store
            | ResourceKind::Volume
            | ResourceKind::Ingress => {
                if self.has_containers()
                    && let Some(o) = Box::pin(self.observe_managed(&resource.key, op)).await?
                {
                    return Ok(Some(o));
                }
                chanres::observe(b, op, &self.opts, resource).await
            }
            other => Err(unsupported(other)),
        }
    }

    async fn apply(
        &self,
        req: &ApplyRequest,
        op: &OpContext,
    ) -> Result<ApplyOutcome, ProviderError> {
        let b = &self.bound;
        if let Err(m) = self.caps.check(&req.spec) {
            return Err(ProviderError::new(ErrorKind::Unsupported, m).for_resource(&req.key));
        }
        tracing::info!(
            provider = AWS_PROVIDER_ID,
            stack_id = %op.trace.stack_id,
            region = %op.trace.region,
            op_id = %op.trace.op_id,
            resource = %req.key,
            "apply"
        );
        let scope = Scope::of(&op.marker, &req.key);
        let r = match &req.spec {
            ResourceSpec::Network(n) => Box::pin(network::apply(b, op, &scope, req, n)).await,
            ResourceSpec::Registry(r) => {
                Box::pin(registry::apply(
                    b,
                    op,
                    req,
                    r,
                    self.opts.permissions_boundary.as_deref(),
                    self.opts.channel_bucket.as_deref(),
                ))
                .await
            }
            ResourceSpec::Host(h) => Box::pin(host::apply(b, op, &self.opts, &scope, req, h)).await,
            ResourceSpec::Workload(w) if w.compute_model == ComputeModel::ManagedContainer => {
                Box::pin(containers::apply(b, op, &self.opts, req, w)).await
            }
            ResourceSpec::Store(s) if s.placement == StorePlacement::Managed => {
                Box::pin(database::apply(b, op, req, s)).await
            }
            // A managed service is what reports a cluster.
            ResourceSpec::Ingress(i)
                if req
                    .dependencies
                    .get(&i.target)
                    .is_some_and(|o| o.provider_data.value.get("cluster").is_some()) =>
            {
                Box::pin(balancer::apply(b, op, &self.opts, req, i)).await
            }
            ResourceSpec::Workload(_)
            | ResourceSpec::Store(_)
            | ResourceSpec::Volume(_)
            | ResourceSpec::Ingress(_) => Box::pin(chanres::apply(b, op, &self.opts, req)).await,
            other => Err(unsupported(other.kind())),
        };
        r.map_err(|e| e.for_resource(&req.key))
    }

    async fn delete(&self, resource: &ResourceRef, op: &OpContext) -> Result<(), ProviderError> {
        let b = &self.bound;
        let r = match resource.key.kind() {
            ResourceKind::Network => {
                Box::pin(network::delete(
                    b,
                    op,
                    &Scope::of(&op.marker, &resource.key),
                ))
                .await
            }
            ResourceKind::Registry => registry::delete(b, op, resource.key.name()).await,
            ResourceKind::Host => {
                Box::pin(host::delete(
                    b,
                    op,
                    &self.opts,
                    &Scope::of(&op.marker, &resource.key),
                    &resource.key,
                ))
                .await
            }
            ResourceKind::Workload
            | ResourceKind::Store
            | ResourceKind::Volume
            | ResourceKind::Ingress => {
                if self.has_containers() {
                    Box::pin(self.delete_managed(&resource.key, op)).await?;
                }
                Box::pin(chanres::delete(b, op, &self.opts, resource)).await
            }
            other => Err(unsupported(other)),
        };
        r.map_err(|e| e.for_resource(&resource.key))
    }

    async fn discover(
        &self,
        scope: &DiscoveryScope,
        op: &OpContext,
    ) -> Result<Vec<Discovered>, ProviderError> {
        if scope.org_id != self.org {
            return Err(ProviderError::new(
                ErrorKind::PermissionDenied {
                    missing: vec!["scale0:DiscoverOtherTenant".into()],
                },
                "session is scoped to a different organization",
            ));
        }
        let mut found = Box::pin(discover::discover(
            &self.bound,
            op,
            scope,
            self.has_registry(),
        ))
        .await?;
        found.extend(Box::pin(chanres::discover(&self.bound, op, &self.opts, scope)).await?);
        Ok(dedupe(found))
    }

    async fn logs(
        &self,
        resource: &ResourceRef,
        lines: u32,
        op: &OpContext,
    ) -> Result<Vec<LogLine>, ProviderError> {
        if resource.key.kind() != ResourceKind::Workload || !self.has_containers() {
            return Err(ProviderError::new(
                ErrorKind::Unsupported,
                format!("{} has no logs", resource.key),
            ));
        }
        containers::logs(&self.bound, op, &resource.key, lines).await
    }

    async fn back_up(
        &self,
        resource: &ResourceRef,
        op: &OpContext,
    ) -> Result<Backup, ProviderError> {
        self.managed_store(resource)?;
        Box::pin(database::back_up(&self.bound, op, &resource.key)).await
    }

    async fn backups(
        &self,
        resource: &ResourceRef,
        op: &OpContext,
    ) -> Result<Vec<Backup>, ProviderError> {
        self.managed_store(resource)?;
        Box::pin(database::backups(&self.bound, op, &resource.key)).await
    }

    async fn restore(
        &self,
        resource: &ResourceRef,
        backup: &str,
        op: &OpContext,
    ) -> Result<bool, ProviderError> {
        self.managed_store(resource)?;
        Box::pin(database::restore(&self.bound, op, &resource.key, backup)).await
    }

    async fn lifecycle(
        &self,
        resource: &ResourceRef,
        action: Lifecycle,
        op: &OpContext,
    ) -> Result<Observed, ProviderError> {
        match resource.key.kind() {
            ResourceKind::Host => {
                host::lifecycle(
                    &self.bound,
                    op,
                    &self.opts,
                    &Scope::of(&op.marker, &resource.key),
                    &resource.key,
                    action,
                )
                .await
            }
            other => Err(unsupported(other)),
        }
    }

    async fn estimate_cost(
        &self,
        req: &CostRequest,
        op: &OpContext,
    ) -> Result<CostEstimate, ProviderError> {
        crate::cost::estimate(&self.bound, op, req).await
    }
}
