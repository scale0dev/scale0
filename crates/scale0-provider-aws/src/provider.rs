// SPDX-License-Identifier: BUSL-1.1
//! `AwsProvider` and its `Session` (ENG-03 AWS).

use crate::common::{PROVIDER_DATA_VERSION, Scope};
use crate::connect::{Bound, bind};
use crate::{discover, network, registry};
use async_trait::async_trait;
use scale0_provider_sdk::{
    API_VERSION, AccountInfo, ApiVersion, ApplyOutcome, ApplyRequest, Branching, Capabilities,
    ColdStartClass, Connection, CostEstimate, CostRequest, Discovered, DiscoveryScope, ErrorKind,
    IngressSupport, Lifecycle, NetworkSupport, Observed, OpContext, OwnershipMode, PreflightCheck,
    PreflightReport, PreflightRequest, Provider, ProviderError, ProviderId, ResourceKind,
    ResourceRef, ResourceSpec, ScaleToZero, Session,
};
use std::collections::BTreeMap;
use std::sync::Arc;

pub const AWS_PROVIDER_ID: &str = "aws";

/// Static configuration of the provider (not credentials).
#[derive(Clone, Default)]
pub struct AwsOptions {
    /// Test seam: decides a fault for every SDK call (live conformance only).
    pub fault_hook: Option<crate::gate::FaultHook>,
    /// Test seam: simulated latency added to every SDK call.
    pub latency: std::time::Duration,
    /// Bucket carrying the host channel (ENG-03 AWS §6).
    pub channel_bucket: Option<String>,
    /// Key prefix inside the channel bucket.
    pub channel_prefix: String,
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
    let mut ownership = BTreeMap::new();
    for k in [ResourceKind::Network, ResourceKind::Registry] {
        ownership.insert(k, OwnershipMode::Tags);
    }
    Capabilities {
        compute_models: std::collections::BTreeSet::new(),
        stores: BTreeMap::new(),
        gpu: None,
        spot: false,
        network: NetworkSupport {
            isolated: true,
            shared_mesh: false,
            adopt_existing: false,
            multi_zone: true,
        },
        ingress: IngressSupport::None,
        volumes: false,
        registry: true,
        scale_to_zero: ScaleToZero::None,
        cold_start: ColdStartClass::Minutes,
        ownership,
        db_branching: Branching::None,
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
        if conn.provider.as_str() != AWS_PROVIDER_ID {
            return Err(ProviderError::new(
                ErrorKind::InvalidSpec,
                "connection is not for the aws provider",
            ));
        }
        let bound = bind(conn, op).await?;
        bound.gate.set_fault_hook(self.opts.fault_hook.clone());
        bound.gate.set_latency(self.opts.latency);
        Ok(Box::new(AwsSession {
            bound,
            caps: self.caps.clone(),
            opts: self.opts.clone(),
        }))
    }
}

pub struct AwsSession {
    bound: Bound,
    caps: Arc<Capabilities>,
    #[allow(dead_code)]
    opts: Arc<AwsOptions>,
}

impl AwsSession {
    /// The call gate, for fault injection in live tests.
    #[must_use]
    pub fn gate(&self) -> &Arc<crate::gate::Gate> {
        &self.bound.gate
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
        probe(
            "ecr:read",
            b.gate
                .read(
                    op,
                    "ecr:DescribeRepositories",
                    b.clients.ecr.describe_repositories().max_results(1).send(),
                )
                .await
                .map(|_| ()),
        );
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
        let scope = Scope::of(&op.marker, &req.key);
        let r = match &req.spec {
            ResourceSpec::Network(n) => Box::pin(network::apply(b, op, &scope, req, n)).await,
            ResourceSpec::Registry(r) => Box::pin(registry::apply(b, op, req, r)).await,
            other => Err(unsupported(other.kind())),
        };
        r.map_err(|e| e.for_resource(&req.key))
    }

    async fn delete(&self, resource: &ResourceRef, op: &OpContext) -> Result<(), ProviderError> {
        let b = &self.bound;
        let r = match resource.key.kind() {
            ResourceKind::Network => {
                Box::pin(network::delete(b, op, &Scope::of(&op.marker, &resource.key))).await
            }
            ResourceKind::Registry => registry::delete(b, op, resource.key.name()).await,
            other => Err(unsupported(other)),
        };
        r.map_err(|e| e.for_resource(&resource.key))
    }

    async fn discover(
        &self,
        scope: &DiscoveryScope,
        op: &OpContext,
    ) -> Result<Vec<Discovered>, ProviderError> {
        Box::pin(discover::discover(&self.bound, op, scope)).await
    }

    async fn lifecycle(
        &self,
        resource: &ResourceRef,
        _action: Lifecycle,
        _op: &OpContext,
    ) -> Result<Observed, ProviderError> {
        Err(unsupported(resource.key.kind()))
    }

    async fn estimate_cost(
        &self,
        req: &CostRequest,
        op: &OpContext,
    ) -> Result<CostEstimate, ProviderError> {
        crate::cost::estimate(&self.bound, op, req).await
    }
}
