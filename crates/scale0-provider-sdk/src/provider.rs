// SPDX-License-Identifier: Apache-2.0
//! The provider contract: [`Provider`] and [`Session`].

use crate::capabilities::Capabilities;
use crate::context::{Connection, OpContext};
use crate::error::{ErrorKind, ProviderError};
use crate::ids::{OrgId, ProviderId, ResourceKey, StackId};
use crate::marker::OwnershipMarker;
use crate::observed::{Observed, ProviderData, Status};
use crate::secret::GeneratedSecret;
use crate::spec::ResourceSpec;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Contract version implemented by a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ApiVersion {
    pub major: u32,
    pub minor: u32,
}

/// The contract version of this SDK. Pre-1.0 until the second real provider shape-checks it.
pub const API_VERSION: ApiVersion = ApiVersion { major: 0, minor: 1 };

/// Reference to an existing (or previously created) resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRef {
    pub key: ResourceKey,
    /// Known external id, if any. Providers MUST be able to find the object from `key` alone.
    pub external_id: Option<String>,
    /// Bring-your-own resource: never modified or deleted.
    pub adopted: bool,
    pub provider_data: Option<ProviderData>,
}

impl ResourceRef {
    /// A reference from a key only (state-lost recovery).
    #[must_use]
    pub fn from_key(key: ResourceKey) -> Self {
        Self {
            key,
            external_id: None,
            adopted: false,
            provider_data: None,
        }
    }
}

/// Request to converge one resource.
#[derive(Debug, Clone)]
pub struct ApplyRequest {
    pub key: ResourceKey,
    pub spec: ResourceSpec,
    /// Engine-computed hash of `spec` (and its dependencies); providers store and echo it.
    pub spec_hash: String,
    /// Marker to attach to the object.
    pub marker: OwnershipMarker,
    /// What the engine last recorded, when known.
    pub prior: Option<Observed>,
    /// Observed state of every dependency of this resource.
    pub dependencies: BTreeMap<ResourceKey, Observed>,
    /// Secret environment values resolved for this apply (variable name to value). Memory only: never
    /// stored, logged or part of the spec hash; providers hand them to the workload and forget them.
    pub runtime_secrets: BTreeMap<String, crate::SecretValue>,
}

/// Result of an apply: the observed object plus any secrets the provider generated.
#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub observed: Observed,
    pub secrets: Vec<GeneratedSecret>,
}

impl ApplyOutcome {
    /// An outcome with no generated secrets.
    #[must_use]
    pub fn new(observed: Observed) -> Self {
        Self {
            observed,
            secrets: Vec::new(),
        }
    }
}

/// What a preflight should check.
#[derive(Debug, Clone, Default)]
pub struct PreflightRequest {
    /// Specs about to be applied, so quotas and permissions can be probed.
    pub specs: Vec<ResourceSpec>,
}

/// Identity the session is acting as.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountInfo {
    pub provider: ProviderId,
    pub account: String,
    pub identity: String,
}

/// One preflight check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightCheck {
    pub name: String,
    pub passed: bool,
    pub message: Option<String>,
}

/// Result of [`Session::preflight`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub account: AccountInfo,
    pub checks: Vec<PreflightCheck>,
}

impl PreflightReport {
    /// Whether every check passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }
}

/// Which objects `discover` should enumerate. Always scoped to one tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryScope {
    pub org_id: OrgId,
    pub stack_id: Option<StackId>,
    pub env: Option<String>,
}

/// An object found by `discover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Discovered {
    pub resource: ResourceRef,
    pub marker: OwnershipMarker,
    pub external_id: String,
    pub status: Status,
}

/// Start/stop actions for hosts and natively scalable workloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    Start,
    Stop,
    Restart,
}

/// Cost estimate input.
#[derive(Debug, Clone, Default)]
pub struct CostRequest {
    pub specs: Vec<(ResourceKey, ResourceSpec)>,
}

/// How much to trust an estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// One priced line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostLine {
    pub key: ResourceKey,
    /// Hourly price in millionths of a US dollar (integers avoid float drift).
    pub hourly_micro_usd: u64,
    pub note: String,
}

/// A cost estimate with its assumptions, never a bare number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostEstimate {
    pub lines: Vec<CostLine>,
    pub assumptions: Vec<String>,
    pub confidence: Confidence,
    pub price_source: String,
}

impl CostEstimate {
    /// Total hourly cost in micro-USD.
    #[must_use]
    pub fn hourly_micro_usd(&self) -> u64 {
        self.lines.iter().map(|l| l.hourly_micro_usd).sum()
    }
}

/// A cloud (or local runtime) the engine can provision on.
#[async_trait]
pub trait Provider: Send + Sync {
    fn id(&self) -> ProviderId;
    fn api_version(&self) -> ApiVersion;
    /// Static, available without credentials.
    fn capabilities(&self) -> &Capabilities;
    /// How many times the engine's usual deadline an apply of `spec` may need before it is
    /// ready here, when this provider is slower than the engine assumes: a provider that boots
    /// a machine only when something needs it, say. The engine never waits less for this.
    fn patience(&self, _spec: &ResourceSpec) -> u32 {
        1
    }
    /// Version of the `ProviderData` this provider writes.
    fn provider_data_version(&self) -> u32;

    /// Validate the connection and bind credentials. The ONLY way to obtain a [`Session`].
    ///
    /// # Errors
    /// `Unauthenticated`, `PermissionDenied`, `InvalidSpec` (bad connection), `Cancelled`, `Timeout`.
    async fn connect(
        &self,
        conn: &Connection,
        op: &OpContext,
    ) -> Result<Box<dyn Session>, ProviderError>;
}

/// A point a data store can be restored to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backup {
    pub id: String,
    /// RFC 3339, empty while the provider does not report it yet.
    pub created_at: String,
    /// Only a complete restore point can be restored.
    pub complete: bool,
}

/// One line a workload wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    /// Milliseconds since the Unix epoch.
    pub at_ms: i64,
    pub text: String,
}

fn no_restore_points(resource: &ResourceRef) -> ProviderError {
    ProviderError::new(
        ErrorKind::Unsupported,
        format!("{} has no restore points on this provider", resource.key),
    )
}

/// An authenticated, tenant-scoped handle to a provider.
#[async_trait]
pub trait Session: Send + Sync {
    /// Identity, permissions and quotas. No side effects.
    async fn preflight(
        &self,
        req: &PreflightRequest,
        op: &OpContext,
    ) -> Result<PreflightReport, ProviderError>;

    /// Read-only. `None` when the resource does not exist.
    async fn observe(
        &self,
        resource: &ResourceRef,
        op: &OpContext,
    ) -> Result<Option<Observed>, ProviderError>;

    /// Converge ONE resource to `req.spec`. Observe-then-create-or-update, idempotent, non-blocking.
    async fn apply(
        &self,
        req: &ApplyRequest,
        op: &OpContext,
    ) -> Result<ApplyOutcome, ProviderError>;

    /// Delete ONE resource. Deleting an absent resource is `Ok`. Returns once the delete is
    /// accepted; the engine polls `observe` until the object is gone. Shared resources lose this
    /// stack from `shared_by` and are removed only when no owner remains. Adopted resources are
    /// never touched.
    async fn delete(&self, resource: &ResourceRef, op: &OpContext) -> Result<(), ProviderError>;

    /// Enumerate EVERY object carrying a matching marker, including ones missing from state.
    async fn discover(
        &self,
        scope: &DiscoveryScope,
        op: &OpContext,
    ) -> Result<Vec<Discovered>, ProviderError>;

    /// Start, stop or restart a host or natively scalable workload.
    async fn lifecycle(
        &self,
        resource: &ResourceRef,
        action: Lifecycle,
        op: &OpContext,
    ) -> Result<Observed, ProviderError>;

    /// Cost model with assumptions and confidence.
    async fn estimate_cost(
        &self,
        req: &CostRequest,
        op: &OpContext,
    ) -> Result<CostEstimate, ProviderError>;

    /// Start a restore point of a data store. Non-blocking: poll [`Session::backups`].
    /// `Unsupported` when this provider has none for the resource, which is the default.
    async fn back_up(
        &self,
        resource: &ResourceRef,
        _op: &OpContext,
    ) -> Result<Backup, ProviderError> {
        Err(no_restore_points(resource))
    }

    /// The restore points of a data store, newest first.
    async fn backups(
        &self,
        resource: &ResourceRef,
        _op: &OpContext,
    ) -> Result<Vec<Backup>, ProviderError> {
        Err(no_restore_points(resource))
    }

    /// The last `lines` lines (oldest first) a workload wrote in the last six hours. Read only.
    /// `Unsupported` when this provider keeps no logs for it, which is the default.
    async fn logs(
        &self,
        resource: &ResourceRef,
        _lines: u32,
        _op: &OpContext,
    ) -> Result<Vec<LogLine>, ProviderError> {
        Err(ProviderError::new(
            ErrorKind::Unsupported,
            format!("{} has no logs on this provider", resource.key),
        ))
    }

    /// Replace the data of a store with a restore point. Non-blocking and resumable: call again
    /// until it returns `true`.
    async fn restore(
        &self,
        resource: &ResourceRef,
        _backup: &str,
        _op: &OpContext,
    ) -> Result<bool, ProviderError> {
        Err(no_restore_points(resource))
    }
}
