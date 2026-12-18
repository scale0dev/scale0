// SPDX-License-Identifier: BUSL-1.1
//! State model and the pluggable persistence port (ENG-02 §2, ADR-0015).

use crate::error::StateError;
use async_trait::async_trait;
use scale0_provider_sdk::{
    Observed, OrgId, OwnershipMode, ProviderId, ResourceKey, ResourceSpec, StackId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;
use time::OffsetDateTime;

/// Current persisted schema version.
pub const STATE_SCHEMA_VERSION: u32 = 1;

/// Lifecycle of one tracked resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    /// Recorded before the first cloud call (write-ahead).
    Intent,
    Creating,
    Ready,
    Updating,
    Deleting,
    Failed,
    /// Found in the cloud but missing from state.
    Orphaned,
}

/// An error kept in state for later display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredError {
    pub kind: String,
    pub message: String,
}

/// Everything the engine knows about one resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRecord {
    pub key: ResourceKey,
    pub lifecycle: Lifecycle,
    /// Hash of the last *requested* spec (not of what the cloud reports).
    pub spec_hash: String,
    pub desired_spec: Option<ResourceSpec>,
    pub observed: Option<Observed>,
    pub depends_on: Vec<ResourceKey>,
    pub ownership: OwnershipMode,
    /// Bring-your-own resource: never modified or deleted.
    pub adopted: bool,
    pub shared: bool,
    /// The operation that last touched this record.
    pub op_id: Option<String>,
    /// A fallback spec (for example on-demand instead of spot) was used.
    pub fallback_used: bool,
    pub last_error: Option<StoredError>,
}

/// Persisted state of one stack environment. Never contains secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackState {
    pub schema_version: u32,
    pub stack_id: StackId,
    pub org_id: OrgId,
    pub env: String,
    pub provider: ProviderId,
    pub region: String,
    /// Monotonic; used for compare-and-swap.
    pub serial: u64,
    pub resources: BTreeMap<ResourceKey, ResourceRecord>,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl StackState {
    /// An empty state.
    #[must_use]
    pub fn empty(
        stack_id: StackId,
        org_id: OrgId,
        env: impl Into<String>,
        provider: ProviderId,
        region: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            stack_id,
            org_id,
            env: env.into(),
            provider,
            region: region.into(),
            serial: 0,
            resources: BTreeMap::new(),
            updated_at: OffsetDateTime::now_utc(),
        }
    }
}

/// Identifies one stored state (for example `acme-api-prod`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StateId(String);

impl StateId {
    /// Build an id. Only `[A-Za-z0-9._-]` is kept so it is safe as a file name.
    #[must_use]
    pub fn new(raw: &str) -> Self {
        Self(
            raw.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect(),
        )
    }

    /// The sanitized id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who holds a lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockHolder {
    pub op_id: String,
    pub operation: String,
    pub pid: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub acquired_at: OffsetDateTime,
}

impl fmt::Display for LockHolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "operation `{}` ({}) pid {} since {}",
            self.operation, self.op_id, self.pid, self.acquired_at
        )
    }
}

/// A held lock. Dropping it releases the lock.
pub trait LockGuard: Send + Sync {
    /// Who holds it.
    fn holder(&self) -> &LockHolder;

    /// Test support: behave as a process that died while holding the lock (no release, no
    /// renewal). Backends with background renewal must stop it here.
    #[doc(hidden)]
    fn simulate_crash(self: Box<Self>) {
        std::mem::forget(self);
    }
}

/// Persistence port for stack state. Implementations must provide compare-and-swap and a lock.
#[async_trait]
pub trait StateBackend: Send + Sync {
    /// Load the current state, if any.
    async fn load(&self, id: &StateId) -> Result<Option<StackState>, StateError>;

    /// Store `state` if the stored serial equals `expected_serial` (0 when absent). Returns the
    /// new serial (`expected_serial + 1`).
    async fn save(
        &self,
        id: &StateId,
        state: &StackState,
        expected_serial: u64,
    ) -> Result<u64, StateError>;

    /// Take the exclusive lock, failing fast with [`StateError::Locked`] when someone holds it.
    /// `ttl` bounds how long a lock without heartbeat is honored by backends that cannot detect
    /// dead holders themselves (the local backend can, via OS locks).
    async fn lock(
        &self,
        id: &StateId,
        holder: &LockHolder,
        ttl: Duration,
    ) -> Result<Box<dyn LockGuard>, StateError>;
}
