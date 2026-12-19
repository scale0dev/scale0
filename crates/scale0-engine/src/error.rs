// SPDX-License-Identifier: BUSL-1.1
//! Engine and state errors.

use crate::state::LockHolder;
use scale0_provider_sdk::{PreflightCheck, ProviderError, ResourceKey};
use scale0_spec::SpecError;
use thiserror::Error;

/// Errors from a [`crate::StateBackend`].
#[derive(Debug, Error)]
pub enum StateError {
    /// Someone else saved since we loaded (stale serial).
    #[error("state conflict: expected serial {expected}, found {found}")]
    Conflict { expected: u64, found: u64 },
    /// Another operation holds the stack lock.
    #[error("stack is locked by {0}")]
    Locked(Box<LockHolder>),
    /// Storage I/O failed.
    #[error("state I/O error: {0}")]
    Io(String),
    /// State could not be encoded.
    #[error("state serialization error: {0}")]
    Serialization(String),
    /// Stored state is unreadable.
    #[error("state is corrupt: {0}")]
    Corrupt(String),
}

/// A configuration cannot be turned into a plan.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PlanError {
    /// The provider cannot realize something the config asks for.
    #[error("{provider} cannot realize {key}: {reason}")]
    Unsupported {
        provider: String,
        key: ResourceKey,
        reason: String,
    },
    /// The config asks for something the chosen mode forbids.
    #[error("invalid for mode `{mode}`: {reason}")]
    ModeConflict { mode: String, reason: String },
    /// The provider does not serve this region.
    #[error("{provider} does not support region `{region}`")]
    Region { provider: String, region: String },
    /// Dependencies form a cycle.
    #[error("dependency cycle involving {0}")]
    Cycle(ResourceKey),
    /// A resource depends on one that does not exist.
    #[error("{key} depends on {missing}, which is not part of the stack")]
    MissingDependency {
        key: ResourceKey,
        missing: ResourceKey,
    },
    /// Spec could not be hashed.
    #[error("internal planning error: {0}")]
    Internal(String),
}

/// A destroy finished but cloud objects remain (a P0 condition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakReport {
    pub leaked: Vec<LeakedObject>,
}

/// One object that survived destroy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakedObject {
    pub key: ResourceKey,
    pub external_id: String,
    pub stack_id: String,
}

/// Run-level failures. Node-level failures are reported in the run report instead.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error(transparent)]
    State(#[from] StateError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Spec(#[from] SpecError),
    /// The provider rejected the connection or a run-level call.
    #[error("provider error: {0}")]
    Provider(ProviderError),
    /// Preflight found problems; nothing was changed.
    #[error("preflight failed: {}", .0.iter().map(|c| match &c.message { Some(m) => format!("{} ({m})", c.name), None => c.name.clone() }).collect::<Vec<_>>().join("; "))]
    PreflightFailed(Vec<PreflightCheck>),
    /// Destructive actions on a protected environment need the plan digest as confirmation.
    #[error(
        "confirmation required for destructive actions ({keys:?}); re-run with confirmation token {digest}"
    )]
    ConfirmationRequired {
        digest: String,
        keys: Vec<ResourceKey>,
    },
    /// The state belongs to another provider.
    #[error("state belongs to provider `{found}`, not `{expected}`")]
    ProviderMismatch { expected: String, found: String },
    /// Destroy finished with objects left behind.
    #[error("destroy left {} cloud object(s) behind", .0.leaked.len())]
    Leak(LeakReport),
    /// A build context could not be read.
    #[error("{0}")]
    BuildContext(String),
    /// A secret reference could not be resolved (no values in the message).
    #[error("secret resolution failed: {0}")]
    SecretResolve(String),
    /// The run was cancelled.
    #[error("operation cancelled")]
    Cancelled,
    /// A generated secret could not be stored.
    #[error("secret storage failed: {0}")]
    Secret(String),
}

impl From<ProviderError> for EngineError {
    fn from(e: ProviderError) -> Self {
        Self::Provider(e)
    }
}
