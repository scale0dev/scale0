// SPDX-License-Identifier: BUSL-1.1
//! scale0 engine: planner, state and executor over the provider contract.
//!
//! Cloud-agnostic by construction: it only knows `scale0-provider-sdk` vocabulary.

pub mod backend_suite;
pub mod backends;
pub mod contexts;
pub mod engine;
pub mod error;
pub mod events;
pub mod plan;
pub mod policy;
pub mod retry;
pub mod state;

pub use backends::{LocalFileBackend, MemoryBackend};
pub use engine::{
    Drift, DriftKind, Engine, EngineConfig, NodeStatus, RunOptions, RunOutcome, RunReport, Target,
    destroy_token, restore_token,
};
pub use error::{EngineError, LeakReport, LeakedObject, PlanError, StateError};
pub use events::{EngineEvent, EventSink, MemorySecretSink, NullSink, SecretSink, VecSink};
pub use plan::{Action, Plan, PlanStep, expand, plan};
pub use retry::{RetryDecision, RetryPolicy};
pub use state::{
    Lifecycle, LockGuard, LockHolder, ResourceRecord, STATE_SCHEMA_VERSION, StackState,
    StateBackend, StateId, StoredError,
};
