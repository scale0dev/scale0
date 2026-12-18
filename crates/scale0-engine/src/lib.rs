//! scale0 engine: planner, state and executor over the provider contract.
//!
//! Cloud-agnostic by construction: it only knows `scale0-provider-sdk` vocabulary.

pub mod backends;
pub mod error;
pub mod state;

pub use backends::{LocalFileBackend, MemoryBackend};
pub use error::{EngineError, LeakReport, LeakedObject, PlanError, StateError};
pub use state::{
    Lifecycle, LockGuard, LockHolder, ResourceRecord, STATE_SCHEMA_VERSION, StackState,
    StateBackend, StateId, StoredError,
};
