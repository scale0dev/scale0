// SPDX-License-Identifier: Apache-2.0
//! Deterministic fault injection for provider calls.
//!
//! Every provider call (connect, preflight, observe, apply, delete, discover, lifecycle,
//! estimate) increments one counter. A [`FaultPlan`] fires at an exact call number, so tests can
//! sweep "a failure after every call" exhaustively.

use scale0_provider_sdk::{ErrorKind, ProviderError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// What happens when the planned call is reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultMode {
    /// The call fails before having any effect.
    ErrorBefore(ErrorKind),
    /// The effect happens, then the call reports an error (the response was lost).
    ErrorAfter(ErrorKind),
    /// The process dies before the call has any effect; all later calls fail until [`FaultInjector::revive`].
    CrashBefore,
    /// The process dies right after the call's effect.
    CrashAfter,
}

/// When and how to fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultPlan {
    /// 1-based call number, counted from the last [`FaultInjector::reset`].
    pub at_call: u64,
    pub mode: FaultMode,
}

/// What a provider should do for the current call.
#[derive(Debug)]
pub enum Decision {
    Proceed,
    /// Fail without performing the effect.
    FailBefore(ProviderError),
    /// Perform the effect, then fail.
    FailAfter(ProviderError),
}

#[derive(Debug, Default)]
struct State {
    calls: u64,
    plan: Option<FaultPlan>,
    dead: bool,
}

/// Shared handle; cloning shares the same counter and plan.
#[derive(Debug, Clone, Default)]
pub struct FaultInjector {
    state: Arc<Mutex<State>>,
}

fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl FaultInjector {
    /// A disarmed injector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Zero the call counter and clear any plan; the process is alive again.
    pub fn reset(&self) {
        let mut s = lock(&self.state);
        *s = State::default();
    }

    /// Arm a plan relative to the current counter (`at_call` counts from the next call).
    pub fn arm(&self, plan: FaultPlan) {
        let mut s = lock(&self.state);
        s.calls = 0;
        s.dead = false;
        s.plan = Some(plan);
    }

    /// Bring a crashed process back (keeps the counter).
    pub fn revive(&self) {
        let mut s = lock(&self.state);
        s.dead = false;
        s.plan = None;
    }

    /// Calls observed since the last reset/arm.
    #[must_use]
    pub fn calls(&self) -> u64 {
        lock(&self.state).calls
    }

    /// Whether a crash fault fired and the process has not been revived.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        lock(&self.state).dead
    }

    /// Called by a provider at the start of every call.
    #[must_use]
    pub fn next(&self) -> Decision {
        let mut s = lock(&self.state);
        s.calls += 1;
        if s.dead {
            return Decision::FailBefore(crashed());
        }
        let fire = s.plan.as_ref().is_some_and(|p| p.at_call == s.calls);
        if !fire {
            return Decision::Proceed;
        }
        let Some(plan) = s.plan.take() else {
            return Decision::Proceed;
        };
        match plan.mode {
            FaultMode::ErrorBefore(kind) => {
                Decision::FailBefore(ProviderError::new(kind, "injected fault (before effect)"))
            }
            FaultMode::ErrorAfter(kind) => {
                Decision::FailAfter(ProviderError::new(kind, "injected fault (after effect)"))
            }
            FaultMode::CrashBefore => {
                s.dead = true;
                Decision::FailBefore(crashed())
            }
            FaultMode::CrashAfter => {
                s.dead = true;
                Decision::FailAfter(crashed())
            }
        }
    }
}

fn crashed() -> ProviderError {
    ProviderError::new(ErrorKind::Internal, "injected crash: process is dead")
}
