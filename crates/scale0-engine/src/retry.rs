// SPDX-License-Identifier: BUSL-1.1
//! Retry policy: a pure table over `(ErrorKind, RetryHint, attempt)` (ENG-02 §4).

use scale0_provider_sdk::{ErrorKind, ProviderError, RetryHint};
use std::time::Duration;

/// What to do after a failed provider call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    /// Wait, then call again.
    Retry(Duration),
    /// Try the planner-declared fallback (for example spot -> on-demand) once.
    Fallback,
    /// Fail the node.
    Fail,
}

/// Tunable retry behaviour.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Total attempts for backoff-style errors (the first call counts).
    pub max_attempts: u32,
    /// Attempts allowed after a credential refresh.
    pub refresh_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            refresh_attempts: 1,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(30),
        }
    }
}

impl RetryPolicy {
    /// Zero delays, for tests.
    #[must_use]
    pub fn immediate() -> Self {
        Self {
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            ..Self::default()
        }
    }

    /// Decide what to do about `err` after `attempt` calls (1-based) have failed.
    ///
    /// `can_fall_back` is true when the node has an unused fallback.
    #[must_use]
    pub fn decide(&self, err: &ProviderError, attempt: u32, can_fall_back: bool) -> RetryDecision {
        match err.kind {
            ErrorKind::CapacityUnavailable if can_fall_back => return RetryDecision::Fallback,
            ErrorKind::Cancelled => return RetryDecision::Fail,
            _ => {}
        }
        match err.retry {
            RetryHint::Never => RetryDecision::Fail,
            RetryHint::Immediate => {
                if attempt < self.max_attempts {
                    RetryDecision::Retry(Duration::ZERO)
                } else {
                    RetryDecision::Fail
                }
            }
            RetryHint::Backoff(hint) => {
                if attempt >= self.max_attempts {
                    return RetryDecision::Fail;
                }
                RetryDecision::Retry(self.backoff(hint, attempt))
            }
            RetryHint::AfterRefresh => {
                if attempt <= self.refresh_attempts {
                    RetryDecision::Retry(Duration::ZERO)
                } else {
                    RetryDecision::Fail
                }
            }
        }
    }

    /// Exponential delay, at least the provider's hint, capped, with deterministic jitter.
    fn backoff(&self, hint: Duration, attempt: u32) -> Duration {
        let exp = self
            .base_delay
            .saturating_mul(2u32.saturating_pow(attempt.saturating_sub(1)));
        let delay = exp.max(hint).min(self.max_delay.max(hint));
        if self.max_delay.is_zero() {
            return Duration::ZERO;
        }
        // Up to +25% jitter derived from the attempt number: reproducible in tests.
        let jitter_pct = u64::from(attempt.wrapping_mul(2_654_435_761) % 26);
        delay + delay / 100 * u32::try_from(jitter_pct).unwrap_or(0)
    }
}
