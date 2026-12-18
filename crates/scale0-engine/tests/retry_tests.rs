// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! ENG-S-008: the retry policy is a pure table over (ErrorKind, RetryHint, attempt).

use scale0_engine::{RetryDecision, RetryPolicy};
use scale0_provider_sdk::{ErrorKind, ProviderError, RetryHint};
use std::time::Duration;

fn p() -> RetryPolicy {
    RetryPolicy::default()
}

#[test]
fn backoff_kinds_retry_until_the_attempt_limit() {
    for kind in [
        ErrorKind::Transient,
        ErrorKind::Throttled,
        ErrorKind::Timeout,
        ErrorKind::DependencyViolation,
    ] {
        let e = ProviderError::new(kind.clone(), "x");
        for attempt in 1..5 {
            assert!(
                matches!(p().decide(&e, attempt, false), RetryDecision::Retry(_)),
                "{kind:?} #{attempt}"
            );
        }
        assert_eq!(p().decide(&e, 5, false), RetryDecision::Fail, "{kind:?}");
    }
}

#[test]
fn permanent_kinds_never_retry() {
    for kind in [
        ErrorKind::PermissionDenied { missing: vec![] },
        ErrorKind::NotFound,
        ErrorKind::Conflict,
        ErrorKind::QuotaExceeded {
            quota: "q".into(),
            hint_url: None,
        },
        ErrorKind::InvalidSpec,
        ErrorKind::Unsupported,
        ErrorKind::Cancelled,
        ErrorKind::Internal,
    ] {
        let e = ProviderError::new(kind.clone(), "x");
        assert_eq!(p().decide(&e, 1, true), RetryDecision::Fail, "{kind:?}");
    }
}

#[test]
fn capacity_falls_back_once_then_fails() {
    let e = ProviderError::new(ErrorKind::CapacityUnavailable, "x");
    assert_eq!(p().decide(&e, 1, true), RetryDecision::Fallback);
    assert_eq!(p().decide(&e, 1, false), RetryDecision::Fail);
}

#[test]
fn credentials_are_refreshed_once() {
    let e = ProviderError::new(ErrorKind::Unauthenticated, "x");
    assert_eq!(
        p().decide(&e, 1, false),
        RetryDecision::Retry(Duration::ZERO)
    );
    assert_eq!(p().decide(&e, 2, false), RetryDecision::Fail);
}

#[test]
fn the_providers_hint_overrides_the_kind_default() {
    let never = ProviderError::new(ErrorKind::Transient, "x").with_retry(RetryHint::Never);
    assert_eq!(p().decide(&never, 1, false), RetryDecision::Fail);
    let now = ProviderError::new(ErrorKind::Internal, "x").with_retry(RetryHint::Immediate);
    assert_eq!(
        p().decide(&now, 1, false),
        RetryDecision::Retry(Duration::ZERO)
    );
}

#[test]
fn backoff_grows_respects_the_hint_and_is_capped_and_deterministic() {
    let e = ProviderError::new(ErrorKind::Throttled, "x");
    let d = |a| match p().decide(&e, a, false) {
        RetryDecision::Retry(d) => d,
        other => panic!("{other:?}"),
    };
    assert!(d(2) > d(1) && d(3) > d(2));
    assert_eq!(d(3), d(3), "jitter must be reproducible");
    let hinted = ProviderError::new(ErrorKind::Throttled, "x")
        .with_retry(RetryHint::Backoff(Duration::from_secs(10)));
    match p().decide(&hinted, 1, false) {
        RetryDecision::Retry(d) => assert!(d >= Duration::from_secs(10)),
        other => panic!("{other:?}"),
    }
    let capped = RetryPolicy {
        max_attempts: 100,
        ..RetryPolicy::default()
    };
    match capped.decide(&e, 50, false) {
        RetryDecision::Retry(d) => assert!(d <= Duration::from_secs(40), "{d:?}"),
        other => panic!("{other:?}"),
    }
}
