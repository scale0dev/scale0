// SPDX-License-Identifier: BUSL-1.1
//! DOK-002: the FULL conformance suite against a real Docker engine, nothing skipped.
//!
//! Faults, simulated latency and armed scenarios are applied by a decorator around the real
//! engine ([`common::live::FaultyBackend`]); the engine still does the work (and, for
//! `FailAfter`, really performs the operation whose answer is then "lost").
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::live::FaultyLiveHarness;
use scale0_provider_conformance::{Outcome, run_all};

#[tokio::test]
async fn docker_provider_passes_every_requirement_live() {
    let Some(h) = FaultyLiveHarness::connect().await else {
        panic!("no Docker engine is reachable; start Docker to run the live suite");
    };
    h.live.cleanup_suite_objects().await;
    let report = run_all(&h).await;
    h.live.cleanup_suite_objects().await;
    for r in &report.results {
        eprintln!("{} {:?}", r.id, r.outcome);
    }
    let skipped: Vec<_> = report.skipped().iter().map(|r| r.id).collect();
    assert!(
        skipped.is_empty(),
        "nothing may be skipped live: {skipped:?}"
    );
    let report = report.into_result().unwrap();
    let passed = report
        .results
        .iter()
        .filter(|r| r.outcome == Outcome::Pass)
        .count();
    assert_eq!(passed, 18);
}
