// SPDX-License-Identifier: BUSL-1.1
//! DOK-002: the same suite against a real Docker engine.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::live::LiveHarness;
use scale0_provider_conformance::{Outcome, run_all};

#[tokio::test]
async fn docker_provider_passes_every_requirement_live() {
    let Some(h) = LiveHarness::connect().await else {
        panic!("no Docker engine is reachable; start Docker to run the live suite");
    };
    h.cleanup_suite_objects().await;
    let report = run_all(&h).await;
    h.cleanup_suite_objects().await;
    for r in &report.results {
        eprintln!("{} {:?}", r.id, r.outcome);
    }
    let skipped: Vec<_> = report.skipped().iter().map(|r| r.id).collect();
    eprintln!("skipped (need fault injection or simulated latency): {skipped:?}");
    let report = report.into_result().unwrap();
    // Only cases that need engine fault injection or simulated latency may be skipped.
    for id in &skipped {
        assert!(
            ["PRV-002", "PRV-009", "PRV-010", "PRV-011"].contains(id),
            "{id} must not be skipped on a real engine"
        );
    }
    let passed = report
        .results
        .iter()
        .filter(|r| r.outcome == Outcome::Pass)
        .count();
    assert_eq!(passed + skipped.len(), 18);
}
