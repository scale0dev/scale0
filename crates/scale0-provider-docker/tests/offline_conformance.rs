// SPDX-License-Identifier: BUSL-1.1
//! DOK-001: the Docker provider over the in-memory engine passes all 18 PRV cases, none skipped.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::MemoryHarness;
use scale0_provider_conformance::{Outcome, run_all};

#[tokio::test(start_paused = true)]
async fn docker_provider_passes_every_requirement_offline() {
    let h = MemoryHarness::new();
    let report = run_all(&h).await;
    for r in &report.results {
        eprintln!("{} {:?}", r.id, r.outcome);
    }
    assert!(
        report.skipped().is_empty(),
        "skipped: {:?}",
        report.skipped()
    );
    let report = report.into_result().unwrap();
    assert_eq!(report.results.len(), 18);
    assert!(report.results.iter().all(|r| r.outcome == Outcome::Pass));
}
