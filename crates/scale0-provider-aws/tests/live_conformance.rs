// SPDX-License-Identifier: BUSL-1.1
//! AWS-001/011: the FULL conformance suite against real AWS in the sandbox, nothing skipped.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::AwsLiveHarness;
use scale0_provider_conformance::run_all;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live AWS sandbox: run with --ignored and SCALE0_SANDBOX_BUCKET"]
async fn aws_provider_passes_every_requirement_live() {
    let h = AwsLiveHarness::connect("live").await;
    assert!(
        h.agent_binary.is_some(),
        "SCALE0_HOST_AGENT must point at the linux host agent binary"
    );
    let report = run_all(&h).await;
    for r in &report.results {
        eprintln!("{} {:?}", r.id, r.outcome);
    }
    // A requirement for a capability the provider does not declare (adopt, shared networks)
    // is not applicable; anything else skipped means the live harness is incomplete.
    let skipped: Vec<_> = report
        .skipped()
        .iter()
        .filter(|r| match &r.outcome {
            scale0_provider_conformance::Outcome::Skip(why) => !why.contains("does not declare"),
            _ => true,
        })
        .map(|r| r.id)
        .collect();
    assert!(
        skipped.is_empty(),
        "nothing may be skipped live: {skipped:?}"
    );
    report.into_result().unwrap();
}
