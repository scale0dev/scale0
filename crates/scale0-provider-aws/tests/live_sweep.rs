// SPDX-License-Identifier: BUSL-1.1
//! Live maintenance: removes everything the test tenants (`org-*`) left behind. Run it
//! explicitly (`-- --ignored`) after an aborted live run; it never touches other objects.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::AwsLiveHarness;
use scale0_provider_conformance::ProviderHarness;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "maintenance: sweeps leftovers of aborted live runs"]
async fn sweep_leftover_test_tenants() {
    let h = AwsLiveHarness::connect("sweep").await;
    h.between_runs();
}
