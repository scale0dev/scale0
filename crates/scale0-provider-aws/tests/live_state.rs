// SPDX-License-Identifier: BUSL-1.1
//! AWS-016 live: the S3 backend passes the shared StateBackend conformance suite in the sandbox.
//! Needs `AWS_PROFILE=scale0-sandbox` and `SCALE0_SANDBOX_BUCKET`.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use scale0_engine::backend_suite::{self, SuiteOptions};
use scale0_provider_aws::s3_state::S3Backend;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live AWS sandbox: run with --ignored and SCALE0_SANDBOX_BUCKET"]
async fn s3_backend_passes_the_state_backend_suite() {
    let live = common::live().await;
    let prefix = format!("tests/{}", uuid::Uuid::now_v7().simple());
    let backend: Arc<dyn scale0_engine::StateBackend> = Arc::new(S3Backend::new(
        live.clients.s3.clone(),
        live.bucket.clone(),
        prefix.clone(),
    ));
    let result = backend_suite::run(
        backend,
        "s3suite",
        SuiteOptions {
            expiring_locks: true,
            short_ttl: Duration::from_secs(3),
        },
    )
    .await;
    common::purge_prefix(&live, &prefix).await;
    result.unwrap();
}
