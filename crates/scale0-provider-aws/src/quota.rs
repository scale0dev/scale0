// SPDX-License-Identifier: BUSL-1.1
//! Read-only account limits, for callers that decide whether work can be admitted.

use aws_config::{BehaviorVersion, Region};

/// Quota code of "Running On-Demand G and VT instances", counted in vCPUs.
const G_AND_VT_VCPUS: &str = "L-DB2E81BA";

/// vCPUs of GPU instances the account may run in `region`, using the ambient credentials.
/// `None` when the quota cannot be read.
pub async fn gpu_vcpus(region: &str) -> Option<u32> {
    let cfg = aws_config::defaults(BehaviorVersion::latest())
        .region(Region::new(region.to_string()))
        .load()
        .await;
    let out = aws_sdk_servicequotas::Client::new(&cfg)
        .get_service_quota()
        .service_code("ec2")
        .quota_code(G_AND_VT_VCPUS)
        .send()
        .await
        .inspect_err(|e| {
            tracing::warn!(
                error = %aws_sdk_servicequotas::error::DisplayErrorContext(e),
                "reading the GPU quota failed"
            );
        })
        .ok()?;
    out.quota
        .and_then(|q| q.value)
        .map(|v| v.max(0.0).floor() as u32)
}
