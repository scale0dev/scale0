// SPDX-License-Identifier: BUSL-1.1
//! What AWS does not offer yet is refused from the declared capabilities, so the planner fails
//! before any cloud call (PlanError::Unsupported) instead of half way through a deploy.
#![allow(clippy::unwrap_used)]

use scale0_provider_aws::provider::capabilities;
use scale0_provider_conformance::samples;
use scale0_provider_sdk::ResourceSpec;
use scale0_spec::{ComputeModel, GpuTier};

#[test]
fn gpu_hosts_spot_and_managed_containers_are_refused() {
    let caps = capabilities();
    assert!(caps.check(&ResourceSpec::Host(samples::host())).is_ok());

    let mut gpu = samples::host();
    gpu.gpu = Some(GpuTier::T4);
    gpu.gpu_count = 1;
    let why = caps.check(&ResourceSpec::Host(gpu)).unwrap_err();
    assert!(why.to_lowercase().contains("gpu"), "{why}");

    let mut spot = samples::host();
    spot.spot = true;
    assert!(caps.check(&ResourceSpec::Host(spot)).is_err());

    let managed = samples::workload("web", ComputeModel::ManagedContainer);
    assert!(caps.check(&ResourceSpec::Workload(managed)).is_err());
}
