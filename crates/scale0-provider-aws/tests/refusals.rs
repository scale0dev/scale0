// SPDX-License-Identifier: BUSL-1.1
//! What AWS does not offer yet is refused from the declared capabilities, so the planner fails
//! before any cloud call (PlanError::Unsupported) instead of half way through a deploy.
#![allow(clippy::unwrap_used)]

use scale0_provider_aws::capability;
use scale0_provider_aws::provider::capabilities;
use scale0_provider_conformance::samples;
use scale0_provider_sdk::ResourceSpec;
use scale0_spec::{ComputeModel, GpuTier};

#[test]
fn prod001_gpu_and_spot_hosts_are_refused() {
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
    assert!(caps.check(&ResourceSpec::Workload(managed)).is_ok());
}

#[test]
fn prod010_a_connection_without_containers_is_refused() {
    let managed = ResourceSpec::Workload(samples::workload("web", ComputeModel::ManagedContainer));
    let granted = ["compute", "registry", "postgres", "domains"]
        .map(String::from)
        .into();
    let lacking = capability::missing(Some(&granted), [&managed]);
    assert_eq!(lacking.into_iter().collect::<Vec<_>>(), ["containers"]);
    assert!(capability::remediation("containers").contains("`containers`"));
}
