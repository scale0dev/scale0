// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use scale0_provider_sdk::*;
use scale0_spec::{ComputeModel, GpuTier, MachineSize, StoreKind, WorkloadKind};
use std::collections::BTreeMap;

fn net_key() -> ResourceKey {
    ResourceKey::new(ResourceKind::Network, "n")
}

fn workload(model: ComputeModel) -> WorkloadSpec {
    WorkloadSpec {
        solo: None,
        name: "api".into(),
        kind: WorkloadKind::Container,
        compute_model: model,
        image: ImageSource::Image {
            reference: "x".into(),
        },
        command: None,
        release_command: None,
        port: Some(80),
        exposure: Exposure::Private,
        healthcheck: None,
        size: MachineSize::Small,
        instance: None,
        spot: false,
        gpu: None,
        gpu_count: 0,
        min_replicas: 0,
        max_replicas: 1,
        idle_timeout_secs: Some(600),
        schedule: None,
        env: BTreeMap::new(),
        secret_refs: BTreeMap::new(),
        env_from: BTreeMap::new(),
        volumes: vec![],
        network: net_key(),
        host: None,
        registry: None,
        consumes: vec![],
    }
}

fn store(on_host: bool, branching: bool) -> StoreSpec {
    StoreSpec {
        solo: None,
        persistent: true,
        standby: false,
        read_replica: false,
        name: "db".into(),
        kind: StoreKind::Postgres,
        version: None,
        storage_mb: None,
        size: MachineSize::Small,
        extensions: Vec::new(),
        branching,
        shared: false,
        queue_backend: None,
        bucket: None,
        seed_from: None,
        placement: if on_host {
            StorePlacement::OnHost {
                host: ResourceKey::new(ResourceKind::Host, "h"),
            }
        } else {
            StorePlacement::Managed
        },
        network: net_key(),
    }
}

#[test]
fn empty_capabilities_support_nothing() {
    let caps = Capabilities::default();
    assert!(!caps.supports(&ResourceSpec::Workload(workload(ComputeModel::HostAgent))));
    assert!(!caps.supports(&ResourceSpec::Store(store(false, false))));
}

#[test]
fn compute_model_gpu_spot_and_scale_to_zero_are_checked() {
    let mut caps = Capabilities::default();
    caps.compute_models.insert(ComputeModel::HostAgent);
    let w = workload(ComputeModel::HostAgent);
    let reason = caps.check(&ResourceSpec::Workload(w.clone())).unwrap_err();
    assert!(reason.contains("scale-to-zero"), "{reason}");

    caps.scale_to_zero = ScaleToZero::ContainerLevel;
    assert!(caps.supports(&ResourceSpec::Workload(w.clone())));
    assert!(!caps.supports(&ResourceSpec::Workload(workload(
        ComputeModel::ManagedContainer
    ))));

    let mut g = w.clone();
    g.gpu = Some(GpuTier::A10g);
    assert!(
        caps.check(&ResourceSpec::Workload(g.clone()))
            .unwrap_err()
            .contains("GPUs")
    );
    caps.gpu = Some(GpuSupport {
        tiers: [GpuTier::T4].into(),
    });
    assert!(
        caps.check(&ResourceSpec::Workload(g.clone()))
            .unwrap_err()
            .contains("tier")
    );
    caps.gpu = Some(GpuSupport {
        tiers: [GpuTier::A10g].into(),
    });
    assert!(caps.supports(&ResourceSpec::Workload(g)));

    let mut s = w;
    s.spot = true;
    assert!(
        caps.check(&ResourceSpec::Workload(s.clone()))
            .unwrap_err()
            .contains("spot")
    );
    caps.spot = true;
    assert!(caps.supports(&ResourceSpec::Workload(s)));
}

#[test]
fn store_placement_and_branching_are_checked() {
    let mut caps = Capabilities::default();
    caps.stores
        .insert(StoreKind::Postgres, StoreSupport::SelfHostedOnHost);
    assert!(caps.supports(&ResourceSpec::Store(store(true, false))));
    assert!(!caps.supports(&ResourceSpec::Store(store(false, false))));
    assert!(
        caps.check(&ResourceSpec::Store(store(true, true)))
            .unwrap_err()
            .contains("branching")
    );
    caps.db_branching = Branching::CopyOnWrite;
    assert!(caps.supports(&ResourceSpec::Store(store(true, true))));
    caps.stores.insert(StoreKind::Postgres, StoreSupport::Both);
    assert!(caps.supports(&ResourceSpec::Store(store(false, false))));
}

#[test]
fn network_features_are_checked() {
    let mut caps = Capabilities::default();
    let spec = |shared, adopt: Option<&str>| {
        ResourceSpec::Network(NetworkSpec {
            name: "n".into(),
            cidr: None,
            shared,
            adopt: adopt.map(str::to_string),
            multi_zone: false,
        })
    };
    assert!(!caps.supports(&spec(false, None)));
    caps.network.isolated = true;
    assert!(caps.supports(&spec(false, None)));
    assert!(!caps.supports(&spec(true, None)));
    assert!(!caps.supports(&spec(false, Some("ext-1"))));
    caps.network.shared_mesh = true;
    caps.network.adopt_existing = true;
    assert!(caps.supports(&spec(true, Some("ext-1"))));
}

#[test]
fn spec_helpers() {
    let net = ResourceSpec::Network(NetworkSpec {
        name: "n".into(),
        cidr: None,
        shared: true,
        adopt: Some("x".into()),
        multi_zone: false,
    });
    assert!(net.is_shared());
    assert_eq!(net.adopted_id(), Some("x"));
    assert_eq!(net.kind(), ResourceKind::Network);
    assert_eq!(
        Exposure::public(vec![443, 80, 80]),
        Exposure::Public {
            ports: vec![80, 443]
        }
    );
}

#[test]
fn error_defaults_and_display() {
    let e = ProviderError::new(ErrorKind::Throttled, "slow down")
        .for_resource(&ResourceKey::new(ResourceKind::Host, "h"));
    assert!(matches!(e.retry, RetryHint::Backoff(_)));
    assert_eq!(e.to_string(), "throttled: slow down (host/h)");
    assert_eq!(ProviderError::internal("x").retry, RetryHint::Never);
    assert_eq!(
        ErrorKind::Unauthenticated.default_retry(),
        RetryHint::AfterRefresh
    );
}
