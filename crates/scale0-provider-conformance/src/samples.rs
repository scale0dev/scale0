// SPDX-License-Identifier: Apache-2.0
//! Representative specs used by the suite and by engine tests.

use scale0_provider_sdk::{
    Exposure, HostSpec, ImageSource, IngressSpec, NetworkSpec, RegistrySpec, ResourceKey,
    ResourceKind, ResourceSpec, StorePlacement, StoreSpec, VolumeMount, VolumeSpec, WorkloadSpec,
};
use scale0_spec::{ComputeModel, GpuTier, MachineSize, StoreKind, WorkloadKind};
use std::collections::BTreeMap;

/// `network/net`
#[must_use]
pub fn net_key() -> ResourceKey {
    ResourceKey::new(ResourceKind::Network, "net")
}

/// `host/h`
#[must_use]
pub fn host_key() -> ResourceKey {
    ResourceKey::new(ResourceKind::Host, "h")
}

fn key(kind: ResourceKind, name: &str) -> ResourceKey {
    ResourceKey::new(kind, name)
}

/// A private network spec.
#[must_use]
pub fn network(name: &str) -> NetworkSpec {
    NetworkSpec {
        name: name.into(),
        cidr: Some("10.20.0.0/16".into()),
        shared: false,
        adopt: None,
        multi_zone: false,
    }
}

/// A host spec on `net/net`.
#[must_use]
pub fn host() -> HostSpec {
    HostSpec {
        name: "h".into(),
        network: net_key(),
        size: MachineSize::Small,
        instance: None,
        spot: false,
        gpu: None,
        gpu_count: 0,
        disk_mb: 20 * 1024,
        public: true,
    }
}

/// A store spec.
#[must_use]
pub fn store(name: &str, kind: StoreKind, placement: StorePlacement) -> StoreSpec {
    StoreSpec {
        solo: None,
        persistent: true,
        standby: false,
        read_replica: false,
        name: name.into(),
        kind,
        version: None,
        storage_mb: Some(1024),
        size: MachineSize::Small,
        extensions: Vec::new(),
        branching: false,
        shared: false,
        queue_backend: None,
        bucket: None,
        seed_from: None,
        placement,
        network: net_key(),
    }
}

/// A private workload spec on `net/net`.
#[must_use]
pub fn workload(name: &str, model: ComputeModel) -> WorkloadSpec {
    WorkloadSpec {
        solo: None,
        name: name.into(),
        kind: WorkloadKind::Container,
        compute_model: model,
        image: ImageSource::Image {
            reference: "example/app:1".into(),
        },
        command: None,
        release_command: None,
        port: Some(8080),
        exposure: Exposure::Private,
        healthcheck: Some("/health".into()),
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
        host: (model == ComputeModel::HostAgent).then(host_key),
        registry: None,
        consumes: vec![],
    }
}

/// A full dependency-ordered stack: network, registry, host, volume, two stores, workload, ingress.
#[must_use]
pub fn standard_stack() -> Vec<(ResourceKey, ResourceSpec)> {
    let vol = key(ResourceKind::Volume, "data");
    let db = key(ResourceKind::Store, "db");
    let cache = key(ResourceKind::Store, "cache");
    let reg = key(ResourceKind::Registry, "reg");
    let api = key(ResourceKind::Workload, "api");
    let mut w = workload("api", ComputeModel::HostAgent);
    w.exposure = Exposure::public(vec![8080]);
    w.registry = Some(reg.clone());
    w.consumes = vec![db.clone(), cache.clone()];
    w.volumes = vec![VolumeMount {
        volume: vol.clone(),
        mount: "/data".into(),
    }];
    vec![
        (net_key(), ResourceSpec::Network(network("net"))),
        (
            reg,
            ResourceSpec::Registry(RegistrySpec {
                name: "reg".into(),
                keep_last: 10,
                builder: false,
            }),
        ),
        (host_key(), ResourceSpec::Host(host())),
        (
            vol,
            ResourceSpec::Volume(VolumeSpec {
                name: "data".into(),
                size_mb: 1024,
                attach_to: host_key(),
            }),
        ),
        (
            db,
            ResourceSpec::Store(store(
                "db",
                StoreKind::Postgres,
                StorePlacement::OnHost { host: host_key() },
            )),
        ),
        (
            cache,
            ResourceSpec::Store(store("cache", StoreKind::Redis, StorePlacement::Managed)),
        ),
        (api.clone(), ResourceSpec::Workload(w)),
        (
            key(ResourceKind::Ingress, "api"),
            ResourceSpec::Ingress(IngressSpec {
                name: "api".into(),
                target: api,
                port: 8080,
                domains: vec![],
                default_domain: true,
                tls: true,
            }),
        ),
    ]
}

/// Extra specs that exercise individual capabilities. Each depends only on the standard stack.
#[must_use]
pub fn capability_variants() -> Vec<(ResourceKey, ResourceSpec)> {
    let mut variants = Vec::new();
    let mut gpu = workload("gpu-job", ComputeModel::HostAgent);
    gpu.gpu = Some(GpuTier::A100);
    gpu.gpu_count = 1;
    variants.push((
        key(ResourceKind::Workload, "gpu-job"),
        ResourceSpec::Workload(gpu),
    ));
    let mut spot = workload("spot-job", ComputeModel::HostAgent);
    spot.spot = true;
    variants.push((
        key(ResourceKind::Workload, "spot-job"),
        ResourceSpec::Workload(spot),
    ));
    variants.push((
        key(ResourceKind::Workload, "managed"),
        ResourceSpec::Workload(workload("managed", ComputeModel::ManagedContainer)),
    ));
    for (name, kind) in [
        ("q", StoreKind::Queue),
        ("s", StoreKind::Storage),
        ("pg-managed", StoreKind::Postgres),
    ] {
        variants.push((
            key(ResourceKind::Store, name),
            ResourceSpec::Store(store(name, kind, StorePlacement::Managed)),
        ));
    }
    let mut branching = store(
        "branching",
        StoreKind::Postgres,
        StorePlacement::OnHost { host: host_key() },
    );
    branching.branching = true;
    variants.push((
        key(ResourceKind::Store, "branching"),
        ResourceSpec::Store(branching),
    ));
    variants
}
