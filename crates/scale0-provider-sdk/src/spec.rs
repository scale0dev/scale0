// SPDX-License-Identifier: Apache-2.0
//! Desired resource specs: portable intent, no cloud nouns.

use crate::ids::{ResourceKey, ResourceKind};
use scale0_spec::{ComputeModel, GpuTier, MachineSize, QueueBackend, StoreKind, WorkloadKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Whether a network-reachable resource is reachable from the public internet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    /// Reachable only from inside the stack's private network.
    Private,
    /// Reachable from the internet on exactly these ports.
    Public { ports: Vec<u16> },
}

impl Exposure {
    /// A public exposure with ports sorted and de-duplicated, so comparisons are stable.
    #[must_use]
    pub fn public(mut ports: Vec<u16>) -> Self {
        ports.sort_unstable();
        ports.dedup();
        Self::Public { ports }
    }
}

/// One desired resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "spec", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ResourceSpec {
    Network(NetworkSpec),
    Host(HostSpec),
    Workload(WorkloadSpec),
    Store(StoreSpec),
    Volume(VolumeSpec),
    Ingress(IngressSpec),
    Registry(RegistrySpec),
}

impl ResourceSpec {
    /// The kind of resource this spec describes.
    #[must_use]
    pub const fn kind(&self) -> ResourceKind {
        match self {
            Self::Network(_) => ResourceKind::Network,
            Self::Host(_) => ResourceKind::Host,
            Self::Workload(_) => ResourceKind::Workload,
            Self::Store(_) => ResourceKind::Store,
            Self::Volume(_) => ResourceKind::Volume,
            Self::Ingress(_) => ResourceKind::Ingress,
            Self::Registry(_) => ResourceKind::Registry,
        }
    }

    /// Keys of the resources this one depends on (they must be applied first).
    #[must_use]
    pub fn dependencies(&self) -> Vec<ResourceKey> {
        let mut deps = match self {
            Self::Network(_) | Self::Registry(_) => Vec::new(),
            Self::Host(h) => vec![h.network.clone()],
            Self::Workload(w) => {
                let mut deps = vec![w.network.clone()];
                deps.extend(w.host.clone());
                deps.extend(w.registry.clone());
                deps.extend(w.consumes.iter().cloned());
                deps.extend(w.volumes.iter().map(|v| v.volume.clone()));
                deps
            }
            Self::Store(s) => {
                let mut deps = vec![s.network.clone()];
                if let StorePlacement::OnHost { host } = &s.placement {
                    deps.push(host.clone());
                }
                deps
            }
            Self::Volume(v) => vec![v.attach_to.clone()],
            Self::Ingress(i) => vec![i.target.clone()],
        };
        deps.sort();
        deps.dedup();
        deps
    }

    /// Whether several stacks may share the resource (reference-counted via the ownership marker).
    #[must_use]
    pub fn is_shared(&self) -> bool {
        match self {
            Self::Network(n) => n.shared,
            Self::Store(s) => s.shared,
            _ => false,
        }
    }

    /// The adopted external id, for bring-your-own resources that must never be modified or deleted.
    #[must_use]
    pub fn adopted_id(&self) -> Option<&str> {
        match self {
            Self::Network(n) => n.adopt.as_deref(),
            _ => None,
        }
    }

    /// Ports this spec intends to expose publicly (empty when private).
    #[must_use]
    pub fn declared_public_ports(&self) -> Vec<u16> {
        match self {
            Self::Workload(w) => match &w.exposure {
                Exposure::Public { ports } => ports.clone(),
                Exposure::Private => Vec::new(),
            },
            Self::Host(h) if h.public => vec![80, 443],
            Self::Ingress(i) => {
                if i.tls {
                    vec![80, 443]
                } else {
                    vec![80]
                }
            }
            _ => Vec::new(),
        }
    }
}

/// A private network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSpec {
    pub name: String,
    /// Address range chosen by the planner so distinct networks do not collide.
    pub cidr: Option<String>,
    /// Shared between stacks that use the same network name.
    pub shared: bool,
    /// Adopt an existing network by provider id. Adopted networks are never modified or deleted.
    pub adopt: Option<String>,
    /// Span multiple failure domains when the provider supports it.
    pub multi_zone: bool,
}

/// A machine that runs the scale0 runtime (agent + proxy) for `HostAgent` workloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSpec {
    pub name: String,
    pub network: ResourceKey,
    pub size: MachineSize,
    pub instance: Option<String>,
    pub spot: bool,
    pub gpu: Option<GpuTier>,
    pub gpu_count: u32,
    pub disk_mb: u64,
    /// Whether the host's proxy accepts public traffic on 80/443.
    pub public: bool,
}

/// Where a workload's image comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageSource {
    /// `digest` is a content hash of the build context (empty when not computed); it makes the
    /// spec hash change when the sources change.
    Build {
        context: String,
        #[serde(default)]
        digest: String,
    },
    Image {
        reference: String,
    },
}

/// A volume mounted into a workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMount {
    pub volume: ResourceKey,
    pub mount: String,
}

/// A runnable workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadSpec {
    pub name: String,
    pub kind: WorkloadKind,
    pub compute_model: ComputeModel,
    pub image: ImageSource,
    pub command: Option<Vec<String>>,
    /// Run to completion with this workload's image and environment before a new version
    /// replaces the running one; a failure stops the deploy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_command: Option<Vec<String>>,
    pub port: Option<u16>,
    pub exposure: Exposure,
    pub healthcheck: Option<String>,
    pub size: MachineSize,
    pub instance: Option<String>,
    pub spot: bool,
    pub gpu: Option<GpuTier>,
    pub gpu_count: u32,
    pub min_replicas: u32,
    pub max_replicas: u32,
    pub idle_timeout_secs: Option<u64>,
    pub schedule: Option<String>,
    /// Plain (non-secret) environment.
    pub env: BTreeMap<String, String>,
    /// Environment variables resolved from secret references at runtime.
    pub secret_refs: BTreeMap<String, String>,
    /// Variables that take the value of another one the service is given: name to source.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_from: BTreeMap<String, String>,
    pub volumes: Vec<VolumeMount>,
    pub network: ResourceKey,
    /// Host to place on, for `HostAgent`.
    pub host: Option<ResourceKey>,
    pub registry: Option<ResourceKey>,
    /// Stores whose connection details are injected into this workload.
    pub consumes: Vec<ResourceKey>,
    /// The dedicated server it runs on; `None` runs on shared hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solo: Option<String>,
}

/// Where a store runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorePlacement {
    /// A provider-managed service.
    Managed,
    /// A container packed onto a scale0 host.
    OnHost { host: ResourceKey },
}

/// A backing store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreSpec {
    pub name: String,
    pub kind: StoreKind,
    pub version: Option<String>,
    pub storage_mb: Option<u64>,
    pub size: MachineSize,
    /// Postgres extensions to enable (vetted by the spec).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    pub branching: bool,
    pub shared: bool,
    pub queue_backend: Option<QueueBackend>,
    pub bucket: Option<String>,
    /// False for a cache that keeps nothing on disk.
    #[serde(default = "kept", skip_serializing_if = "is_kept")]
    pub persistent: bool,
    /// A second copy on another host, promoted when the first one's host stops.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub standby: bool,
    /// The standby also answers reads, under `<name>-ro`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_replica: bool,
    /// The restore point a new database starts from. Used only when it is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_from: Option<String>,
    pub placement: StorePlacement,
    pub network: ResourceKey,
    /// The dedicated server it runs on; `None` runs on shared hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solo: Option<String>,
}

fn kept() -> bool {
    true
}

// The signature serde asks for.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_kept(persistent: &bool) -> bool {
    *persistent
}

/// A persistent volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSpec {
    pub name: String,
    pub size_mb: u64,
    pub attach_to: ResourceKey,
}

/// A public endpoint for a workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressSpec {
    pub name: String,
    pub target: ResourceKey,
    pub port: u16,
    pub domains: Vec<String>,
    pub default_domain: bool,
    pub tls: bool,
}

/// An image repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrySpec {
    pub name: String,
    pub keep_last: u32,
    /// The provider also builds sources into this registry (no scale0 host does it).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub builder: bool,
}

/// The entry of [`WorkloadSpec::secret_refs`] that holds the password visitors are asked for. It
/// is never given to the app.
pub const PASSWORD_VAR: &str = "SCALE0_PASSWORD";

/// Gives each variable of `env_from` the value of its source, which must be in `env`.
///
/// # Errors
/// The first source the service is not given.
pub fn copy_variables<V: Clone>(
    env_from: &BTreeMap<String, String>,
    env: &mut BTreeMap<String, V>,
) -> Result<(), String> {
    for (name, from) in env_from {
        let value = env
            .get(from)
            .cloned()
            .ok_or_else(|| format!("`{name}` takes `{from}`, which the service is not given"))?;
        env.insert(name.clone(), value);
    }
    Ok(())
}
