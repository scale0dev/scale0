// SPDX-License-Identifier: Apache-2.0
//! The effective, defaulted view of a stack for one environment.
//!
//! The planner consumes this type, never the raw document.

use crate::config::{EnvEntry, StackConfig, VolumeConfig};
use crate::error::SpecError;
use crate::parse::{parse_duration_secs, parse_size_mb};
use crate::validate::effective_kind;
use crate::vocab::{GpuTier, MachineSize, QueueBackend, ServiceKind, StackMode, StoreKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default idle timeout applied when a service scales to zero.
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 600;
/// Default idle timeout for GPU workloads (they are expensive to keep warm).
pub const DEFAULT_GPU_IDLE_TIMEOUT_SECS: u64 = 300;
/// Name used when a config has no `[environments]` table.
pub const DEFAULT_ENV: &str = "default";

/// A fully resolved stack for one environment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedStack {
    pub name: String,
    pub provider: String,
    pub region: Option<String>,
    pub env_name: String,
    pub mode: StackMode,
    pub network: ResolvedNetwork,
    pub workloads: BTreeMap<String, Workload>,
    pub stores: BTreeMap<String, Store>,
    pub env: BTreeMap<String, EnvEntry>,
    /// Content digests of build contexts, keyed by the context path as written in the config.
    /// Filled by the caller before planning (the engine does it) so that a changed source tree
    /// changes the desired state. Absent keys mean "not hashed".
    #[serde(default)]
    pub build_digests: BTreeMap<String, String>,
}

/// Effective network settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedNetwork {
    /// Network name. Defaults to the stack name when not shared.
    pub name: String,
    /// True when the user named the network explicitly, so other stacks may join it.
    pub shared: bool,
    /// Existing provider network to adopt, if any.
    pub existing: Option<String>,
}

/// Kinds of runnable workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkloadKind {
    Container,
    Vm,
    Worker,
    Cron,
}

/// A persistent volume request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Volume {
    pub name: String,
    pub mount: String,
    pub size_mb: u64,
}

/// A runnable workload with all defaults applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workload {
    pub kind: WorkloadKind,
    pub build: Option<String>,
    pub image: Option<String>,
    pub command: Option<Vec<String>>,
    /// Run to completion before a new version replaces the running one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<Vec<String>>,
    pub port: Option<u16>,
    pub public: bool,
    pub domains: Vec<String>,
    pub disable_default_domain: bool,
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
    pub env: BTreeMap<String, EnvEntry>,
    pub volumes: Vec<Volume>,
    /// The secret a visitor must give before the service answers them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// The dedicated server it runs on; `None` runs on shared hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solo: Option<String>,
}

/// A backing store with all defaults applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Store {
    pub kind: StoreKind,
    pub version: Option<String>,
    pub storage_mb: Option<u64>,
    pub size: MachineSize,
    /// Postgres extensions to enable (vetted names, sorted, no duplicates).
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
    /// The restore point a new database starts from (previews of a branching database). Set by
    /// the control plane, never by the config.
    #[serde(default)]
    pub seed_from: Option<String>,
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

fn to_volume(v: &VolumeConfig) -> Volume {
    Volume {
        name: v.name.clone(),
        mount: v.mount.clone(),
        size_mb: parse_size_mb(&v.size).unwrap_or_default(),
    }
}

impl StackConfig {
    /// Resolve the stack for `env_name`, applying environment overrides and eco/prod defaults.
    ///
    /// The config must already be valid (see [`crate::parse_config`]).
    ///
    /// # Errors
    /// [`SpecError::UnknownEnvironment`] when `env_name` is neither [`DEFAULT_ENV`] nor declared.
    pub fn resolve(&self, env_name: &str) -> Result<ResolvedStack, SpecError> {
        let env_cfg = self.environments.get(env_name);
        if env_cfg.is_none() && env_name != DEFAULT_ENV {
            return Err(SpecError::UnknownEnvironment(env_name.to_string()));
        }
        let mode = env_cfg.and_then(|e| e.mode).unwrap_or(self.mode);

        let net_cfg = self.network.as_ref();
        let shared_name = net_cfg.and_then(|n| n.name.clone());
        let network = ResolvedNetwork {
            name: shared_name.clone().unwrap_or_else(|| self.name.clone()),
            shared: shared_name.is_some(),
            existing: net_cfg.and_then(|n| n.existing.clone()),
        };

        let mut workloads = BTreeMap::new();
        let mut stores = BTreeMap::new();
        for (name, svc) in &self.services {
            let kind = effective_kind(name, svc);
            if let Some(store_kind) = kind.store_kind() {
                if svc.enabled == Some(false) {
                    continue;
                }
                stores.insert(
                    name.clone(),
                    Store {
                        kind: store_kind,
                        version: svc.version.clone(),
                        storage_mb: svc.storage.as_deref().and_then(parse_size_mb),
                        size: svc.size.unwrap_or_default(),
                        extensions: {
                            let mut e = svc.extensions.clone();
                            e.sort();
                            e.dedup();
                            e
                        },
                        branching: svc.branching,
                        shared: svc.shared,
                        queue_backend: svc.provider,
                        bucket: svc.bucket.clone(),
                        persistent: svc.persistence.unwrap_or(true),
                        standby: svc.standby,
                        read_replica: svc.read_replica,
                        seed_from: None,
                        solo: svc.solo.clone(),
                    },
                );
                continue;
            }
            let wk = match kind {
                ServiceKind::Vm => WorkloadKind::Vm,
                ServiceKind::Worker => WorkloadKind::Worker,
                ServiceKind::Cron => WorkloadKind::Cron,
                _ => WorkloadKind::Container,
            };
            let scaling = svc.scaling.clone().unwrap_or_default();
            let gpu_default_min = if svc.gpu.is_some() { Some(0) } else { None };
            let min = scaling.min.or(gpu_default_min).unwrap_or(match (mode, wk) {
                (_, WorkloadKind::Worker) | (StackMode::Eco, _) => 0,
                (StackMode::Prod, _) => 1,
            });
            let default_max = match mode {
                StackMode::Eco => 1,
                StackMode::Prod => 2,
            };
            let max = scaling.max.unwrap_or_else(|| default_max.max(min));
            let idle_timeout_secs = if wk == WorkloadKind::Cron {
                None
            } else if let Some(t) = scaling.idle_timeout.as_deref() {
                parse_duration_secs(t)
            } else if min == 0 {
                Some(if svc.gpu.is_some() {
                    DEFAULT_GPU_IDLE_TIMEOUT_SECS
                } else {
                    DEFAULT_IDLE_TIMEOUT_SECS
                })
            } else {
                None
            };
            let (min_replicas, max_replicas) = if wk == WorkloadKind::Cron {
                (0, 1)
            } else {
                (min, max)
            };
            workloads.insert(
                name.clone(),
                Workload {
                    kind: wk,
                    build: svc.build.clone(),
                    image: svc.image.clone(),
                    command: svc.command.clone(),
                    release: svc.release.clone(),
                    port: svc.port,
                    public: svc.public.unwrap_or(false),
                    domains: svc.domains.clone(),
                    disable_default_domain: svc.disable_default_domain,
                    healthcheck: svc.healthcheck.clone(),
                    size: svc.size.unwrap_or_default(),
                    instance: svc.instance.clone(),
                    spot: svc.spot.unwrap_or(false),
                    gpu: svc.gpu,
                    gpu_count: svc.gpu.map_or(0, |_| svc.gpu_count.unwrap_or(1)),
                    min_replicas,
                    max_replicas,
                    idle_timeout_secs,
                    schedule: svc.schedule.clone(),
                    env: svc.env.clone(),
                    volumes: svc.volumes.iter().map(to_volume).collect(),
                    password: svc.password.as_ref().map(|p| p.secret_ref.clone()),
                    solo: svc.solo.clone(),
                },
            );
        }

        Ok(ResolvedStack {
            name: self.name.clone(),
            provider: self.provider.clone(),
            region: self.region.clone(),
            env_name: env_name.to_string(),
            mode,
            network,
            workloads,
            stores,
            env: self.env.clone(),
            build_digests: BTreeMap::new(),
        })
    }
}
