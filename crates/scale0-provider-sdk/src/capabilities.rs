// SPDX-License-Identifier: Apache-2.0
//! Provider capability declaration and the plan-time support check.

use crate::ids::ResourceKind;
use crate::spec::{ResourceSpec, StorePlacement};
use scale0_spec::{ComputeModel, GpuTier, StoreKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// How a store kind can be provided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreSupport {
    Unsupported,
    Managed,
    SelfHostedOnHost,
    Both,
}

impl StoreSupport {
    /// Whether `placement` is available.
    #[must_use]
    pub const fn allows(self, on_host: bool) -> bool {
        matches!(
            (self, on_host),
            (Self::Both, _) | (Self::Managed, false) | (Self::SelfHostedOnHost, true)
        )
    }
}

/// Scale-to-zero mechanism offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScaleToZero {
    #[default]
    None,
    /// The host keeps running; containers sleep and wake.
    ContainerLevel,
    /// Hosts are stopped and started.
    InstanceLevel,
    /// The platform scales to zero natively.
    Native,
}

/// Honest wake-up latency classes. Measured values are published per provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColdStartClass {
    #[default]
    Minutes,
    Seconds,
    SubSecond,
}

/// How ownership is recorded for a resource kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnershipMode {
    /// Queryable metadata on the cloud object (preferred).
    Tags,
    /// No queryable metadata; the engine tracks it in state only (weaker, flagged by `doctor`).
    Registry,
}

/// Database branching support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Branching {
    #[default]
    None,
    CopyOnWrite,
    SnapshotRestore,
}

/// Ingress mechanisms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressSupport {
    #[default]
    None,
    ManagedLb,
    HostProxy,
    Both,
}

/// Network features.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSupport {
    pub isolated: bool,
    pub shared_mesh: bool,
    pub adopt_existing: bool,
    pub multi_zone: bool,
}

/// GPU features.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuSupport {
    pub tiers: BTreeSet<GpuTier>,
}

/// What a provider can do. Static and available without credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub compute_models: BTreeSet<ComputeModel>,
    pub stores: BTreeMap<StoreKind, StoreSupport>,
    pub gpu: Option<GpuSupport>,
    pub spot: bool,
    pub network: NetworkSupport,
    pub ingress: IngressSupport,
    pub volumes: bool,
    /// A public service can ask visitors for a password.
    pub password: bool,
    pub registry: bool,
    pub scale_to_zero: ScaleToZero,
    pub cold_start: ColdStartClass,
    pub ownership: BTreeMap<ResourceKind, OwnershipMode>,
    pub db_branching: Branching,
    /// `None` means any region/location is accepted.
    pub regions: Option<BTreeSet<String>>,
    /// Engine concurrency hint (API rate limits).
    pub max_concurrent_ops: u32,
    /// Spec fields whose change forces replacement, per kind (top-level JSON field names).
    pub immutable_fields: BTreeMap<ResourceKind, BTreeSet<String>>,
}

impl Capabilities {
    /// Ownership mode for `kind` (defaults to `Tags`).
    #[must_use]
    pub fn ownership_for(&self, kind: ResourceKind) -> OwnershipMode {
        self.ownership
            .get(&kind)
            .copied()
            .unwrap_or(OwnershipMode::Tags)
    }

    /// Check a spec against these capabilities, explaining the first gap.
    ///
    /// # Errors
    /// A human-readable reason when the spec cannot be realized.
    #[allow(clippy::too_many_lines)]
    pub fn check(&self, spec: &ResourceSpec) -> Result<(), String> {
        match spec {
            ResourceSpec::Network(n) => {
                if !self.network.isolated {
                    return Err("private networks are not supported".into());
                }
                if n.shared && !self.network.shared_mesh {
                    return Err("shared networks are not supported".into());
                }
                if n.adopt.is_some() && !self.network.adopt_existing {
                    return Err("adopting an existing network is not supported".into());
                }
                if n.multi_zone && !self.network.multi_zone {
                    return Err("multi-zone networks are not supported".into());
                }
            }
            ResourceSpec::Host(h) => {
                if !self.compute_models.contains(&ComputeModel::HostAgent) {
                    return Err("scale0 hosts are not supported".into());
                }
                self.check_gpu(h.gpu)?;
                if h.spot && !self.spot {
                    return Err("spot capacity is not supported".into());
                }
            }
            ResourceSpec::Workload(w) => {
                if !self.compute_models.contains(&w.compute_model) {
                    return Err(format!(
                        "compute model `{:?}` is not supported",
                        w.compute_model
                    ));
                }
                self.check_gpu(w.gpu)?;
                if w.spot && !self.spot {
                    return Err("spot capacity is not supported".into());
                }
                if w.min_replicas == 0
                    && w.idle_timeout_secs.is_some()
                    && self.scale_to_zero == ScaleToZero::None
                {
                    return Err("scale-to-zero is not supported".into());
                }
                if w.secret_refs.contains_key(crate::PASSWORD_VAR) && !self.password {
                    return Err("a password in front of a service is not supported".into());
                }
                if !w.volumes.is_empty() && !self.volumes {
                    return Err("persistent volumes are not supported".into());
                }
            }
            ResourceSpec::Store(s) => {
                let support = self
                    .stores
                    .get(&s.kind)
                    .copied()
                    .unwrap_or(StoreSupport::Unsupported);
                let on_host = matches!(s.placement, StorePlacement::OnHost { .. });
                if !support.allows(on_host) {
                    return Err(format!(
                        "{:?} store ({}) is not supported",
                        s.kind,
                        if on_host { "on host" } else { "managed" }
                    ));
                }
                if s.branching && self.db_branching == Branching::None {
                    return Err("database branching is not supported".into());
                }
            }
            ResourceSpec::Volume(_) => {
                if !self.volumes {
                    return Err("persistent volumes are not supported".into());
                }
            }
            ResourceSpec::Ingress(_) => {
                if self.ingress == IngressSupport::None {
                    return Err("ingress is not supported".into());
                }
            }
            ResourceSpec::Registry(_) => {
                if !self.registry {
                    return Err("image registries are not supported".into());
                }
            }
        }
        Ok(())
    }

    /// Whether the spec can be realized.
    #[must_use]
    pub fn supports(&self, spec: &ResourceSpec) -> bool {
        self.check(spec).is_ok()
    }

    fn check_gpu(&self, gpu: Option<GpuTier>) -> Result<(), String> {
        match (gpu, &self.gpu) {
            (None, _) => Ok(()),
            (Some(_), None) => Err("GPUs are not supported".into()),
            (Some(t), Some(support)) if !support.tiers.contains(&t) => {
                Err(format!("GPU tier `{t:?}` is not supported"))
            }
            _ => Ok(()),
        }
    }
}
