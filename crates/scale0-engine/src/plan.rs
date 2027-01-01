// SPDX-License-Identifier: BUSL-1.1
//! Planner: config -> desired resource graph -> diff against state.
//!
//! Pure, offline and deterministic: no provider call is ever made here.

use crate::error::PlanError;
use crate::state::{Lifecycle, StackState};
use scale0_provider_sdk::{
    Capabilities, Exposure, HostSpec, ImageSource, IngressSpec, NetworkSpec, PASSWORD_VAR,
    RegistrySpec, ResourceKey, ResourceKind, ResourceSpec, StorePlacement, StoreSpec, VolumeMount,
    VolumeSpec, WorkloadSpec,
};
use scale0_spec::{
    ComputeModel, EnvEntry, GpuTier, MachineSize, ResolvedStack, StackMode, StoreKind,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// What happens to one resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Create,
    Update,
    /// Delete then create again (an immutable field changed).
    Replace,
    Noop,
    Delete,
}

/// One node of the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub key: ResourceKey,
    pub action: Action,
    /// Effective hash: the spec plus the hashes of everything it depends on.
    pub spec_hash: String,
    /// `None` for deletes.
    pub spec: Option<ResourceSpec>,
    pub depends_on: Vec<ResourceKey>,
    /// Deletes or replaces data-bearing resources; needs confirmation on `prod`.
    pub destructive: bool,
    /// Top-level spec fields that changed (for display and replace decisions).
    pub changed_fields: Vec<String>,
}

/// A serializable, diffable plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub steps: Vec<PlanStep>,
    /// SHA-256 of the canonical steps; doubles as the confirmation token for destructive plans.
    pub digest: String,
}

impl Plan {
    /// Steps that change something.
    pub fn changes(&self) -> impl Iterator<Item = &PlanStep> {
        self.steps.iter().filter(|s| s.action != Action::Noop)
    }

    /// Keys of destructive steps.
    #[must_use]
    pub fn destructive_keys(&self) -> Vec<ResourceKey> {
        self.steps
            .iter()
            .filter(|s| s.destructive)
            .map(|s| s.key.clone())
            .collect()
    }

    /// Whether nothing needs doing.
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.steps.iter().all(|s| s.action == Action::Noop)
    }
}

fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn canonical(spec: &ResourceSpec) -> Result<serde_json::Value, PlanError> {
    serde_json::to_value(spec).map_err(|e| PlanError::Internal(e.to_string()))
}

fn key(kind: ResourceKind, name: impl Into<String>) -> ResourceKey {
    ResourceKey::new(kind, name)
}

fn tier_name(t: GpuTier) -> String {
    format!("{t:?}").to_lowercase()
}

fn cidr_for(name: &str) -> String {
    let h = Sha256::digest(name.as_bytes());
    let octet = 16 + u16::from(h.first().copied().unwrap_or(0)) % 200;
    format!("10.{octet}.0.0/16")
}

/// Expand the resolved config into the desired resource set.
///
/// # Errors
/// [`PlanError::ModeConflict`] when the config asks for something its mode forbids.
#[allow(clippy::too_many_lines)]
pub fn expand(
    stack: &ResolvedStack,
    caps: &Capabilities,
) -> Result<BTreeMap<ResourceKey, ResourceSpec>, PlanError> {
    let prod = stack.mode == StackMode::Prod;
    let model = if prod {
        ComputeModel::ManagedContainer
    } else {
        ComputeModel::HostAgent
    };
    let mut out: BTreeMap<ResourceKey, ResourceSpec> = BTreeMap::new();

    let net_key = key(ResourceKind::Network, &stack.network.name);
    out.insert(
        net_key.clone(),
        ResourceSpec::Network(NetworkSpec {
            name: stack.network.name.clone(),
            cidr: if stack.network.existing.is_some() {
                None
            } else {
                Some(cidr_for(&stack.network.name))
            },
            shared: stack.network.shared,
            adopt: stack.network.existing.clone(),
            multi_zone: prod,
        }),
    );

    // Hosts (eco only): one packed host plus one per GPU tier.
    struct HostAcc {
        size: MachineSize,
        gpu: Option<GpuTier>,
        gpu_count: u32,
        disk_mb: u64,
        public: bool,
        all_spot: bool,
        members: u32,
    }
    let primary = key(ResourceKind::Host, "primary");
    let mut hosts: BTreeMap<ResourceKey, HostAcc> = BTreeMap::new();
    let host_for = |gpu: Option<GpuTier>| match gpu {
        Some(t) => key(ResourceKind::Host, format!("gpu-{}", tier_name(t))),
        None => key(ResourceKind::Host, "primary"),
    };
    if !prod {
        for w in stack.workloads.values() {
            let k = host_for(w.gpu);
            let acc = hosts.entry(k).or_insert(HostAcc {
                size: MachineSize::Small,
                gpu: w.gpu,
                gpu_count: 0,
                disk_mb: 20 * 1024,
                public: false,
                all_spot: true,
                members: 0,
            });
            acc.size = acc.size.max(w.size);
            acc.gpu_count = acc.gpu_count.max(w.gpu_count);
            acc.public |= w.public;
            acc.all_spot &= w.spot;
            acc.members += 1;
            acc.disk_mb += w.volumes.iter().map(|v| v.size_mb).sum::<u64>();
        }
    }

    // Stores.
    let mut store_keys = Vec::new();
    for (name, s) in &stack.stores {
        let prefer_on_host = !prod
            && matches!(s.kind, StoreKind::Postgres | StoreKind::Redis)
            && caps
                .stores
                .get(&s.kind)
                .is_some_and(|support| support.allows(true));
        let placement = if prefer_on_host {
            let acc = hosts.entry(primary.clone()).or_insert(HostAcc {
                size: MachineSize::Small,
                gpu: None,
                gpu_count: 0,
                disk_mb: 20 * 1024,
                public: false,
                all_spot: false,
                members: 0,
            });
            acc.size = acc.size.max(s.size);
            acc.all_spot = false;
            acc.disk_mb += s.storage_mb.unwrap_or(0);
            StorePlacement::OnHost {
                host: primary.clone(),
            }
        } else {
            StorePlacement::Managed
        };
        let k = key(ResourceKind::Store, name);
        store_keys.push(k.clone());
        out.insert(
            k,
            ResourceSpec::Store(StoreSpec {
                name: name.clone(),
                kind: s.kind,
                version: s.version.clone(),
                storage_mb: s.storage_mb,
                size: s.size,
                extensions: s.extensions.clone(),
                branching: s.branching,
                shared: s.shared,
                queue_backend: s.queue_backend,
                bucket: s.bucket.clone(),
                persistent: s.persistent,
                standby: s.standby,
                solo: s.solo.clone(),
                read_replica: s.read_replica,
                seed_from: s.seed_from.clone(),
                placement,
                network: net_key.clone(),
            }),
        );
    }

    for (k, acc) in &hosts {
        out.insert(
            k.clone(),
            ResourceSpec::Host(HostSpec {
                name: k.name().to_string(),
                network: net_key.clone(),
                size: acc.size,
                instance: None,
                spot: acc.members > 0 && acc.all_spot,
                gpu: acc.gpu,
                gpu_count: acc.gpu_count,
                disk_mb: acc.disk_mb,
                public: acc.public,
            }),
        );
    }

    let registry_key = key(ResourceKind::Registry, &stack.name);
    // A provider without a registry builds images next to the workload instead.
    let use_registry = caps.registry && stack.workloads.values().any(|w| w.build.is_some());
    if use_registry {
        out.insert(
            registry_key.clone(),
            ResourceSpec::Registry(RegistrySpec {
                name: stack.name.clone(),
                keep_last: 10,
                builder: prod,
            }),
        );
    }

    for (name, w) in &stack.workloads {
        let wkey = key(ResourceKind::Workload, name);
        let mut env = BTreeMap::new();
        let mut secret_refs = BTreeMap::new();
        let mut env_from = BTreeMap::new();
        for (k, v) in stack.env.iter().chain(w.env.iter()) {
            match v {
                EnvEntry::From(f) => {
                    env.remove(k);
                    secret_refs.remove(k);
                    env_from.insert(k.clone(), f.from.clone());
                }
                EnvEntry::Plain(p) => {
                    env_from.remove(k);
                    secret_refs.remove(k);
                    env.insert(k.clone(), p.clone());
                }
                EnvEntry::Secret(s) => {
                    env_from.remove(k);
                    env.remove(k);
                    secret_refs.insert(k.clone(), s.secret_ref.clone());
                }
            }
        }
        if let Some(password) = &w.password {
            secret_refs.insert(PASSWORD_VAR.to_string(), password.clone());
        }
        let mut mounts = Vec::new();
        for v in &w.volumes {
            if prod {
                return Err(PlanError::ModeConflict {
                    mode: "prod".into(),
                    reason: format!(
                        "service `{name}` mounts volume `{}`; persistent volumes need a scale0 host (use eco mode or a managed store)",
                        v.name
                    ),
                });
            }
            let vkey = key(ResourceKind::Volume, format!("{name}-{}", v.name));
            out.insert(
                vkey.clone(),
                ResourceSpec::Volume(VolumeSpec {
                    name: format!("{name}-{}", v.name),
                    size_mb: v.size_mb,
                    attach_to: host_for(w.gpu),
                }),
            );
            mounts.push(VolumeMount {
                volume: vkey,
                mount: v.mount.clone(),
            });
        }
        let image = match (&w.build, &w.image) {
            (Some(context), _) => ImageSource::Build {
                context: context.clone(),
                digest: stack
                    .build_digests
                    .get(context)
                    .cloned()
                    .unwrap_or_default(),
            },
            (None, Some(reference)) => ImageSource::Image {
                reference: reference.clone(),
            },
            (None, None) => {
                return Err(PlanError::ModeConflict {
                    mode: format!("{:?}", stack.mode).to_lowercase(),
                    reason: format!("service `{name}` has neither `build` nor `image`"),
                });
            }
        };
        out.insert(
            wkey.clone(),
            ResourceSpec::Workload(WorkloadSpec {
                solo: w.solo.clone(),
                name: name.clone(),
                kind: w.kind,
                compute_model: model,
                image,
                command: w.command.clone(),
                release_command: w.release.clone(),
                port: w.port,
                // Public traffic enters through an Ingress, never straight to a workload.
                exposure: Exposure::Private,
                healthcheck: w.healthcheck.clone(),
                size: w.size,
                instance: w.instance.clone(),
                spot: w.spot,
                gpu: w.gpu,
                gpu_count: w.gpu_count,
                min_replicas: w.min_replicas,
                max_replicas: w.max_replicas,
                idle_timeout_secs: w.idle_timeout_secs,
                schedule: w.schedule.clone(),
                env,
                secret_refs,
                env_from,
                volumes: mounts,
                network: net_key.clone(),
                host: (!prod).then(|| host_for(w.gpu)),
                registry: (use_registry && w.build.is_some()).then(|| registry_key.clone()),
                consumes: store_keys.clone(),
            }),
        );
        if w.public {
            out.insert(
                key(ResourceKind::Ingress, name),
                ResourceSpec::Ingress(IngressSpec {
                    name: name.clone(),
                    target: wkey,
                    port: w.port.unwrap_or(80),
                    domains: w.domains.clone(),
                    default_domain: !w.disable_default_domain,
                    tls: true,
                }),
            );
        }
    }
    Ok(out)
}

/// Dependency order (dependencies first), deterministic.
///
/// # Errors
/// [`PlanError::Cycle`] or [`PlanError::MissingDependency`].
pub fn dependency_order(
    specs: &BTreeMap<ResourceKey, ResourceSpec>,
) -> Result<Vec<ResourceKey>, PlanError> {
    let mut remaining: BTreeMap<&ResourceKey, BTreeSet<ResourceKey>> = BTreeMap::new();
    for (k, s) in specs {
        let deps = s.dependencies();
        if let Some(missing) = deps.iter().find(|d| !specs.contains_key(*d)) {
            return Err(PlanError::MissingDependency {
                key: k.clone(),
                missing: missing.clone(),
            });
        }
        remaining.insert(k, deps.into_iter().collect());
    }
    let mut order = Vec::with_capacity(specs.len());
    let mut done: BTreeSet<ResourceKey> = BTreeSet::new();
    while !remaining.is_empty() {
        let ready: Vec<&ResourceKey> = remaining
            .iter()
            .filter(|(_, deps)| deps.iter().all(|d| done.contains(d)))
            .map(|(k, _)| *k)
            .collect();
        if ready.is_empty() {
            let culprit = remaining.keys().next().map(|k| (*k).clone());
            return Err(PlanError::Cycle(
                culprit.unwrap_or_else(|| ResourceKey::new(ResourceKind::Network, "?")),
            ));
        }
        for k in ready {
            remaining.remove(k);
            done.insert(k.clone());
            order.push(k.clone());
        }
    }
    Ok(order)
}

fn changed_fields(old: &ResourceSpec, new: &ResourceSpec) -> Result<Vec<String>, PlanError> {
    let (o, n) = (canonical(old)?, canonical(new)?);
    let (Some(o), Some(n)) = (o.get("spec"), n.get("spec")) else {
        return Ok(Vec::new());
    };
    let (Some(o), Some(n)) = (o.as_object(), n.as_object()) else {
        return Ok(Vec::new());
    };
    let names: BTreeSet<&String> = o.keys().chain(n.keys()).collect();
    Ok(names
        .into_iter()
        .filter(|f| o.get(*f) != n.get(*f))
        .cloned()
        .collect())
}

/// Plan `stack` against the recorded `state`.
///
/// # Errors
/// [`PlanError`] when the provider cannot realize the stack, the region is unsupported, or the
/// graph is malformed.
pub fn plan(
    stack: &ResolvedStack,
    state: Option<&StackState>,
    provider: &str,
    caps: &Capabilities,
) -> Result<Plan, PlanError> {
    if let (Some(region), Some(allowed)) = (&stack.region, &caps.regions)
        && !allowed.contains(region)
    {
        return Err(PlanError::Region {
            provider: provider.to_string(),
            region: region.clone(),
        });
    }
    let desired = expand(stack, caps)?;
    for (k, spec) in &desired {
        caps.check(spec).map_err(|reason| PlanError::Unsupported {
            provider: provider.to_string(),
            key: k.clone(),
            reason,
        })?;
    }
    let order = dependency_order(&desired)?;

    // Effective hashes: spec + dependency hashes, in dependency order.
    let mut hashes: BTreeMap<ResourceKey, String> = BTreeMap::new();
    for k in &order {
        let Some(spec) = desired.get(k) else { continue };
        let mut material = canonical(spec)?.to_string();
        for d in spec.dependencies() {
            material.push('|');
            material.push_str(hashes.get(&d).map_or("", String::as_str));
        }
        hashes.insert(k.clone(), sha_hex(material.as_bytes()));
    }

    let empty = BTreeMap::new();
    let records = state.map_or(&empty, |s| &s.resources);
    let mut actions: BTreeMap<ResourceKey, (Action, Vec<String>)> = BTreeMap::new();
    for k in &order {
        let (Some(spec), Some(hash)) = (desired.get(k), hashes.get(k)) else {
            continue;
        };
        let decided = match records.get(k) {
            None => (Action::Create, Vec::new()),
            Some(rec) if rec.lifecycle == Lifecycle::Ready && &rec.spec_hash == hash => {
                (Action::Noop, Vec::new())
            }
            Some(rec) => {
                let changed = match &rec.desired_spec {
                    Some(old) => changed_fields(old, spec)?,
                    None => Vec::new(),
                };
                let immutable = caps.immutable_fields.get(&k.kind());
                let forces = immutable.is_some_and(|set| changed.iter().any(|f| set.contains(f)));
                if (forces && rec.observed.is_some())
                    || (rec.lifecycle == Lifecycle::Deleting && rec.observed.is_some())
                {
                    (Action::Replace, changed)
                } else if rec.observed.is_none() {
                    (Action::Create, changed)
                } else {
                    (Action::Update, changed)
                }
            }
        };
        actions.insert(k.clone(), decided);
    }

    // Replace cascades to everything that lives inside the replaced resource.
    loop {
        let replaced: BTreeSet<ResourceKey> = actions
            .iter()
            .filter(|(_, (a, _))| *a == Action::Replace)
            .map(|(k, _)| k.clone())
            .collect();
        let mut grew = false;
        for k in &order {
            let Some(spec) = desired.get(k) else { continue };
            let existing = records.get(k).is_some_and(|r| r.observed.is_some());
            let hit = spec.dependencies().iter().any(|d| replaced.contains(d));
            if hit
                && existing
                && let Some(entry) = actions.get_mut(k)
                && entry.0 != Action::Replace
            {
                entry.0 = Action::Replace;
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }

    let mut steps = Vec::new();
    for k in &order {
        let (Some(spec), Some(hash), Some((action, changed))) =
            (desired.get(k), hashes.get(k), actions.get(k))
        else {
            continue;
        };
        steps.push(PlanStep {
            key: k.clone(),
            action: *action,
            spec_hash: hash.clone(),
            spec: Some(spec.clone()),
            depends_on: spec.dependencies(),
            destructive: *action == Action::Replace && is_data_bearing(k.kind()),
            changed_fields: changed.clone(),
        });
    }
    let mut deletes: Vec<PlanStep> = records
        .iter()
        .filter(|(k, _)| !desired.contains_key(*k))
        .map(|(k, rec)| PlanStep {
            key: k.clone(),
            action: Action::Delete,
            spec_hash: rec.spec_hash.clone(),
            spec: None,
            depends_on: rec.depends_on.clone(),
            destructive: is_data_bearing(k.kind()),
            changed_fields: Vec::new(),
        })
        .collect();
    deletes.sort_by(|a, b| {
        (a.key.kind().delete_rank(), &a.key).cmp(&(b.key.kind().delete_rank(), &b.key))
    });
    steps.extend(deletes);

    let digest = sha_hex(
        serde_json::to_string(&steps)
            .map_err(|e| PlanError::Internal(e.to_string()))?
            .as_bytes(),
    );
    Ok(Plan { steps, digest })
}

const fn is_data_bearing(kind: ResourceKind) -> bool {
    matches!(kind, ResourceKind::Store | ResourceKind::Volume)
}
