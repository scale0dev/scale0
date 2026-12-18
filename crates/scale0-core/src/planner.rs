use crate::config::{
    EnvEntry, MachinePreset, RuntimeType, ServiceConfig, ServiceKind, StackConfig,
    parse_duration_str,
};
use crate::error::CoreError;
use crate::provider::{NetworkSpec, ServiceSpec, StoreKind, StoreSpec};
use crate::state::StackState;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PlanAction {
    Create,
    Update,
    Noop,
    Destroy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum NodeSpec {
    Network(NetworkSpec),
    Store(StoreSpec),
    Service(ServiceSpec),
    TrackedOnly {
        resource_id: String,
        resource_type: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeKind {
    Network,
    Store,
    Service,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlannedNode {
    pub key: String,
    pub kind: NodeKind,
    pub action: PlanAction,
    pub spec_hash: String,
    pub depends_on: Vec<String>,
    pub spec: NodeSpec,
}

/// Ordered DAG plan (`Create`/`Update`/`Noop` in dependency order; `Destroy` in reverse order).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeploymentPlan {
    pub stack_name: String,
    pub env_name: String,
    pub steps: Vec<PlannedNode>,
}

impl DeploymentPlan {
    #[must_use]
    pub fn has_changes(&self) -> bool {
        self.steps.iter().any(|s| s.action != PlanAction::Noop)
    }
}

fn sha256_json<T: Serialize>(value: &T) -> Result<String, CoreError> {
    let bytes = serde_json::to_vec(value).map_err(|e| CoreError::Serialization(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn infer_store_kind(name: &str, svc: &ServiceConfig) -> StoreKind {
    match name {
        "postgres" => StoreKind::Postgres,
        "redis" => StoreKind::Redis,
        "queue" => StoreKind::Queue,
        "storage" => StoreKind::Storage,
        _ if svc.bucket.is_some() => StoreKind::Storage,
        _ if svc.provider.is_some() => StoreKind::Queue,
        _ => StoreKind::Postgres,
    }
}

/// Builds an idempotent `ResourceGraph` deployment plan comparing desired `StackConfig` against `StackState`.
pub fn build_plan(
    cfg: &StackConfig,
    env_name: &str,
    decrypted_secrets: &BTreeMap<String, String>,
    current: Option<&StackState>,
) -> Result<DeploymentPlan, CoreError> {
    cfg.validate()?;
    let mode = cfg.effective_mode(env_name);
    let existing_hashes = current.map(|s| s.node_hashes.clone()).unwrap_or_default();

    let net_spec = match &cfg.network {
        Some(n) => NetworkSpec {
            name: n.name.clone(),
            existing_vpc_id: n.vpc_id.clone(),
        },
        None => NetworkSpec {
            name: format!("{}-{env_name}-net", cfg.name),
            existing_vpc_id: None,
        },
    };
    let net_key = format!("network:{}", net_spec.name);
    let net_hash = sha256_json(&net_spec)?;
    let net_action = match existing_hashes.get(&net_key) {
        Some(prev) if prev == &net_hash => PlanAction::Noop,
        Some(_) => PlanAction::Update,
        None => PlanAction::Create,
    };

    let mut steps = Vec::new();
    let mut desired_keys = std::collections::BTreeSet::new();
    desired_keys.insert(net_key.clone());

    steps.push(PlannedNode {
        key: net_key.clone(),
        kind: NodeKind::Network,
        action: net_action,
        spec_hash: net_hash,
        depends_on: Vec::new(),
        spec: NodeSpec::Network(net_spec.clone()),
    });

    let mut store_keys = Vec::new();
    let base_env = cfg
        .environments
        .get(env_name)
        .and_then(|e| e.base_env.clone());

    for (svc_name, svc) in &cfg.services {
        if !svc.is_store(svc_name) {
            continue;
        }
        if svc.enabled == Some(false) {
            continue;
        }
        let kind = infer_store_kind(svc_name, svc);
        let store_spec = StoreSpec {
            name: svc_name.clone(),
            kind,
            version: svc.version.clone(),
            storage: svc.storage.clone(),
            branching: svc.branching,
            shared: svc.shared,
            base_env: base_env.clone(),
            queue_provider: svc.provider,
            bucket: svc.bucket.clone(),
            network_id: net_spec.name.clone(),
        };
        let key = format!("store:{svc_name}");
        let hash = sha256_json(&store_spec)?;
        let action = match existing_hashes.get(&key) {
            Some(prev) if prev == &hash => PlanAction::Noop,
            Some(_) => PlanAction::Update,
            None => PlanAction::Create,
        };
        desired_keys.insert(key.clone());
        store_keys.push(key.clone());
        steps.push(PlannedNode {
            key,
            kind: NodeKind::Store,
            action,
            spec_hash: hash,
            depends_on: vec![net_key.clone()],
            spec: NodeSpec::Store(store_spec),
        });
    }

    let mut plain_env = BTreeMap::new();
    let mut secret_refs = BTreeMap::new();
    for (k, v) in &cfg.env {
        match v {
            EnvEntry::Plain(val) => {
                plain_env.insert(k.clone(), val.clone());
            }
            EnvEntry::SecretRef { secret_ref } => {
                secret_refs.insert(k.clone(), secret_ref.clone());
            }
        }
    }
    for (k, v) in decrypted_secrets {
        plain_env.insert(k.clone(), v.clone());
    }

    for (svc_name, svc) in &cfg.services {
        if svc.is_store(svc_name) {
            continue;
        }
        let scaling = svc.effective_scaling(mode)?;
        let idle_timeout_secs = match &scaling.idle_timeout {
            Some(raw) => Some(parse_duration_str(raw)?.as_secs().max(1)),
            None => None,
        };
        let grace_period_secs = match &svc.grace_period {
            Some(raw) => parse_duration_str(raw)?.as_secs().max(1),
            None => 30,
        };
        let kind = svc.kind.unwrap_or_else(|| {
            if svc.port.is_some() {
                ServiceKind::Http
            } else {
                ServiceKind::Worker
            }
        });
        let spec = ServiceSpec {
            name: svc_name.clone(),
            kind,
            runtime_type: svc.runtime_type.unwrap_or(RuntimeType::Container),
            build_context: svc.build.clone(),
            image: svc.image.clone(),
            command: svc.command.clone(),
            port: svc.port,
            public: svc.is_public(svc_name),
            domains: svc.domains.clone(),
            disable_default_domain: svc.disable_default_domain,
            static_ip: svc.static_ip,
            healthcheck: svc.healthcheck.clone(),
            grace_period_secs,
            size: svc.size.unwrap_or(MachinePreset::Small),
            exact_instance: svc.instance.clone(),
            gpu: svc.gpu,
            gpu_count: svc.gpu_count.unwrap_or(u32::from(svc.gpu.is_some())),
            spot: svc.spot,
            min_replicas: scaling.min,
            max_replicas: scaling.max,
            idle_timeout_secs,
            volumes: svc.volumes.clone(),
            network_id: net_spec.name.clone(),
            env_vars: plain_env.clone(),
            secret_refs: secret_refs.clone(),
        };
        let key = format!("service:{svc_name}");
        let hash = sha256_json(&spec)?;
        let action = match existing_hashes.get(&key) {
            Some(prev) if prev == &hash => PlanAction::Noop,
            Some(_) => PlanAction::Update,
            None => PlanAction::Create,
        };
        desired_keys.insert(key.clone());
        let mut deps = vec![net_key.clone()];
        deps.extend(store_keys.clone());
        steps.push(PlannedNode {
            key,
            kind: NodeKind::Service,
            action,
            spec_hash: hash,
            depends_on: deps,
            spec: NodeSpec::Service(spec),
        });
    }

    // Reverse dependency order for removed resources: Services -> Stores -> Network
    if let Some(prev_state) = current {
        let mut removed_services = Vec::new();
        let mut removed_stores = Vec::new();
        for key in prev_state.node_hashes.keys() {
            if desired_keys.contains(key) {
                continue;
            }
            if let Some(name) = key.strip_prefix("service:") {
                let res_id = prev_state
                    .services
                    .get(name)
                    .map(|s| s.external_id.clone())
                    .unwrap_or_else(|| name.to_string());
                removed_services.push(PlannedNode {
                    key: key.clone(),
                    kind: NodeKind::Service,
                    action: PlanAction::Destroy,
                    spec_hash: String::new(),
                    depends_on: Vec::new(),
                    spec: NodeSpec::TrackedOnly {
                        resource_id: res_id,
                        resource_type: "service".into(),
                    },
                });
            } else if let Some(name) = key.strip_prefix("store:") {
                let res_id = prev_state
                    .stores
                    .get(name)
                    .map(|s| s.store_id.clone())
                    .unwrap_or_else(|| name.to_string());
                removed_stores.push(PlannedNode {
                    key: key.clone(),
                    kind: NodeKind::Store,
                    action: PlanAction::Destroy,
                    spec_hash: String::new(),
                    depends_on: Vec::new(),
                    spec: NodeSpec::TrackedOnly {
                        resource_id: res_id,
                        resource_type: "store".into(),
                    },
                });
            }
        }
        steps.extend(removed_services);
        steps.extend(removed_stores);
    }

    Ok(DeploymentPlan {
        stack_name: cfg.name.clone(),
        env_name: env_name.to_string(),
        steps,
    })
}
