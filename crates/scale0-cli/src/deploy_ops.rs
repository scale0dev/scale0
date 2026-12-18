use crate::auth_ops::AwsConnectionProfile;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use scale0_agent::AgentEngine;
use scale0_agent::pb::StopRequest;
use scale0_core::{
    ActorType, AuditEntry, AuditLogger, NetworkSpec, NodeKind, NodeSpec, PlanAction, Provider,
    ProviderContext, ReleaseSnapshot, SecretStore, ServiceRunState, StackConfig, StackState,
    StateStore, StoreKind, StoreSpec, TrackedResource, build_plan, parse_duration_str,
};
use scale0_provider_aws::AwsProvider;
use scale0_provider_docker::DockerProvider;
use scale0_proxy::{RouteState, RouterState, ServiceRoute};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

enum ActiveProvider {
    Docker(DockerProvider),
    Aws(AwsProvider),
}

impl ActiveProvider {
    async fn from_choice(project_dir: &Path, provider_name: &str) -> Result<Self> {
        match provider_name {
            "local" | "docker" => Ok(Self::Docker(DockerProvider::new()?)),
            "aws" => {
                let conn_path = project_dir.join(".scale0").join("connections.json");
                if let Ok(raw) = tokio::fs::read_to_string(&conn_path).await
                    && let Ok(map) =
                        serde_json::from_str::<BTreeMap<String, AwsConnectionProfile>>(&raw)
                    && let Some(prof) = map.get("aws")
                    && let (Some(arn), Some(ext)) = (&prof.role_arn, &prof.external_id)
                {
                    return Ok(Self::Aws(AwsProvider::with_assume_role(
                        arn.clone(),
                        ext.clone(),
                    )));
                }
                Ok(Self::Aws(AwsProvider::new()))
            }
            other => bail!("unsupported provider '{other}'"),
        }
    }

    fn as_trait(&self) -> &dyn Provider {
        match self {
            Self::Docker(d) => d,
            Self::Aws(a) => a,
        }
    }
}

pub async fn load_config(project_dir: &Path) -> Result<(String, StackConfig)> {
    let raw = tokio::fs::read_to_string(project_dir.join("scale0.toml"))
        .await
        .context("failed to read scale0.toml in project directory")?;
    let cfg = StackConfig::from_toml(&raw)?;
    Ok((raw, cfg))
}

fn provider_ctx(cfg: &StackConfig, env_name: &str) -> ProviderContext {
    ProviderContext {
        org_id: "local".into(),
        stack_id: format!("{}-{env_name}", cfg.name),
        stack_name: cfg.name.clone(),
        env_name: env_name.into(),
        region: cfg.region.clone(),
        mode: cfg.effective_mode(env_name),
        cancel: CancellationToken::new(),
    }
}

fn sync_proxy_route(
    router: &RouterState,
    cfg: &StackConfig,
    env_name: &str,
    svc_name: &str,
    res: &scale0_core::ServiceResource,
) {
    let Some(hp) = res.host_port else {
        return;
    };
    let service_key = format!("{}/{svc_name}", cfg.name);
    let upstream: SocketAddr = ([127, 0, 0, 1], hp).into();
    if router.swap_upstream(&service_key, upstream, Some(res.external_id.clone())) {
        return;
    }
    let svc_cfg = cfg.services.get(svc_name);
    let mode = cfg.effective_mode(env_name);
    let idle_timeout = svc_cfg
        .and_then(|s| s.effective_scaling(mode).ok())
        .and_then(|sc| sc.idle_timeout)
        .and_then(|raw| parse_duration_str(&raw).ok())
        .unwrap_or_else(|| Duration::from_secs(600));
    let grace_period_secs = svc_cfg
        .and_then(|s| s.grace_period.as_deref())
        .and_then(|raw| parse_duration_str(raw).ok())
        .map_or(10, |d| u32::try_from(d.as_secs()).unwrap_or(10));

    let default_host = if env_name == "prod" {
        format!("{svc_name}--{}.scale0.app", cfg.name)
    } else {
        format!("{svc_name}--{}--{env_name}.scale0.app", cfg.name)
    };
    router.upsert_route(ServiceRoute {
        service_key,
        container_id: res.external_id.clone(),
        container_port: u32::from(svc_cfg.and_then(|s| s.port).unwrap_or(3000)),
        health_path: svc_cfg
            .and_then(|s| s.healthcheck.clone())
            .unwrap_or_else(|| "/health".into()),
        default_host,
        disable_default_domain: svc_cfg.is_some_and(|s| s.disable_default_domain),
        custom_domains: svc_cfg.map(|s| s.domains.clone()).unwrap_or_default(),
        state: RouteState::Active { upstream },
        idle_timeout,
        wake_timeout: Duration::from_secs(15),
        grace_period_secs,
    });
}

async fn apply_deployment(
    project_dir: &Path,
    cfg: &StackConfig,
    raw_toml: &str,
    env_name: &str,
    provider_name: &str,
    force_redeploy_services: bool,
    router: Option<&RouterState>,
) -> Result<(StackState, u32)> {
    let state_dir = project_dir.join(".scale0");
    let state_store = StateStore::new(&state_dir);
    let secret_store = SecretStore::new(&state_dir);

    let secrets = secret_store.get_all_decrypted(&cfg.name, env_name).await?;
    let encrypted_env_b64 = secret_store
        .export_encrypted_snapshot_b64(&cfg.name, env_name)
        .await?;
    let prev_state = state_store.load_state(&cfg.name, env_name).await?;
    let mut plan = build_plan(cfg, env_name, &secrets, prev_state.as_ref())?;

    if force_redeploy_services {
        for step in &mut plan.steps {
            if step.kind == NodeKind::Service && step.action == PlanAction::Noop {
                step.action = PlanAction::Update;
            }
        }
    }

    let prov = ActiveProvider::from_choice(project_dir, provider_name).await?;
    let ctx = provider_ctx(cfg, env_name);
    let _acct = prov.as_trait().validate_credentials(&ctx).await?;

    let mut state = prev_state.unwrap_or_else(|| {
        StackState::empty(
            ctx.stack_id.clone(),
            &cfg.name,
            env_name,
            provider_name,
            &cfg.region,
            cfg.effective_mode(env_name),
        )
    });
    state.provider = provider_name.to_string();
    state.mode = cfg.effective_mode(env_name);

    // Collect store-injected env (e.g., DATABASE_URL, REDIS_URL) from existing stores first.
    let mut store_injected_env = BTreeMap::new();
    for s in state.stores.values() {
        store_injected_env.extend(s.injected_env.clone());
    }

    let mut old_containers_to_drain: Vec<String> = Vec::new();
    let agent_engine = AgentEngine::new().ok();

    for step in &plan.steps {
        match (&step.action, &step.spec) {
            (PlanAction::Create | PlanAction::Update, NodeSpec::Network(net)) => {
                let res = prov.as_trait().ensure_network(&ctx, net).await?;
                state.network = Some(res);
                state
                    .node_hashes
                    .insert(step.key.clone(), step.spec_hash.clone());
            }
            (PlanAction::Create | PlanAction::Update, NodeSpec::Store(store)) => {
                let res = prov.as_trait().provision_store(&ctx, store).await?;
                store_injected_env.extend(res.injected_env.clone());
                state.stores.insert(store.name.clone(), res);
                state
                    .node_hashes
                    .insert(step.key.clone(), step.spec_hash.clone());
            }
            (PlanAction::Create | PlanAction::Update, NodeSpec::Service(svc)) => {
                let mut svc_with_store_env = svc.clone();
                let mut merged = store_injected_env.clone();
                merged.extend(svc_with_store_env.env_vars.clone());
                svc_with_store_env.env_vars = merged;

                let prev_external_id = state.services.get(&svc.name).map(|s| s.external_id.clone());

                let res = prov
                    .as_trait()
                    .deploy_service(&ctx, &svc_with_store_env)
                    .await?;

                if let Some(r) = router {
                    sync_proxy_route(r, cfg, env_name, &svc.name, &res);
                }
                if let Some(old_id) = prev_external_id
                    && old_id != res.external_id
                {
                    old_containers_to_drain.push(old_id);
                }
                state.services.insert(svc.name.clone(), res);
                state
                    .node_hashes
                    .insert(step.key.clone(), step.spec_hash.clone());
            }
            _ => {}
        }
    }

    // Drain replaced blue containers AFTER new green containers passed healthcheck & router swapped!
    if !old_containers_to_drain.is_empty()
        && let Some(engine) = &agent_engine
    {
        tokio::time::sleep(Duration::from_millis(120)).await;
        for old_id in old_containers_to_drain {
            let _ = engine
                .stop(StopRequest {
                    container_id: old_id,
                    remove: true,
                    grace_period_secs: 2,
                })
                .await;
        }
    }

    // Rebuild TrackedResource summary
    let mut tracked = Vec::new();
    if let Some(net) = &state.network {
        tracked.push(TrackedResource {
            resource_id: net.network_id.clone(),
            resource_type: "network".into(),
            managed_by_scale0: net.managed_by_scale0,
            shared: !net.managed_by_scale0,
        });
    }
    for s in state.stores.values() {
        tracked.push(TrackedResource {
            resource_id: s.store_id.clone(),
            resource_type: format!("store:{:?}", s.kind).to_lowercase(),
            managed_by_scale0: true,
            shared: false,
        });
    }
    for svc in state.services.values() {
        tracked.push(TrackedResource {
            resource_id: svc.external_id.clone(),
            resource_type: "service".into(),
            managed_by_scale0: true,
            shared: false,
        });
    }
    state.resources = tracked;

    let mut releases = state_store.load_releases(&cfg.name, env_name).await?;
    for r in &mut releases {
        r.active = false;
    }
    let next_version = releases.iter().map(|r| r.version).max().unwrap_or(0) + 1;
    let mut digests = BTreeMap::new();
    let mut live_url = None;
    for (name, svc) in &state.services {
        digests.insert(name.clone(), svc.image_digest.clone());
        if live_url.is_none() {
            live_url.clone_from(&svc.public_url);
        }
    }
    releases.push(ReleaseSnapshot {
        version: next_version,
        image_digests: digests,
        config_toml: raw_toml.to_string(),
        encrypted_env_b64,
        db_snapshot_id: None,
        live_url,
        created_at: Utc::now(),
        active: true,
    });
    state.current_release = next_version;
    state.updated_at = Utc::now();

    state_store.save_state(&state).await?;
    state_store
        .save_releases(&cfg.name, env_name, &releases)
        .await?;

    Ok((state, next_version))
}

pub async fn run_up(
    project_dir: &Path,
    env_name: &str,
    provider_override: Option<&str>,
    force: bool,
    router: Option<&RouterState>,
) -> Result<Value> {
    let (raw, cfg) = load_config(project_dir).await?;
    let provider_name = provider_override.unwrap_or(&cfg.provider).to_string();
    let (state, version) = apply_deployment(
        project_dir,
        &cfg,
        &raw,
        env_name,
        &provider_name,
        force,
        router,
    )
    .await?;

    let logger = AuditLogger::new(project_dir.join(".scale0"));
    logger
        .record(&AuditEntry {
            timestamp: Utc::now(),
            actor_type: ActorType::Human,
            actor_id: "cli".into(),
            stack: cfg.name.clone(),
            env: env_name.into(),
            action: "cli:up".into(),
            force,
            summary: format!("deployed release v{version} on {provider_name}"),
        })
        .await?;

    Ok(json!({
        "stack": state.stack_name,
        "env": state.env_name,
        "provider": state.provider,
        "release": version,
        "services": state.services,
        "stores": state.stores,
    }))
}

pub async fn run_down(
    project_dir: &Path,
    env_name: &str,
    force: bool,
    router: Option<&RouterState>,
) -> Result<Value> {
    let (_, cfg) = load_config(project_dir).await?;
    if env_name == "prod" && !force {
        bail!("refusing to destroy 'prod' environment without --force");
    }

    let state_dir = project_dir.join(".scale0");
    let state_store = StateStore::new(&state_dir);
    let Some(state) = state_store.load_state(&cfg.name, env_name).await? else {
        return Ok(json!({
            "destroyed": false,
            "reason": format!("no state found for '{}' env '{env_name}'", cfg.name),
        }));
    };

    let prov = ActiveProvider::from_choice(project_dir, &state.provider).await?;
    let ctx = provider_ctx(&cfg, env_name);
    let report = prov.as_trait().destroy_stack(&ctx, &state).await?;
    if let Some(r) = router {
        for svc_name in state.services.keys() {
            r.remove_route(&format!("{}/{svc_name}", cfg.name));
        }
    }
    state_store.delete_state(&cfg.name, env_name).await?;

    let logger = AuditLogger::new(&state_dir);
    logger
        .record(&AuditEntry {
            timestamp: Utc::now(),
            actor_type: ActorType::Human,
            actor_id: "cli".into(),
            stack: cfg.name.clone(),
            env: env_name.into(),
            action: "cli:down".into(),
            force,
            summary: format!("destroyed {} resources", report.deleted_resources.len()),
        })
        .await?;

    Ok(json!({
        "destroyed": true,
        "deleted_resources": report.deleted_resources,
        "preserved_shared_resources": report.preserved_shared_resources,
    }))
}

pub async fn run_releases(project_dir: &Path, env_name: &str) -> Result<Value> {
    let (_, cfg) = load_config(project_dir).await?;
    let state_store = StateStore::new(project_dir.join(".scale0"));
    let releases = state_store.load_releases(&cfg.name, env_name).await?;
    Ok(json!({
        "stack": cfg.name,
        "env": env_name,
        "releases": releases,
    }))
}

pub async fn run_rollback(
    project_dir: &Path,
    version_arg: &str,
    env_name: &str,
    router: Option<&RouterState>,
) -> Result<Value> {
    let (_, cfg) = load_config(project_dir).await?;
    let ver_str = version_arg.trim().trim_start_matches(['v', 'V']);
    let target_ver: u32 = ver_str
        .parse()
        .with_context(|| format!("invalid release version '{version_arg}'"))?;

    let state_dir = project_dir.join(".scale0");
    let state_store = StateStore::new(&state_dir);
    let mut releases = state_store.load_releases(&cfg.name, env_name).await?;
    let Some(snapshot) = releases.iter().find(|r| r.version == target_ver).cloned() else {
        bail!(
            "release v{target_ver} not found for '{}' env '{env_name}'",
            cfg.name
        );
    };

    tokio::fs::write(project_dir.join("scale0.toml"), &snapshot.config_toml).await?;
    SecretStore::new(&state_dir)
        .restore_encrypted_snapshot_b64(&cfg.name, env_name, &snapshot.encrypted_env_b64)
        .await?;

    let rolled_cfg = StackConfig::from_toml(&snapshot.config_toml)?;
    let existing_state = state_store.load_state(&rolled_cfg.name, env_name).await?;
    let provider_name = existing_state
        .as_ref()
        .map_or_else(|| rolled_cfg.provider.clone(), |s| s.provider.clone());

    let (mut state, _) = apply_deployment(
        project_dir,
        &rolled_cfg,
        &snapshot.config_toml,
        env_name,
        &provider_name,
        true,
        router,
    )
    .await?;

    // Re-load releases and mark target_ver as active (removing the temporary synthetic bump if desired).
    releases = state_store
        .load_releases(&rolled_cfg.name, env_name)
        .await?;
    if releases.last().is_some_and(|r| r.version > target_ver) {
        releases.pop();
    }
    for r in &mut releases {
        r.active = r.version == target_ver;
    }
    state.current_release = target_ver;
    state_store.save_state(&state).await?;
    state_store
        .save_releases(&rolled_cfg.name, env_name, &releases)
        .await?;

    AuditLogger::new(&state_dir)
        .record(&AuditEntry {
            timestamp: Utc::now(),
            actor_type: ActorType::Human,
            actor_id: "cli".into(),
            stack: rolled_cfg.name.clone(),
            env: env_name.into(),
            action: "cli:rollback".into(),
            force: false,
            summary: format!("rolled back to v{target_ver}"),
        })
        .await?;

    Ok(json!({
        "rolled_back_to": target_ver,
        "stack": state.stack_name,
        "env": env_name,
        "services": state.services,
    }))
}

pub async fn run_inspect(project_dir: &Path, env_name: &str, drift: bool) -> Result<Value> {
    let (_, cfg) = load_config(project_dir).await?;
    let state_store = StateStore::new(project_dir.join(".scale0"));
    let Some(state) = state_store.load_state(&cfg.name, env_name).await? else {
        bail!(
            "no deployment state found for '{}' env '{env_name}'",
            cfg.name
        );
    };

    let drift_entries = if drift {
        let prov = ActiveProvider::from_choice(project_dir, &state.provider).await?;
        let ctx = provider_ctx(&cfg, env_name);
        prov.as_trait().detect_drift(&ctx, &state).await?
    } else {
        Vec::new()
    };

    Ok(json!({
        "state": state,
        "drift": drift_entries,
    }))
}

pub async fn run_cost(project_dir: &Path, env_name: &str) -> Result<Value> {
    let (_, cfg) = load_config(project_dir).await?;
    let state_store = StateStore::new(project_dir.join(".scale0"));
    let mut state = state_store
        .load_state(&cfg.name, env_name)
        .await?
        .unwrap_or_else(|| {
            StackState::empty(
                format!("{}-{env_name}", cfg.name),
                &cfg.name,
                env_name,
                &cfg.provider,
                &cfg.region,
                cfg.effective_mode(env_name),
            )
        });

    // Refresh live Docker container state before estimating cost so sleeping services show $0.00/hr compute!
    if state.provider == "local"
        && let Ok(engine) = AgentEngine::new()
    {
        for (svc_name, svc_res) in &mut state.services {
            let port = cfg.services.get(svc_name).and_then(|s| s.port).unwrap_or(0);
            if let Ok(m) = engine
                .get_metrics(scale0_agent::pb::GetMetricsRequest {
                    container_id: svc_res.external_id.clone(),
                    container_port: u32::from(port),
                })
                .await
            {
                svc_res.state = match m.state.as_str() {
                    "running" => ServiceRunState::Running,
                    "sleeping" => ServiceRunState::Sleeping,
                    _ => ServiceRunState::Stopped,
                };
            }
        }
    }

    let prov = ActiveProvider::from_choice(project_dir, &state.provider).await?;
    let ctx = provider_ctx(&cfg, env_name);
    let cost = prov.as_trait().estimate_hourly_cost(&ctx, &state).await?;
    Ok(serde_json::to_value(cost)?)
}

pub async fn run_dev(
    project_dir: &Path,
    env_name: &str,
    remote: bool,
    once: bool,
) -> Result<Value> {
    let (_, cfg) = load_config(project_dir).await?;
    let state_dir = project_dir.join(".scale0");
    let state_store = StateStore::new(&state_dir);

    if remote {
        let state = state_store.load_state(&cfg.name, env_name).await?;
        let tunnel_targets: Vec<Value> = state
            .as_ref()
            .map(|s| {
                s.stores
                    .values()
                    .map(|st| json!({ "name": st.name, "endpoint": st.internal_endpoint }))
                    .collect()
            })
            .unwrap_or_default();
        return Ok(json!({
            "mode": "remote",
            "stack": cfg.name,
            "env": env_name,
            "tunnel_targets": tunnel_targets,
        }));
    }

    let docker_prov = DockerProvider::new()?;
    let ctx = provider_ctx(&cfg, env_name);
    let net = docker_prov
        .ensure_network(
            &ctx,
            &NetworkSpec {
                name: format!("{}-{env_name}-dev", cfg.name),
                existing_vpc_id: None,
            },
        )
        .await?;

    let mut env_exports = BTreeMap::new();
    for (svc_name, svc) in &cfg.services {
        if !svc.is_store(svc_name) {
            continue;
        }
        let kind = match svc_name.as_str() {
            "postgres" => StoreKind::Postgres,
            "redis" => StoreKind::Redis,
            "queue" => StoreKind::Queue,
            _ => StoreKind::Storage,
        };
        let res = docker_prov
            .provision_store(
                &ctx,
                &StoreSpec {
                    name: svc_name.clone(),
                    kind,
                    version: svc.version.clone(),
                    storage: svc.storage.clone(),
                    branching: svc.branching,
                    shared: svc.shared,
                    base_env: None,
                    queue_provider: svc.provider,
                    bucket: svc.bucket.clone(),
                    network_id: net.network_id.clone(),
                },
            )
            .await?;
        env_exports.extend(res.injected_env);
    }

    let mut env_file = String::new();
    for (k, v) in &env_exports {
        env_file.push_str(&format!("{k}={v}\n"));
    }
    tokio::fs::write(project_dir.join(".env.dev"), env_file).await?;

    if !once {
        tracing::info!("local dev stores running; press Ctrl+C to return");
        let _ = tokio::signal::ctrl_c().await;
    }

    Ok(json!({
        "mode": "local",
        "stack": cfg.name,
        "env": env_name,
        "network_id": net.network_id,
        "injected_env": env_exports,
    }))
}
