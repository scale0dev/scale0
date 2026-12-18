use chrono::Utc;
use scale0_agent::AgentEngine;
use scale0_agent::pb::{DiagnoseCrashRequest, GetMetricsRequest, RunSandboxRequest};
use scale0_core::{
    ActorType, AuditEntry, AuditLogger, CoreError, DeploymentPlan, NodeSpec, PlanAction, Provider,
    ProviderContext, SecretStore, ServiceRunState, StackConfig, StackMode, StackState, StateStore,
    build_plan,
};
use scale0_provider_docker::DockerProvider;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Error)]
pub enum McpError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("core error: {0}")]
    Core(#[from] CoreError),
}

#[derive(Debug, Clone)]
pub struct McpContext {
    pub project_dir: PathBuf,
    pub state_dir: PathBuf,
    pub default_env: String,
}

impl McpContext {
    #[must_use]
    pub fn from_dir(project_dir: impl AsRef<Path>, default_env: impl Into<String>) -> Self {
        let dir = project_dir.as_ref().to_path_buf();
        let state_dir = dir.join(".scale0");
        Self {
            project_dir: dir,
            state_dir,
            default_env: default_env.into(),
        }
    }

    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.project_dir.join("scale0.toml")
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcErrorObj>,
}

#[derive(Debug, Serialize)]
struct JsonRpcErrorObj {
    code: i64,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcErrorObj {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

fn tool_definitions() -> Value {
    json!({
        "tools": [
            {
                "name": "scale0_status",
                "description": "Inspect live stack status, service health, endpoints, and hourly burn rate.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "env": { "type": "string" }
                    }
                }
            },
            {
                "name": "scale0_deploy_preview",
                "description": "Plan or deploy an isolated preview environment (protected against mutating prod).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "env": { "type": "string" },
                        "apply": { "type": "boolean" },
                        "force": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "scale0_logs",
                "description": "Fetch secret-redacted logs for a service container.",
                "inputSchema": {
                    "type": "object",
                    "required": ["service"],
                    "properties": {
                        "service": { "type": "string" },
                        "env": { "type": "string" },
                        "lines": { "type": "integer" },
                        "grep": { "type": "string" }
                    }
                }
            },
            {
                "name": "scale0_diagnose_crash",
                "description": "Diagnose why a service container failed (OOM_KILLED, PORT_MISMATCH, HEALTHCHECK_TIMEOUT, MISSING_ENV).",
                "inputSchema": {
                    "type": "object",
                    "required": ["service"],
                    "properties": {
                        "service": { "type": "string" },
                        "env": { "type": "string" }
                    }
                }
            },
            {
                "name": "scale0_sandbox_run",
                "description": "Run an ephemeral TTL-enforced isolated container command.",
                "inputSchema": {
                    "type": "object",
                    "required": ["image", "cmd"],
                    "properties": {
                        "image": { "type": "string" },
                        "cmd": { "type": "array", "items": { "type": "string" } },
                        "ttl_seconds": { "type": "integer" },
                        "memory_mb": { "type": "integer" },
                        "egress": { "type": "string", "enum": ["none", "vpc", "internet"] },
                        "network_name": { "type": "string" }
                    }
                }
            },
            {
                "name": "scale0_deploy",
                "description": "Deploy the stack for a target environment (enforces prod lock unless autonomous_mode=true and force=true).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "env": { "type": "string" },
                        "force": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "scale0_destroy",
                "description": "Destroy all stack resources for an environment (enforces prod lock unless autonomous_mode=true and force=true).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "env": { "type": "string" },
                        "force": { "type": "boolean" }
                    }
                }
            }
        ]
    })
}

async fn load_config(ctx: &McpContext) -> Result<StackConfig, String> {
    let raw = tokio::fs::read_to_string(ctx.config_path())
        .await
        .map_err(|e| format!("failed to read {}: {e}", ctx.config_path().display()))?;
    StackConfig::from_toml(&raw).map_err(|e| format!("invalid scale0.toml: {e}"))
}

async fn record_audit(
    ctx: &McpContext,
    stack: &str,
    env: &str,
    action: &str,
    force: bool,
    summary: impl Into<String>,
) {
    let logger = AuditLogger::new(&ctx.state_dir);
    let _ = logger
        .record(&AuditEntry {
            timestamp: Utc::now(),
            actor_type: ActorType::AiAgent,
            actor_id: "scale0-mcp".into(),
            stack: stack.to_string(),
            env: env.to_string(),
            action: action.to_string(),
            force,
            summary: summary.into(),
        })
        .await;
}

fn check_prod_lock(cfg: &StackConfig, env: &str, force: bool) -> Result<(), String> {
    let is_prod = env == "prod" || cfg.effective_mode(env) == StackMode::Prod;
    if !is_prod {
        return Ok(());
    }
    let ai = cfg.effective_ai(env);
    if ai.autonomous_mode && force {
        return Ok(());
    }
    Err(format!(
        "PROD_LOCKED: mutating '{env}' via MCP requires [environments.{env}.ai].autonomous_mode = true AND force = true (got autonomous_mode={}, force={force})",
        ai.autonomous_mode
    ))
}

fn mcp_text_result(payload: Value) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": payload
    })
}

async fn apply_local_plan(
    provider: &DockerProvider,
    ctx_prov: &ProviderContext,
    cfg: &StackConfig,
    env: &str,
    plan: &DeploymentPlan,
    prev: Option<StackState>,
) -> Result<StackState, String> {
    let mut state = prev.unwrap_or_else(|| {
        StackState::empty(
            format!("{}-{env}", cfg.name),
            &cfg.name,
            env,
            "local",
            &cfg.region,
            cfg.effective_mode(env),
        )
    });
    for step in &plan.steps {
        match (&step.action, &step.spec) {
            (PlanAction::Create | PlanAction::Update, NodeSpec::Network(net)) => {
                let res = provider
                    .ensure_network(ctx_prov, net)
                    .await
                    .map_err(|e| e.to_string())?;
                state.network = Some(res);
                state
                    .node_hashes
                    .insert(step.key.clone(), step.spec_hash.clone());
            }
            (PlanAction::Create | PlanAction::Update, NodeSpec::Store(store)) => {
                let res = provider
                    .provision_store(ctx_prov, store)
                    .await
                    .map_err(|e| e.to_string())?;
                state.stores.insert(store.name.clone(), res);
                state
                    .node_hashes
                    .insert(step.key.clone(), step.spec_hash.clone());
            }
            (PlanAction::Create | PlanAction::Update, NodeSpec::Service(svc)) => {
                let prev_id = state.services.get(&svc.name).map(|s| s.external_id.clone());
                let res = provider
                    .deploy_service(ctx_prov, svc)
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(old_cid) = prev_id
                    && old_cid != res.external_id
                    && let Ok(engine) = AgentEngine::new()
                {
                    let _ = engine
                        .stop(scale0_agent::pb::StopRequest {
                            container_id: old_cid,
                            remove: true,
                            grace_period_secs: 2,
                        })
                        .await;
                }
                state.services.insert(svc.name.clone(), res);
                state
                    .node_hashes
                    .insert(step.key.clone(), step.spec_hash.clone());
            }
            _ => {}
        }
    }
    state.updated_at = Utc::now();
    Ok(state)
}

async fn handle_tool_call(ctx: &McpContext, id: Value, params: Value) -> JsonRpcResponse {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return JsonRpcResponse::err(id, -32602, "missing tool name", None);
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);

    match name {
        "scale0_status" => {
            let cfg = match load_config(ctx).await {
                Ok(c) => c,
                Err(m) => return JsonRpcResponse::err(id, -32000, m, None),
            };
            let env = args
                .get("env")
                .and_then(Value::as_str)
                .unwrap_or(&ctx.default_env)
                .to_string();
            let store = StateStore::new(&ctx.state_dir);
            let state = match store.load_state(&cfg.name, &env).await {
                Ok(s) => s,
                Err(e) => return JsonRpcResponse::err(id, -32000, e.to_string(), None),
            };
            let mut service_metrics = BTreeMap::new();
            let mut hourly_usd = 0.0_f64;
            if let Some(st) = &state
                && let Ok(engine) = AgentEngine::new()
            {
                for (svc_name, svc_res) in &st.services {
                    let port = cfg
                        .services
                        .get(svc_name)
                        .and_then(|s| s.port)
                        .unwrap_or(0)
                        .into();
                    if let Ok(m) = engine
                        .get_metrics(GetMetricsRequest {
                            container_id: svc_res.external_id.clone(),
                            container_port: port,
                        })
                        .await
                    {
                        service_metrics.insert(
                            svc_name.clone(),
                            json!({
                                "state": m.state,
                                "cpu_percent": m.cpu_percent,
                                "memory_bytes": m.memory_bytes,
                                "upstream_addr": m.upstream_addr,
                                "endpoint": svc_res.public_url,
                            }),
                        );
                    } else {
                        service_metrics.insert(
                            svc_name.clone(),
                            json!({
                                "state": format!("{:?}", svc_res.state).to_lowercase(),
                                "endpoint": svc_res.public_url,
                            }),
                        );
                    }
                    if svc_res.state == ServiceRunState::Running
                        && let Some(sc) = cfg.services.get(svc_name)
                    {
                        hourly_usd += sc
                            .size
                            .unwrap_or(scale0_core::MachinePreset::Small)
                            .hourly_eco_usd();
                    }
                }
            }
            record_audit(
                ctx,
                &cfg.name,
                &env,
                "mcp:scale0_status",
                false,
                "inspected status",
            )
            .await;
            JsonRpcResponse::ok(
                id,
                mcp_text_result(json!({
                    "stack": cfg.name,
                    "env": env,
                    "deployed": state.is_some(),
                    "services": service_metrics,
                    "hourly_compute_usd": hourly_usd,
                })),
            )
        }
        "scale0_logs" => {
            let cfg = match load_config(ctx).await {
                Ok(c) => c,
                Err(m) => return JsonRpcResponse::err(id, -32000, m, None),
            };
            let env = args
                .get("env")
                .and_then(Value::as_str)
                .unwrap_or(&ctx.default_env)
                .to_string();
            let Some(service) = args.get("service").and_then(Value::as_str) else {
                return JsonRpcResponse::err(
                    id,
                    -32602,
                    "missing required argument 'service'",
                    None,
                );
            };
            let lines = args
                .get("lines")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(100);
            let grep = args.get("grep").and_then(Value::as_str).unwrap_or("");

            let store = StateStore::new(&ctx.state_dir);
            let state = match store.load_state(&cfg.name, &env).await {
                Ok(Some(s)) => s,
                Ok(None) => {
                    return JsonRpcResponse::err(
                        id,
                        -32000,
                        format!("stack '{}' env '{env}' has no state", cfg.name),
                        None,
                    );
                }
                Err(e) => return JsonRpcResponse::err(id, -32000, e.to_string(), None),
            };
            let container_id: Option<String> = state
                .services
                .get(service)
                .map(|s| s.external_id.clone())
                .or_else(|| state.stores.get(service).map(|s| s.store_id.clone()));
            let Some(cid) = container_id else {
                return JsonRpcResponse::err(
                    id,
                    -32000,
                    format!("service '{service}' not found in state"),
                    None,
                );
            };

            let engine = match AgentEngine::new() {
                Ok(e) => e,
                Err(e) => return JsonRpcResponse::err(id, -32000, e.to_string(), None),
            };
            let secrets = SecretStore::new(&ctx.state_dir)
                .get_all_decrypted(&cfg.name, &env)
                .await
                .unwrap_or_default();
            engine.register_secrets(secrets.into_values());

            match engine.collect_logs(&cid, lines, grep).await {
                Ok(log_lines) => {
                    record_audit(
                        ctx,
                        &cfg.name,
                        &env,
                        "mcp:scale0_logs",
                        false,
                        format!("read logs for {service}"),
                    )
                    .await;
                    let entries: Vec<Value> = log_lines
                        .into_iter()
                        .map(|l| json!({ "stream": l.stream, "message": l.message }))
                        .collect();
                    JsonRpcResponse::ok(
                        id,
                        mcp_text_result(json!({
                            "service": service,
                            "env": env,
                            "lines": entries,
                        })),
                    )
                }
                Err(e) => JsonRpcResponse::err(id, -32000, e.to_string(), None),
            }
        }
        "scale0_diagnose_crash" => {
            let cfg = match load_config(ctx).await {
                Ok(c) => c,
                Err(m) => return JsonRpcResponse::err(id, -32000, m, None),
            };
            let env = args
                .get("env")
                .and_then(Value::as_str)
                .unwrap_or(&ctx.default_env)
                .to_string();
            let Some(service) = args.get("service").and_then(Value::as_str) else {
                return JsonRpcResponse::err(
                    id,
                    -32602,
                    "missing required argument 'service'",
                    None,
                );
            };
            let store = StateStore::new(&ctx.state_dir);
            let Ok(Some(state)) = store.load_state(&cfg.name, &env).await else {
                return JsonRpcResponse::err(id, -32000, "stack state not found", None);
            };
            let Some(svc_res) = state.services.get(service) else {
                return JsonRpcResponse::err(
                    id,
                    -32000,
                    format!("service '{service}' not found in state"),
                    None,
                );
            };
            let engine = match AgentEngine::new() {
                Ok(e) => e,
                Err(e) => return JsonRpcResponse::err(id, -32000, e.to_string(), None),
            };
            let secrets = SecretStore::new(&ctx.state_dir)
                .get_all_decrypted(&cfg.name, &env)
                .await
                .unwrap_or_default();
            engine.register_secrets(secrets.into_values());

            let expected_port = cfg
                .services
                .get(service)
                .and_then(|s| s.port)
                .unwrap_or(0)
                .into();
            let health_path = cfg
                .services
                .get(service)
                .and_then(|s| s.healthcheck.clone())
                .unwrap_or_default();

            match engine
                .diagnose_crash(DiagnoseCrashRequest {
                    container_id: svc_res.external_id.clone(),
                    expected_port,
                    health_path,
                })
                .await
            {
                Ok(diag) => {
                    record_audit(
                        ctx,
                        &cfg.name,
                        &env,
                        "mcp:scale0_diagnose_crash",
                        false,
                        format!("diagnosed {service}: {}", diag.code),
                    )
                    .await;
                    JsonRpcResponse::ok(
                        id,
                        mcp_text_result(json!({
                            "code": diag.code,
                            "summary": diag.summary,
                            "suggested_fix": diag.suggested_fix,
                            "exit_code": diag.exit_code,
                            "oom_killed": diag.oom_killed,
                            "recent_logs": diag.recent_logs,
                        })),
                    )
                }
                Err(e) => JsonRpcResponse::err(id, -32000, e.to_string(), None),
            }
        }
        "scale0_sandbox_run" => {
            let Some(image) = args.get("image").and_then(Value::as_str) else {
                return JsonRpcResponse::err(id, -32602, "missing required argument 'image'", None);
            };
            let Some(cmd_arr) = args.get("cmd").and_then(Value::as_array) else {
                return JsonRpcResponse::err(id, -32602, "missing required argument 'cmd'", None);
            };
            let cmd: Vec<String> = cmd_arr
                .iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect();
            let ttl_seconds = args
                .get("ttl_seconds")
                .and_then(Value::as_u64)
                .unwrap_or(30);
            let memory_mb = args.get("memory_mb").and_then(Value::as_u64).unwrap_or(256);
            let egress = args
                .get("egress")
                .and_then(Value::as_str)
                .unwrap_or("none")
                .to_string();
            let network_name = args
                .get("network_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();

            let engine = match AgentEngine::new() {
                Ok(e) => e,
                Err(e) => return JsonRpcResponse::err(id, -32000, e.to_string(), None),
            };
            let stack_name = load_config(ctx)
                .await
                .map(|c| c.name)
                .unwrap_or_else(|_| "unknown".into());
            match engine
                .run_sandbox(RunSandboxRequest {
                    image: image.to_string(),
                    cmd,
                    env: HashMap::new(),
                    ttl_seconds,
                    memory_mb,
                    nano_cpus: 1_000_000_000,
                    egress,
                    network_name,
                })
                .await
            {
                Ok(res) => {
                    record_audit(
                        ctx,
                        &stack_name,
                        &ctx.default_env,
                        "mcp:scale0_sandbox_run",
                        false,
                        format!("sandbox {image} exit={}", res.exit_code),
                    )
                    .await;
                    JsonRpcResponse::ok(
                        id,
                        mcp_text_result(json!({
                            "exit_code": res.exit_code,
                            "stdout": res.stdout,
                            "stderr": res.stderr,
                            "timed_out": res.timed_out,
                            "duration_ms": res.duration_ms,
                        })),
                    )
                }
                Err(e) => JsonRpcResponse::err(id, -32000, e.to_string(), None),
            }
        }
        "scale0_deploy_preview" | "scale0_deploy" => {
            let cfg = match load_config(ctx).await {
                Ok(c) => c,
                Err(m) => return JsonRpcResponse::err(id, -32000, m, None),
            };
            let default_preview = if name == "scale0_deploy_preview" {
                "preview"
            } else {
                ctx.default_env.as_str()
            };
            let env = args
                .get("env")
                .and_then(Value::as_str)
                .unwrap_or(default_preview)
                .to_string();
            let apply = args
                .get("apply")
                .and_then(Value::as_bool)
                .unwrap_or(name == "scale0_deploy");

            if let Err(msg) = check_prod_lock(&cfg, &env, force) {
                record_audit(
                    ctx,
                    &cfg.name,
                    &env,
                    "mcp:blocked_prod_mutation",
                    force,
                    &msg,
                )
                .await;
                return JsonRpcResponse::err(
                    id,
                    -32001,
                    msg,
                    Some(json!({ "code": "PROD_LOCKED", "env": env })),
                );
            }

            let store = StateStore::new(&ctx.state_dir);
            let current = store.load_state(&cfg.name, &env).await.ok().flatten();
            let secrets = SecretStore::new(&ctx.state_dir)
                .get_all_decrypted(&cfg.name, &env)
                .await
                .unwrap_or_default();
            let plan = match build_plan(&cfg, &env, &secrets, current.as_ref()) {
                Ok(p) => p,
                Err(e) => return JsonRpcResponse::err(id, -32000, e.to_string(), None),
            };

            let steps_json: Vec<Value> = plan
                .steps
                .iter()
                .map(|s| {
                    json!({
                        "key": s.key,
                        "kind": format!("{:?}", s.kind),
                        "action": format!("{:?}", s.action),
                    })
                })
                .collect();

            if !apply {
                record_audit(
                    ctx,
                    &cfg.name,
                    &env,
                    &format!("mcp:{name}:dry_run"),
                    force,
                    "computed deployment plan",
                )
                .await;
                return JsonRpcResponse::ok(
                    id,
                    mcp_text_result(json!({
                        "applied": false,
                        "env": env,
                        "steps": steps_json,
                    })),
                );
            }

            let provider = match DockerProvider::new() {
                Ok(p) => p,
                Err(e) => return JsonRpcResponse::err(id, -32000, e.to_string(), None),
            };
            let pctx = ProviderContext {
                org_id: "local".into(),
                stack_id: format!("{}-{env}", cfg.name),
                stack_name: cfg.name.clone(),
                env_name: env.clone(),
                region: cfg.region.clone(),
                mode: cfg.effective_mode(&env),
                cancel: CancellationToken::new(),
            };
            match apply_local_plan(&provider, &pctx, &cfg, &env, &plan, current).await {
                Ok(new_state) => {
                    if let Err(e) = store.save_state(&new_state).await {
                        return JsonRpcResponse::err(id, -32000, e.to_string(), None);
                    }
                    record_audit(
                        ctx,
                        &cfg.name,
                        &env,
                        &format!("mcp:{name}"),
                        force,
                        "deployed stack",
                    )
                    .await;
                    JsonRpcResponse::ok(
                        id,
                        mcp_text_result(json!({
                            "applied": true,
                            "env": env,
                            "steps": steps_json,
                            "services": new_state.services.keys().collect::<Vec<_>>(),
                        })),
                    )
                }
                Err(e) => JsonRpcResponse::err(id, -32000, e, None),
            }
        }
        "scale0_destroy" => {
            let cfg = match load_config(ctx).await {
                Ok(c) => c,
                Err(m) => return JsonRpcResponse::err(id, -32000, m, None),
            };
            let env = args
                .get("env")
                .and_then(Value::as_str)
                .unwrap_or(&ctx.default_env)
                .to_string();

            if let Err(msg) = check_prod_lock(&cfg, &env, force) {
                record_audit(
                    ctx,
                    &cfg.name,
                    &env,
                    "mcp:blocked_prod_mutation",
                    force,
                    &msg,
                )
                .await;
                return JsonRpcResponse::err(
                    id,
                    -32001,
                    msg,
                    Some(json!({ "code": "PROD_LOCKED", "env": env })),
                );
            }

            let store = StateStore::new(&ctx.state_dir);
            let Some(state) = store.load_state(&cfg.name, &env).await.ok().flatten() else {
                return JsonRpcResponse::ok(
                    id,
                    mcp_text_result(json!({ "destroyed": false, "reason": "no state found" })),
                );
            };
            let provider = match DockerProvider::new() {
                Ok(p) => p,
                Err(e) => return JsonRpcResponse::err(id, -32000, e.to_string(), None),
            };
            let pctx = ProviderContext {
                org_id: "local".into(),
                stack_id: state.stack_id.clone(),
                stack_name: cfg.name.clone(),
                env_name: env.clone(),
                region: cfg.region.clone(),
                mode: state.mode,
                cancel: CancellationToken::new(),
            };
            match provider.destroy_stack(&pctx, &state).await {
                Ok(report) => {
                    let _ = store.delete_state(&cfg.name, &env).await;
                    record_audit(
                        ctx,
                        &cfg.name,
                        &env,
                        "mcp:scale0_destroy",
                        force,
                        format!("deleted {} resources", report.deleted_resources.len()),
                    )
                    .await;
                    JsonRpcResponse::ok(
                        id,
                        mcp_text_result(json!({
                            "destroyed": true,
                            "deleted_resources": report.deleted_resources,
                        })),
                    )
                }
                Err(e) => JsonRpcResponse::err(id, -32000, e.to_string(), None),
            }
        }
        other => JsonRpcResponse::err(id, -32601, format!("unknown tool '{other}'"), None),
    }
}

/// Processes a single JSON-RPC 2.0 request line. Returns `None` for notifications.
pub async fn handle_rpc_line(ctx: &McpContext, line: &str) -> Option<String> {
    let parsed: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            let resp = JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {e}"), None);
            return serde_json::to_string(&resp).ok();
        }
    };

    let Some(id) = parsed.id else {
        // Notification (e.g. notifications/initialized): no response per JSON-RPC 2.0.
        return None;
    };

    let resp = match parsed.method.as_str() {
        "initialize" => JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "scale0-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        ),
        "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => JsonRpcResponse::ok(id, tool_definitions()),
        "tools/call" => handle_tool_call(ctx, id, parsed.params).await,
        other => JsonRpcResponse::err(id, -32601, format!("method '{other}' not found"), None),
    };

    serde_json::to_string(&resp).ok()
}

/// Runs the MCP JSON-RPC 2.0 server over any async line reader and writer.
pub async fn serve_io<R, W>(ctx: &McpContext, reader: R, mut writer: W) -> Result<(), McpError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = reader.lines();
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_rpc_line(ctx, trimmed).await {
            writer.write_all(resp.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

/// Runs the MCP JSON-RPC 2.0 server over `stdin` and `stdout`.
pub async fn run_stdio_server(ctx: McpContext) -> Result<(), McpError> {
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_io(&ctx, stdin, stdout).await
}
