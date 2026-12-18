use crate::deploy_ops::load_config;
use anyhow::{Context, Result, bail};
use bollard::Docker;
use bollard::container::LogOutput;
use bollard::models::{ContainerCreateBody, EndpointSettings, HostConfig, PortBinding};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, InspectContainerOptions, RemoveContainerOptionsBuilder,
    StartContainerOptions, WaitContainerOptions,
};
use futures_util::StreamExt as _;
use scale0_agent::AgentEngine;
use scale0_agent::pb::{GetMetricsRequest, RunSandboxRequest};
use scale0_core::{SecretStore, StateStore};
use scale0_mcp::{McpContext, run_stdio_server};
use scale0_provider_docker::DockerProvider;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub async fn run_ps(project_dir: &Path, env_name: &str) -> Result<Value> {
    let (_, cfg) = load_config(project_dir).await?;
    let state_store = StateStore::new(project_dir.join(".scale0"));
    let Some(state) = state_store.load_state(&cfg.name, env_name).await? else {
        return Ok(json!({ "stack": cfg.name, "env": env_name, "services": [], "stores": [] }));
    };

    let engine = AgentEngine::new().ok();
    let mut services = Vec::new();
    for (name, svc) in &state.services {
        let port = cfg.services.get(name).and_then(|s| s.port).unwrap_or(0);
        let live = if let Some(eng) = &engine {
            eng.get_metrics(GetMetricsRequest {
                container_id: svc.external_id.clone(),
                container_port: u32::from(port),
            })
            .await
            .ok()
        } else {
            None
        };
        services.push(json!({
            "name": name,
            "container_id": svc.external_id,
            "internal_dns": svc.internal_dns,
            "public_url": svc.public_url,
            "state": live.as_ref().map_or_else(|| format!("{:?}", svc.state).to_lowercase(), |m| m.state.clone()),
            "cpu_percent": live.as_ref().map(|m| m.cpu_percent),
            "memory_bytes": live.as_ref().map(|m| m.memory_bytes),
        }));
    }
    Ok(json!({
        "stack": cfg.name,
        "env": env_name,
        "services": services,
        "stores": state.stores.values().collect::<Vec<_>>(),
    }))
}

pub async fn run_logs(
    project_dir: &Path,
    env_name: &str,
    service: Option<&str>,
    tail: u32,
    grep: Option<&str>,
) -> Result<Value> {
    let (_, cfg) = load_config(project_dir).await?;
    let state_dir = project_dir.join(".scale0");
    let state_store = StateStore::new(&state_dir);
    let state = state_store
        .load_state(&cfg.name, env_name)
        .await?
        .context("stack state not found")?;

    let target_name = service
        .map(ToString::to_string)
        .or_else(|| state.services.keys().next().cloned())
        .context("no service found in state")?;

    let cid = state
        .services
        .get(&target_name)
        .map(|s| s.external_id.clone())
        .or_else(|| state.stores.get(&target_name).map(|s| s.store_id.clone()))
        .with_context(|| format!("service '{target_name}' not found in state"))?;

    let engine = AgentEngine::new()?;
    let secrets = SecretStore::new(&state_dir)
        .get_all_decrypted(&cfg.name, env_name)
        .await
        .unwrap_or_default();
    engine.register_secrets(secrets.into_values());

    let lines = engine.collect_logs(&cid, tail, grep.unwrap_or("")).await?;
    let json_lines: Vec<Value> = lines
        .into_iter()
        .map(|l| json!({ "stream": l.stream, "message": l.message }))
        .collect();

    Ok(json!({
        "service": target_name,
        "env": env_name,
        "lines": json_lines,
    }))
}

pub async fn run_exec(
    project_dir: &Path,
    env_name: &str,
    service: &str,
    cmd: Vec<String>,
) -> Result<Value> {
    if cmd.is_empty() {
        bail!("exec requires a command after --");
    }
    let (_, cfg) = load_config(project_dir).await?;
    let state_dir = project_dir.join(".scale0");
    let state = StateStore::new(&state_dir)
        .load_state(&cfg.name, env_name)
        .await?
        .context("stack state not found")?;
    let cid = state
        .services
        .get(service)
        .map(|s| s.external_id.clone())
        .or_else(|| state.stores.get(service).map(|s| s.store_id.clone()))
        .with_context(|| format!("target '{service}' not found"))?;

    let dp = DockerProvider::new()?;
    let (exit_code, raw_out) = dp.exec_capture(&cid, cmd).await?;
    let engine = AgentEngine::new()?;
    let secrets = SecretStore::new(&state_dir)
        .get_all_decrypted(&cfg.name, env_name)
        .await
        .unwrap_or_default();
    engine.register_secrets(secrets.into_values());
    let output = engine.redact(&raw_out);

    Ok(json!({
        "service": service,
        "exit_code": exit_code,
        "output": output,
    }))
}

pub async fn run_ssh(
    project_dir: &Path,
    env_name: &str,
    service: &str,
    cmd: Option<&str>,
) -> Result<Value> {
    let sh_cmd = cmd.unwrap_or("uname -a && id");
    run_exec(
        project_dir,
        env_name,
        service,
        vec!["/bin/sh".into(), "-c".into(), sh_cmd.into()],
    )
    .await
}

pub async fn run_oneshot(
    project_dir: &Path,
    env_name: &str,
    image: Option<&str>,
    cmd: Vec<String>,
) -> Result<Value> {
    if cmd.is_empty() {
        bail!("run requires a command");
    }
    let (_, cfg) = load_config(project_dir).await?;
    let state_dir = project_dir.join(".scale0");
    let state = StateStore::new(&state_dir)
        .load_state(&cfg.name, env_name)
        .await?
        .context("stack state not found")?;

    let net_name = state
        .network
        .as_ref()
        .map(|n| n.network_id.clone())
        .context("stack network not found")?;

    let mut env_map = BTreeMap::new();
    for s in state.stores.values() {
        env_map.extend(s.injected_env.clone());
    }
    let secrets = SecretStore::new(&state_dir)
        .get_all_decrypted(&cfg.name, env_name)
        .await
        .unwrap_or_default();
    env_map.extend(secrets);
    let env_vec: Vec<String> = env_map.iter().map(|(k, v)| format!("{k}={v}")).collect();

    let engine = AgentEngine::new()?;
    engine.register_secrets(env_map.values().cloned());

    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let ctr_name = format!("scale0-run-{suffix}");
    let created = engine
        .docker()
        .create_container(
            Some(
                CreateContainerOptionsBuilder::default()
                    .name(&ctr_name)
                    .build(),
            ),
            ContainerCreateBody {
                image: Some(image.unwrap_or("node:22-alpine").to_string()),
                cmd: Some(cmd),
                env: Some(env_vec),
                host_config: Some(HostConfig {
                    network_mode: Some(net_name),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await?;

    engine
        .docker()
        .start_container(&created.id, None::<StartContainerOptions>)
        .await?;
    let mut wait_stream = engine
        .docker()
        .wait_container(&created.id, None::<WaitContainerOptions>);
    let exit_code = match wait_stream.next().await {
        Some(Ok(r)) => r.status_code,
        Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => code,
        Some(Err(e)) => {
            let _ = engine
                .docker()
                .remove_container(
                    &created.id,
                    Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                )
                .await;
            return Err(e.into());
        }
        None => 0,
    };

    let mut logs = Vec::new();
    let mut log_stream = engine.docker().logs(
        &created.id,
        Some(
            bollard::query_parameters::LogsOptionsBuilder::default()
                .stdout(true)
                .stderr(true)
                .tail("200")
                .build(),
        ),
    );
    while let Some(Ok(item)) = log_stream.next().await {
        let txt = match item {
            LogOutput::StdOut { message }
            | LogOutput::StdErr { message }
            | LogOutput::Console { message }
            | LogOutput::StdIn { message } => String::from_utf8_lossy(&message).to_string(),
        };
        logs.push(engine.redact(&txt));
    }

    let _ = engine
        .docker()
        .remove_container(
            &created.id,
            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
        )
        .await;

    Ok(json!({
        "exit_code": exit_code,
        "output": logs.join(""),
    }))
}

pub struct PortForwardHandle {
    docker: Docker,
    pub container_id: String,
    pub local_addr: SocketAddr,
    pub target_host: String,
    pub remote_port: u16,
}

impl PortForwardHandle {
    pub async fn stop(self) {
        let _ = self
            .docker
            .remove_container(
                &self.container_id,
                Some(RemoveContainerOptionsBuilder::default().force(true).build()),
            )
            .await;
    }
}

/// Starts a lightweight Docker network TCP bridge publishing `127.0.0.1:<local_port>` -> `<target>.internal:<remote_port>`.
pub async fn start_port_forward(
    project_dir: &Path,
    env_name: &str,
    target: &str,
    ports: &str,
) -> Result<PortForwardHandle> {
    let (local_port, remote_port): (u16, u16) = if let Some((l, r)) = ports.split_once(':') {
        (l.parse()?, r.parse()?)
    } else {
        let p: u16 = ports.parse()?;
        (p, p)
    };

    let (_, cfg) = load_config(project_dir).await?;
    let state = StateStore::new(project_dir.join(".scale0"))
        .load_state(&cfg.name, env_name)
        .await?
        .context("stack state not found")?;
    let net_name = state
        .network
        .as_ref()
        .map(|n| n.network_id.clone())
        .context("stack network not found")?;

    let target_host = if let Some(s) = state.stores.get(target) {
        s.internal_endpoint
            .split(':')
            .next()
            .unwrap_or(&s.internal_endpoint)
            .to_string()
    } else if let Some(svc) = state.services.get(target) {
        svc.internal_dns.clone()
    } else {
        format!("{target}.internal")
    };

    let docker = Docker::connect_with_local_defaults()?;
    let script = format!(
        "const net=require('net');const s=net.createServer(c=>{{const u=net.connect({remote_port},'{target_host}');c.pipe(u);u.pipe(c);c.on('error',()=>u.destroy());u.on('error',()=>c.destroy());}});s.listen(9999,'0.0.0.0',()=>console.log('PF_READY'));"
    );

    let mut port_bindings: HashMap<String, Option<Vec<PortBinding>>> = HashMap::new();
    port_bindings.insert(
        "9999/tcp".into(),
        Some(vec![PortBinding {
            host_ip: Some("127.0.0.1".into()),
            host_port: Some(local_port.to_string()),
        }]),
    );
    let mut endpoints_config = HashMap::new();
    endpoints_config.insert(net_name, EndpointSettings::default());

    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let ctr_name = format!("scale0-pf-{target}-{suffix}");

    let created = docker
        .create_container(
            Some(
                CreateContainerOptionsBuilder::default()
                    .name(&ctr_name)
                    .build(),
            ),
            ContainerCreateBody {
                image: Some("node:22-alpine".into()),
                cmd: Some(vec!["node".into(), "-e".into(), script]),
                exposed_ports: Some(vec!["9999/tcp".into()]),
                host_config: Some(HostConfig {
                    port_bindings: Some(port_bindings),
                    ..Default::default()
                }),
                networking_config: Some(bollard::models::NetworkingConfig {
                    endpoints_config: Some(endpoints_config),
                }),
                ..Default::default()
            },
        )
        .await?;
    docker
        .start_container(&created.id, None::<StartContainerOptions>)
        .await?;

    let info = docker
        .inspect_container(&created.id, None::<InspectContainerOptions>)
        .await?;
    let bound_port: u16 = info
        .network_settings
        .and_then(|ns| ns.ports)
        .and_then(|ports_map| ports_map.get("9999/tcp").cloned().flatten())
        .and_then(|v| v.into_iter().next())
        .and_then(|b| b.host_port)
        .and_then(|p| p.parse().ok())
        .context("failed inspecting port-forward host port")?;
    let local_addr: SocketAddr = ([127, 0, 0, 1], bound_port).into();

    // Wait until Node inside the forwarder container logs PF_READY (docker-proxy accepts before Node boots).
    let engine = AgentEngine::from_docker(docker.clone())?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(lines) = engine.collect_logs(&created.id, 10, "PF_READY").await
            && !lines.is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    Ok(PortForwardHandle {
        docker,
        container_id: created.id,
        local_addr,
        target_host,
        remote_port,
    })
}

pub async fn run_sandbox_cmd(
    image: &str,
    ttl: u64,
    memory_mb: u64,
    egress: &str,
    network_name: Option<&str>,
    cmd: Vec<String>,
) -> Result<Value> {
    let engine = AgentEngine::new()?;
    let res = engine
        .run_sandbox(RunSandboxRequest {
            image: image.into(),
            cmd,
            env: HashMap::new(),
            ttl_seconds: ttl,
            memory_mb,
            nano_cpus: 1_000_000_000,
            egress: egress.into(),
            network_name: network_name.unwrap_or("").into(),
        })
        .await?;
    Ok(json!({
        "exit_code": res.exit_code,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "timed_out": res.timed_out,
        "duration_ms": res.duration_ms,
    }))
}

pub async fn run_mcp(project_dir: &Path, env_name: &str) -> Result<Value> {
    let ctx = McpContext::from_dir(project_dir, env_name);
    run_stdio_server(ctx).await?;
    Ok(json!({ "stopped": true }))
}
