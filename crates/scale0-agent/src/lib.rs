pub mod pb {
    tonic::include_proto!("scale0.agent.v1");
}

use bollard::Docker;
use bollard::container::LogOutput;
use bollard::models::{ContainerCreateBody, EndpointSettings, HostConfig, PortBinding};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, InspectContainerOptions, KillContainerOptionsBuilder,
    ListContainersOptionsBuilder, LogsOptionsBuilder, RemoveContainerOptionsBuilder,
    StartContainerOptions, StatsOptionsBuilder, StopContainerOptionsBuilder, WaitContainerOptions,
};
use futures_util::StreamExt as _;
use pb::scale0_agent_server::{Scale0Agent, Scale0AgentServer};
use pb::{
    DeployBlueGreenRequest, DeployBlueGreenResponse, DiagnoseCrashRequest, DiagnoseCrashResponse,
    GetMetricsRequest, LogLine, MetricsResponse, RunSandboxRequest, RunSandboxResponse,
    SleepRequest, SleepResponse, StopRequest, StopResponse, StreamLogsRequest, WakeRequest,
    WakeResponse,
};
use regex::Regex;
use scale0_core::{CrashCode, CrashDiagnosis};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::Stream;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status};

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("docker error: {0}")]
    Docker(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("healthcheck failed: {0}")]
    HealthcheckFailed(String),
}

impl From<AgentError> for Status {
    fn from(err: AgentError) -> Self {
        match err {
            AgentError::NotFound(m) => Status::not_found(m),
            AgentError::InvalidArgument(m) => Status::invalid_argument(m),
            AgentError::Timeout(m) => Status::deadline_exceeded(m),
            AgentError::HealthcheckFailed(m) => Status::failed_precondition(m),
            AgentError::Docker(m) => Status::internal(m),
        }
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn next_seq() -> u64 {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

#[derive(Clone)]
pub struct AgentEngine {
    docker: Docker,
    http: reqwest::Client,
    secrets: Arc<RwLock<Vec<String>>>,
}

impl AgentEngine {
    pub fn new() -> Result<Self, AgentError> {
        let docker = Docker::connect_with_local_defaults()
            .map_err(|e| AgentError::Docker(format!("connect docker failed: {e}")))?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|e| AgentError::Docker(format!("build http client failed: {e}")))?;
        Ok(Self {
            docker,
            http,
            secrets: Arc::new(RwLock::new(Vec::new())),
        })
    }

    pub fn from_docker(docker: Docker) -> Result<Self, AgentError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|e| AgentError::Docker(format!("build http client failed: {e}")))?;
        Ok(Self {
            docker,
            http,
            secrets: Arc::new(RwLock::new(Vec::new())),
        })
    }

    #[must_use]
    pub fn docker(&self) -> &Docker {
        &self.docker
    }

    /// Registers sensitive secret values so log and sandbox outputs redact them to `[REDACTED]`.
    pub fn register_secrets(&self, values: impl IntoIterator<Item = String>) {
        if let Ok(mut guard) = self.secrets.write() {
            for val in values {
                if val.len() >= 3 && !guard.contains(&val) {
                    guard.push(val);
                }
            }
            // Replace longest secrets first to avoid partial prefix/suffix leakage.
            guard.sort_by_key(|s| std::cmp::Reverse(s.len()));
        }
    }

    #[must_use]
    pub fn redact(&self, input: &str) -> String {
        let mut out = input.to_string();
        if let Ok(guard) = self.secrets.read() {
            for secret in guard.iter() {
                if !secret.is_empty() && out.contains(secret.as_str()) {
                    out = out.replace(secret.as_str(), "[REDACTED]");
                }
            }
        }
        out
    }

    /// Spawns a 1s background reaper that sweeps expired `scale0.sandbox=true` containers.
    pub fn spawn_sandbox_reaper(&self, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        let engine = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let _ = engine.reap_expired_sandboxes().await;
                    }
                }
            }
        })
    }

    pub async fn reap_expired_sandboxes(&self) -> Result<Vec<String>, AgentError> {
        let mut filters: HashMap<String, Vec<String>> = HashMap::new();
        filters.insert("label".into(), vec!["scale0.sandbox=true".into()]);
        let list = self
            .docker
            .list_containers(Some(
                ListContainersOptionsBuilder::default()
                    .all(true)
                    .filters(&filters)
                    .build(),
            ))
            .await
            .map_err(|e| AgentError::Docker(format!("list_containers failed: {e}")))?;

        let now = now_unix_ms();
        let mut reaped = Vec::new();
        for c in list {
            let Some(id) = c.id else { continue };
            let expires_ms = c
                .labels
                .as_ref()
                .and_then(|l| l.get("scale0.expires_at_unix_ms"))
                .and_then(|s| s.parse::<i64>().ok());
            if let Some(exp) = expires_ms
                && exp <= now
            {
                let _ = self
                    .docker
                    .remove_container(
                        &id,
                        Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                    )
                    .await;
                reaped.push(id);
            }
        }
        Ok(reaped)
    }

    async fn inspect_upstream(
        &self,
        container_id: &str,
        container_port: u32,
    ) -> Result<(bool, Option<String>), AgentError> {
        let info = self
            .docker
            .inspect_container(container_id, None::<InspectContainerOptions>)
            .await
            .map_err(|e| AgentError::NotFound(format!("inspect '{container_id}': {e}")))?;
        let running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);

        let ports = info
            .network_settings
            .as_ref()
            .and_then(|n| n.ports.as_ref());

        let upstream = ports.and_then(|map| {
            if container_port > 0 {
                let key = format!("{container_port}/tcp");
                map.get(&key)
                    .and_then(|v| v.as_ref())
                    .and_then(|bindings| bindings.first())
                    .and_then(|b| b.host_port.as_ref())
                    .map(|hp| format!("127.0.0.1:{hp}"))
            } else {
                map.values()
                    .flatten()
                    .flat_map(|bindings| bindings.iter())
                    .find_map(|b| b.host_port.as_ref().map(|hp| format!("127.0.0.1:{hp}")))
            }
        });
        Ok((running, upstream))
    }

    async fn wait_for_http_health(
        &self,
        upstream_addr: &str,
        health_path: &str,
        timeout: Duration,
    ) -> Result<(), AgentError> {
        let path = if health_path.starts_with('/') {
            health_path.to_string()
        } else {
            format!("/{health_path}")
        };
        let url = format!("http://{upstream_addr}{path}");
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Ok(resp) = self.http.get(&url).send().await
                && resp.status().is_success()
            {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(AgentError::HealthcheckFailed(format!(
                    "timed out waiting for HTTP 2xx at {url}"
                )));
            }
            tokio::time::sleep(Duration::from_millis(75)).await;
        }
    }

    #[tracing::instrument(skip(self, req), fields(service_id = %req.service_id, container_id = %req.container_id))]
    pub async fn wake(&self, req: WakeRequest) -> Result<WakeResponse, AgentError> {
        if req.container_id.is_empty() {
            return Err(AgentError::InvalidArgument(
                "container_id is required".into(),
            ));
        }
        let started = Instant::now();
        let (was_running, _) = self
            .inspect_upstream(&req.container_id, req.container_port)
            .await?;

        if !was_running {
            self.docker
                .start_container(&req.container_id, None::<StartContainerOptions>)
                .await
                .map_err(|e| AgentError::Docker(format!("start_container failed: {e}")))?;
        }

        let (_, upstream) = self
            .inspect_upstream(&req.container_id, req.container_port)
            .await?;
        let upstream_addr = upstream.unwrap_or_default();

        if !req.health_path.is_empty() && !upstream_addr.is_empty() {
            let timeout = Duration::from_millis(u64::from(if req.timeout_ms == 0 {
                15_000
            } else {
                req.timeout_ms
            }));
            self.wait_for_http_health(&upstream_addr, &req.health_path, timeout)
                .await?;
        }

        let wake_duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(WakeResponse {
            upstream_addr,
            wake_duration_ms,
            was_already_running: was_running,
        })
    }

    #[tracing::instrument(skip(self, req), fields(service_id = %req.service_id, container_id = %req.container_id))]
    pub async fn sleep(&self, req: SleepRequest) -> Result<SleepResponse, AgentError> {
        if req.container_id.is_empty() {
            return Err(AgentError::InvalidArgument(
                "container_id is required".into(),
            ));
        }
        let (running, _) = self.inspect_upstream(&req.container_id, 0).await?;
        if !running {
            return Ok(SleepResponse {
                slept: true,
                forced_kill: false,
            });
        }

        let _ = self
            .docker
            .kill_container(
                &req.container_id,
                Some(
                    KillContainerOptionsBuilder::default()
                        .signal("SIGTERM")
                        .build(),
                ),
            )
            .await;

        let grace = Duration::from_secs(u64::from(if req.grace_period_secs == 0 {
            10
        } else {
            req.grace_period_secs
        }));
        let deadline = tokio::time::Instant::now() + grace;
        while tokio::time::Instant::now() < deadline {
            let (still_running, _) = self.inspect_upstream(&req.container_id, 0).await?;
            if !still_running {
                return Ok(SleepResponse {
                    slept: true,
                    forced_kill: false,
                });
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }

        // Grace window elapsed: force SIGKILL drain.
        self.docker
            .stop_container(
                &req.container_id,
                Some(StopContainerOptionsBuilder::default().t(0).build()),
            )
            .await
            .map_err(|e| AgentError::Docker(format!("forced stop failed: {e}")))?;

        Ok(SleepResponse {
            slept: true,
            forced_kill: true,
        })
    }

    #[tracing::instrument(skip(self, req), fields(service_id = %req.service_id, image = %req.image))]
    pub async fn deploy_blue_green(
        &self,
        req: DeployBlueGreenRequest,
    ) -> Result<DeployBlueGreenResponse, AgentError> {
        if req.image.is_empty() {
            return Err(AgentError::InvalidArgument("image is required".into()));
        }

        self.register_secrets(req.env.values().cloned());
        let env_vec: Vec<String> = req.env.iter().map(|(k, v)| format!("{k}={v}")).collect();

        let mut port_bindings: HashMap<String, Option<Vec<PortBinding>>> = HashMap::new();
        let mut exposed_ports: Vec<String> = Vec::new();
        if req.container_port > 0 {
            let key = format!("{}/tcp", req.container_port);
            exposed_ports.push(key.clone());
            port_bindings.insert(
                key,
                Some(vec![PortBinding {
                    host_ip: Some("127.0.0.1".into()),
                    host_port: Some("0".into()),
                }]),
            );
        }

        let networking_config = if !req.network_name.is_empty() {
            let mut endpoints_config = HashMap::new();
            endpoints_config.insert(
                req.network_name.clone(),
                EndpointSettings {
                    aliases: (!req.service_id.is_empty())
                        .then_some(vec![format!("{}.internal", req.service_id)]),
                    ..Default::default()
                },
            );
            Some(bollard::models::NetworkingConfig {
                endpoints_config: Some(endpoints_config),
            })
        } else {
            None
        };

        let mut labels = req.labels.clone();
        labels.insert("scale0.managed".into(), "true".into());
        if !req.service_id.is_empty() {
            labels.insert("scale0.service".into(), req.service_id.clone());
        }

        let suffix = format!("{}-{}", now_unix_ms() % 1_000_000, next_seq());
        let ctr_name = format!(
            "scale0-bg-{}-{suffix}",
            if req.service_id.is_empty() {
                "svc"
            } else {
                req.service_id.as_str()
            }
        );

        let memory =
            (req.memory_bytes > 0).then(|| i64::try_from(req.memory_bytes).unwrap_or(i64::MAX));
        let nano_cpus = (req.nano_cpus > 0).then_some(req.nano_cpus);

        let body = ContainerCreateBody {
            image: Some(req.image.clone()),
            cmd: (!req.cmd.is_empty()).then_some(req.cmd.clone()),
            env: (!env_vec.is_empty()).then_some(env_vec),
            labels: Some(labels),
            exposed_ports: (!exposed_ports.is_empty()).then_some(exposed_ports),
            host_config: Some(HostConfig {
                binds: (!req.binds.is_empty()).then_some(req.binds.clone()),
                port_bindings: (!port_bindings.is_empty()).then_some(port_bindings),
                memory,
                nano_cpus,
                ..Default::default()
            }),
            networking_config,
            ..Default::default()
        };

        let created = self
            .docker
            .create_container(
                Some(
                    CreateContainerOptionsBuilder::default()
                        .name(&ctr_name)
                        .build(),
                ),
                body,
            )
            .await
            .map_err(|e| AgentError::Docker(format!("create green container failed: {e}")))?;

        if let Err(e) = self
            .docker
            .start_container(&created.id, None::<StartContainerOptions>)
            .await
        {
            let _ = self
                .docker
                .remove_container(
                    &created.id,
                    Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                )
                .await;
            return Err(AgentError::Docker(format!(
                "start green container failed: {e}"
            )));
        }

        let (_, upstream) = self
            .inspect_upstream(&created.id, req.container_port)
            .await?;
        let new_upstream_addr = upstream.unwrap_or_default();

        if !req.health_path.is_empty() && !new_upstream_addr.is_empty() {
            let timeout = Duration::from_millis(u64::from(if req.health_timeout_ms == 0 {
                15_000
            } else {
                req.health_timeout_ms
            }));
            if let Err(err) = self
                .wait_for_http_health(&new_upstream_addr, &req.health_path, timeout)
                .await
            {
                let _ = self
                    .docker
                    .remove_container(
                        &created.id,
                        Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                    )
                    .await;
                return Err(err);
            }
        }

        let mut old_drained = false;
        if !req.old_container_id.is_empty() && req.old_container_id != created.id {
            if req.drain_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(req.drain_delay_ms)).await;
            }
            let _ = self
                .stop(StopRequest {
                    container_id: req.old_container_id.clone(),
                    remove: true,
                    grace_period_secs: 5,
                })
                .await;
            old_drained = true;
        }

        Ok(DeployBlueGreenResponse {
            new_container_id: created.id,
            new_upstream_addr,
            old_drained,
        })
    }

    pub async fn stop(&self, req: StopRequest) -> Result<StopResponse, AgentError> {
        if req.container_id.is_empty() {
            return Err(AgentError::InvalidArgument(
                "container_id is required".into(),
            ));
        }
        let grace = i32::try_from(if req.grace_period_secs == 0 {
            5
        } else {
            req.grace_period_secs
        })
        .unwrap_or(5);
        let _ = self
            .docker
            .stop_container(
                &req.container_id,
                Some(StopContainerOptionsBuilder::default().t(grace).build()),
            )
            .await;
        let mut removed = false;
        if req.remove {
            self.docker
                .remove_container(
                    &req.container_id,
                    Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                )
                .await
                .map_err(|e| AgentError::Docker(format!("remove_container failed: {e}")))?;
            removed = true;
        }
        Ok(StopResponse {
            stopped: true,
            removed,
        })
    }

    pub async fn collect_logs(
        &self,
        container_id: &str,
        tail: u32,
        grep: &str,
    ) -> Result<Vec<LogLine>, AgentError> {
        let tail_str = if tail == 0 {
            "200".to_string()
        } else {
            tail.to_string()
        };
        let mut stream = self.docker.logs(
            container_id,
            Some(
                LogsOptionsBuilder::default()
                    .stdout(true)
                    .stderr(true)
                    .follow(false)
                    .tail(&tail_str)
                    .build(),
            ),
        );
        let mut lines = Vec::new();
        while let Some(item) = stream.next().await {
            let output = item.map_err(|e| AgentError::Docker(format!("logs failed: {e}")))?;
            let (kind, raw) = match output {
                LogOutput::StdOut { message } => ("stdout", message),
                LogOutput::StdErr { message } => ("stderr", message),
                LogOutput::Console { message } => ("stdout", message),
                LogOutput::StdIn { message } => ("stdin", message),
            };
            let text = String::from_utf8_lossy(&raw);
            for line in text.lines() {
                let redacted = self.redact(line);
                if !grep.is_empty() && !redacted.contains(grep) {
                    continue;
                }
                lines.push(LogLine {
                    stream: kind.into(),
                    message: redacted,
                    timestamp_unix_ms: now_unix_ms(),
                });
            }
        }
        Ok(lines)
    }

    pub async fn get_metrics(&self, req: GetMetricsRequest) -> Result<MetricsResponse, AgentError> {
        let info = self
            .docker
            .inspect_container(&req.container_id, None::<InspectContainerOptions>)
            .await
            .map_err(|e| AgentError::NotFound(format!("inspect '{}': {e}", req.container_id)))?;

        let running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);
        let paused = info.state.as_ref().and_then(|s| s.paused).unwrap_or(false);
        let oom_killed = info
            .state
            .as_ref()
            .and_then(|s| s.oom_killed)
            .unwrap_or(false);
        let exit_code = info.state.as_ref().and_then(|s| s.exit_code).unwrap_or(0);
        let restart_count = info
            .restart_count
            .and_then(|r| u32::try_from(r).ok())
            .unwrap_or(0);

        let state = if running {
            "running"
        } else if paused || exit_code == 0 {
            "sleeping"
        } else {
            "exited"
        }
        .to_string();

        let (_, upstream) = self
            .inspect_upstream(&req.container_id, req.container_port)
            .await?;

        let mut cpu_percent = 0.0_f64;
        let mut memory_bytes = 0_u64;
        let mut memory_limit_bytes = 0_u64;

        if running {
            let mut stats_stream = self.docker.stats(
                &req.container_id,
                Some(
                    StatsOptionsBuilder::default()
                        .stream(false)
                        .one_shot(true)
                        .build(),
                ),
            );
            if let Some(Ok(stat)) = stats_stream.next().await {
                if let Some(mem) = stat.memory_stats {
                    memory_bytes = mem.usage.unwrap_or(0);
                    memory_limit_bytes = mem.limit.unwrap_or(0);
                }
                if let (Some(cpu), Some(pre)) = (stat.cpu_stats, stat.precpu_stats) {
                    let cur_total = cpu
                        .cpu_usage
                        .as_ref()
                        .and_then(|u| u.total_usage)
                        .unwrap_or(0);
                    let pre_total = pre
                        .cpu_usage
                        .as_ref()
                        .and_then(|u| u.total_usage)
                        .unwrap_or(0);
                    let cur_sys = cpu.system_cpu_usage.unwrap_or(0);
                    let pre_sys = pre.system_cpu_usage.unwrap_or(0);
                    let cpu_delta = cur_total.saturating_sub(pre_total);
                    let sys_delta = cur_sys.saturating_sub(pre_sys);
                    let online = f64::from(cpu.online_cpus.unwrap_or(1));
                    if sys_delta > 0 {
                        cpu_percent = (cpu_delta as f64 / sys_delta as f64) * online * 100.0;
                    }
                }
            }
        }

        Ok(MetricsResponse {
            state,
            cpu_percent,
            memory_bytes,
            memory_limit_bytes,
            restart_count,
            oom_killed,
            exit_code,
            upstream_addr: upstream.unwrap_or_default(),
        })
    }

    #[tracing::instrument(skip(self, req), fields(image = %req.image, egress = %req.egress))]
    pub async fn run_sandbox(
        &self,
        req: RunSandboxRequest,
    ) -> Result<RunSandboxResponse, AgentError> {
        if req.image.is_empty() || req.cmd.is_empty() {
            return Err(AgentError::InvalidArgument(
                "image and cmd are required for sandbox".into(),
            ));
        }

        self.register_secrets(req.env.values().cloned());
        let env_vec: Vec<String> = req.env.iter().map(|(k, v)| format!("{k}={v}")).collect();

        let ttl = req.ttl_seconds.clamp(1, 300);
        // Add 2.5s grace buffer so the live RPC timeout kills & captures logs before the 1s reaper sweeps orphans.
        let expires_ms = now_unix_ms() + i64::try_from(ttl * 1000 + 2_500).unwrap_or(32_500);
        let mem_bytes = i64::try_from(if req.memory_mb == 0 {
            256
        } else {
            req.memory_mb
        })
        .unwrap_or(256)
        .saturating_mul(1024 * 1024);
        let nano_cpus = if req.nano_cpus <= 0 {
            1_000_000_000
        } else {
            req.nano_cpus
        };

        let egress_mode = if req.egress.is_empty() {
            "none"
        } else {
            req.egress.as_str()
        };

        let (network_disabled, network_mode) = match egress_mode {
            "none" => (Some(true), None),
            "vpc" => {
                if req.network_name.is_empty() {
                    (Some(true), None)
                } else {
                    (Some(false), Some(req.network_name.clone()))
                }
            }
            "internet" => (Some(false), None),
            other => {
                return Err(AgentError::InvalidArgument(format!(
                    "unsupported sandbox egress mode '{other}'; expected none, vpc, or internet"
                )));
            }
        };

        let mut labels = HashMap::new();
        labels.insert("scale0.managed".into(), "true".into());
        labels.insert("scale0.sandbox".into(), "true".into());
        labels.insert("scale0.expires_at_unix_ms".into(), expires_ms.to_string());

        let ctr_name = format!("scale0-sandbox-{}-{}", now_unix_ms(), next_seq());
        let body = ContainerCreateBody {
            image: Some(req.image.clone()),
            cmd: Some(req.cmd.clone()),
            env: (!env_vec.is_empty()).then_some(env_vec),
            labels: Some(labels),
            network_disabled,
            host_config: Some(HostConfig {
                memory: Some(mem_bytes),
                nano_cpus: Some(nano_cpus),
                network_mode,
                ..Default::default()
            }),
            ..Default::default()
        };

        let created = self
            .docker
            .create_container(
                Some(
                    CreateContainerOptionsBuilder::default()
                        .name(&ctr_name)
                        .build(),
                ),
                body,
            )
            .await
            .map_err(|e| AgentError::Docker(format!("create sandbox failed: {e}")))?;

        let started = Instant::now();
        if let Err(e) = self
            .docker
            .start_container(&created.id, None::<StartContainerOptions>)
            .await
        {
            let _ = self
                .docker
                .remove_container(
                    &created.id,
                    Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                )
                .await;
            return Err(AgentError::Docker(format!("start sandbox failed: {e}")));
        }

        let wait_fut = async {
            let mut wait_stream = self
                .docker
                .wait_container(&created.id, None::<WaitContainerOptions>);
            match wait_stream.next().await {
                Some(Ok(resp)) => Ok(resp.status_code),
                Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => {
                    Ok(code)
                }
                Some(Err(e)) => Err(AgentError::Docker(format!("wait sandbox failed: {e}"))),
                None => Ok(0),
            }
        };

        let (timed_out, exit_code) =
            match tokio::time::timeout(Duration::from_secs(ttl), wait_fut).await {
                Ok(Ok(code)) => (false, code),
                Ok(Err(e)) => {
                    let _ = self
                        .docker
                        .remove_container(
                            &created.id,
                            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                        )
                        .await;
                    return Err(e);
                }
                Err(_) => {
                    let _ = self.docker.kill_container(&created.id, None).await;
                    (true, 124)
                }
            };

        let log_lines = self
            .collect_logs(&created.id, 500, "")
            .await
            .unwrap_or_default();
        let mut stdout_buf = String::new();
        let mut stderr_buf = String::new();
        for l in log_lines {
            if l.stream == "stderr" {
                stderr_buf.push_str(&l.message);
                stderr_buf.push('\n');
            } else {
                stdout_buf.push_str(&l.message);
                stdout_buf.push('\n');
            }
        }

        let _ = self
            .docker
            .remove_container(
                &created.id,
                Some(RemoveContainerOptionsBuilder::default().force(true).build()),
            )
            .await;

        Ok(RunSandboxResponse {
            exit_code,
            stdout: stdout_buf,
            stderr: stderr_buf,
            timed_out,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            container_id: created.id,
        })
    }

    pub async fn diagnose_crash(
        &self,
        req: DiagnoseCrashRequest,
    ) -> Result<DiagnoseCrashResponse, AgentError> {
        let info = self
            .docker
            .inspect_container(&req.container_id, None::<InspectContainerOptions>)
            .await
            .map_err(|e| AgentError::NotFound(format!("inspect '{}': {e}", req.container_id)))?;

        let running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);
        let oom_killed = info
            .state
            .as_ref()
            .and_then(|s| s.oom_killed)
            .unwrap_or(false);
        let exit_code = info.state.as_ref().and_then(|s| s.exit_code).unwrap_or(0);

        let logs = self
            .collect_logs(&req.container_id, 100, "")
            .await
            .unwrap_or_default();
        let recent_logs: Vec<String> = logs.iter().map(|l| l.message.clone()).collect();
        let combined = recent_logs.join("\n");

        static MISSING_ENV_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();
        static PORT_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();

        let missing_env_re = MISSING_ENV_RE
            .get_or_init(|| {
                Regex::new(r"(?i)(missing required env|keyerror:\s*['\x22]?[a-z0-9_]+|environment variable\s+\S+\s+(?:is\s+)?not set|missingenv)")
            })
            .as_ref()
            .map_err(|e| AgentError::Docker(e.to_string()))?;

        let port_re = PORT_RE
            .get_or_init(|| {
                Regex::new(
                    r"(?i)(?:listening on|started on|bound to|serving on)[^\d]{1,20}(\d{2,5})",
                )
            })
            .as_ref()
            .map_err(|e| AgentError::Docker(e.to_string()))?;

        let (_, upstream) = self
            .inspect_upstream(&req.container_id, req.expected_port)
            .await?;

        let health_probe_failed = if !req.health_path.is_empty() && req.expected_port > 0 {
            if let Some(addr) = &upstream {
                let path = if req.health_path.starts_with('/') {
                    req.health_path.clone()
                } else {
                    format!("/{}", req.health_path)
                };
                let url = format!("http://{addr}{path}");
                match self.http.get(&url).send().await {
                    Ok(resp) => !resp.status().is_success(),
                    Err(_) => true,
                }
            } else {
                true
            }
        } else {
            false
        };

        let diagnosis: CrashDiagnosis = if oom_killed || exit_code == 137 {
            CrashDiagnosis {
                code: CrashCode::OomKilled,
                exit_code,
                summary: "Container terminated with SIGKILL / Out-of-Memory (exit 137).".into(),
                suggested_fix: "Increase service `size` preset in scale0.toml (e.g. small -> medium) or check for unbounded memory allocation.".into(),
            }
        } else if exit_code != 0 && missing_env_re.is_match(&combined) {
            CrashDiagnosis {
                code: CrashCode::MissingEnv,
                exit_code,
                summary: "Process exited after failing to resolve a required environment variable.".into(),
                suggested_fix: "Run `scale0 env set KEY=VALUE` for this environment or verify `[env]` / `secret_ref` entries in scale0.toml.".into(),
            }
        } else if req.expected_port > 0
            && let Some(cap) = port_re.captures(&combined)
            && let Some(m) = cap.get(1)
            && let Ok(actual_port) = m.as_str().parse::<u32>()
            && actual_port != req.expected_port
        {
            CrashDiagnosis {
                code: CrashCode::PortMismatch,
                exit_code,
                summary: format!(
                    "App bound to port {actual_port}, but scale0.toml expects port {}.",
                    req.expected_port
                ),
                suggested_fix: format!(
                    "Update `port = {actual_port}` in scale0.toml or configure your server to listen on `process.env.PORT` / `{}`.",
                    req.expected_port
                ),
            }
        } else if health_probe_failed
            || (!running && combined.to_ascii_lowercase().contains("healthcheck"))
        {
            CrashDiagnosis {
                code: CrashCode::HealthcheckTimeout,
                exit_code,
                summary: format!(
                    "HTTP healthcheck at '{}' failed or timed out.",
                    if req.health_path.is_empty() { "/health" } else { req.health_path.as_str() }
                ),
                suggested_fix: "Verify your app binds 0.0.0.0 (not 127.0.0.1 inside the container) and returns HTTP 2xx on the configured healthcheck path.".into(),
            }
        } else {
            CrashDiagnosis {
                code: CrashCode::Unknown,
                exit_code,
                summary: if running {
                    "Container is running with no detected failure pattern.".into()
                } else {
                    format!(
                        "Container exited with code {exit_code} without matching a known signature."
                    )
                },
                suggested_fix:
                    "Inspect recent redacted logs with `scale0 logs` to trace the application exit."
                        .into(),
            }
        };

        let code_str = match diagnosis.code {
            CrashCode::OomKilled => "OOM_KILLED",
            CrashCode::PortMismatch => "PORT_MISMATCH",
            CrashCode::MissingEnv => "MISSING_ENV",
            CrashCode::HealthcheckTimeout => "HEALTHCHECK_TIMEOUT",
            CrashCode::Unknown => "UNKNOWN",
        }
        .to_string();

        Ok(DiagnoseCrashResponse {
            code: code_str,
            summary: diagnosis.summary,
            suggested_fix: diagnosis.suggested_fix,
            exit_code: diagnosis.exit_code,
            oom_killed,
            recent_logs,
        })
    }
}

#[derive(Clone)]
pub struct AgentGrpcService {
    engine: AgentEngine,
}

impl AgentGrpcService {
    #[must_use]
    pub fn new(engine: AgentEngine) -> Self {
        Self { engine }
    }
}

#[tonic::async_trait]
impl Scale0Agent for AgentGrpcService {
    type StreamLogsStream = Pin<Box<dyn Stream<Item = Result<LogLine, Status>> + Send>>;

    async fn wake(&self, request: Request<WakeRequest>) -> Result<Response<WakeResponse>, Status> {
        let res = self.engine.wake(request.into_inner()).await?;
        Ok(Response::new(res))
    }

    async fn sleep(
        &self,
        request: Request<SleepRequest>,
    ) -> Result<Response<SleepResponse>, Status> {
        let res = self.engine.sleep(request.into_inner()).await?;
        Ok(Response::new(res))
    }

    async fn deploy_blue_green(
        &self,
        request: Request<DeployBlueGreenRequest>,
    ) -> Result<Response<DeployBlueGreenResponse>, Status> {
        let res = self.engine.deploy_blue_green(request.into_inner()).await?;
        Ok(Response::new(res))
    }

    async fn stop(&self, request: Request<StopRequest>) -> Result<Response<StopResponse>, Status> {
        let res = self.engine.stop(request.into_inner()).await?;
        Ok(Response::new(res))
    }

    async fn stream_logs(
        &self,
        request: Request<StreamLogsRequest>,
    ) -> Result<Response<Self::StreamLogsStream>, Status> {
        let req = request.into_inner();
        if req.container_id.is_empty() {
            return Err(Status::invalid_argument("container_id is required"));
        }
        let engine = self.engine.clone();
        let (tx, rx) = mpsc::channel(64);
        let tail_str = if req.tail == 0 {
            "200".to_string()
        } else {
            req.tail.to_string()
        };
        tokio::spawn(async move {
            let mut stream = engine.docker.logs(
                &req.container_id,
                Some(
                    LogsOptionsBuilder::default()
                        .stdout(true)
                        .stderr(true)
                        .follow(req.follow)
                        .tail(&tail_str)
                        .build(),
                ),
            );
            while let Some(item) = stream.next().await {
                match item {
                    Ok(output) => {
                        let (kind, raw) = match output {
                            LogOutput::StdOut { message } => ("stdout", message),
                            LogOutput::StdErr { message } => ("stderr", message),
                            LogOutput::Console { message } => ("stdout", message),
                            LogOutput::StdIn { message } => ("stdin", message),
                        };
                        let text = String::from_utf8_lossy(&raw);
                        for line in text.lines() {
                            let redacted = engine.redact(line);
                            if !req.grep.is_empty() && !redacted.contains(&req.grep) {
                                continue;
                            }
                            let msg = LogLine {
                                stream: kind.into(),
                                message: redacted,
                                timestamp_unix_ms: now_unix_ms(),
                            };
                            if tx.send(Ok(msg)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Err(Status::internal(format!("log stream error: {e}"))))
                            .await;
                        return;
                    }
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn get_metrics(
        &self,
        request: Request<GetMetricsRequest>,
    ) -> Result<Response<MetricsResponse>, Status> {
        let res = self.engine.get_metrics(request.into_inner()).await?;
        Ok(Response::new(res))
    }

    async fn run_sandbox(
        &self,
        request: Request<RunSandboxRequest>,
    ) -> Result<Response<RunSandboxResponse>, Status> {
        let res = self.engine.run_sandbox(request.into_inner()).await?;
        Ok(Response::new(res))
    }

    async fn diagnose_crash(
        &self,
        request: Request<DiagnoseCrashRequest>,
    ) -> Result<Response<DiagnoseCrashResponse>, Status> {
        let res = self.engine.diagnose_crash(request.into_inner()).await?;
        Ok(Response::new(res))
    }
}

/// Starts the gRPC server + background sandbox reaper on `addr` and returns the bound socket address and join handle.
pub async fn spawn_agent_server(
    addr: SocketAddr,
    engine: AgentEngine,
    cancel: CancellationToken,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), AgentError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| AgentError::Docker(format!("bind {addr} failed: {e}")))?;
    let bound = listener
        .local_addr()
        .map_err(|e| AgentError::Docker(format!("local_addr failed: {e}")))?;

    let _reaper = engine.spawn_sandbox_reaper(cancel.clone());
    let svc = AgentGrpcService::new(engine);
    let incoming = TcpListenerStream::new(listener);

    let handle = tokio::spawn(async move {
        let shutdown = async move {
            cancel.cancelled().await;
        };
        if let Err(err) = tonic::transport::Server::builder()
            .add_service(Scale0AgentServer::new(svc))
            .serve_with_incoming_shutdown(incoming, shutdown)
            .await
        {
            tracing::error!(error = %err, "scale0-agent gRPC server exited with error");
        }
    });

    Ok((bound, handle))
}
