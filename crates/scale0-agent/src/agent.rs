// SPDX-License-Identifier: BUSL-1.1
//! The agent: container lifecycle by label, health-gated wake, graceful sleep (RT-009, RT-011).

use crate::commands::{Command, CommandKind, CommandLog, CommandResult};
use crate::health::HealthProbe;
use async_trait::async_trait;
use scale0_provider_docker::backend::{
    BackendError, ContainerBackend, Health, ObjInfo, ObjKind, RunState,
};
use scale0_provider_docker::names;
use scale0_proxy::{Route, RouteSet, ServiceDef, WakeError, Waker};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

/// Which stack's containers this agent manages.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub org: Option<String>,
    pub stack: Option<String>,
    pub env: Option<String>,
}

/// Agent tuning.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub scope: Scope,
    /// Seconds a container gets between SIGTERM and SIGKILL when it is put to sleep.
    pub grace_secs: u64,
    /// How long a woken container may take to become healthy.
    pub health_timeout: Duration,
    pub health_interval: Duration,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            scope: Scope::default(),
            grace_secs: 30,
            health_timeout: Duration::from_secs(30),
            health_interval: Duration::from_millis(50),
        }
    }
}

/// Agent errors.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("service `{0}` was not found")]
    UnknownService(String),
    #[error("service `{0}` did not become healthy within {1:?}; it was stopped")]
    Unhealthy(String, Duration),
    #[error("service `{0}` has no published port")]
    NoPort(String),
    #[error("container engine: {0}")]
    Backend(#[from] BackendError),
}

/// What the agent knows about one service (derived from labels and the engine, nothing stored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    pub name: String,
    pub container: String,
    pub running: bool,
    pub upstream: Option<SocketAddr>,
    pub idle_timeout_secs: Option<u64>,
    pub min_replicas: u32,
    pub health_path: Option<String>,
}

/// The agent. Holds no durable state: everything is rebuilt from the container engine.
pub struct Agent {
    backend: Arc<dyn ContainerBackend>,
    probe: Arc<dyn HealthProbe>,
    cfg: AgentConfig,
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    log: CommandLog,
}

impl Agent {
    #[must_use]
    pub fn new(
        backend: Arc<dyn ContainerBackend>,
        probe: Arc<dyn HealthProbe>,
        cfg: AgentConfig,
    ) -> Self {
        Self {
            backend,
            probe,
            cfg,
            locks: Mutex::new(HashMap::new()),
            log: CommandLog::new(1024),
        }
    }

    fn filter(&self) -> Vec<(String, String)> {
        let mut f = vec![(names::L_MANAGED_BY.to_string(), "scale0".to_string())];
        if let Some(o) = &self.cfg.scope.org {
            f.push((names::L_ORG.into(), o.clone()));
        }
        if let Some(s) = &self.cfg.scope.stack {
            f.push((names::L_STACK.into(), s.clone()));
        }
        if let Some(e) = &self.cfg.scope.env {
            f.push((names::L_ENV.into(), e.clone()));
        }
        f
    }

    async fn list(
        &self,
        kind: ObjKind,
        extra: &[(&str, &str)],
    ) -> Result<Vec<ObjInfo>, BackendError> {
        let base = self.filter();
        let mut f: Vec<(&str, &str)> = base.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        f.extend_from_slice(extra);
        self.backend.list(kind, &f).await
    }

    fn info_of(c: &ObjInfo) -> Option<ServiceInfo> {
        let name = c.labels.get(names::L_ALIAS)?.clone();
        Some(ServiceInfo {
            name,
            container: c.name.clone(),
            running: c.state == RunState::Running,
            upstream: c
                .host_port
                .filter(|_| c.state == RunState::Running)
                .map(|p| SocketAddr::from(([127, 0, 0, 1], p))),
            idle_timeout_secs: c
                .labels
                .get(names::L_IDLE_TIMEOUT)
                .and_then(|v| v.parse().ok()),
            min_replicas: c
                .labels
                .get(names::L_MIN_REPLICAS)
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            health_path: c.labels.get(names::L_HEALTH_PATH).cloned(),
        })
    }

    /// Every workload container in scope.
    ///
    /// # Errors
    /// Container engine failures.
    pub async fn services(&self) -> Result<Vec<ServiceInfo>, AgentError> {
        let containers = self
            .list(
                ObjKind::Container,
                &[
                    (names::L_KIND, "workload"),
                    (names::L_ROLE, names::ROLE_PRIMARY),
                ],
            )
            .await?;
        let mut out: Vec<ServiceInfo> = containers.iter().filter_map(Self::info_of).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn find(&self, service: &str) -> Result<ServiceInfo, AgentError> {
        self.services()
            .await?
            .into_iter()
            .find(|s| s.name == service)
            .ok_or_else(|| AgentError::UnknownService(service.to_string()))
    }

    async fn lock_for(&self, service: &str) -> Arc<Mutex<()>> {
        let mut locks = self.locks.lock().await;
        Arc::clone(locks.entry(service.to_string()).or_default())
    }

    /// Start the service and wait until it is healthy. Idempotent.
    ///
    /// # Errors
    /// Unknown service, engine failure, or a container that never became healthy (it is stopped).
    pub async fn wake_service(&self, service: &str) -> Result<SocketAddr, AgentError> {
        let lock = self.lock_for(service).await;
        let _held = lock.lock().await;
        let started = tokio::time::Instant::now();
        let info = self.find(service).await?;
        if !info.running {
            self.backend.start(&info.container).await?;
        }
        loop {
            let current = self
                .backend
                .get(ObjKind::Container, &info.container)
                .await?
                .ok_or_else(|| AgentError::UnknownService(service.to_string()))?;
            if current.state == RunState::Exited {
                return Err(AgentError::Unhealthy(
                    service.to_string(),
                    started.elapsed(),
                ));
            }
            if current.state == RunState::Running && current.health != Health::Unhealthy {
                if let Some(port) = current.host_port {
                    let addr = SocketAddr::from(([127, 0, 0, 1], port));
                    if self
                        .probe
                        .is_healthy(addr, info.health_path.as_deref())
                        .await
                    {
                        tracing::info!(
                            service,
                            elapsed_ms =
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                            "service is healthy"
                        );
                        return Ok(addr);
                    }
                } else if started.elapsed() > Duration::from_secs(2) {
                    let _ = self.backend.stop(&info.container, 1).await;
                    return Err(AgentError::NoPort(service.to_string()));
                }
            }
            if started.elapsed() >= self.cfg.health_timeout {
                let _ = self.backend.stop(&info.container, 2).await;
                return Err(AgentError::Unhealthy(
                    service.to_string(),
                    self.cfg.health_timeout,
                ));
            }
            tokio::time::sleep(self.cfg.health_interval).await;
        }
    }

    /// Stop the service: SIGTERM, then SIGKILL after the grace period. Idempotent.
    ///
    /// # Errors
    /// Unknown service or engine failure.
    pub async fn sleep_service(&self, service: &str) -> Result<(), AgentError> {
        let lock = self.lock_for(service).await;
        let _held = lock.lock().await;
        let info = self.find(service).await?;
        if info.running {
            self.backend
                .stop(&info.container, self.cfg.grace_secs)
                .await?;
        }
        Ok(())
    }

    /// The routing table implied by the labels and the live containers.
    ///
    /// # Errors
    /// Container engine failures.
    pub async fn route_set(&self) -> Result<RouteSet, AgentError> {
        let services = self.services().await?;
        let records = self
            .list(
                ObjKind::Volume,
                &[
                    (names::L_KIND, "ingress"),
                    (names::L_ROLE, names::ROLE_PRIMARY),
                ],
            )
            .await?;
        let mut routes = Vec::new();
        for r in &records {
            let (Some(hosts), Some(target)) = (
                r.labels.get(names::L_ROUTE_HOST),
                r.labels.get(names::L_ROUTE_TARGET),
            ) else {
                continue;
            };
            for host in hosts.split(',').filter(|h| !h.is_empty()) {
                routes.push(Route {
                    host: host.to_string(),
                    service: target.clone(),
                });
            }
        }
        routes.sort_by(|a, b| a.host.cmp(&b.host));
        Ok(RouteSet {
            generation: 0,
            routes,
            services: services
                .into_iter()
                .map(|s| ServiceDef {
                    name: s.name,
                    idle_timeout_secs: s.idle_timeout_secs,
                    min_replicas: s.min_replicas,
                    running_at: s.upstream,
                    also_at: Vec::new(),
                })
                .collect(),
        })
    }

    /// Execute a control-plane command once per id; repeats return the recorded result.
    pub async fn execute(&self, cmd: &Command) -> CommandResult {
        if let Some(done) = self.log.get(&cmd.id) {
            return done;
        }
        let result = match &cmd.kind {
            CommandKind::Wake { service } => match self.wake_service(service).await {
                Ok(addr) => CommandResult::ok(format!("awake at {addr}")),
                Err(e) => CommandResult::failed(e.to_string()),
            },
            CommandKind::Sleep { service } => match self.sleep_service(service).await {
                Ok(()) => CommandResult::ok("asleep".into()),
                Err(e) => CommandResult::failed(e.to_string()),
            },
            CommandKind::Unsupported => CommandResult::unsupported(),
        };
        self.log.record(&cmd.id, result.clone());
        result
    }
}

#[async_trait]
impl Waker for Agent {
    async fn wake(&self, service: &str) -> Result<SocketAddr, WakeError> {
        self.wake_service(service)
            .await
            .map_err(|e| WakeError::Failed(e.to_string()))
    }

    async fn sleep(&self, service: &str) -> Result<(), WakeError> {
        self.sleep_service(service)
            .await
            .map_err(|e| WakeError::Failed(e.to_string()))
    }
}
