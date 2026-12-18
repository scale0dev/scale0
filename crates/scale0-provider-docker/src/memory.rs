// SPDX-License-Identifier: BUSL-1.1
//! `MemoryBackend`: a deterministic in-memory container engine with fault injection (ENG-03 §5).

use crate::backend::{
    BackendError, ContainerBackend, ContainerSpec, Filter, Health, Labels, NetworkDef, ObjInfo,
    ObjKind, RunState,
};
use async_trait::async_trait;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// What a fault hook decides for one backend call.
#[derive(Debug)]
pub enum Fault {
    Proceed,
    /// Fail without having any effect.
    FailBefore(BackendError),
    /// Have the effect, then fail (the response was lost).
    FailAfter(BackendError),
}

/// Called at the start of every backend call.
pub type FaultHook = Arc<dyn Fn() -> Fault + Send + Sync>;

#[derive(Debug, Clone)]
struct Container {
    info: ObjInfo,
    spec: ContainerSpec,
    polls_to_healthy: u32,
}

#[derive(Debug, Default)]
struct Engine {
    containers: BTreeMap<String, Container>,
    networks: BTreeMap<String, ObjInfo>,
    volumes: BTreeMap<String, ObjInfo>,
    images: BTreeMap<String, ObjInfo>,
    external_images: BTreeSet<String>,
    logs: BTreeMap<String, Vec<String>>,
    next_id: u64,
    next_port: u16,
    mutations: u64,
    down: bool,
}

struct Inner {
    latency: Mutex<std::time::Duration>,
    engine: Mutex<Engine>,
    hook: Mutex<Option<FaultHook>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// In-memory engine. Cloning shares the same engine (a "restarted process").
#[derive(Clone)]
pub struct MemoryBackend {
    inner: Arc<Inner>,
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn matches(labels: &Labels, filter: Filter<'_>) -> bool {
    filter.iter().all(|(k, v)| match labels.get(*k) {
        Some(actual) => v.is_empty() || actual == v,
        None => false,
    })
}

impl MemoryBackend {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                engine: Mutex::new(Engine {
                    next_port: 40000,
                    ..Engine::default()
                }),
                hook: Mutex::new(None),
                latency: Mutex::new(std::time::Duration::ZERO),
            }),
        }
    }

    /// Install (or clear) the fault hook.
    pub fn set_fault_hook(&self, hook: Option<FaultHook>) {
        *lock(&self.inner.hook) = hook;
    }

    /// Append a line to a container's output.
    pub fn push_log(&self, name: &str, line: &str) {
        lock(&self.inner.engine)
            .logs
            .entry(name.to_string())
            .or_default()
            .push(line.to_string());
    }

    /// Pretend the engine is not running.
    pub fn set_down(&self, down: bool) {
        lock(&self.inner.engine).down = down;
    }

    /// Create a pre-existing, unmanaged network (no labels) for adoption tests.
    pub fn seed_network(&self, name: &str) {
        let mut e = lock(&self.inner.engine);
        e.next_id += 1;
        let id = format!("net{:06}", e.next_id);
        e.networks.insert(
            name.to_string(),
            ObjInfo {
                kind: ObjKind::Network,
                id,
                name: name.to_string(),
                labels: Labels::new(),
                state: RunState::Created,
                health: Health::None,
                host_port: None,
                exposed_beyond_loopback: false,
                exit_code: None,
            },
        );
    }

    /// Whether a network exists.
    #[must_use]
    pub fn network_exists(&self, name: &str) -> bool {
        lock(&self.inner.engine).networks.contains_key(name)
    }

    /// Every object carrying `scale0.managed_by`, as `(kind, name)`.
    #[must_use]
    pub fn managed_objects(&self) -> Vec<(ObjKind, String)> {
        let e = lock(&self.inner.engine);
        let mut out = Vec::new();
        out.extend(
            e.containers
                .values()
                .filter(|c| c.info.labels.contains_key("scale0.managed_by"))
                .map(|c| (ObjKind::Container, c.info.name.clone())),
        );
        for (kind, map) in [
            (ObjKind::Network, &e.networks),
            (ObjKind::Volume, &e.volumes),
            (ObjKind::Image, &e.images),
        ] {
            out.extend(
                map.values()
                    .filter(|o| o.labels.contains_key("scale0.managed_by"))
                    .map(|o| (kind, o.name.clone())),
            );
        }
        out
    }

    /// Mark a running container as exited (simulates a crash or a runtime stop).
    pub fn crash_container(&self, name: &str, code: i64) {
        if let Some(c) = lock(&self.inner.engine).containers.get_mut(name) {
            c.info.state = RunState::Exited;
            c.info.exit_code = Some(code);
            c.info.host_port = None;
        }
    }

    /// Simulated per-call latency.
    pub fn set_latency(&self, latency: std::time::Duration) {
        *lock(&self.inner.latency) = latency;
    }

    async fn pause(&self) {
        let d = *lock(&self.inner.latency);
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
    }

    fn fault(&self) -> Fault {
        let hook = lock(&self.inner.hook).clone();
        hook.map_or(Fault::Proceed, |h| h())
    }

    /// Run `body` with fault semantics applied around it.
    fn run<T>(
        &self,
        body: impl FnOnce(&mut Engine) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let fault = self.fault();
        if let Fault::FailBefore(e) = fault {
            return Err(e);
        }
        let mut engine = lock(&self.inner.engine);
        if engine.down {
            return Err(BackendError::Unavailable("engine is not running".into()));
        }
        let result = body(&mut engine);
        drop(engine);
        match (fault, result) {
            (Fault::FailAfter(e), Ok(_)) => Err(e),
            (_, r) => r,
        }
    }
}

fn refresh(c: &mut Container) {
    if c.info.state == RunState::Running && c.info.health == Health::Starting {
        c.polls_to_healthy = c.polls_to_healthy.saturating_sub(1);
        if c.polls_to_healthy == 0 {
            c.info.health = Health::Healthy;
        }
    }
}

#[async_trait]
impl ContainerBackend for MemoryBackend {
    async fn ping(&self) -> Result<(), BackendError> {
        self.pause().await;
        self.run(|_| Ok(()))
    }

    async fn list(&self, kind: ObjKind, filter: Filter<'_>) -> Result<Vec<ObjInfo>, BackendError> {
        self.pause().await;
        self.run(|e| {
            Ok(match kind {
                ObjKind::Container => e
                    .containers
                    .values()
                    .filter(|c| matches(&c.info.labels, filter))
                    .map(|c| c.info.clone())
                    .collect(),
                ObjKind::Network => e
                    .networks
                    .values()
                    .filter(|o| matches(&o.labels, filter))
                    .cloned()
                    .collect(),
                ObjKind::Volume => e
                    .volumes
                    .values()
                    .filter(|o| matches(&o.labels, filter))
                    .cloned()
                    .collect(),
                ObjKind::Image => e
                    .images
                    .values()
                    .filter(|o| matches(&o.labels, filter))
                    .cloned()
                    .collect(),
            })
        })
    }

    async fn get(&self, kind: ObjKind, name: &str) -> Result<Option<ObjInfo>, BackendError> {
        self.pause().await;
        self.run(|e| {
            Ok(match kind {
                ObjKind::Container => e.containers.get_mut(name).map(|c| {
                    refresh(c);
                    c.info.clone()
                }),
                ObjKind::Network => e
                    .networks
                    .get(name)
                    .or_else(|| e.networks.values().find(|n| n.id == name))
                    .cloned(),
                ObjKind::Volume => e.volumes.get(name).cloned(),
                ObjKind::Image => e.images.get(name).cloned(),
            })
        })
    }

    async fn create_network(&self, def: &NetworkDef) -> Result<ObjInfo, BackendError> {
        self.pause().await;
        self.run(|e| {
            if e.networks.contains_key(&def.name) {
                return Err(BackendError::Conflict(format!(
                    "network {} exists",
                    def.name
                )));
            }
            e.next_id += 1;
            let info = ObjInfo {
                kind: ObjKind::Network,
                id: format!("net{:06}", e.next_id),
                name: def.name.clone(),
                labels: def.labels.clone(),
                state: RunState::Created,
                health: Health::None,
                host_port: None,
                exposed_beyond_loopback: false,
                exit_code: None,
            };
            e.networks.insert(def.name.clone(), info.clone());
            e.mutations += 1;
            Ok(info)
        })
    }

    async fn create_volume(&self, name: &str, labels: &Labels) -> Result<ObjInfo, BackendError> {
        self.pause().await;
        self.run(|e| {
            // Like the real engine, creating an existing volume with the same name is a no-op.
            if let Some(v) = e.volumes.get(name) {
                return Ok(v.clone());
            }
            e.next_id += 1;
            let info = ObjInfo {
                kind: ObjKind::Volume,
                id: name.to_string(),
                name: name.to_string(),
                labels: labels.clone(),
                state: RunState::Created,
                health: Health::None,
                host_port: None,
                exposed_beyond_loopback: false,
                exit_code: None,
            };
            e.volumes.insert(name.to_string(), info.clone());
            e.mutations += 1;
            Ok(info)
        })
    }

    async fn create_container(&self, spec: &ContainerSpec) -> Result<ObjInfo, BackendError> {
        self.pause().await;
        self.run(|e| {
            if e.containers.contains_key(&spec.name) {
                return Err(BackendError::Conflict(format!(
                    "container {} exists",
                    spec.name
                )));
            }
            if !e.images.contains_key(&spec.image) && !e.external_images.contains(&spec.image) {
                return Err(BackendError::NotFound(format!("image {}", spec.image)));
            }
            if !e.networks.contains_key(&spec.network) {
                return Err(BackendError::NotFound(format!("network {}", spec.network)));
            }
            for (vol, _) in &spec.mounts {
                if !e.volumes.contains_key(vol) {
                    return Err(BackendError::NotFound(format!("volume {vol}")));
                }
            }
            e.next_id += 1;
            let info = ObjInfo {
                kind: ObjKind::Container,
                id: format!("ctr{:06}", e.next_id),
                name: spec.name.clone(),
                labels: spec.labels.clone(),
                state: RunState::Created,
                health: Health::None,
                host_port: None,
                exposed_beyond_loopback: false,
                exit_code: None,
            };
            e.containers.insert(
                spec.name.clone(),
                Container {
                    info: info.clone(),
                    spec: spec.clone(),
                    polls_to_healthy: 2,
                },
            );
            e.mutations += 1;
            Ok(info)
        })
    }

    async fn start(&self, name: &str) -> Result<(), BackendError> {
        self.pause().await;
        self.run(|e| {
            let port = e.next_port;
            let Some(c) = e.containers.get_mut(name) else {
                return Err(BackendError::NotFound(format!("container {name}")));
            };
            if c.info.state == RunState::Running {
                return Ok(());
            }
            c.info.state = RunState::Running;
            c.info.exit_code = None;
            c.info.health = if c.spec.health.is_some() {
                Health::Starting
            } else {
                Health::None
            };
            c.polls_to_healthy = 2;
            let published = c.spec.publish_port.is_some();
            if published {
                c.info.host_port = Some(port);
            }
            if published {
                e.next_port = e.next_port.saturating_add(1);
            }
            e.mutations += 1;
            Ok(())
        })
    }

    async fn stop(&self, name: &str, _grace_secs: u64) -> Result<(), BackendError> {
        self.pause().await;
        self.run(|e| {
            let Some(c) = e.containers.get_mut(name) else {
                return Err(BackendError::NotFound(format!("container {name}")));
            };
            if c.info.state == RunState::Running {
                c.info.state = RunState::Exited;
                c.info.exit_code = Some(0);
                c.info.health = Health::None;
                c.info.host_port = None;
                e.mutations += 1;
            }
            Ok(())
        })
    }

    async fn remove(&self, kind: ObjKind, name: &str) -> Result<(), BackendError> {
        self.pause().await;
        self.run(|e| {
            match kind {
                ObjKind::Container => {
                    if e.containers.remove(name).is_some() {
                        e.mutations += 1;
                    }
                }
                ObjKind::Network => {
                    if e.containers.values().any(|c| c.spec.network == name) {
                        return Err(BackendError::Conflict(format!(
                            "network {name} has active endpoints"
                        )));
                    }
                    if e.networks.remove(name).is_some() {
                        e.mutations += 1;
                    }
                }
                ObjKind::Volume => {
                    if e.containers
                        .values()
                        .any(|c| c.spec.mounts.iter().any(|(v, _)| v == name))
                    {
                        return Err(BackendError::Conflict(format!("volume {name} is in use")));
                    }
                    if e.volumes.remove(name).is_some() {
                        e.mutations += 1;
                    }
                }
                ObjKind::Image => {
                    if e.containers.values().any(|c| c.spec.image == name) {
                        return Err(BackendError::Conflict(format!("image {name} is in use")));
                    }
                    if e.images.remove(name).is_some() {
                        e.mutations += 1;
                    }
                }
            }
            Ok(())
        })
    }

    async fn ensure_image(&self, reference: &str) -> Result<(), BackendError> {
        self.pause().await;
        self.run(|e| {
            if e.images.contains_key(reference) {
                return Ok(());
            }
            if e.external_images.insert(reference.to_string()) {
                e.mutations += 1;
            }
            Ok(())
        })
    }

    async fn build_image(
        &self,
        _context: PathBuf,
        tag: &str,
        labels: &Labels,
    ) -> Result<(), BackendError> {
        self.pause().await;
        self.run(|e| {
            e.next_id += 1;
            let info = ObjInfo {
                kind: ObjKind::Image,
                id: format!("img{:06}", e.next_id),
                name: tag.to_string(),
                labels: labels.clone(),
                state: RunState::Created,
                health: Health::None,
                host_port: None,
                exposed_beyond_loopback: false,
                exit_code: None,
            };
            e.images.insert(tag.to_string(), info);
            e.mutations += 1;
            Ok(())
        })
    }

    async fn container_env(&self, name: &str) -> Result<BTreeMap<String, String>, BackendError> {
        self.pause().await;
        self.run(|e| {
            e.containers
                .get(name)
                .map(|c| c.spec.env.clone())
                .ok_or_else(|| BackendError::NotFound(format!("container {name}")))
        })
    }

    async fn logs(
        &self,
        name: &str,
        tail: usize,
        _follow: bool,
    ) -> Result<crate::backend::LogStream, BackendError> {
        self.pause().await;
        let lines = self.run(|e| {
            if !e.containers.contains_key(name) {
                return Err(BackendError::NotFound(format!("container {name}")));
            }
            Ok(e.logs.get(name).cloned().unwrap_or_default())
        })?;
        let start = lines.len().saturating_sub(tail);
        let out: Vec<Result<String, BackendError>> =
            lines[start..].iter().cloned().map(Ok).collect();
        Ok(Box::pin(futures_util::stream::iter(out)))
    }

    fn mutations(&self) -> u64 {
        lock(&self.inner.engine).mutations
    }
}
