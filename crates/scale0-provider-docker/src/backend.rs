// SPDX-License-Identifier: BUSL-1.1
//! The container-engine seam (ENG-03 §5). Docker vocabulary lives only in this crate.

use async_trait::async_trait;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Label set of an object.
pub type Labels = BTreeMap<String, String>;

/// What kind of engine object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjKind {
    Container,
    Network,
    Volume,
    Image,
}

impl ObjKind {
    /// Every kind, containers first (so deletion order is safe).
    pub const ALL: [Self; 4] = [Self::Container, Self::Network, Self::Volume, Self::Image];
}

/// Run state of a container (other kinds are always `Created`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    Created,
    Running,
    Exited,
}

/// Health of a running container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// No health check configured.
    None,
    Starting,
    Healthy,
    Unhealthy,
}

/// An object as the engine reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjInfo {
    pub kind: ObjKind,
    pub id: String,
    pub name: String,
    pub labels: Labels,
    pub state: RunState,
    pub health: Health,
    /// Host port the container's port is published on (loopback only).
    pub host_port: Option<u16>,
    /// Whether any published port is bound to a non-loopback address (must never be true).
    pub exposed_beyond_loopback: bool,
    pub exit_code: Option<i64>,
}

/// Health check run inside a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthSpec {
    pub cmd: Vec<String>,
    pub interval_secs: u64,
    pub retries: u32,
}

/// A container to create (created, not started).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSpec {
    pub name: String,
    pub image: String,
    pub cmd: Option<Vec<String>>,
    pub env: BTreeMap<String, String>,
    pub labels: Labels,
    pub network: String,
    pub alias: String,
    /// `(volume name, path in container)`
    pub mounts: Vec<(String, String)>,
    /// Container port to publish on an ephemeral loopback host port.
    pub publish_port: Option<u16>,
    pub health: Option<HealthSpec>,
    pub memory_mb: Option<u64>,
    pub millicores: Option<u32>,
}

/// A network to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDef {
    pub name: String,
    pub labels: Labels,
    pub subnet: Option<String>,
}

/// Engine failure, classified.
#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    /// The engine cannot be reached (not running, socket gone).
    #[error("container engine unavailable: {0}")]
    Unavailable(String),
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("{0}")]
    Other(String),
    /// A classified provider error injected by a test harness or produced upstream.
    #[error(transparent)]
    Provider(scale0_provider_sdk::ProviderError),
}

/// A stream of log lines.
pub type LogStream = futures_util::stream::BoxStream<'static, Result<String, BackendError>>;

/// Label equality filter. An empty value matches objects that have the key at all.
pub type Filter<'a> = &'a [(&'a str, &'a str)];

/// Operations the provider needs from a container engine.
#[async_trait]
pub trait ContainerBackend: Send + Sync {
    /// Reachability check.
    async fn ping(&self) -> Result<(), BackendError>;

    /// Objects of `kind` whose labels match every filter entry.
    async fn list(&self, kind: ObjKind, filter: Filter<'_>) -> Result<Vec<ObjInfo>, BackendError>;

    /// One object by name (or id).
    async fn get(&self, kind: ObjKind, name: &str) -> Result<Option<ObjInfo>, BackendError>;

    async fn create_network(&self, def: &NetworkDef) -> Result<ObjInfo, BackendError>;

    async fn create_volume(&self, name: &str, labels: &Labels) -> Result<ObjInfo, BackendError>;

    /// Create (but do not start) a container.
    async fn create_container(&self, spec: &ContainerSpec) -> Result<ObjInfo, BackendError>;

    /// Start a container; starting a running container is `Ok`.
    async fn start(&self, name: &str) -> Result<(), BackendError>;

    /// Stop a container; stopping a stopped container is `Ok`.
    async fn stop(&self, name: &str, grace_secs: u64) -> Result<(), BackendError>;

    /// Remove an object; removing an absent object is `Ok`.
    async fn remove(&self, kind: ObjKind, name: &str) -> Result<(), BackendError>;

    /// Make `reference` available locally, pulling it when absent.
    async fn ensure_image(&self, reference: &str) -> Result<(), BackendError>;

    /// Build `context` into image `tag` with `labels`.
    async fn build_image(
        &self,
        context: PathBuf,
        tag: &str,
        labels: &Labels,
    ) -> Result<(), BackendError>;

    /// The environment of a container (used to wire consumers to stores; never logged).
    async fn container_env(&self, name: &str) -> Result<BTreeMap<String, String>, BackendError>;

    /// Recent output of a container (stdout and stderr), oldest first. With `follow` the stream
    /// stays open for new output. Works on stopped containers.
    async fn logs(&self, name: &str, tail: usize, follow: bool) -> Result<LogStream, BackendError>;

    /// Number of state-changing calls so far.
    fn mutations(&self) -> u64;
}
