// SPDX-License-Identifier: Apache-2.0
//! Raw `scale0.toml` document types (Spec 01). Unknown fields are rejected everywhere.

use crate::vocab::{GpuTier, MachineSize, QueueBackend, ServiceKind, StackMode, Trigger};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Root of `scale0.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StackConfig {
    /// Stack name: lowercase alphanumerics and hyphens, 2-40 characters.
    pub name: String,
    /// Provider id, e.g. `docker` or a cloud provider id.
    pub provider: String,
    /// Provider region/location. Optional for local providers.
    #[serde(default)]
    pub region: Option<String>,
    /// Default mode for the stack.
    #[serde(default)]
    pub mode: StackMode,
    /// Private network settings.
    #[serde(default)]
    pub network: Option<NetworkConfig>,
    /// Services and backing stores, keyed by name.
    #[serde(default)]
    pub services: BTreeMap<String, ServiceConfig>,
    /// Stack-wide environment variables (never plaintext secrets).
    #[serde(default)]
    pub env: BTreeMap<String, EnvEntry>,
    /// AI tooling settings.
    #[serde(default)]
    pub ai: Option<AiConfig>,
    /// Per-environment overrides, keyed by environment name.
    #[serde(default)]
    pub environments: BTreeMap<String, EnvironmentConfig>,
}

/// `[network]`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Shared network name; stacks using the same name share a private network.
    #[serde(default)]
    pub name: Option<String>,
    /// Provider-specific identifier of an existing network to adopt (never modified or deleted).
    #[serde(default)]
    pub existing: Option<String>,
}

/// An environment variable value: a plain string or a reference to a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum EnvEntry {
    /// A non-secret literal.
    Plain(String),
    /// A reference such as `vault://prod/stripe-key`; resolved at runtime.
    Secret(SecretEntry),
    /// The value of another variable the service is given, under this name (TPL-004).
    From(FromEntry),
}

/// `{ from = "POSTGRES_URL" }`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FromEntry {
    pub from: String,
}

/// `{ secret_ref = "scheme://path" }`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretEntry {
    pub secret_ref: String,
}

/// `[services.<name>]`: a workload or a backing store.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// What this entry is. Inferred from the name for `postgres`/`redis`/`queue`/`storage`,
    /// otherwise `container`.
    #[serde(default)]
    pub kind: Option<ServiceKind>,
    /// Build context directory (mutually exclusive with `image`).
    #[serde(default)]
    pub build: Option<String>,
    /// Prebuilt image reference (mutually exclusive with `build`).
    #[serde(default)]
    pub image: Option<String>,
    /// Command override.
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// A command to run to completion, with this service's image and environment, before a new
    /// version replaces the running one (migrations). If it fails the deploy stops and the
    /// running version stays. It must be safe to run more than once.
    #[serde(default)]
    pub release: Option<Vec<String>>,
    /// Listening port.
    #[serde(default)]
    pub port: Option<u16>,
    /// Whether the service is reachable from the public internet. Default `false`.
    #[serde(default)]
    pub public: Option<bool>,
    /// Custom domains.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Skip the provider-assigned default domain.
    #[serde(default)]
    pub disable_default_domain: bool,
    /// HTTP health-check path.
    #[serde(default)]
    pub healthcheck: Option<String>,
    /// Portable machine size.
    #[serde(default)]
    pub size: Option<MachineSize>,
    /// Exact provider machine type (overrides `size`/`gpu`).
    #[serde(default)]
    pub instance: Option<String>,
    /// Prefer discounted interruptible capacity.
    #[serde(default)]
    pub spot: Option<bool>,
    /// GPU tier.
    #[serde(default)]
    pub gpu: Option<GpuTier>,
    /// Number of GPUs (default 1 when `gpu` is set).
    #[serde(default)]
    pub gpu_count: Option<u32>,
    /// Scaling bounds.
    #[serde(default)]
    pub scaling: Option<ScalingConfig>,
    /// Service-level environment variables.
    #[serde(default)]
    pub env: BTreeMap<String, EnvEntry>,
    /// Persistent volumes.
    #[serde(default)]
    pub volumes: Vec<VolumeConfig>,
    /// A public service: visitors are asked for this password first (TPL-006).
    #[serde(default)]
    pub password: Option<SecretEntry>,
    /// Cron schedule (5-field) for `kind = "cron"`.
    #[serde(default)]
    pub schedule: Option<String>,
    /// Store: engine version.
    #[serde(default)]
    pub version: Option<String>,
    /// Store: storage size, e.g. `20GB`.
    #[serde(default)]
    pub storage: Option<String>,
    /// Postgres: extensions to enable at creation, from the vetted set
    /// ([`crate::vocab::POSTGRES_EXTENSIONS`]).
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Redis: set `false` for a cache that keeps nothing on disk and starts empty.
    #[serde(default)]
    pub persistence: Option<bool>,
    /// Postgres: keep a second copy on another host that takes over when the first one's host
    /// stops. It is a second database and counts against the plan like one. Only where the
    /// database runs on a fleet of hosts.
    #[serde(default)]
    pub standby: bool,
    /// Postgres with a standby: the standby also answers reads, under `<name>-ro`.
    #[serde(default)]
    pub read_replica: bool,
    /// Postgres: copy-on-write branching for previews.
    #[serde(default)]
    pub branching: bool,
    /// Store: share with other stacks on the same network.
    #[serde(default)]
    pub shared: bool,
    /// Store: set `false` to declare the entry but not provision it.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Queue: implementation.
    #[serde(default)]
    pub provider: Option<QueueBackend>,
    /// Storage: bucket name.
    #[serde(default)]
    pub bucket: Option<String>,
    /// Run on a dedicated server of your account, by its name, instead of shared hosts. A
    /// service, a Postgres or a Redis; only where the provider offers such servers.
    #[serde(default)]
    pub solo: Option<String>,
}

/// `[services.<name>.scaling]`
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScalingConfig {
    #[serde(default)]
    pub min: Option<u32>,
    #[serde(default)]
    pub max: Option<u32>,
    /// Sleep after this much inactivity, e.g. `10m`. Only meaningful when `min = 0`.
    #[serde(default)]
    pub idle_timeout: Option<String>,
}

/// A persistent volume.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VolumeConfig {
    pub name: String,
    pub mount: String,
    pub size: String,
}

/// `[ai]`
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AiConfig {
    #[serde(default)]
    pub mcp: bool,
    #[serde(default)]
    pub sandbox: bool,
    #[serde(default)]
    pub autonomous_mode: bool,
}

/// `[environments.<name>]`
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentConfig {
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub mode: Option<StackMode>,
    #[serde(default)]
    pub trigger: Option<Trigger>,
    /// Environment to branch databases from (never `prod`).
    #[serde(default)]
    pub base_env: Option<String>,
    /// Destroy when the originating pull request closes.
    #[serde(default)]
    pub auto_destroy: bool,
    #[serde(default)]
    pub ai: Option<AiConfig>,
}
