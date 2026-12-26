// SPDX-License-Identifier: Apache-2.0
//! Portable, cloud-agnostic vocabulary shared by config, the provider contract and the engine.
//!
//! Nothing in here may name a cloud, a cloud product, or a cloud-specific identifier.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Cost/availability posture of a stack environment.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum StackMode {
    /// Low idle cost: packed hosts and scale-to-zero by default.
    #[default]
    Eco,
    /// High availability: managed services, multi-zone where the provider supports it.
    Prod,
}

/// Portable machine presets (Spec 01 §2).
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum MachineSize {
    Nano,
    Micro,
    #[default]
    Small,
    Medium,
    Large,
    Xlarge,
}

impl MachineSize {
    /// Target `(vCPU in millicores, memory in MiB)`.
    #[must_use]
    pub const fn resources(self) -> (u32, u32) {
        match self {
            Self::Nano => (250, 512),
            Self::Micro => (500, 1024),
            Self::Small => (1000, 2048),
            Self::Medium => (2000, 4096),
            Self::Large => (4000, 8192),
            Self::Xlarge => (8000, 16384),
        }
    }
}

/// Portable GPU tiers.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum GpuTier {
    T4,
    L4,
    A10g,
    A100,
    H100,
}

/// Kind of stateful backing store.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum StoreKind {
    Postgres,
    Redis,
    Queue,
    Storage,
}

/// Message-queue implementation requested for a `queue` store.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum QueueBackend {
    Redis,
    Nats,
    /// The provider's own managed queue service.
    Native,
}

/// How a workload is executed on a provider.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ComputeModel {
    /// Containers scheduled by the scale0 runtime onto provider-created hosts (eco).
    HostAgent,
    /// The provider runs the container natively (prod).
    ManagedContainer,
}

/// What a `[services.*]` entry is.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum ServiceKind {
    Container,
    Vm,
    Worker,
    Cron,
    Postgres,
    Redis,
    Queue,
    Storage,
}

impl ServiceKind {
    /// The store kind, if this entry is a backing store.
    #[must_use]
    pub const fn store_kind(self) -> Option<StoreKind> {
        match self {
            Self::Postgres => Some(StoreKind::Postgres),
            Self::Redis => Some(StoreKind::Redis),
            Self::Queue => Some(StoreKind::Queue),
            Self::Storage => Some(StoreKind::Storage),
            Self::Container | Self::Vm | Self::Worker | Self::Cron => None,
        }
    }

    /// Infer the kind from a conventional service name (`postgres`, `redis`, `queue`, `storage`).
    #[must_use]
    pub fn infer_from_name(name: &str) -> Self {
        match name {
            "postgres" => Self::Postgres,
            "redis" => Self::Redis,
            "queue" => Self::Queue,
            "storage" => Self::Storage,
            _ => Self::Container,
        }
    }
}

/// When an environment deploys.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Trigger {
    Auto,
    Manual,
}

/// The extensions that do not ship with the server image: a database that asks for one is made
/// from an image with them added. Which kind a database is is fixed when it is created.
pub const POSTGRES_ADDED_EXTENSIONS: [&str; 3] = ["pg_cron", "postgis", "vector"];

/// Postgres extensions that are safe to enable for a tenant: those that ship with the server
/// image (contrib) and [`POSTGRES_ADDED_EXTENSIONS`]. Anything else is refused with the reason
/// that it is not vetted.
pub const POSTGRES_EXTENSIONS: [&str; 15] = [
    "btree_gin",
    "btree_gist",
    "citext",
    "fuzzystrmatch",
    "hstore",
    "intarray",
    "ltree",
    "pg_cron",
    "pg_trgm",
    "pgcrypto",
    "postgis",
    "tablefunc",
    "unaccent",
    "uuid-ossp",
    "vector",
];

/// Postgres major versions offered.
pub const POSTGRES_MAJORS: [&str; 3] = ["16", "17", "18"];

/// Redis major versions offered.
pub const REDIS_MAJORS: [&str; 2] = ["7", "8"];
