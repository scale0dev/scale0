// SPDX-License-Identifier: Apache-2.0
//! `scale0-spec`: the `scale0.toml` document model, validation, defaults and JSON Schema.
//!
//! This crate is cloud-agnostic and performs no I/O. See `docs/engineering/02-state-and-reconciliation.md`.

pub mod config;
pub mod error;
pub mod parse;
pub mod resolved;
pub mod validate;
pub mod vocab;

pub use config::{
    AiConfig, EnvEntry, EnvironmentConfig, NetworkConfig, ScalingConfig, SecretEntry,
    ServiceConfig, StackConfig, VolumeConfig,
};
pub use error::{Issue, IssueCode, SpecError};
pub use resolved::{
    DEFAULT_ENV, DEFAULT_GPU_IDLE_TIMEOUT_SECS, DEFAULT_IDLE_TIMEOUT_SECS, ResolvedNetwork,
    ResolvedStack, Store, Volume, Workload, WorkloadKind,
};
pub use vocab::{
    ComputeModel, GpuTier, MachineSize, QueueBackend, ServiceKind, StackMode, StoreKind, Trigger,
};

/// Parse and validate `scale0.toml` source text.
///
/// Unknown fields, wrong types and malformed TOML yield [`SpecError::Parse`]; semantic problems
/// yield [`SpecError::Invalid`] listing every issue found.
///
/// # Errors
/// See above.
pub fn parse_config(source: &str) -> Result<StackConfig, SpecError> {
    let cfg: StackConfig = toml::from_str(source).map_err(|e| SpecError::Parse(e.to_string()))?;
    let issues = validate::validate(&cfg);
    if issues.is_empty() {
        Ok(cfg)
    } else {
        Err(SpecError::Invalid(issues))
    }
}

/// The JSON Schema of `scale0.toml`, for IDE autocomplete and the docs site.
#[must_use]
pub fn json_schema() -> serde_json::Value {
    let schema = schemars::schema_for!(StackConfig);
    serde_json::to_value(schema).unwrap_or(serde_json::Value::Null)
}
