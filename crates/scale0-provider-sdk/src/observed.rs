// SPDX-License-Identifier: Apache-2.0
//! What actually exists (ENG-01 §3.3).

use crate::ids::ResourceKey;
use crate::marker::OwnershipMarker;
use crate::spec::Exposure;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Lifecycle status of an existing cloud object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Creating,
    Ready,
    Updating,
    Deleting,
    /// Created but intentionally not running (host stopped, container asleep).
    Stopped,
    Failed {
        reason: String,
    },
}

impl Status {
    /// Whether polling can stop: the object will not change without a new request.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(self, Self::Ready | Self::Stopped | Self::Failed { .. })
    }
}

/// Portable outputs other resources and humans consume. Never contains secret values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outputs {
    /// Named endpoints, e.g. `internal`, `public`.
    pub endpoints: BTreeMap<String, String>,
    /// Non-secret environment variables to inject into consumers.
    pub env: BTreeMap<String, String>,
    /// Names of secrets the provider generated (values travel via `ApplyOutcome`).
    pub secret_names: Vec<String>,
}

/// Provider-private, versioned data the engine persists and hands back on the next call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderData {
    pub schema_version: u32,
    pub value: serde_json::Value,
}

impl ProviderData {
    /// Empty data at `schema_version`.
    #[must_use]
    pub fn empty(schema_version: u32) -> Self {
        Self {
            schema_version,
            value: serde_json::Value::Null,
        }
    }
}

/// The observed state of one resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observed {
    pub key: ResourceKey,
    /// Opaque to the engine; shown to humans.
    pub external_id: String,
    pub status: Status,
    /// Hash of the spec this object converged to, echoed from the apply request.
    pub spec_hash: String,
    /// What is *actually* reachable, as reported by the cloud.
    pub exposure: Exposure,
    pub outputs: Outputs,
    pub provider_data: ProviderData,
    /// The marker found on the object. `None` only for kinds whose ownership mode is `Registry`.
    pub marker: Option<OwnershipMarker>,
}
