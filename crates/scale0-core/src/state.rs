use crate::config::StackMode;
use crate::error::CoreError;
use crate::provider::{NetworkResource, ServiceResource, StoreResource};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrackedResource {
    pub resource_id: String,
    pub resource_type: String,
    pub managed_by_scale0: bool,
    pub shared: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StackState {
    pub stack_id: String,
    pub stack_name: String,
    pub env_name: String,
    pub provider: String,
    pub region: String,
    pub mode: StackMode,
    pub network: Option<NetworkResource>,
    pub stores: BTreeMap<String, StoreResource>,
    pub services: BTreeMap<String, ServiceResource>,
    pub node_hashes: BTreeMap<String, String>,
    pub resources: Vec<TrackedResource>,
    pub current_release: u32,
    pub updated_at: DateTime<Utc>,
}

impl StackState {
    #[must_use]
    pub fn empty(
        stack_id: impl Into<String>,
        stack_name: impl Into<String>,
        env_name: impl Into<String>,
        provider: impl Into<String>,
        region: impl Into<String>,
        mode: StackMode,
    ) -> Self {
        Self {
            stack_id: stack_id.into(),
            stack_name: stack_name.into(),
            env_name: env_name.into(),
            provider: provider.into(),
            region: region.into(),
            mode,
            network: None,
            stores: BTreeMap::new(),
            services: BTreeMap::new(),
            node_hashes: BTreeMap::new(),
            resources: Vec::new(),
            current_release: 0,
            updated_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseSnapshot {
    pub version: u32,
    pub image_digests: BTreeMap<String, String>,
    pub config_toml: String,
    pub encrypted_env_b64: String,
    pub db_snapshot_id: Option<String>,
    pub live_url: Option<String>,
    pub created_at: DateTime<Utc>,
    pub active: bool,
}

/// Async file-backed persistence for local `StackState` and immutable `ReleaseSnapshot` history.
#[derive(Debug, Clone)]
pub struct StateStore {
    root: PathBuf,
}

impl StateStore {
    #[must_use]
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    fn state_path(&self, stack_name: &str, env_name: &str) -> PathBuf {
        self.root
            .join("state")
            .join(format!("{stack_name}-{env_name}.json"))
    }

    fn releases_path(&self, stack_name: &str, env_name: &str) -> PathBuf {
        self.root
            .join("releases")
            .join(format!("{stack_name}-{env_name}.json"))
    }

    pub async fn load_state(
        &self,
        stack_name: &str,
        env_name: &str,
    ) -> Result<Option<StackState>, CoreError> {
        let path = self.state_path(stack_name, env_name);
        match tokio::fs::read_to_string(&path).await {
            Ok(raw) => {
                let parsed = serde_json::from_str(&raw)
                    .map_err(|e| CoreError::Serialization(e.to_string()))?;
                Ok(Some(parsed))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CoreError::StateIo(e)),
        }
    }

    pub async fn save_state(&self, state: &StackState) -> Result<(), CoreError> {
        let path = self.state_path(&state.stack_name, &state.env_name);
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let body = serde_json::to_string_pretty(state)
            .map_err(|e| CoreError::Serialization(e.to_string()))?;
        tokio::fs::write(&path, body).await?;
        Ok(())
    }

    pub async fn delete_state(&self, stack_name: &str, env_name: &str) -> Result<(), CoreError> {
        let path = self.state_path(stack_name, env_name);
        match tokio::fs::remove_file(path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CoreError::StateIo(e)),
        }
    }

    pub async fn load_releases(
        &self,
        stack_name: &str,
        env_name: &str,
    ) -> Result<Vec<ReleaseSnapshot>, CoreError> {
        let path = self.releases_path(stack_name, env_name);
        match tokio::fs::read_to_string(&path).await {
            Ok(raw) => {
                serde_json::from_str(&raw).map_err(|e| CoreError::Serialization(e.to_string()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(CoreError::StateIo(e)),
        }
    }

    pub async fn save_releases(
        &self,
        stack_name: &str,
        env_name: &str,
        releases: &[ReleaseSnapshot],
    ) -> Result<(), CoreError> {
        let path = self.releases_path(stack_name, env_name);
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let body = serde_json::to_string_pretty(releases)
            .map_err(|e| CoreError::Serialization(e.to_string()))?;
        tokio::fs::write(&path, body).await?;
        Ok(())
    }
}
