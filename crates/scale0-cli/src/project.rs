// SPDX-License-Identifier: Apache-2.0
//! Project discovery, the generated stack identity and `.scale0/` paths (ENG-05 §5).

use crate::output::CliError;
use scale0_spec::{ResolvedStack, SpecError, StackConfig, parse_config};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The org id of local (single-user) stacks.
pub const LOCAL_ORG: &str = "local";
pub const CONFIG_FILE: &str = "scale0.toml";

/// A project directory with its config file.
#[derive(Debug, Clone)]
pub struct Project {
    pub root: PathBuf,
    pub config_path: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
struct Identity {
    stack_id: String,
}

impl Project {
    /// Locate the project from `--config` or the current directory.
    ///
    /// # Errors
    /// A usage error when the config file does not exist.
    pub fn locate(config: Option<&Path>) -> Result<Self, CliError> {
        let cwd = std::env::current_dir().map_err(|e| CliError::io("current directory", &e))?;
        let config_path = match config {
            Some(p) if p.is_absolute() => p.to_path_buf(),
            Some(p) => cwd.join(p),
            None => cwd.join(CONFIG_FILE),
        };
        let root = config_path
            .parent()
            .map_or_else(|| cwd.clone(), Path::to_path_buf);
        Ok(Self { root, config_path })
    }

    /// Project rooted at `root` with the default config name.
    #[must_use]
    pub fn at(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            config_path: root.join(CONFIG_FILE),
        }
    }

    #[must_use]
    pub fn dir(&self) -> PathBuf {
        self.root.join(".scale0")
    }

    #[must_use]
    pub fn state_dir(&self) -> PathBuf {
        self.dir().join("state")
    }

    #[must_use]
    pub fn runtime_dir(&self) -> PathBuf {
        self.dir().join("runtime")
    }

    fn identity_path(&self) -> PathBuf {
        self.dir().join("identity.json")
    }

    /// Read and validate the config, resolved for `env`.
    ///
    /// # Errors
    /// Exit 2 with every validation issue when the config is unusable.
    pub async fn load(&self, env: &str) -> Result<(StackConfig, ResolvedStack), CliError> {
        let text = tokio::fs::read_to_string(&self.config_path)
            .await
            .map_err(|e| {
                CliError::usage(format!("cannot read {}: {e}", self.config_path.display()))
                    .hint("run `scale0 init` to create one")
            })?;
        let cfg = parse_config(&text).map_err(spec_error)?;
        let resolved = cfg.resolve(env).map_err(spec_error)?;
        Ok((cfg, resolved))
    }

    /// The stack id of this project, generated and persisted on first use.
    ///
    /// # Errors
    /// I/O failures or a corrupt identity file.
    pub async fn stack_id(&self) -> Result<String, CliError> {
        if let Some(id) = self.existing_stack_id().await? {
            return Ok(id);
        }
        let id = format!("stk-{}", &uuid::Uuid::now_v7().simple().to_string()[12..28]);
        let body = serde_json::to_vec_pretty(&Identity {
            stack_id: id.clone(),
        })
        .map_err(|e| CliError::internal(e.to_string()))?;
        write_atomic(&self.identity_path(), &body).await?;
        Ok(id)
    }

    /// The stack id when the project has been used before.
    ///
    /// # Errors
    /// I/O failures or a corrupt identity file.
    pub async fn existing_stack_id(&self) -> Result<Option<String>, CliError> {
        match tokio::fs::read(self.identity_path()).await {
            Ok(bytes) => {
                let id: Identity = serde_json::from_slice(&bytes).map_err(|e| {
                    CliError::internal(format!(".scale0/identity.json is corrupt: {e}"))
                })?;
                Ok(Some(id.stack_id))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CliError::io("reading .scale0/identity.json", &e)),
        }
    }
}

fn spec_error(e: SpecError) -> CliError {
    match &e {
        SpecError::UnknownEnvironment(_) => CliError::new(
            "unknown_environment",
            crate::output::EXIT_USAGE,
            e.to_string(),
        ),
        _ => CliError::new("invalid_config", crate::output::EXIT_USAGE, e.to_string()),
    }
}

/// Write via a temporary file and rename, so a crash never leaves a half-written file.
///
/// # Errors
/// I/O failures.
pub async fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| CliError::io("creating directory", &e))?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    tokio::fs::write(&tmp, bytes)
        .await
        .map_err(|e| CliError::io("writing file", &e))?;
    tokio::fs::rename(&tmp, path)
        .await
        .map_err(|e| CliError::io("replacing file", &e))
}
