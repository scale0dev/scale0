use crate::error::CoreError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt as _;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    Human,
    AiAgent,
    Ci,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub actor_type: ActorType,
    pub actor_id: String,
    pub stack: String,
    pub env: String,
    pub action: String,
    pub force: bool,
    pub summary: String,
}

/// Append-only local audit log writer (`.scale0/audit.jsonl`).
#[derive(Debug, Clone)]
pub struct AuditLogger {
    path: PathBuf,
}

impl AuditLogger {
    #[must_use]
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            path: root.as_ref().join("audit.jsonl"),
        }
    }

    pub async fn record(&self, entry: &AuditEntry) -> Result<(), CoreError> {
        if let Some(parent) = self.path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut line =
            serde_json::to_string(entry).map_err(|e| CoreError::Serialization(e.to_string()))?;
        line.push('\n');
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .await?;
        file.write_all(line.as_bytes()).await?;
        file.flush().await?;
        Ok(())
    }

    pub async fn read_all(&self) -> Result<Vec<AuditEntry>, CoreError> {
        match tokio::fs::read_to_string(&self.path).await {
            Ok(raw) => {
                let mut entries = Vec::new();
                for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                    let parsed: AuditEntry = serde_json::from_str(line)
                        .map_err(|e| CoreError::Serialization(e.to_string()))?;
                    entries.push(parsed);
                }
                Ok(entries)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(CoreError::StateIo(e)),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CrashCode {
    OomKilled,
    PortMismatch,
    MissingEnv,
    HealthcheckTimeout,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrashDiagnosis {
    pub code: CrashCode,
    pub exit_code: i64,
    pub summary: String,
    pub suggested_fix: String,
}
