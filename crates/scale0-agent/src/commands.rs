// SPDX-License-Identifier: BUSL-1.1
//! Control-plane commands with idempotency by command id (RT-010).

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

/// What the control plane asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommandKind {
    Wake {
        service: String,
    },
    Sleep {
        service: String,
    },
    /// A command this agent does not know (newer control plane); answered, not fatal.
    Unsupported,
}

impl<'de> Deserialize<'de> for CommandKind {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        let service = v
            .get("service")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        Ok(
            match (v.get("kind").and_then(serde_json::Value::as_str), service) {
                (Some("wake"), Some(service)) => Self::Wake { service },
                (Some("sleep"), Some(service)) => Self::Sleep { service },
                _ => Self::Unsupported,
            },
        )
    }
}

/// A command with its idempotency key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub id: String,
    #[serde(flatten)]
    pub kind: CommandKind,
}

/// Outcome reported back to the control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandResult {
    /// `ok`, `failed` or `unsupported`.
    pub status: String,
    pub message: String,
}

impl CommandResult {
    #[must_use]
    pub fn ok(message: String) -> Self {
        Self {
            status: "ok".into(),
            message,
        }
    }

    #[must_use]
    pub fn failed(message: String) -> Self {
        Self {
            status: "failed".into(),
            message,
        }
    }

    #[must_use]
    pub fn unsupported() -> Self {
        Self {
            status: "unsupported".into(),
            message: "this agent does not know that command".into(),
        }
    }
}

/// Bounded record of recent command results.
pub struct CommandLog {
    cap: usize,
    inner: Mutex<(HashMap<String, CommandResult>, VecDeque<String>)>,
}

impl CommandLog {
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            inner: Mutex::new((HashMap::new(), VecDeque::new())),
        }
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<CommandResult> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .get(id)
            .cloned()
    }

    pub fn record(&self, id: &str, result: CommandResult) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if g.0.insert(id.to_string(), result).is_none() {
            g.1.push_back(id.to_string());
            while g.1.len() > self.cap {
                if let Some(old) = g.1.pop_front() {
                    g.0.remove(&old);
                }
            }
        }
    }
}
