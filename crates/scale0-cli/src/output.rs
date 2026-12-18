// SPDX-License-Identifier: Apache-2.0
//! The stable output contract (ENG-05 §2, §3): one JSON envelope on stdout, errors with stable
//! codes and exit codes.

use serde::Serialize;
use serde_json::{Value, json};

/// Version of the JSON envelope.
pub const SCHEMA_VERSION: u32 = 1;

pub const EXIT_INTERNAL: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_PLAN_REJECTED: i32 = 3;
pub const EXIT_PARTIAL: i32 = 4;
pub const EXIT_CONFIRMATION: i32 = 5;
pub const EXIT_LEAK: i32 = 6;
pub const EXIT_LOCKED: i32 = 7;
pub const EXIT_UNAVAILABLE: i32 = 8;
pub const EXIT_CANCELLED: i32 = 130;

/// A failed command. Codes are an append-only set of stable snake_case strings.
#[derive(Debug, Clone)]
pub struct CliError {
    pub code: &'static str,
    pub message: String,
    pub hint: Option<String>,
    pub exit_code: i32,
    /// Partial results to show next to the error.
    pub data: Value,
}

impl CliError {
    #[must_use]
    pub fn new(code: &'static str, exit_code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            exit_code,
            data: Value::Null,
        }
    }

    #[must_use]
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    #[must_use]
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = data;
        self
    }

    #[must_use]
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new("usage", EXIT_USAGE, message)
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal", EXIT_INTERNAL, message)
    }

    #[must_use]
    pub fn io(what: &str, e: &std::io::Error) -> Self {
        Self::internal(format!("{what}: {e}"))
    }

    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new("provider_unavailable", EXIT_UNAVAILABLE, message)
            .hint("is Docker running and reachable?")
    }
}

/// A successful command.
#[derive(Debug, Clone)]
pub struct Success {
    pub data: Value,
    /// Human rendering (stdout, non-JSON mode).
    pub human: String,
    pub warnings: Vec<String>,
}

impl Success {
    #[must_use]
    pub fn new(data: Value, human: impl Into<String>) -> Self {
        Self {
            data,
            human: human.into(),
            warnings: Vec::new(),
        }
    }
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
    hint: Option<&'a str>,
    exit_code: i32,
}

/// Render a command result: prints to stdout/stderr and returns the process exit code.
pub fn emit(json_mode: bool, command: &str, result: Result<Success, CliError>) -> i32 {
    match result {
        Ok(s) => {
            if json_mode {
                print_json(&json!({
                    "schema_version": SCHEMA_VERSION,
                    "command": command,
                    "ok": true,
                    "data": s.data,
                    "warnings": s.warnings,
                    "error": Value::Null,
                }));
            } else {
                if !s.human.is_empty() {
                    println!("{}", s.human);
                }
                for w in &s.warnings {
                    eprintln!("warning: {w}");
                }
            }
            0
        }
        Err(e) => {
            if json_mode {
                let body = ErrorBody {
                    code: e.code,
                    message: &e.message,
                    hint: e.hint.as_deref(),
                    exit_code: e.exit_code,
                };
                print_json(&json!({
                    "schema_version": SCHEMA_VERSION,
                    "command": command,
                    "ok": false,
                    "data": e.data,
                    "warnings": Vec::<String>::new(),
                    "error": body,
                }));
            } else {
                eprintln!("error[{}]: {}", e.code, e.message);
                if let Some(h) = &e.hint {
                    eprintln!("hint: {h}");
                }
            }
            e.exit_code
        }
    }
}

fn print_json(v: &Value) {
    match serde_json::to_string_pretty(v) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("error: cannot render JSON: {e}"),
    }
}
