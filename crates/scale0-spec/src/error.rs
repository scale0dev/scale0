// SPDX-License-Identifier: Apache-2.0
use std::fmt;
use thiserror::Error;

/// Machine-readable category of a validation problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueCode {
    /// A required value is absent.
    Missing,
    /// A value has an invalid format.
    InvalidFormat,
    /// A numeric value is outside its allowed range.
    OutOfRange,
    /// Two settings contradict each other, or a setting is not allowed for this kind.
    Conflict,
    /// A secret value was placed directly in `scale0.toml`.
    PlaintextSecret,
    /// A reference points at something that does not exist.
    UnknownReference,
}

/// One validation problem, located by a dotted config path.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Issue {
    pub path: String,
    pub code: IssueCode,
    pub message: String,
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

/// Errors from parsing and validating `scale0.toml`.
#[derive(Debug, Error)]
pub enum SpecError {
    /// The TOML is malformed, has a wrong type, or contains an unknown field.
    #[error("invalid scale0.toml: {0}")]
    Parse(String),
    /// The document parsed but violates one or more validation rules.
    #[error("scale0.toml failed validation:{}", format_issues(.0))]
    Invalid(Vec<Issue>),
    /// A named environment does not exist.
    #[error("unknown environment '{0}'")]
    UnknownEnvironment(String),
}

fn format_issues(issues: &[Issue]) -> String {
    issues.iter().fold(String::new(), |mut acc, i| {
        acc.push_str("\n  - ");
        acc.push_str(&i.to_string());
        acc
    })
}

impl SpecError {
    /// The validation issues, if this is a validation failure.
    #[must_use]
    pub fn issues(&self) -> &[Issue] {
        match self {
            Self::Invalid(v) => v,
            Self::Parse(_) | Self::UnknownEnvironment(_) => &[],
        }
    }
}
