// SPDX-License-Identifier: Apache-2.0
//! Typed provider errors (ENG-01 §6). Providers MUST classify; the engine decides what to do.

use crate::ids::ResourceKey;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

/// Boxed source error.
pub type BoxedError = Box<dyn std::error::Error + Send + Sync>;

/// What went wrong, in terms the engine can act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ErrorKind {
    /// Bad or expired credentials.
    Unauthenticated,
    /// Authenticated but not allowed; lists the missing permissions so users can fix them.
    PermissionDenied {
        missing: Vec<String>,
    },
    NotFound,
    /// Already exists with a different spec, or a concurrent modification.
    Conflict,
    QuotaExceeded {
        quota: String,
        hint_url: Option<String>,
    },
    Throttled,
    /// Spot/GPU capacity currently unavailable; the planner may fall back.
    CapacityUnavailable,
    /// The provider cannot realize this spec.
    InvalidSpec,
    /// A capability is missing (should have been caught at plan time).
    Unsupported,
    /// Delete blocked by dependents.
    DependencyViolation,
    Timeout,
    Cancelled,
    /// Network or 5xx-style failure worth retrying.
    Transient,
    Internal,
}

/// Guidance for the engine's retry policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryHint {
    Never,
    Immediate,
    Backoff(Duration),
    /// Retry after credentials were refreshed (the provider refreshes internally).
    AfterRefresh,
}

impl ErrorKind {
    /// The retry hint used when a provider does not supply one.
    #[must_use]
    pub const fn default_retry(&self) -> RetryHint {
        match self {
            Self::Throttled | Self::Transient | Self::Timeout | Self::DependencyViolation => {
                RetryHint::Backoff(Duration::from_millis(500))
            }
            Self::Unauthenticated => RetryHint::AfterRefresh,
            Self::PermissionDenied { .. }
            | Self::NotFound
            | Self::Conflict
            | Self::QuotaExceeded { .. }
            | Self::CapacityUnavailable
            | Self::InvalidSpec
            | Self::Unsupported
            | Self::Cancelled
            | Self::Internal => RetryHint::Never,
        }
    }

    /// Short stable name for logs and metrics.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::PermissionDenied { .. } => "permission_denied",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::QuotaExceeded { .. } => "quota_exceeded",
            Self::Throttled => "throttled",
            Self::CapacityUnavailable => "capacity_unavailable",
            Self::InvalidSpec => "invalid_spec",
            Self::Unsupported => "unsupported",
            Self::DependencyViolation => "dependency_violation",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Transient => "transient",
            Self::Internal => "internal",
        }
    }
}

/// An error returned by a provider.
#[derive(Debug)]
pub struct ProviderError {
    pub kind: ErrorKind,
    pub retry: RetryHint,
    pub message: String,
    pub resource: Option<ResourceKey>,
    pub source: Option<BoxedError>,
}

impl ProviderError {
    /// Build an error with the kind's default retry hint.
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        let retry = kind.default_retry();
        Self {
            kind,
            retry,
            message: message.into(),
            resource: None,
            source: None,
        }
    }

    /// Shorthand for [`ErrorKind::Internal`].
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Internal, message)
    }

    /// Override the retry hint.
    #[must_use]
    pub fn with_retry(mut self, retry: RetryHint) -> Self {
        self.retry = retry;
        self
    }

    /// Attach the resource the error concerns.
    #[must_use]
    pub fn for_resource(mut self, key: &ResourceKey) -> Self {
        self.resource = Some(key.clone());
        self
    }

    /// Attach the underlying error.
    #[must_use]
    pub fn with_source(mut self, source: impl Into<BoxedError>) -> Self {
        self.source = Some(source.into());
        self
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.name(), self.message)?;
        if let Some(key) = &self.resource {
            write!(f, " ({key})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ProviderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}
