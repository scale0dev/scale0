use thiserror::Error;

/// Typed domain errors returned across `scale0-core` and all `Provider` adapters.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid scale0.toml configuration: {0}")]
    InvalidConfig(String),

    #[error("plaintext secret forbidden in scale0.toml for key '{key}': {reason}")]
    PlaintextSecretForbidden { key: String, reason: String },

    #[error("validation failed: {0}")]
    ValidationFailed(String),

    #[error("state I/O error: {0}")]
    StateIo(#[from] std::io::Error),

    #[error("state serialization error: {0}")]
    Serialization(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("production environment '{env}' is locked: {reason}")]
    ProdLocked { env: String, reason: String },

    #[error("cloud quota exceeded ({provider}): {message}")]
    QuotaExceeded { provider: String, message: String },

    #[error("provider error ({provider}): {message}")]
    Provider { provider: String, message: String },

    #[error("resource not found: {0}")]
    NotFound(String),
}
