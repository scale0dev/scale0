// SPDX-License-Identifier: BUSL-1.1
//! How the proxy asks the agent to wake or sleep a service.

use async_trait::async_trait;
use std::net::SocketAddr;

/// A wake or sleep failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WakeError {
    #[error("{0}")]
    Failed(String),
}

/// Starts and stops the container behind a service (implemented by the agent).
#[async_trait]
pub trait Waker: Send + Sync {
    /// Start the service, wait until it is healthy, and return where it listens.
    async fn wake(&self, service: &str) -> Result<SocketAddr, WakeError>;

    /// Stop the service gracefully.
    async fn sleep(&self, service: &str) -> Result<(), WakeError>;
}
