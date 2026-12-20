// SPDX-License-Identifier: Apache-2.0
//! A port for the DNS records a provider needs while it works, such as the proof a certificate
//! authority asks for (ENG-12 §3). Whoever holds the zone implements it; without one the
//! provider reports the records and carries on.

/// Writes and removes records in a zone the caller controls.
#[async_trait::async_trait]
pub trait DnsPublisher: Send + Sync {
    /// Point `name` at the host name `target`.
    ///
    /// # Errors
    /// A description without any credential.
    async fn publish(&self, name: &str, target: &str) -> Result<(), String>;

    /// Remove the record of `name` that this publisher wrote; absent is success.
    ///
    /// # Errors
    /// As [`DnsPublisher::publish`].
    async fn remove(&self, name: &str) -> Result<(), String>;
}
