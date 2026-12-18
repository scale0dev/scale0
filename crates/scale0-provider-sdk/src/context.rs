// SPDX-License-Identifier: Apache-2.0
//! Per-call context and connection parameters (ENG-01 §4.1-4.2).

use crate::error::{ErrorKind, ProviderError};
use crate::ids::ProviderId;
use crate::marker::MarkerBase;
use crate::secret::SecretValue;
use std::future::Future;
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Structured fields every provider span/log line carries.
#[derive(Debug, Clone)]
pub struct TraceFields {
    pub stack_id: String,
    pub provider: String,
    pub region: String,
    pub op_id: String,
}

/// Context passed to every provider call.
#[derive(Debug, Clone)]
pub struct OpContext {
    /// MUST be honored by every call.
    pub cancel: CancellationToken,
    /// MUST bound every network call.
    pub deadline: Instant,
    pub trace: TraceFields,
    pub marker: MarkerBase,
    /// Stable per (operation, resource); use as a client token so retries find earlier attempts.
    pub idempotency_token: String,
}

impl OpContext {
    /// Time left before the deadline.
    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Fail fast when already cancelled or past the deadline.
    ///
    /// # Errors
    /// `Cancelled` or `Timeout`.
    pub fn check(&self) -> Result<(), ProviderError> {
        if self.cancel.is_cancelled() {
            return Err(ProviderError::new(
                ErrorKind::Cancelled,
                "operation cancelled",
            ));
        }
        if Instant::now() >= self.deadline {
            return Err(ProviderError::new(ErrorKind::Timeout, "deadline exceeded"));
        }
        Ok(())
    }

    /// Run `fut`, aborting with `Cancelled` when the token fires and `Timeout` at the deadline.
    ///
    /// Providers wrap each SDK call in this so PRV-009 and PRV-010 hold by construction.
    ///
    /// # Errors
    /// The future's error, `Cancelled`, or `Timeout`.
    pub async fn guard<T>(
        &self,
        fut: impl Future<Output = Result<T, ProviderError>>,
    ) -> Result<T, ProviderError> {
        self.check()?;
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                Err(ProviderError::new(ErrorKind::Cancelled, "operation cancelled"))
            }
            res = tokio::time::timeout_at(self.deadline, fut) => match res {
                Ok(inner) => inner,
                Err(_) => Err(ProviderError::new(ErrorKind::Timeout, "deadline exceeded")),
            },
        }
    }
}

/// How to authenticate. Holds secret material, so it is `Debug`-safe and not serializable.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum AuthSpec {
    /// Local mode: the provider's standard credential chain.
    Ambient,
    /// Hosted mode: assume a customer-granted role, gated by an external id.
    AssumeRole { role: String, external_id: String },
    /// A scoped API token.
    ApiToken { token: SecretValue },
    /// Impersonate a service principal.
    Impersonation { principal: String },
}

/// Parameters for [`crate::Provider::connect`].
#[derive(Debug, Clone)]
pub struct Connection {
    pub provider: ProviderId,
    pub region: String,
    pub auth: AuthSpec,
    /// True when running inside the hosted control plane, where ambient credentials are forbidden.
    pub hosted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{OrgId, StackId};

    fn ctx(cancel: CancellationToken, deadline: Duration) -> OpContext {
        OpContext {
            cancel,
            deadline: Instant::now() + deadline,
            trace: TraceFields {
                stack_id: "s".into(),
                provider: "p".into(),
                region: "r".into(),
                op_id: "o".into(),
            },
            marker: MarkerBase {
                org_id: OrgId::new("org"),
                stack_id: StackId::new("stack"),
                env: "dev".into(),
            },
            idempotency_token: "t".into(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn guard_times_out_at_the_deadline() {
        let c = ctx(CancellationToken::new(), Duration::from_secs(5));
        let err = c
            .guard(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(())
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Timeout);
    }

    #[tokio::test(start_paused = true)]
    async fn guard_observes_cancellation() {
        let token = CancellationToken::new();
        let c = ctx(token.clone(), Duration::from_secs(60));
        let canceller = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            token.cancel();
        });
        let err = c
            .guard(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(())
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Cancelled);
        canceller.await.unwrap();
    }

    #[tokio::test]
    async fn guard_passes_results_through() {
        let c = ctx(CancellationToken::new(), Duration::from_secs(5));
        assert_eq!(c.guard(async { Ok(7) }).await.unwrap(), 7);
        let e = c
            .guard::<()>(async { Err(ProviderError::internal("boom")) })
            .await
            .unwrap_err();
        assert_eq!(e.kind, ErrorKind::Internal);
    }

    #[test]
    fn auth_debug_never_leaks_tokens() {
        let a = AuthSpec::ApiToken {
            token: SecretValue::new("tok-123"),
        };
        assert!(!format!("{a:?}").contains("tok-123"));
    }
}
