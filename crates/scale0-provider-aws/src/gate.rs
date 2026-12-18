// SPDX-License-Identifier: BUSL-1.1
//! The one place every AWS call passes through (AWS-014, AWS-011).
//!
//! The gate bounds each call by the operation's deadline and cancellation token, classifies SDK
//! errors, counts state-changing calls (idempotency proofs), and lets test harnesses inject
//! faults and latency around the *real* SDK call exactly like the Docker live harness does.

use crate::error::from_sdk;
use aws_smithy_runtime_api::client::result::SdkError;
use aws_smithy_types::error::metadata::ProvideErrorMetadata;
use scale0_provider_sdk::{OpContext, ProviderError};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// What a fault hook decides for one call.
#[derive(Debug)]
pub enum Fault {
    Proceed,
    /// Fail without the call having any effect.
    FailBefore(ProviderError),
    /// The call happens, then its answer is lost.
    FailAfter(ProviderError),
}

/// Consulted before every call.
/// Decides the fault for one SDK call; the argument says whether the call mutates the cloud.
pub type FaultHook = Arc<dyn Fn(bool) -> Fault + Send + Sync>;

/// Shared by all clients of a session.
#[derive(Default)]
pub struct Gate {
    hook: Mutex<Option<FaultHook>>,
    latency: Mutex<Arc<std::sync::atomic::AtomicU64>>,
    mutations: AtomicU64,
    calls: AtomicU64,
}

impl Gate {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_fault_hook(&self, hook: Option<FaultHook>) {
        *self.hook.lock().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    pub fn set_latency(&self, latency: Duration) {
        let us = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
        self.latency
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .store(us, Ordering::SeqCst);
    }

    /// Shares a latency cell so a test harness can change latency after connect.
    pub fn share_latency(&self, cell: Arc<std::sync::atomic::AtomicU64>) {
        *self.latency.lock().unwrap_or_else(PoisonError::into_inner) = cell;
    }

    /// State-changing calls that were actually sent.
    #[must_use]
    pub fn mutations(&self) -> u64 {
        self.mutations.load(Ordering::SeqCst)
    }

    /// Calls attempted (reads and writes).
    #[must_use]
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }

    async fn run<T>(
        &self,
        op: &OpContext,
        name: &'static str,
        write: bool,
        fut: impl Future<Output = Result<T, ProviderError>>,
    ) -> Result<T, ProviderError> {
        op.check()?;
        self.calls.fetch_add(1, Ordering::SeqCst);
        let latency = Duration::from_micros(
            self.latency
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .load(Ordering::SeqCst),
        );
        let hook = self
            .hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let fault = hook.map_or(Fault::Proceed, |h| h(write));
        let call = async {
            if !latency.is_zero() {
                tokio::time::sleep(latency).await;
            }
            if let Fault::FailBefore(e) = fault {
                return Err(e);
            }
            if write {
                self.mutations.fetch_add(1, Ordering::SeqCst);
            }
            let out = fut.await;
            match (fault, out) {
                (Fault::FailAfter(e), Ok(_)) => Err(e),
                (_, r) => r,
            }
        };
        op.guard(call).await.map_err(|mut e| {
            if e.message.is_empty() {
                e.message = name.to_string();
            }
            e
        })
    }

    /// A read-only SDK call.
    ///
    /// # Errors
    /// The classified SDK error, `Cancelled` or `Timeout`.
    pub async fn read<T, E, R>(
        &self,
        op: &OpContext,
        name: &'static str,
        fut: impl Future<Output = Result<T, SdkError<E, R>>>,
    ) -> Result<T, ProviderError>
    where
        E: ProvideErrorMetadata + std::error::Error + Send + Sync + 'static,
        R: std::fmt::Debug,
    {
        self.run(op, name, false, async {
            fut.await.map_err(|e| from_sdk(name, &e))
        })
        .await
    }

    /// A state-changing SDK call.
    ///
    /// # Errors
    /// As [`Gate::read`].
    pub async fn write<T, E, R>(
        &self,
        op: &OpContext,
        name: &'static str,
        fut: impl Future<Output = Result<T, SdkError<E, R>>>,
    ) -> Result<T, ProviderError>
    where
        E: ProvideErrorMetadata + std::error::Error + Send + Sync + 'static,
        R: std::fmt::Debug,
    {
        self.run(op, name, true, async {
            fut.await.map_err(|e| from_sdk(name, &e))
        })
        .await
    }

    /// A step that is not an SDK call but must obey the same bounds (a poll, an S3 mailbox wait).
    ///
    /// # Errors
    /// The step's error, `Cancelled` or `Timeout`.
    pub async fn step<T>(
        &self,
        op: &OpContext,
        name: &'static str,
        write: bool,
        fut: impl Future<Output = Result<T, ProviderError>>,
    ) -> Result<T, ProviderError> {
        self.run(op, name, write, fut).await
    }
}
