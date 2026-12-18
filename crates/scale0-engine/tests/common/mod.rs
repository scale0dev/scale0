// SPDX-License-Identifier: BUSL-1.1
#![allow(dead_code, clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! Shared test fixture: engine over FakeCloud with a fault-injecting state backend.

use async_trait::async_trait;
use scale0_engine::{
    Engine, EngineConfig, LockGuard, LockHolder, MemoryBackend, MemorySecretSink, RunOptions,
    StackState, StateBackend, StateError, StateId, Target, VecSink,
};
use scale0_provider_conformance::{Decision, FAKE_PROVIDER_ID, FakeCloud, FaultInjector};
use scale0_provider_sdk::{AuthSpec, Connection, OrgId, ProviderId, SecretValue, StackId};
use scale0_spec::{ResolvedStack, parse_config};
use std::sync::Arc;
use std::time::Duration;

/// Wraps a backend so every `save` counts as one call on the shared fault injector.
pub struct FaultyBackend {
    pub inner: Arc<dyn StateBackend>,
    pub faults: FaultInjector,
}

#[async_trait]
impl StateBackend for FaultyBackend {
    async fn load(&self, id: &StateId) -> Result<Option<StackState>, StateError> {
        self.inner.load(id).await
    }

    async fn save(
        &self,
        id: &StateId,
        state: &StackState,
        expected_serial: u64,
    ) -> Result<u64, StateError> {
        match self.faults.next() {
            Decision::Proceed => self.inner.save(id, state, expected_serial).await,
            Decision::FailBefore(e) => Err(StateError::Io(e.to_string())),
            Decision::FailAfter(e) => {
                self.inner.save(id, state, expected_serial).await?;
                Err(StateError::Io(e.to_string()))
            }
        }
    }

    async fn lock(
        &self,
        id: &StateId,
        holder: &LockHolder,
        ttl: Duration,
    ) -> Result<Box<dyn LockGuard>, StateError> {
        self.inner.lock(id, holder, ttl).await
    }
}

pub struct Fixture {
    pub cloud: FakeCloud,
    pub backend: MemoryBackend,
    pub secrets: Arc<MemorySecretSink>,
    pub events: Arc<VecSink>,
}

pub const BASE: &str = r#"
name = "shop"
provider = "fake"
region = "r1"

[services.api]
build = "."
port = 8000
public = true

[services.api.env]
LOG_LEVEL = "info"
STRIPE_KEY = { secret_ref = "vault://prod/stripe" }

[services.postgres]
version = "18"
storage = "1GB"

[services.redis]
"#;

pub fn stack(toml: &str) -> ResolvedStack {
    parse_config(toml)
        .expect("valid config")
        .resolve("default")
        .expect("resolves")
}

pub fn target() -> Target {
    Target {
        org_id: OrgId::new("acme"),
        stack_id: StackId::new("stack-1"),
        env: "default".into(),
        connection: Connection {
            provider: ProviderId::new(FAKE_PROVIDER_ID),
            region: "r1".into(),
            auth: AuthSpec::ApiToken {
                token: SecretValue::new("fake-token:acme"),
            },
            hosted: true,
        },
    }
}

impl Fixture {
    pub fn new() -> Self {
        Self::with_cloud(FakeCloud::new())
    }

    pub fn with_cloud(cloud: FakeCloud) -> Self {
        Self {
            cloud,
            backend: MemoryBackend::new(),
            secrets: Arc::new(MemorySecretSink::default()),
            events: Arc::new(VecSink::default()),
        }
    }

    /// A fresh engine over the same cloud and state: a "restarted process".
    pub fn engine(&self) -> Engine {
        Engine::new(
            Arc::new(self.cloud.handle()),
            Arc::new(FaultyBackend {
                inner: Arc::new(self.backend.clone()),
                faults: self.cloud.faults().clone(),
            }),
            self.secrets.clone(),
            self.events.clone(),
            EngineConfig::for_tests(),
        )
    }

    pub async fn state(&self) -> Option<StackState> {
        self.backend.load(&target().state_id()).await.unwrap()
    }
}

pub fn opts() -> RunOptions {
    RunOptions::default()
}
