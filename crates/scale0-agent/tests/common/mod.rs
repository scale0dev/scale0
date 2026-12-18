// SPDX-License-Identifier: BUSL-1.1
#![allow(dead_code, clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! Builds a labelled stack in the in-memory engine through the real provider and engine.

use async_trait::async_trait;
use scale0_agent::{Agent, AgentConfig, HealthProbe, Scope};
use scale0_engine::{
    Engine, EngineConfig, MemoryBackend as StateMemory, MemorySecretSink, NullSink, RunOptions,
    Target,
};
use scale0_provider_docker::{DOCKER_PROVIDER_ID, DockerConfig, DockerProvider, MemoryBackend};
use scale0_provider_sdk::{AuthSpec, Connection, OrgId, ProviderId, StackId};
use scale0_spec::parse_config;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub const STACK: &str = r#"
name = "agentstack"
provider = "docker"
region = "local"

[services.web]
image = "example/web:1"
port = 8080
public = true
healthcheck = "/health"
[services.web.scaling]
min = 0
max = 1
idle_timeout = "30s"
"#;

/// Healthy after `healthy_after` probes (or never when `None`).
pub struct FakeProbe {
    pub calls: AtomicUsize,
    pub healthy_after: Option<usize>,
}

#[async_trait]
impl HealthProbe for FakeProbe {
    async fn is_healthy(&self, _addr: SocketAddr, _path: Option<&str>) -> bool {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.healthy_after.is_some_and(|h| n > h)
    }
}

pub fn probe(healthy_after: Option<usize>) -> Arc<FakeProbe> {
    Arc::new(FakeProbe {
        calls: AtomicUsize::new(0),
        healthy_after,
    })
}

pub fn target() -> Target {
    Target {
        org_id: OrgId::new("local"),
        stack_id: StackId::new("stack-agent"),
        env: "default".into(),
        connection: Connection {
            provider: ProviderId::new(DOCKER_PROVIDER_ID),
            region: "local".into(),
            auth: AuthSpec::Ambient,
            hosted: false,
        },
    }
}

/// An engine run (`up`) over a fresh in-memory container engine.
pub async fn deployed() -> MemoryBackend {
    let backend = MemoryBackend::new();
    let provider = DockerProvider::new(Arc::new(backend.clone()), DockerConfig::default());
    let engine = Engine::new(
        Arc::new(provider),
        Arc::new(StateMemory::new()),
        Arc::new(MemorySecretSink::default()),
        Arc::new(NullSink),
        EngineConfig::for_tests(),
    );
    let stack = parse_config(STACK).unwrap().resolve("default").unwrap();
    let report = engine
        .up(&target(), &stack, &RunOptions::default())
        .await
        .unwrap();
    assert!(report.ok(), "{:?}", report.failures());
    backend
}

pub fn agent_over(backend: &MemoryBackend, probe: Arc<FakeProbe>, timeout: Duration) -> Agent {
    Agent::new(
        Arc::new(backend.clone()),
        probe,
        AgentConfig {
            scope: Scope {
                org: Some("local".into()),
                stack: Some("stack-agent".into()),
                env: None,
            },
            grace_secs: 5,
            health_timeout: timeout,
            health_interval: Duration::from_millis(5),
        },
    )
}
