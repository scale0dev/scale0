// SPDX-License-Identifier: BUSL-1.1
//! Shared test harnesses for the Docker provider.
#![allow(dead_code, clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use scale0_provider_conformance::{FaultInjector, ProviderHarness, Scenario};
use scale0_provider_docker::backend::ContainerBackend;
use scale0_provider_docker::memory::{Fault, FaultHook, MemoryBackend};
use scale0_provider_docker::{BackendError, DOCKER_PROVIDER_ID, DockerConfig, DockerProvider};
use scale0_provider_sdk::{
    AuthSpec, Connection, ErrorKind, OrgId, Provider, ProviderError, ProviderId,
};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

pub fn connection(hosted: bool) -> Connection {
    Connection {
        provider: ProviderId::new(DOCKER_PROVIDER_ID),
        region: "local".into(),
        auth: AuthSpec::Ambient,
        hosted,
    }
}

/// Offline harness over [`MemoryBackend`] with fault injection at every engine call.
pub struct MemoryHarness {
    pub backend: MemoryBackend,
    pub injector: FaultInjector,
    scenario: Arc<Mutex<Option<ErrorKind>>>,
}

impl MemoryHarness {
    pub fn new() -> Self {
        let backend = MemoryBackend::new();
        let injector = FaultInjector::new();
        let scenario: Arc<Mutex<Option<ErrorKind>>> = Arc::new(Mutex::new(None));
        let hook = make_hook(injector.clone(), Arc::clone(&scenario));
        backend.set_fault_hook(Some(hook));
        Self {
            backend,
            injector,
            scenario,
        }
    }

    fn provider_arc(&self) -> Arc<dyn Provider> {
        let backend: Arc<dyn ContainerBackend> = Arc::new(self.backend.clone());
        Arc::new(DockerProvider::new(backend, DockerConfig::default()))
    }
}

impl ProviderHarness for MemoryHarness {
    fn provider(&self) -> Arc<dyn Provider> {
        self.provider_arc()
    }

    fn fresh_provider(&self) -> Arc<dyn Provider> {
        self.provider_arc()
    }

    fn connection(&self, _org: &OrgId) -> Connection {
        connection(false)
    }

    fn hosted_ambient_connection(&self) -> Option<Connection> {
        Some(connection(true))
    }

    fn faults(&self) -> Option<&FaultInjector> {
        Some(&self.injector)
    }

    fn mutation_count(&self) -> Option<u64> {
        Some(self.backend.mutations())
    }

    fn set_latency(&self, latency: Duration) -> bool {
        self.backend.set_latency(latency);
        true
    }

    fn arm_scenario(&self, scenario: Scenario) -> bool {
        let kind = scenario_kind(scenario);
        *self.scenario.lock().unwrap_or_else(PoisonError::into_inner) = Some(kind);
        true
    }

    fn seed_external_network(&self) -> Option<String> {
        self.backend.seed_network("ext-net-1");
        Some("ext-net-1".into())
    }

    fn external_exists(&self, id: &str) -> bool {
        self.backend.network_exists(id)
    }
}

pub mod live;

/// The fault decision shared by the offline and the live harness: an armed scenario fires once,
/// otherwise the injector's schedule decides.
pub fn make_hook(injector: FaultInjector, scenario: Arc<Mutex<Option<ErrorKind>>>) -> FaultHook {
    Arc::new(move || {
        if let Some(kind) = scenario
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            return Fault::FailBefore(BackendError::Provider(ProviderError::new(
                kind,
                "armed scenario",
            )));
        }
        match injector.next() {
            scale0_provider_conformance::Decision::Proceed => Fault::Proceed,
            scale0_provider_conformance::Decision::FailBefore(e) => {
                Fault::FailBefore(BackendError::Provider(e))
            }
            scale0_provider_conformance::Decision::FailAfter(e) => {
                Fault::FailAfter(BackendError::Provider(e))
            }
        }
    })
}

pub fn scenario_kind(scenario: Scenario) -> ErrorKind {
    match scenario {
        Scenario::Throttle => ErrorKind::Throttled,
        Scenario::QuotaExceeded => ErrorKind::QuotaExceeded {
            quota: "containers".into(),
            hint_url: None,
        },
        Scenario::PermissionDenied => ErrorKind::PermissionDenied {
            missing: vec!["docker:socket".into()],
        },
        Scenario::CapacityUnavailable => ErrorKind::CapacityUnavailable,
    }
}
