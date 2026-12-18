// SPDX-License-Identifier: Apache-2.0
//! The seam between the generic suite and one concrete provider.

use crate::fake::{FAKE_PROVIDER_ID, FakeCloud};
use crate::fault::FaultInjector;
use scale0_provider_sdk::{AuthSpec, Connection, OrgId, Provider, ProviderId, SecretValue};
use std::sync::Arc;
use std::time::Duration;

/// Failure modes a harness can provoke on demand (PRV-011).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    Throttle,
    QuotaExceeded,
    PermissionDenied,
    CapacityUnavailable,
}

/// What the conformance suite needs from a provider under test.
///
/// Optional capabilities return `None`/`false` and the corresponding cases are skipped (and
/// reported as skipped, never silently passed).
pub trait ProviderHarness: Send + Sync {
    /// A provider instance.
    fn provider(&self) -> Arc<dyn Provider>;

    /// A new provider instance over the same cloud, as a restarted process would create.
    fn fresh_provider(&self) -> Arc<dyn Provider>;

    /// Valid credentials for tenant `org`.
    fn connection(&self, org: &OrgId) -> Connection;

    /// Ambient credentials with `hosted = true`; connecting with them must fail.
    fn hosted_ambient_connection(&self) -> Option<Connection> {
        None
    }

    /// Credentials the cloud rejects.
    fn invalid_connection(&self, _org: &OrgId) -> Option<Connection> {
        None
    }

    /// Fault injection hook (offline harnesses only).
    fn faults(&self) -> Option<&FaultInjector> {
        None
    }

    /// Number of state-changing cloud operations so far, to prove idempotency.
    fn mutation_count(&self) -> Option<u64> {
        None
    }

    /// Simulate per-call latency. Returns `false` if unsupported.
    fn set_latency(&self, _latency: Duration) -> bool {
        false
    }

    /// Arrange for the next `apply` to fail with `scenario`. Returns `false` if unsupported.
    fn arm_scenario(&self, _scenario: Scenario) -> bool {
        false
    }

    /// Create an unmanaged network the provider may adopt, returning its id.
    fn seed_external_network(&self) -> Option<String> {
        None
    }

    /// Pause between polls of `observe` for providers whose objects take real time to settle.
    fn poll_interval(&self) -> Duration {
        Duration::ZERO
    }

    /// Whether an externally created object still exists.
    fn external_exists(&self, _id: &str) -> bool {
        true
    }

    /// Called when no tenant of the suite is in use any more (between cases, and between the
    /// iterations of PRV-002). Harnesses over real infrastructure remove the suite's objects here
    /// so engines with scarce resources (address pools, quotas) are not exhausted. The default does
    /// nothing.
    fn between_runs(&self) {}

    /// The fault points PRV-002 exercises, out of `total` countable provider calls. The default
    /// is every one. A harness over a real cloud, where one crash-resume cycle costs minutes and
    /// money, may narrow the sweep (and must say so in its report); the full sweep stays the
    /// default and is selectable by that harness.
    fn crash_points(&self, total: u64) -> Vec<u64> {
        (1..=total).collect()
    }
}

/// Harness for [`FakeCloud`].
pub struct FakeHarness {
    pub cloud: FakeCloud,
}

impl FakeHarness {
    /// Wrap a fake cloud.
    #[must_use]
    pub fn new(cloud: FakeCloud) -> Self {
        Self { cloud }
    }
}

fn conn(org: &OrgId, auth: AuthSpec, hosted: bool) -> Connection {
    let _ = org;
    Connection {
        provider: ProviderId::new(FAKE_PROVIDER_ID),
        region: "local".into(),
        auth,
        hosted,
    }
}

impl ProviderHarness for FakeHarness {
    fn provider(&self) -> Arc<dyn Provider> {
        Arc::new(self.cloud.handle())
    }

    fn fresh_provider(&self) -> Arc<dyn Provider> {
        Arc::new(self.cloud.handle())
    }

    fn connection(&self, org: &OrgId) -> Connection {
        conn(
            org,
            AuthSpec::ApiToken {
                token: SecretValue::new(format!("fake-token:{org}")),
            },
            true,
        )
    }

    fn hosted_ambient_connection(&self) -> Option<Connection> {
        Some(conn(&OrgId::new("any"), AuthSpec::Ambient, true))
    }

    fn invalid_connection(&self, org: &OrgId) -> Option<Connection> {
        Some(conn(
            org,
            AuthSpec::ApiToken {
                token: SecretValue::new("not-the-token"),
            },
            true,
        ))
    }

    fn faults(&self) -> Option<&FaultInjector> {
        Some(self.cloud.faults())
    }

    fn mutation_count(&self) -> Option<u64> {
        Some(self.cloud.mutation_count())
    }

    fn set_latency(&self, latency: Duration) -> bool {
        self.cloud.set_latency(latency);
        true
    }

    fn arm_scenario(&self, scenario: Scenario) -> bool {
        use scale0_provider_sdk::ErrorKind;
        let kind = match scenario {
            Scenario::Throttle => ErrorKind::Throttled,
            Scenario::QuotaExceeded => ErrorKind::QuotaExceeded {
                quota: "objects".into(),
                hint_url: None,
            },
            Scenario::PermissionDenied => ErrorKind::PermissionDenied {
                missing: vec!["fake:Apply".into()],
            },
            Scenario::CapacityUnavailable => ErrorKind::CapacityUnavailable,
        };
        self.cloud.script_error(kind);
        true
    }

    fn seed_external_network(&self) -> Option<String> {
        Some(self.cloud.seed_external_network("ext-net-1"))
    }

    fn external_exists(&self, id: &str) -> bool {
        self.cloud.external_exists(id)
    }
}
