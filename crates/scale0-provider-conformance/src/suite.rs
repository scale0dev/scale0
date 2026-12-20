// SPDX-License-Identifier: Apache-2.0
//! The PRV requirement suite (ENG-01 §8). Every provider runs [`run_all`].

use crate::fault::{FaultMode, FaultPlan};
use crate::harness::{ProviderHarness, Scenario};
use crate::samples;
use scale0_provider_sdk::{
    ApplyOutcome, ApplyRequest, DiscoveryScope, ErrorKind, MarkerBase, Observed, OpContext, OrgId,
    Provider, ProviderError, ResourceKey, ResourceRef, ResourceSpec, Session, StackId, Status,
    TraceFields,
};
use scale0_spec::StoreKind;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

/// Result of one requirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail(String),
    /// The harness cannot exercise this requirement; reported, never silently passed.
    Skip(String),
}

/// One row of the report.
#[derive(Debug, Clone)]
pub struct CaseResult {
    pub id: &'static str,
    pub title: &'static str,
    pub outcome: Outcome,
}

/// All results of a run.
#[derive(Debug, Clone, Default)]
pub struct ConformanceReport {
    pub results: Vec<CaseResult>,
}

impl ConformanceReport {
    /// The outcome of requirement `id`.
    #[must_use]
    pub fn outcome(&self, id: &str) -> Option<&Outcome> {
        self.results.iter().find(|r| r.id == id).map(|r| &r.outcome)
    }

    /// Whether requirement `id` passed.
    #[must_use]
    pub fn passed(&self, id: &str) -> bool {
        matches!(self.outcome(id), Some(Outcome::Pass))
    }

    /// Requirements that failed.
    #[must_use]
    pub fn failures(&self) -> Vec<&CaseResult> {
        self.results
            .iter()
            .filter(|r| matches!(r.outcome, Outcome::Fail(_)))
            .collect()
    }

    /// Requirements that were skipped.
    #[must_use]
    pub fn skipped(&self) -> Vec<&CaseResult> {
        self.results
            .iter()
            .filter(|r| matches!(r.outcome, Outcome::Skip(_)))
            .collect()
    }

    /// `Ok` when nothing failed; otherwise a readable summary.
    ///
    /// # Errors
    /// The list of failing requirements.
    pub fn into_result(self) -> Result<Self, String> {
        let failures = self.failures();
        if failures.is_empty() {
            return Ok(self);
        }
        let msg = failures
            .iter()
            .map(|f| match &f.outcome {
                Outcome::Fail(m) => format!("{} ({}): {m}", f.id, f.title),
                _ => String::new(),
            })
            .collect::<Vec<_>>()
            .join("\n");
        Err(msg)
    }
}

enum CaseError {
    Fail(String),
    Skip(String),
}

impl From<ProviderError> for CaseError {
    fn from(e: ProviderError) -> Self {
        Self::Fail(e.to_string())
    }
}

type Case = Result<(), CaseError>;
type KindMatcher = fn(&ErrorKind) -> bool;

macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err(CaseError::Fail(format!($($arg)+)));
        }
    };
}

fn skip<T>(msg: &str) -> Result<T, CaseError> {
    Err(CaseError::Skip(msg.to_string()))
}

const CASES: &[(&str, &str)] = &[
    ("PRV-001", "apply is idempotent"),
    ("PRV-002", "crash-resume convergence"),
    ("PRV-003", "deterministic identity (state-lost recovery)"),
    ("PRV-004", "ownership marker everywhere"),
    ("PRV-005", "discover is complete"),
    ("PRV-006", "delete is idempotent and complete"),
    ("PRV-007", "no leaks after full teardown"),
    ("PRV-008", "credentials bound to the session"),
    ("PRV-009", "cancellation"),
    ("PRV-010", "deadlines"),
    ("PRV-011", "typed errors"),
    ("PRV-012", "adopted resources are never mutated or deleted"),
    ("PRV-013", "shared resources are reference counted"),
    ("PRV-014", "secrets hygiene"),
    ("PRV-015", "statelessness"),
    ("PRV-016", "capability honesty"),
    ("PRV-017", "non-blocking apply"),
    ("PRV-018", "tenant isolation"),
];

/// Run every requirement against `h`.
pub async fn run_all(h: &dyn ProviderHarness) -> ConformanceReport {
    POLL_MS.store(
        u64::try_from(h.poll_interval().as_millis()).unwrap_or(0),
        Ordering::Relaxed,
    );
    let mut report = ConformanceReport::default();
    for (id, title) in CASES {
        let outcome = match dispatch(id, h).await {
            Ok(()) => Outcome::Pass,
            Err(CaseError::Fail(m)) => Outcome::Fail(m),
            Err(CaseError::Skip(m)) => Outcome::Skip(m),
        };
        report.results.push(CaseResult { id, title, outcome });
        // A failed case must not leave a fault armed, or a dead process, for the next one.
        if let Some(faults) = h.faults() {
            faults.reset();
        }
        h.between_runs();
    }
    report
}

async fn dispatch(id: &str, h: &dyn ProviderHarness) -> Case {
    match id {
        "PRV-001" => prv_001(h).await,
        "PRV-002" => prv_002(h).await,
        "PRV-003" => prv_003(h).await,
        "PRV-004" => prv_004(h).await,
        "PRV-005" => prv_005(h).await,
        "PRV-006" => prv_006(h).await,
        "PRV-007" => prv_007(h).await,
        "PRV-008" => prv_008(h).await,
        "PRV-009" => prv_009(h).await,
        "PRV-010" => prv_010(h).await,
        "PRV-011" => prv_011(h).await,
        "PRV-012" => prv_012(h).await,
        "PRV-013" => prv_013(h).await,
        "PRV-014" => prv_014(h).await,
        "PRV-015" => prv_015(h).await,
        "PRV-016" => prv_016(h).await,
        "PRV-017" => prv_017(h).await,
        "PRV-018" => prv_018(h).await,
        other => Err(CaseError::Fail(format!("unknown requirement {other}"))),
    }
}

// ---------------------------------------------------------------------------------------------
// Fixtures and helpers
// ---------------------------------------------------------------------------------------------

static COUNTER: AtomicU64 = AtomicU64::new(1);
static POLL_MS: AtomicU64 = AtomicU64::new(0);

/// Wait between polls of an eventually consistent provider (zero for simulated ones).
async fn pause() {
    let ms = POLL_MS.load(Ordering::Relaxed);
    if ms > 0 {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}
const DEFAULT_DEADLINE: Duration = Duration::from_secs(120);
const MAX_POLLS: usize = 100;

#[derive(Clone)]
struct Tenant {
    org: OrgId,
    stack: StackId,
}

impl Tenant {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        Self {
            org: OrgId::new(format!("org-{n}")),
            stack: StackId::new(format!("stack-{n}")),
        }
    }

    fn in_org(org: &OrgId) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        Self {
            org: org.clone(),
            stack: StackId::new(format!("stack-{n}")),
        }
    }

    fn base(&self) -> MarkerBase {
        MarkerBase {
            org_id: self.org.clone(),
            stack_id: self.stack.clone(),
            env: "conformance".into(),
        }
    }

    fn scope(&self) -> DiscoveryScope {
        DiscoveryScope {
            org_id: self.org.clone(),
            stack_id: Some(self.stack.clone()),
            env: None,
        }
    }

    fn op(&self) -> OpContext {
        self.op_with(DEFAULT_DEADLINE, CancellationToken::new())
    }

    fn op_with(&self, deadline: Duration, cancel: CancellationToken) -> OpContext {
        OpContext {
            cancel,
            deadline: Instant::now() + deadline,
            trace: TraceFields {
                stack_id: self.stack.to_string(),
                provider: "conformance".into(),
                region: "local".into(),
                op_id: format!("op-{}", COUNTER.fetch_add(1, Ordering::Relaxed)),
            },
            marker: self.base(),
            idempotency_token: format!("tok-{}", self.stack),
        }
    }
}

fn spec_hash(spec: &ResourceSpec) -> String {
    let json = serde_json::to_vec(spec).unwrap_or_default();
    hex::encode(Sha256::digest(json))
}

async fn connect(
    h: &dyn ProviderHarness,
    provider: &Arc<dyn Provider>,
    t: &Tenant,
) -> Result<Box<dyn Session>, ProviderError> {
    provider.connect(&h.connection(&t.org), &t.op()).await
}

struct Fixture {
    t: Tenant,
    specs: Vec<(ResourceKey, ResourceSpec)>,
    applied: BTreeMap<ResourceKey, Observed>,
}

fn fixture(provider: &Arc<dyn Provider>, t: &Tenant) -> Fixture {
    let caps = provider.capabilities();
    let mut specs: Vec<(ResourceKey, ResourceSpec)> = samples::standard_stack()
        .into_iter()
        .filter(|(_, spec)| caps.supports(spec))
        .collect();
    // A provider that lacks some kinds gets a stack without references to them.
    let present: BTreeSet<ResourceKey> = specs.iter().map(|(k, _)| k.clone()).collect();
    for (_, spec) in &mut specs {
        if let ResourceSpec::Workload(w) = spec {
            w.consumes.retain(|k| present.contains(k));
            if w.registry.as_ref().is_some_and(|r| !present.contains(r)) {
                w.registry = None;
            }
        }
    }
    Fixture {
        t: t.clone(),
        specs,
        applied: BTreeMap::new(),
    }
}

fn request(
    t: &Tenant,
    key: &ResourceKey,
    spec: &ResourceSpec,
    applied: &BTreeMap<ResourceKey, Observed>,
) -> ApplyRequest {
    ApplyRequest {
        key: key.clone(),
        spec: spec.clone(),
        spec_hash: spec_hash(spec),
        marker: t.base().for_resource(key, spec.is_shared()),
        prior: applied.get(key).cloned(),
        dependencies: spec
            .dependencies()
            .into_iter()
            .filter_map(|d| applied.get(&d).map(|o| (d, o.clone())))
            .collect(),
        runtime_secrets: BTreeMap::new(),
    }
}

/// Poll `observe` until the object is terminal.
async fn drive(
    session: &dyn Session,
    t: &Tenant,
    first: Observed,
) -> Result<Observed, ProviderError> {
    let mut current = first;
    for _ in 0..MAX_POLLS {
        pause().await;
        if current.status.is_terminal() {
            return Ok(current);
        }
        let r = ResourceRef::from_key(current.key.clone());
        match session.observe(&r, &t.op()).await? {
            Some(o) => current = o,
            None => {
                return Err(ProviderError::internal(format!(
                    "{} disappeared while being created",
                    current.key
                )));
            }
        }
    }
    Err(ProviderError::internal(format!(
        "{} never became terminal",
        current.key
    )))
}

async fn apply_one(
    session: &dyn Session,
    t: &Tenant,
    key: &ResourceKey,
    spec: &ResourceSpec,
    applied: &BTreeMap<ResourceKey, Observed>,
) -> Result<ApplyOutcome, ProviderError> {
    session
        .apply(&request(t, key, spec, applied), &t.op())
        .await
}

async fn apply_all(session: &dyn Session, fx: &mut Fixture) -> Result<(), ProviderError> {
    for (key, spec) in fx.specs.clone() {
        let outcome = apply_one(session, &fx.t, &key, &spec, &fx.applied).await?;
        let ready = drive(session, &fx.t, outcome.observed).await?;
        fx.applied.insert(key, ready);
    }
    Ok(())
}

async fn delete_and_wait(
    session: &dyn Session,
    t: &Tenant,
    key: &ResourceKey,
) -> Result<(), ProviderError> {
    let r = ResourceRef::from_key(key.clone());
    session.delete(&r, &t.op()).await?;
    for _ in 0..MAX_POLLS {
        pause().await;
        if session.observe(&r, &t.op()).await?.is_none() {
            return Ok(());
        }
    }
    Err(ProviderError::internal(format!(
        "{key} still exists after delete"
    )))
}

async fn delete_all(session: &dyn Session, fx: &Fixture) -> Result<(), ProviderError> {
    for (key, _) in fx.specs.iter().rev() {
        delete_and_wait(session, &fx.t, key).await?;
    }
    Ok(())
}

async fn discover(
    session: &dyn Session,
    t: &Tenant,
) -> Result<Vec<scale0_provider_sdk::Discovered>, ProviderError> {
    session.discover(&t.scope(), &t.op()).await
}

fn keys_of(found: &[scale0_provider_sdk::Discovered]) -> Vec<ResourceKey> {
    let mut keys: Vec<_> = found.iter().map(|d| d.resource.key.clone()).collect();
    keys.sort();
    keys
}

fn expected_keys(fx: &Fixture) -> Vec<ResourceKey> {
    let mut keys: Vec<_> = fx.specs.iter().map(|(k, _)| k.clone()).collect();
    keys.sort();
    keys
}

// ---------------------------------------------------------------------------------------------
// Requirements
// ---------------------------------------------------------------------------------------------

async fn prv_001(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let t = Tenant::new();
    let s = connect(h, &p, &t).await?;
    let mut fx = fixture(&p, &t);
    apply_all(s.as_ref(), &mut fx).await?;

    let before = h.mutation_count();
    for (key, spec) in fx.specs.clone() {
        let again = apply_one(s.as_ref(), &t, &key, &spec, &fx.applied).await?;
        let again = drive(s.as_ref(), &t, again.observed).await?;
        let first = fx.applied.get(&key);
        ensure!(
            first == Some(&again),
            "re-applying {key} changed the observed state: {first:?} vs {again:?}"
        );
    }
    if let (Some(b), Some(a)) = (before, h.mutation_count()) {
        ensure!(
            a == b,
            "re-applying converged specs mutated the cloud ({} extra operations)",
            a - b
        );
    }
    Ok(())
}

async fn run_sequence(
    h: &dyn ProviderHarness,
    p: &Arc<dyn Provider>,
    t: &Tenant,
) -> Result<(), ProviderError> {
    let s = connect(h, p, t).await?;
    let mut fx = fixture(p, t);
    apply_all(s.as_ref(), &mut fx).await
}

async fn prv_002(h: &dyn ProviderHarness) -> Case {
    let Some(faults) = h.faults() else {
        return skip("no fault injector");
    };
    // Measure a clean run.
    faults.reset();
    let probe = Tenant::new();
    run_sequence(h, &h.provider(), &probe).await?;
    let total = faults.calls();
    ensure!(total > 0, "the provider made no countable calls");
    h.between_runs();

    for n in h.crash_points(total) {
        for mode in [FaultMode::CrashBefore, FaultMode::CrashAfter] {
            let t = Tenant::new();
            faults.arm(FaultPlan {
                at_call: n,
                mode: mode.clone(),
            });
            let first = run_sequence(h, &h.provider(), &t).await;
            // Readiness polling depends on timing, so a run can make fewer calls than the
            // measured one and never reach call `n`. Reaching it and succeeding is a failure.
            ensure!(
                first.is_err() || faults.calls() < n,
                "fault at call {n} ({mode:?}) did not interrupt the run"
            );
            faults.revive();
            run_sequence(h, &h.fresh_provider(), &t)
                .await
                .map_err(|e| {
                    CaseError::Fail(format!(
                        "resume after fault at call {n} ({mode:?}) failed: {e}"
                    ))
                })?;

            let p = h.fresh_provider();
            let s = connect(h, &p, &t).await?;
            let found = discover(s.as_ref(), &t).await?;
            let fx = fixture(&p, &t);
            let want = expected_keys(&fx);
            let got = keys_of(&found);
            ensure!(
                got == want,
                "after a fault at call {n} ({mode:?}) the stack has {got:?}, expected exactly {want:?}"
            );
            h.between_runs();
        }
    }
    faults.reset();
    Ok(())
}

async fn prv_003(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let t = Tenant::new();
    let s = connect(h, &p, &t).await?;
    let mut fx = fixture(&p, &t);
    apply_all(s.as_ref(), &mut fx).await?;

    let p2 = h.fresh_provider();
    let s2 = connect(h, &p2, &t).await?;
    for (key, observed) in &fx.applied {
        let found = s2
            .observe(&ResourceRef::from_key(key.clone()), &t.op())
            .await?;
        ensure!(
            found.as_ref().map(|o| &o.external_id) == Some(&observed.external_id),
            "{key} was not found again from its key alone"
        );
    }
    Ok(())
}

async fn prv_004(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let t = Tenant::new();
    let s = connect(h, &p, &t).await?;
    let mut fx = fixture(&p, &t);
    apply_all(s.as_ref(), &mut fx).await?;
    let found = discover(s.as_ref(), &t).await?;
    ensure!(
        keys_of(&found) == expected_keys(&fx),
        "discover returned {:?}, expected {:?}",
        keys_of(&found),
        expected_keys(&fx)
    );
    for d in &found {
        let m = &d.marker;
        ensure!(
            m.managed_by == "scale0",
            "{}: wrong managed_by `{}`",
            d.resource.key,
            m.managed_by
        );
        ensure!(
            m.org_id == t.org && m.stack_id == t.stack,
            "{}: wrong org/stack marker",
            d.resource.key
        );
        ensure!(
            m.env == "conformance",
            "{}: wrong env marker",
            d.resource.key
        );
        ensure!(
            m.resource_key == d.resource.key,
            "{}: marker names {}",
            d.resource.key,
            m.resource_key
        );
    }
    for (key, obs) in &fx.applied {
        ensure!(
            obs.marker.is_some(),
            "{key}: observed state carries no marker"
        );
    }
    Ok(())
}

async fn prv_005(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let t = Tenant::new();
    let s = connect(h, &p, &t).await?;
    let mut fx = fixture(&p, &t);
    apply_all(s.as_ref(), &mut fx).await?;

    // "Lose state": a different process with no knowledge of what was created.
    let p2 = h.fresh_provider();
    let s2 = connect(h, &p2, &t).await?;
    let found = discover(s2.as_ref(), &t).await?;
    ensure!(
        keys_of(&found) == expected_keys(&fx),
        "a fresh process discovered {:?}, expected {:?}",
        keys_of(&found),
        expected_keys(&fx)
    );
    let ids: BTreeSet<_> = found.iter().map(|d| d.external_id.clone()).collect();
    let want: BTreeSet<_> = fx.applied.values().map(|o| o.external_id.clone()).collect();
    ensure!(
        ids == want,
        "discovered external ids differ from applied ones"
    );
    Ok(())
}

async fn prv_006(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let t = Tenant::new();
    let s = connect(h, &p, &t).await?;
    let mut fx = fixture(&p, &t);
    apply_all(s.as_ref(), &mut fx).await?;

    // Deleting something that never existed is fine.
    let ghost = ResourceKey::new(scale0_provider_sdk::ResourceKind::Workload, "never-created");
    s.delete(&ResourceRef::from_key(ghost), &t.op()).await?;

    for (key, _) in fx.specs.iter().rev() {
        let r = ResourceRef::from_key(key.clone());
        s.delete(&r, &t.op()).await?;
        s.delete(&r, &t.op()).await?; // idempotent
        let mut gone = false;
        for _ in 0..MAX_POLLS {
            pause().await;
            if s.observe(&r, &t.op()).await?.is_none() {
                gone = true;
                break;
            }
        }
        ensure!(gone, "{key} still observable after delete");
        let found = discover(s.as_ref(), &t).await?;
        ensure!(
            !keys_of(&found).contains(key),
            "{key} still discoverable after delete"
        );
    }
    Ok(())
}

async fn prv_007(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let t = Tenant::new();
    let s = connect(h, &p, &t).await?;
    let mut fx = fixture(&p, &t);
    apply_all(s.as_ref(), &mut fx).await?;
    delete_all(s.as_ref(), &fx).await?;
    let left = discover(s.as_ref(), &t).await?;
    ensure!(
        left.is_empty(),
        "objects leaked after teardown: {:?}",
        keys_of(&left)
    );
    Ok(())
}

async fn prv_008(h: &dyn ProviderHarness) -> Case {
    let t = Tenant::new();
    let p = h.provider();
    let mut exercised = false;
    if let Some(conn) = h.hosted_ambient_connection() {
        exercised = true;
        if p.connect(&conn, &t.op()).await.is_ok() {
            return Err(CaseError::Fail(
                "hosted mode accepted ambient credentials".into(),
            ));
        }
    }
    if let Some(conn) = h.invalid_connection(&t.org) {
        exercised = true;
        match p.connect(&conn, &t.op()).await {
            Ok(_) => {
                return Err(CaseError::Fail("invalid credentials were accepted".into()));
            }
            Err(e) => ensure!(
                matches!(
                    e.kind,
                    ErrorKind::Unauthenticated | ErrorKind::PermissionDenied { .. }
                ),
                "invalid credentials produced `{}` instead of an auth error",
                e.kind.name()
            ),
        }
    }
    if !exercised {
        return skip("harness offers no credential scenarios");
    }
    Ok(())
}

async fn prv_009(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let t = Tenant::new();
    let s = connect(h, &p, &t).await?;
    if !h.set_latency(Duration::from_secs(10)) {
        return skip("harness cannot simulate latency");
    }
    let token = CancellationToken::new();
    let op = t.op_with(DEFAULT_DEADLINE, token.clone());
    let canceller = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        token.cancel();
    });
    let key = samples::net_key();
    let spec = ResourceSpec::Network(samples::network("net"));
    let started = Instant::now();
    let res = s
        .apply(&request(&t, &key, &spec, &BTreeMap::new()), &op)
        .await;
    let elapsed = started.elapsed();
    let _ = canceller.await;
    h.set_latency(Duration::ZERO);
    match res {
        Err(e) if e.kind == ErrorKind::Cancelled => {
            ensure!(
                elapsed <= Duration::from_secs(2),
                "cancellation took {elapsed:?}"
            );
        }
        Err(e) => {
            return Err(CaseError::Fail(format!(
                "expected Cancelled, got `{}`",
                e.kind.name()
            )));
        }
        Ok(_) => {
            return Err(CaseError::Fail("apply ignored cancellation".into()));
        }
    }
    // A later apply must converge.
    apply_one(s.as_ref(), &t, &key, &spec, &BTreeMap::new()).await?;
    Ok(())
}

async fn prv_010(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let t = Tenant::new();
    let s = connect(h, &p, &t).await?;
    if !h.set_latency(Duration::from_secs(10)) {
        return skip("harness cannot simulate latency");
    }
    let op = t.op_with(Duration::from_secs(1), CancellationToken::new());
    let key = samples::net_key();
    let spec = ResourceSpec::Network(samples::network("net"));
    let started = Instant::now();
    let res = s
        .apply(&request(&t, &key, &spec, &BTreeMap::new()), &op)
        .await;
    let elapsed = started.elapsed();
    h.set_latency(Duration::ZERO);
    match res {
        Err(e) if e.kind == ErrorKind::Timeout => {
            ensure!(
                elapsed <= Duration::from_secs(2),
                "timeout took {elapsed:?}"
            );
            Ok(())
        }
        Err(e) => Err(CaseError::Fail(format!(
            "expected Timeout, got `{}`",
            e.kind.name()
        ))),
        Ok(_) => Err(CaseError::Fail("apply outlived its deadline".into())),
    }
}

async fn prv_011(h: &dyn ProviderHarness) -> Case {
    let table: [(Scenario, KindMatcher); 4] = [
        (Scenario::Throttle, |k| matches!(k, ErrorKind::Throttled)),
        (Scenario::QuotaExceeded, |k| {
            matches!(k, ErrorKind::QuotaExceeded { .. })
        }),
        (Scenario::PermissionDenied, |k| {
            matches!(k, ErrorKind::PermissionDenied { .. })
        }),
        (Scenario::CapacityUnavailable, |k| {
            matches!(k, ErrorKind::CapacityUnavailable)
        }),
    ];
    let mut exercised = false;
    for (scenario, matches_kind) in table {
        let p = h.provider();
        let t = Tenant::new();
        let s = connect(h, &p, &t).await?;
        if !h.arm_scenario(scenario) {
            continue;
        }
        exercised = true;
        let key = samples::net_key();
        let spec = ResourceSpec::Network(samples::network("net"));
        match apply_one(s.as_ref(), &t, &key, &spec, &BTreeMap::new()).await {
            Ok(_) => {
                return Err(CaseError::Fail(format!(
                    "{scenario:?} did not produce an error"
                )));
            }
            Err(e) => ensure!(
                matches_kind(&e.kind),
                "{scenario:?} was classified as `{}`",
                e.kind.name()
            ),
        }
    }
    if exercised {
        Ok(())
    } else {
        skip("harness cannot provoke error scenarios")
    }
}

async fn prv_012(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    if !p.capabilities().network.adopt_existing {
        return skip("provider does not declare adopt_existing");
    }
    let Some(ext) = h.seed_external_network() else {
        return skip("harness cannot seed an external network");
    };
    let t = Tenant::new();
    let s = connect(h, &p, &t).await?;
    let key = samples::net_key();
    let mut net = samples::network("net");
    net.adopt = Some(ext.clone());
    let spec = ResourceSpec::Network(net);
    let out = apply_one(s.as_ref(), &t, &key, &spec, &BTreeMap::new()).await?;
    ensure!(
        out.observed.external_id == ext,
        "adopt returned a different object"
    );

    let before = h.mutation_count();
    let r = ResourceRef {
        key: key.clone(),
        external_id: Some(ext.clone()),
        adopted: true,
        provider_data: None,
    };
    s.delete(&r, &t.op()).await?;
    ensure!(
        h.external_exists(&ext),
        "deleting an adopted resource removed the external object"
    );
    if let (Some(b), Some(a)) = (before, h.mutation_count()) {
        ensure!(a == b, "deleting an adopted resource mutated the cloud");
    }
    let still = s.observe(&r, &t.op()).await?;
    ensure!(still.is_some(), "adopted resource is no longer observable");
    Ok(())
}

async fn prv_013(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    if !p.capabilities().network.shared_mesh {
        return skip("provider does not declare shared networks");
    }
    let a = Tenant::new();
    let b = Tenant::in_org(&a.org);
    let sa = connect(h, &p, &a).await?;
    let sb = connect(h, &p, &b).await?;
    let key = samples::net_key();
    let mut net = samples::network("mesh");
    net.shared = true;
    let spec = ResourceSpec::Network(net);
    apply_one(sa.as_ref(), &a, &key, &spec, &BTreeMap::new()).await?;
    apply_one(sb.as_ref(), &b, &key, &spec, &BTreeMap::new()).await?;

    let found = discover(sb.as_ref(), &b).await?;
    let owners = found
        .iter()
        .find(|d| d.resource.key == key)
        .map(|d| d.marker.shared_by.clone())
        .unwrap_or_default();
    ensure!(
        owners.contains(&a.stack) && owners.contains(&b.stack),
        "shared network lists owners {owners:?}, expected both stacks"
    );

    delete_and_wait(sa.as_ref(), &a, &key).await?;
    let still = sb
        .observe(&ResourceRef::from_key(key.clone()), &b.op())
        .await?;
    ensure!(
        still.is_some(),
        "the first owner deleted a network another stack still uses"
    );

    delete_and_wait(sb.as_ref(), &b, &key).await?;
    let left = discover(sb.as_ref(), &b).await?;
    ensure!(
        left.is_empty(),
        "the last owner did not remove the shared network"
    );
    Ok(())
}

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuf {
    type Writer = LogWriter;
    fn make_writer(&'a self) -> LogWriter {
        LogWriter(Arc::clone(&self.0))
    }
}

impl LogBuf {
    fn text(&self) -> String {
        let bytes = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

async fn capture_logs<F: Future>(fut: F) -> (F::Output, String) {
    let buf = LogBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let out = fut.with_subscriber(subscriber).await;
    (out, buf.text())
}

async fn prv_014(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let t = Tenant::new();
    let (res, logs) = capture_logs(async {
        let s = connect(h, &p, &t).await?;
        let mut fx = fixture(&p, &t);
        let mut secrets = Vec::new();
        for (key, spec) in fx.specs.clone() {
            let out = apply_one(s.as_ref(), &t, &key, &spec, &fx.applied).await?;
            let debug = format!("{out:?}");
            let json = serde_json::to_string(&out.observed).unwrap_or_default();
            let ready = drive(s.as_ref(), &t, out.observed).await?;
            fx.applied.insert(key, ready);
            for sec in out.secrets {
                secrets.push((sec.value.expose().to_string(), debug.clone(), json.clone()));
            }
        }
        let persisted = serde_json::to_string(&fx.applied).unwrap_or_default();
        Ok::<_, ProviderError>((secrets, persisted))
    })
    .await;
    let (secrets, persisted) = res?;
    for (value, debug, json) in &secrets {
        ensure!(!value.is_empty(), "provider generated an empty secret");
        ensure!(
            !debug.contains(value.as_str()),
            "a secret appears in Debug output"
        );
        ensure!(
            !json.contains(value.as_str()),
            "a secret appears in the serialized observed state"
        );
        ensure!(
            !persisted.contains(value.as_str()),
            "a secret appears in persisted state"
        );
        ensure!(
            !logs.contains(value.as_str()),
            "a secret appears in the logs"
        );
    }
    ensure!(
        logs.contains("stack_id") && logs.contains("op_id"),
        "provider logs lack the required structured fields (stack_id, op_id)"
    );
    Ok(())
}

async fn prv_015(h: &dyn ProviderHarness) -> Case {
    let p1 = h.provider();
    let t = Tenant::new();
    let s1 = connect(h, &p1, &t).await?;
    let mut fx = fixture(&p1, &t);
    apply_all(s1.as_ref(), &mut fx).await?;

    // Persist everything the engine would persist, then continue in a brand-new process.
    let persisted = serde_json::to_string(&fx.applied)
        .map_err(|e| CaseError::Fail(format!("observed state is not serializable: {e}")))?;
    let restored: BTreeMap<ResourceKey, Observed> = serde_json::from_str(&persisted)
        .map_err(|e| CaseError::Fail(format!("observed state does not round-trip: {e}")))?;

    let p2 = h.fresh_provider();
    let s2 = connect(h, &p2, &t).await?;
    let before = h.mutation_count();
    for (key, spec) in &fx.specs {
        let again = apply_one(s2.as_ref(), &t, key, spec, &restored).await?;
        let again = drive(s2.as_ref(), &t, again.observed).await?;
        ensure!(
            Some(&again) == restored.get(key),
            "{key}: a fresh process produced a different result"
        );
    }
    if let (Some(b), Some(a)) = (before, h.mutation_count()) {
        ensure!(a == b, "a fresh process mutated converged resources");
    }
    for (key, _) in fx.specs.iter().rev() {
        let observed = restored.get(key);
        let r = ResourceRef {
            key: key.clone(),
            external_id: observed.map(|o| o.external_id.clone()),
            adopted: false,
            provider_data: observed.map(|o| o.provider_data.clone()),
        };
        s2.delete(&r, &t.op()).await?;
        let mut gone = false;
        for _ in 0..MAX_POLLS {
            pause().await;
            if s2.observe(&r, &t.op()).await?.is_none() {
                gone = true;
                break;
            }
        }
        ensure!(gone, "{key} could not be deleted by a fresh process");
    }
    Ok(())
}

async fn prv_016(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let caps = p.capabilities().clone();
    let t = Tenant::new();
    let s = connect(h, &p, &t).await?;
    let mut fx = fixture(&p, &t);
    apply_all(s.as_ref(), &mut fx).await?;
    for (key, spec) in samples::capability_variants() {
        let expected = caps.supports(&spec);
        let deps_ready = spec
            .dependencies()
            .iter()
            .all(|d| fx.applied.contains_key(d));
        if !deps_ready {
            continue;
        }
        match apply_one(s.as_ref(), &t, &key, &spec, &fx.applied).await {
            Ok(out) => {
                ensure!(
                    expected,
                    "{key} was applied although the provider declares it unsupported"
                );
                let ready = drive(s.as_ref(), &t, out.observed).await?;
                fx.applied.insert(key, ready);
            }
            Err(e) if expected => {
                return Err(CaseError::Fail(format!(
                    "{key} is declared supported but apply failed: {e}"
                )));
            }
            Err(e) => ensure!(
                e.kind == ErrorKind::Unsupported,
                "{key} is unsupported but apply returned `{}` instead of `unsupported`",
                e.kind.name()
            ),
        }
    }
    // Every standard-stack store kind the provider declares must really work.
    for kind in [
        StoreKind::Postgres,
        StoreKind::Redis,
        StoreKind::Queue,
        StoreKind::Storage,
    ] {
        let declared = caps.stores.get(&kind).copied();
        let name = format!("probe-{kind:?}").to_lowercase();
        for placement in [
            scale0_provider_sdk::StorePlacement::Managed,
            scale0_provider_sdk::StorePlacement::OnHost {
                host: samples::host_key(),
            },
        ] {
            let on_host = matches!(
                placement,
                scale0_provider_sdk::StorePlacement::OnHost { .. }
            );
            let key = ResourceKey::new(scale0_provider_sdk::ResourceKind::Store, name.clone());
            let spec = ResourceSpec::Store(samples::store(&name, kind, placement));
            let expected = declared.is_some_and(|d| d.allows(on_host)) && caps.supports(&spec);
            if on_host && !fx.applied.contains_key(&samples::host_key()) {
                continue;
            }
            let res = apply_one(s.as_ref(), &t, &key, &spec, &fx.applied).await;
            match res {
                Ok(_) => ensure!(
                    expected,
                    "{kind:?} (on_host={on_host}) applied but is not declared"
                ),
                Err(e) if expected => {
                    return Err(CaseError::Fail(format!(
                        "{kind:?} (on_host={on_host}) is declared but apply failed: {e}"
                    )));
                }
                Err(e) => ensure!(
                    e.kind == ErrorKind::Unsupported,
                    "{kind:?} (on_host={on_host}) returned `{}` instead of `unsupported`",
                    e.kind.name()
                ),
            }
        }
    }
    Ok(())
}

async fn prv_017(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let t = Tenant::new();
    let s = connect(h, &p, &t).await?;
    let mut fx = fixture(&p, &t);
    let mut slow_seen = false;
    for (key, spec) in fx.specs.clone() {
        let started = Instant::now();
        let out = apply_one(s.as_ref(), &t, &key, &spec, &fx.applied).await?;
        let elapsed = started.elapsed();
        ensure!(
            elapsed <= Duration::from_secs(30),
            "apply of {key} blocked for {elapsed:?}"
        );
        if matches!(out.observed.status, Status::Creating) {
            slow_seen = true;
        }
        let ready = drive(s.as_ref(), &t, out.observed).await?;
        fx.applied.insert(key, ready);
    }
    let _ = slow_seen;
    Ok(())
}

async fn prv_018(h: &dyn ProviderHarness) -> Case {
    let p = h.provider();
    let a = Tenant::new();
    let b = Tenant::new();
    let sa = connect(h, &p, &a).await?;
    let sb = connect(h, &p, &b).await?;
    let mut fx = fixture(&p, &a);
    apply_all(sa.as_ref(), &mut fx).await?;

    // B asking about A's tenant must be refused or see nothing.
    match sb.discover(&a.scope(), &b.op()).await {
        Ok(found) => ensure!(
            found.is_empty(),
            "tenant B discovered {} objects of tenant A",
            found.len()
        ),
        Err(e) => ensure!(
            matches!(e.kind, ErrorKind::PermissionDenied { .. }),
            "cross-tenant discover failed with `{}`",
            e.kind.name()
        ),
    }
    let own = discover(sb.as_ref(), &b).await?;
    ensure!(own.is_empty(), "tenant B sees objects it never created");

    // B cannot observe or delete A's objects by key.
    for (key, _) in &fx.specs {
        let r = ResourceRef::from_key(key.clone());
        ensure!(
            sb.observe(&r, &b.op()).await?.is_none(),
            "tenant B observed tenant A's {key}"
        );
        sb.delete(&r, &b.op()).await?;
    }
    let still = discover(sa.as_ref(), &a).await?;
    ensure!(
        keys_of(&still) == expected_keys(&fx),
        "tenant B's delete affected tenant A's objects"
    );
    Ok(())
}
