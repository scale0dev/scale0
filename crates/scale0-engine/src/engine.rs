// SPDX-License-Identifier: BUSL-1.1
//! The executor: `up`, `destroy`, `sweep`, `drift`, `plan`, `estimate`.

use crate::error::{EngineError, LeakReport, LeakedObject, StateError};
use crate::events::{EngineEvent, EventSink, SecretSink};
use crate::plan::{Action, Plan, PlanStep, expand, plan as make_plan};
use crate::policy::{Expect, check_exposure, check_observed};
use crate::retry::{RetryDecision, RetryPolicy};
use crate::state::{
    Lifecycle, LockHolder, ResourceRecord, StackState, StateBackend, StateId, StoredError,
};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use futures_util::stream::FuturesUnordered;
use scale0_provider_sdk::{
    ApplyRequest, Backup, Capabilities, Connection, CostEstimate, CostRequest, Discovered,
    DiscoveryScope, ErrorKind, LogLine, MarkerBase, Observed, OpContext, OwnershipMode,
    PreflightRequest, Provider, ProviderError, ResourceKey, ResourceRef, ResourceSpec, Session,
    StorePlacement, TraceFields,
};
use scale0_spec::{ComputeModel, ResolvedStack, StackMode, StoreKind};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Engine tuning.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub retry: RetryPolicy,
    /// Upper bound on parallel provider operations (also bounded by the provider's own hint).
    pub max_concurrency: usize,
    /// Pause between `observe` polls.
    pub poll_interval: Duration,
    /// Polls before a resource that never settles is declared failed.
    pub max_polls: u32,
    /// Deadline of every single provider call.
    pub op_timeout: Duration,
    pub lock_ttl: Duration,
    /// Project directory build contexts are relative to. `None` disables context digests.
    pub project_root: Option<std::path::PathBuf>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            retry: RetryPolicy::default(),
            max_concurrency: 8,
            poll_interval: Duration::from_secs(2),
            max_polls: 150,
            op_timeout: Duration::from_secs(300),
            // Longer than the slowest single run: a managed database takes a quarter hour.
            lock_ttl: Duration::from_secs(3600),
            project_root: None,
        }
    }
}

impl EngineConfig {
    /// No waiting anywhere, for offline tests.
    #[must_use]
    pub fn for_tests() -> Self {
        Self {
            retry: RetryPolicy::immediate(),
            poll_interval: Duration::ZERO,
            max_polls: 50,
            ..Self::default()
        }
    }
}

/// Which stack environment an operation addresses.
#[derive(Debug, Clone)]
pub struct Target {
    pub org_id: scale0_provider_sdk::OrgId,
    pub stack_id: scale0_provider_sdk::StackId,
    pub env: String,
    pub connection: Connection,
}

impl Target {
    /// Where this environment's state lives.
    #[must_use]
    pub fn state_id(&self) -> StateId {
        StateId::new(&format!("{}-{}-{}", self.org_id, self.stack_id, self.env))
    }

    fn marker_base(&self) -> MarkerBase {
        MarkerBase {
            org_id: self.org_id.clone(),
            stack_id: self.stack_id.clone(),
            env: self.env.clone(),
        }
    }
}

/// Per-run options.
#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    pub cancel: CancellationToken,
    /// Confirmation token for destructive actions on protected (prod) environments.
    pub confirmation: Option<String>,
    /// Treat the environment as protected (destroy only; `up` derives it from the mode).
    pub protected: bool,
}

/// The token that confirms destroying an environment.
#[must_use]
pub fn destroy_token(t: &Target) -> String {
    format!("destroy:{}:{}", t.stack_id, t.env)
}

/// Final status of one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeStatus {
    Created,
    Updated,
    Replaced,
    Unchanged,
    Deleted,
    Failed(String),
    Skipped,
}

/// Overall result of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    Succeeded,
    PartiallyApplied,
    Failed,
}

/// What a run did.
#[derive(Debug, Clone)]
pub struct RunReport {
    pub op_id: String,
    pub plan_digest: String,
    pub nodes: BTreeMap<ResourceKey, NodeStatus>,
    /// Found in the cloud but not in state (destroy only).
    pub orphans: Vec<ResourceKey>,
    pub outcome: RunOutcome,
}

impl RunReport {
    /// Whether every node finished.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.outcome == RunOutcome::Succeeded
    }

    /// Nodes that failed, with their messages.
    #[must_use]
    pub fn failures(&self) -> Vec<(&ResourceKey, &str)> {
        self.nodes
            .iter()
            .filter_map(|(k, s)| match s {
                NodeStatus::Failed(m) => Some((k, m.as_str())),
                _ => None,
            })
            .collect()
    }
}

/// How a resource differs from what state says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriftKind {
    Missing,
    Modified,
    /// Publicly reachable against its spec: high severity.
    Exposed,
    Unmanaged,
}

/// One drift finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drift {
    pub key: ResourceKey,
    pub kind: DriftKind,
    pub detail: String,
}

/// The engine: provider + state backend + sinks.
pub struct Engine {
    provider: Arc<dyn Provider>,
    backend: Arc<dyn StateBackend>,
    secrets: Arc<dyn SecretSink>,
    events: Arc<dyn EventSink>,
    config: EngineConfig,
    resolver: Option<Arc<dyn scale0_provider_sdk::SecretResolver>>,
}

impl Engine {
    /// A copy of `stack` with build-context digests filled in.
    async fn with_digests(
        &self,
        t: &Target,
        stack: &ResolvedStack,
    ) -> Result<ResolvedStack, EngineError> {
        let mut out = stack.clone();
        self.version_secret_refs(t, &mut out).await?;
        let Some(root) = &self.config.project_root else {
            return Ok(out);
        };
        let contexts: Vec<String> = stack
            .workloads
            .values()
            .filter_map(|w| w.build.clone())
            .collect();
        if !contexts.is_empty() {
            out.build_digests = crate::contexts::digest_all(root.clone(), contexts)
                .await
                .map_err(EngineError::BuildContext)?;
        }
        Ok(out)
    }

    /// Append the resolver's version token to every secret reference (`ref#version`), so the desired
    /// state (and its hash) changes when a secret is rotated and the workload is redeployed. The
    /// version is not derived from the value.
    async fn version_secret_refs(
        &self,
        t: &Target,
        stack: &mut ResolvedStack,
    ) -> Result<(), EngineError> {
        let Some(resolver) = &self.resolver else {
            return Ok(());
        };
        let mut versions: BTreeMap<String, String> = BTreeMap::new();
        let all = stack
            .env
            .values()
            .chain(stack.workloads.values().flat_map(|w| w.env.values()))
            .filter_map(|e| match e {
                scale0_spec::EnvEntry::Secret(s) => Some(&s.secret_ref),
                _ => None,
            })
            .chain(stack.workloads.values().filter_map(|w| w.password.as_ref()));
        for r in all {
            if !r.contains('#') && !versions.contains_key(r) {
                let v = resolver
                    .version(&t.stack_id, r)
                    .await
                    .map_err(|m| EngineError::SecretResolve(format!("{r}: {m}")))?;
                versions.insert(r.clone(), v);
            }
        }
        let tag = |e: &mut scale0_spec::EnvEntry| {
            if let scale0_spec::EnvEntry::Secret(s) = e
                && let Some(v) = versions.get(&s.secret_ref)
            {
                s.secret_ref = format!("{}#{v}", s.secret_ref);
            }
        };
        stack.env.values_mut().for_each(tag);
        for w in stack.workloads.values_mut() {
            if let Some(r) = &mut w.password
                && let Some(v) = versions.get(r)
            {
                *r = format!("{r}#{v}");
            }
            w.env.values_mut().for_each(tag);
        }
        Ok(())
    }

    /// The runtime secret values of a workload spec, resolved just before apply. Memory only.
    async fn runtime_secrets(
        &self,
        stack: &scale0_provider_sdk::StackId,
        spec: &ResourceSpec,
    ) -> Result<BTreeMap<String, scale0_provider_sdk::SecretValue>, String> {
        let (Some(resolver), ResourceSpec::Workload(w)) = (&self.resolver, spec) else {
            return Ok(BTreeMap::new());
        };
        let mut out = BTreeMap::new();
        for (var, r) in &w.secret_refs {
            let bare = r.split_once('#').map_or(r.as_str(), |(b, _)| b);
            let v = resolver
                .value(stack, bare)
                .await
                .map_err(|m| format!("secret for {var}: {m}"))?;
            out.insert(var.clone(), v);
        }
        Ok(out)
    }

    /// Build an engine.
    #[must_use]
    pub fn new(
        provider: Arc<dyn Provider>,
        backend: Arc<dyn StateBackend>,
        secrets: Arc<dyn SecretSink>,
        events: Arc<dyn EventSink>,
        config: EngineConfig,
    ) -> Self {
        Self {
            provider,
            backend,
            secrets,
            events,
            config,
            resolver: None,
        }
    }

    /// Resolve `secret_ref` environment entries at apply time. Without a resolver,
    /// secret references are left for the provider (which ignores them) and nothing is injected.
    #[must_use]
    pub fn with_secret_resolver(mut self, r: Arc<dyn scale0_provider_sdk::SecretResolver>) -> Self {
        self.resolver = Some(r);
        self
    }

    /// Plan without changing anything or calling the provider.
    ///
    /// # Errors
    /// Planning or state-loading failures.
    pub async fn plan(&self, t: &Target, stack: &ResolvedStack) -> Result<Plan, EngineError> {
        let stack = &self.with_digests(t, stack).await?;
        let state = self.backend.load(&t.state_id()).await?;
        if let Some(s) = &state {
            self.check_provider(s)?;
        }
        Ok(make_plan(
            stack,
            state.as_ref(),
            self.provider.id().as_str(),
            self.provider.capabilities(),
        )?)
    }

    /// Converge the cloud to `stack`.
    ///
    /// # Errors
    /// Run-level failures (lock, state, plan, preflight, confirmation, cancellation). Node-level
    /// failures are reported in the [`RunReport`].
    pub async fn up(
        &self,
        t: &Target,
        stack: &ResolvedStack,
        opts: &RunOptions,
    ) -> Result<RunReport, EngineError> {
        let stack = &self.with_digests(t, stack).await?;
        let op_id = uuid::Uuid::now_v7().to_string();
        let _lock = self.lock(t, &op_id, "up").await?;
        let state = self.load_or_new(t).await?;
        let plan = make_plan(
            stack,
            Some(&state),
            self.provider.id().as_str(),
            self.provider.capabilities(),
        )?;
        let protected = stack.mode == StackMode::Prod;
        let destructive = plan.destructive_keys();
        if protected
            && !destructive.is_empty()
            && opts.confirmation.as_deref() != Some(&plan.digest)
        {
            return Err(EngineError::ConfirmationRequired {
                digest: plan.digest,
                keys: destructive,
            });
        }
        self.events.emit(EngineEvent::RunStarted {
            op_id: op_id.clone(),
            operation: "up".into(),
        });
        let run = self.start_run(t, &op_id, opts, state).await?;
        let specs: Vec<ResourceSpec> = plan.changes().filter_map(|s| s.spec.clone()).collect();
        let pre = run
            .session()?
            .preflight(&PreflightRequest { specs }, &run.ctx("preflight"))
            .await?;
        if !pre.passed() {
            let failed = pre.checks.into_iter().filter(|c| !c.passed).collect();
            return Err(EngineError::PreflightFailed(failed));
        }
        // Before anything changes: a restore point of each database a changed service reads.
        run.restore_points(&plan).await?;
        let tasks = run.up_tasks(&plan).await;
        let results = run.schedule(tasks).await?;
        let report = run.up_report(&plan, &results);
        self.events.emit(EngineEvent::RunFinished {
            op_id,
            ok: report.ok(),
        });
        Ok(report)
    }

    /// The restore points of one data store, newest first.
    ///
    /// # Errors
    /// The store has none, or the provider cannot be reached.
    pub async fn backups(
        &self,
        t: &Target,
        store: &ResourceKey,
    ) -> Result<Vec<Backup>, EngineError> {
        let op_id = uuid::Uuid::now_v7().to_string();
        let state = self.load_or_new(t).await?;
        let run = self
            .start_run(t, &op_id, &RunOptions::default(), state)
            .await?;
        Ok(run
            .session()?
            .backups(&ResourceRef::from_key(store.clone()), &run.ctx("backups"))
            .await?)
    }

    /// The last `lines` lines a workload wrote (oldest first).
    ///
    /// # Errors
    /// The provider has no logs for it or could not read them.
    pub async fn logs(
        &self,
        t: &Target,
        workload: &ResourceKey,
        lines: u32,
    ) -> Result<Vec<LogLine>, EngineError> {
        let op_id = uuid::Uuid::now_v7().to_string();
        let state = self.load_or_new(t).await?;
        let run = self
            .start_run(t, &op_id, &RunOptions::default(), state)
            .await?;
        Ok(run
            .session()?
            .logs(
                &ResourceRef::from_key(workload.clone()),
                lines,
                &run.ctx("logs"),
            )
            .await?)
    }

    /// Replace the data of one store with a restore point. Always needs the confirmation token
    /// [`restore_token`], whatever the environment.
    ///
    /// # Errors
    /// Not confirmed, unknown store or restore point, or the restore did not finish in time (it
    /// resumes when run again).
    pub async fn restore(
        &self,
        t: &Target,
        store: &ResourceKey,
        backup: &str,
        opts: &RunOptions,
    ) -> Result<(), EngineError> {
        let token = restore_token(t, store, backup);
        if opts.confirmation.as_deref() != Some(&token) {
            return Err(EngineError::ConfirmationRequired {
                digest: token,
                keys: vec![store.clone()],
            });
        }
        let op_id = uuid::Uuid::now_v7().to_string();
        let _lock = self.lock(t, &op_id, "restore").await?;
        let state = self.load_or_new(t).await?;
        if !state.resources.contains_key(store) {
            return Err(EngineError::Provider(ProviderError::new(
                ErrorKind::NotFound,
                format!("{store} is not part of this environment"),
            )));
        }
        self.events.emit(EngineEvent::RunStarted {
            op_id: op_id.clone(),
            operation: "restore".into(),
        });
        let run = self.start_run(t, &op_id, opts, state).await?;
        let done = run.restore_one(store, backup).await;
        self.events.emit(EngineEvent::RunFinished {
            op_id,
            ok: done.is_ok(),
        });
        done
    }

    /// Delete everything of this environment: state plus whatever `discover` finds.
    ///
    /// # Errors
    /// [`EngineError::Leak`] when objects remain; other run-level failures.
    pub async fn destroy(&self, t: &Target, opts: &RunOptions) -> Result<RunReport, EngineError> {
        self.destroy_inner(t, opts, true, "destroy").await
    }

    /// Like [`Engine::destroy`] but ignores recorded state (lost-state recovery).
    ///
    /// # Errors
    /// Same as [`Engine::destroy`].
    pub async fn sweep(&self, t: &Target, opts: &RunOptions) -> Result<RunReport, EngineError> {
        self.destroy_inner(t, opts, false, "sweep").await
    }

    async fn destroy_inner(
        &self,
        t: &Target,
        opts: &RunOptions,
        use_state: bool,
        operation: &str,
    ) -> Result<RunReport, EngineError> {
        let op_id = uuid::Uuid::now_v7().to_string();
        let _lock = self.lock(t, &op_id, operation).await?;
        let mut state = self.load_or_new(t).await?;
        if !use_state {
            state.resources.clear();
        }
        if opts.protected && opts.confirmation.as_deref() != Some(&destroy_token(t)) {
            return Err(EngineError::ConfirmationRequired {
                digest: destroy_token(t),
                keys: state.resources.keys().cloned().collect(),
            });
        }
        self.events.emit(EngineEvent::RunStarted {
            op_id: op_id.clone(),
            operation: operation.into(),
        });
        let run = self.start_run(t, &op_id, opts, state).await?;
        let scope = run.scope();
        let found = run.discover_retry(&scope, "discover").await?;
        let mut orphans = Vec::new();
        run.mutate(|st| {
            for d in &found {
                if !st.resources.contains_key(&d.resource.key) {
                    orphans.push(d.resource.key.clone());
                    st.resources.insert(
                        d.resource.key.clone(),
                        ResourceRecord {
                            key: d.resource.key.clone(),
                            lifecycle: Lifecycle::Orphaned,
                            spec_hash: String::new(),
                            desired_spec: None,
                            observed: None,
                            depends_on: Vec::new(),
                            ownership: OwnershipMode::Tags,
                            adopted: false,
                            shared: !d.marker.shared_by.is_empty(),
                            op_id: Some(op_id.clone()),
                            fallback_used: false,
                            last_error: None,
                        },
                    );
                }
            }
        })
        .await?;
        for d in &found {
            if orphans.contains(&d.resource.key) {
                self.events.emit(EngineEvent::OrphanFound {
                    key: d.resource.key.clone(),
                    external_id: d.external_id.clone(),
                });
            }
        }
        let externals: HashMap<ResourceKey, ResourceRef> = found
            .iter()
            .map(|d| (d.resource.key.clone(), d.resource.clone()))
            .collect();
        let tasks = run.destroy_tasks(&externals).await;
        let results = run.schedule(tasks).await?;

        // Leak check: nothing of ours may remain.
        let after = run.discover_retry(&scope, "leak-check").await?;
        let leaked: Vec<LeakedObject> = after
            .into_iter()
            .filter(|d| d.marker.shared_by.is_empty() || d.marker.shared_by.contains(&t.stack_id))
            .map(|d| LeakedObject {
                key: d.resource.key,
                external_id: d.external_id,
                stack_id: d.marker.stack_id.to_string(),
            })
            .collect();
        if !leaked.is_empty() {
            for l in &leaked {
                self.events.emit(EngineEvent::LeakDetected {
                    key: l.key.clone(),
                    external_id: l.external_id.clone(),
                });
            }
            self.events
                .emit(EngineEvent::RunFinished { op_id, ok: false });
            return Err(EngineError::Leak(LeakReport { leaked }));
        }
        let mut nodes = BTreeMap::new();
        let mut failed = false;
        for (id, (key, res)) in &results {
            let _ = id;
            let status = match res {
                TaskStatus::Done => NodeStatus::Deleted,
                TaskStatus::Failed(m) => {
                    failed = true;
                    NodeStatus::Failed(m.clone())
                }
                TaskStatus::Skipped => {
                    failed = true;
                    NodeStatus::Skipped
                }
            };
            nodes.insert(key.clone(), status);
        }
        self.events.emit(EngineEvent::RunFinished {
            op_id: op_id.clone(),
            ok: !failed,
        });
        Ok(RunReport {
            op_id,
            plan_digest: String::new(),
            nodes,
            orphans,
            outcome: if failed {
                RunOutcome::Failed
            } else {
                RunOutcome::Succeeded
            },
        })
    }

    /// Compare state with the cloud (read-only).
    ///
    /// # Errors
    /// Provider or state failures.
    pub async fn drift(&self, t: &Target, opts: &RunOptions) -> Result<Vec<Drift>, EngineError> {
        let state = self.load_or_new(t).await?;
        let op_id = uuid::Uuid::now_v7().to_string();
        let run = self.start_run(t, &op_id, opts, state).await?;
        let records: Vec<ResourceRecord> =
            run.store.lock().await.resources.values().cloned().collect();
        let mut out = Vec::new();
        let mut known = BTreeSet::new();
        for rec in records {
            known.insert(rec.key.clone());
            if rec.lifecycle != Lifecycle::Ready || rec.adopted {
                continue;
            }
            let r = run.resource_ref(&rec);
            match run.observe_retry(&r, "drift-observe").await? {
                None => out.push(Drift {
                    key: rec.key.clone(),
                    kind: DriftKind::Missing,
                    detail: "recorded in state but absent in the cloud".into(),
                }),
                Some(o) => {
                    if let Some(spec) = &rec.desired_spec
                        && let Err(v) = check_exposure(&rec.key, spec, &o.exposure)
                    {
                        out.push(Drift {
                            key: rec.key.clone(),
                            kind: DriftKind::Exposed,
                            detail: v.0,
                        });
                        continue;
                    }
                    if o.spec_hash != rec.spec_hash {
                        out.push(Drift {
                            key: rec.key.clone(),
                            kind: DriftKind::Modified,
                            detail: "spec hash differs from state".into(),
                        });
                    }
                }
            }
        }
        let found = run.discover_retry(&run.scope(), "drift-discover").await?;
        for d in found {
            if !known.contains(&d.resource.key) {
                out.push(Drift {
                    key: d.resource.key,
                    kind: DriftKind::Unmanaged,
                    detail: format!("{} carries our marker but is not in state", d.external_id),
                });
            }
        }
        Ok(out)
    }

    /// Estimated cost of the changes `up` would make.
    ///
    /// # Errors
    /// Planning or provider failures.
    pub async fn estimate(
        &self,
        t: &Target,
        stack: &ResolvedStack,
    ) -> Result<CostEstimate, EngineError> {
        let plan = self.plan(t, stack).await?;
        let specs = plan
            .changes()
            .filter_map(|s| s.spec.clone().map(|sp| (s.key.clone(), sp)))
            .collect();
        let op_id = uuid::Uuid::now_v7().to_string();
        let state = self.load_or_new(t).await?;
        let run = self
            .start_run(t, &op_id, &RunOptions::default(), state)
            .await?;
        Ok(run
            .session()?
            .estimate_cost(&CostRequest { specs }, &run.ctx("estimate"))
            .await?)
    }

    /// Estimated cost of running everything the config asks for, whether or not it already exists.
    ///
    /// # Errors
    /// Planning or provider failures.
    pub async fn estimate_desired(
        &self,
        t: &Target,
        stack: &ResolvedStack,
    ) -> Result<CostEstimate, EngineError> {
        let specs = expand(stack, self.provider.capabilities())?
            .into_iter()
            .collect();
        let op_id = uuid::Uuid::now_v7().to_string();
        let state = self.load_or_new(t).await?;
        let run = self
            .start_run(t, &op_id, &RunOptions::default(), state)
            .await?;
        Ok(run
            .session()?
            .estimate_cost(&CostRequest { specs }, &run.ctx("estimate"))
            .await?)
    }

    // ---- helpers ----

    fn check_provider(&self, s: &StackState) -> Result<(), EngineError> {
        let expected = self.provider.id();
        if s.provider != expected {
            return Err(EngineError::ProviderMismatch {
                expected: expected.to_string(),
                found: s.provider.to_string(),
            });
        }
        Ok(())
    }

    async fn lock(
        &self,
        t: &Target,
        op_id: &str,
        operation: &str,
    ) -> Result<Box<dyn crate::state::LockGuard>, EngineError> {
        let holder = LockHolder {
            op_id: op_id.to_string(),
            operation: operation.to_string(),
            pid: std::process::id(),
            acquired_at: OffsetDateTime::now_utc(),
        };
        Ok(self
            .backend
            .lock(&t.state_id(), &holder, self.config.lock_ttl)
            .await?)
    }

    async fn load_or_new(&self, t: &Target) -> Result<StackState, EngineError> {
        match self.backend.load(&t.state_id()).await? {
            Some(s) => {
                self.check_provider(&s)?;
                Ok(s)
            }
            None => Ok(StackState::empty(
                t.stack_id.clone(),
                t.org_id.clone(),
                t.env.clone(),
                self.provider.id(),
                t.connection.region.clone(),
            )),
        }
    }

    async fn start_run<'a>(
        &'a self,
        t: &'a Target,
        op_id: &str,
        opts: &RunOptions,
        state: StackState,
    ) -> Result<Run<'a>, EngineError> {
        // Retried like any other read: a momentary failure must not abort a teardown.
        let mut attempt = 0;
        let session = loop {
            attempt += 1;
            let ctx = make_ctx(self, t, op_id, &opts.cancel, "connect");
            match self.provider.connect(&t.connection, &ctx).await {
                Ok(session) => break session,
                Err(e) if is_cancel(&e) => return Err(EngineError::Cancelled),
                Err(e) => match self.config.retry.decide(&e, attempt, false) {
                    RetryDecision::Retry(d) => tokio::select! {
                        () = opts.cancel.cancelled() => return Err(EngineError::Cancelled),
                        () = tokio::time::sleep(d) => {}
                    },
                    _ => return Err(EngineError::Provider(e)),
                },
            }
        };
        Ok(Run {
            eng: self,
            t,
            session,
            op_id: op_id.to_string(),
            cancel: opts.cancel.clone(),
            store: Mutex::new(state),
        })
    }
}

/// The confirmation a restore needs: it names exactly what is overwritten and with what.
#[must_use]
pub fn restore_token(t: &Target, store: &ResourceKey, backup: &str) -> String {
    format!("restore:{}/{}:{store}:{backup}", t.stack_id, t.env)
}

/// How much longer than usual a resource may take: managed services are created and deleted in
/// minutes to a quarter of an hour, where a container on a host takes seconds.
fn patience(spec: &ResourceSpec) -> u32 {
    // A store on a host waits for the host to boot, pull the image and report: a fleet host from
    // zero takes about five minutes by itself (measured live, 2026-12-22).
    if let ResourceSpec::Store(s) = spec
        && s.placement != StorePlacement::Managed
    {
        return ON_HOST_STORE;
    }
    let slow = match spec {
        ResourceSpec::Network(n) => n.multi_zone,
        ResourceSpec::Store(s) => s.placement == StorePlacement::Managed,
        ResourceSpec::Workload(w) => w.compute_model == ComputeModel::ManagedContainer,
        ResourceSpec::Ingress(_) => true,
        _ => false,
    };
    if slow { SLOW } else { 1 }
}

const SLOW: u32 = 6;
const ON_HOST_STORE: u32 = 3;

fn make_ctx(
    eng: &Engine,
    t: &Target,
    op_id: &str,
    cancel: &CancellationToken,
    what: &str,
) -> OpContext {
    OpContext {
        cancel: cancel.clone(),
        deadline: Instant::now() + eng.config.op_timeout,
        trace: TraceFields {
            stack_id: t.stack_id.to_string(),
            provider: eng.provider.id().to_string(),
            region: t.connection.region.clone(),
            op_id: op_id.to_string(),
        },
        marker: t.marker_base(),
        idempotency_token: format!("{op_id}:{what}"),
    }
}

// ---------------------------------------------------------------------------------------------
// One run
// ---------------------------------------------------------------------------------------------

struct Run<'a> {
    eng: &'a Engine,
    t: &'a Target,
    session: Box<dyn Session>,
    op_id: String,
    cancel: CancellationToken,
    store: Mutex<StackState>,
}

enum TaskKind {
    Apply {
        step: PlanStep,
    },
    Delete {
        resource: ResourceRef,
        adopted: bool,
    },
}

struct Task {
    id: usize,
    key: ResourceKey,
    kind: TaskKind,
    blockers: Vec<usize>,
}

enum NodeResult {
    Done,
    Failed(String),
}

#[derive(Debug, Clone)]
enum TaskStatus {
    Done,
    Failed(String),
    Skipped,
}

fn is_cancel(e: &ProviderError) -> bool {
    e.kind == ErrorKind::Cancelled
}

fn fallback_spec(spec: &ResourceSpec) -> Option<ResourceSpec> {
    match spec {
        ResourceSpec::Workload(w) if w.spot => {
            let mut w = w.clone();
            w.spot = false;
            Some(ResourceSpec::Workload(w))
        }
        ResourceSpec::Host(h) if h.spot => {
            let mut h = h.clone();
            h.spot = false;
            Some(ResourceSpec::Host(h))
        }
        _ => None,
    }
}

impl Run<'_> {
    #[allow(clippy::unnecessary_wraps)]
    fn session(&self) -> Result<&dyn Session, EngineError> {
        Ok(&*self.session)
    }

    fn caps(&self) -> &Capabilities {
        self.eng.provider.capabilities()
    }

    /// Take and wait for a restore point of every managed database read by a service this plan
    /// changes. Providers without restore points are passed over; a failure stops the deploy.
    async fn restore_points(&self, plan: &Plan) -> Result<(), EngineError> {
        let read: std::collections::BTreeSet<&ResourceKey> = plan
            .changes()
            .filter_map(|step| match &step.spec {
                Some(ResourceSpec::Workload(w)) => Some(&w.consumes),
                _ => None,
            })
            .flatten()
            .collect();
        let existing: Vec<ResourceKey> = {
            let state = self.store.lock().await;
            read.into_iter()
                .filter(|key| {
                    state.resources.get(*key).is_some_and(|r| {
                        r.observed.is_some()
                            && matches!(&r.desired_spec, Some(ResourceSpec::Store(s))
                                if s.placement == StorePlacement::Managed
                                    && s.kind == StoreKind::Postgres)
                    })
                })
                .cloned()
                .collect()
        };
        for key in existing {
            self.restore_point(&key).await?;
        }
        Ok(())
    }

    async fn restore_point(&self, key: &ResourceKey) -> Result<(), EngineError> {
        let r = ResourceRef::from_key(key.clone());
        let session = self.session()?;
        let taken = match session
            .back_up(&r, &self.ctx(&format!("backup:{key}")))
            .await
        {
            Ok(b) => b,
            Err(e) if e.kind == ErrorKind::Unsupported => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        self.emit(EngineEvent::NodeStarted {
            key: key.clone(),
            action: "restore point".into(),
        });
        for _ in 0..self.eng.config.max_polls.saturating_mul(SLOW) {
            let all = session
                .backups(&r, &self.ctx(&format!("backups:{key}")))
                .await?;
            if all.iter().any(|b| b.id == taken.id && b.complete) {
                return Ok(());
            }
            if self.cancel.is_cancelled() {
                return Err(EngineError::Cancelled);
            }
            self.pause(self.eng.config.poll_interval).await;
        }
        Err(EngineError::Provider(ProviderError::new(
            ErrorKind::Timeout,
            format!("the restore point of {key} did not finish in time; nothing was deployed"),
        )))
    }

    async fn restore_one(&self, key: &ResourceKey, backup: &str) -> Result<(), EngineError> {
        let r = ResourceRef::from_key(key.clone());
        let session = self.session()?;
        self.emit(EngineEvent::NodeStarted {
            key: key.clone(),
            action: "restore".into(),
        });
        for _ in 0..self.eng.config.max_polls.saturating_mul(SLOW) {
            let ctx = self.patient_ctx(&format!("restore:{key}"), SLOW);
            if session.restore(&r, backup, &ctx).await? {
                self.emit(EngineEvent::NodeReady { key: key.clone() });
                return Ok(());
            }
            if self.cancel.is_cancelled() {
                return Err(EngineError::Cancelled);
            }
            self.pause(self.eng.config.poll_interval).await;
        }
        Err(EngineError::Provider(ProviderError::new(
            ErrorKind::Timeout,
            format!("the restore of {key} did not finish in time; run it again to resume"),
        )))
    }

    fn scope(&self) -> DiscoveryScope {
        DiscoveryScope {
            org_id: self.t.org_id.clone(),
            stack_id: Some(self.t.stack_id.clone()),
            env: Some(self.t.env.clone()),
        }
    }

    fn ctx(&self, what: &str) -> OpContext {
        make_ctx(self.eng, self.t, &self.op_id, &self.cancel, what)
    }

    /// A context whose deadline is `factor` times the usual one.
    fn patient_ctx(&self, what: &str, factor: u32) -> OpContext {
        let mut ctx = self.ctx(what);
        ctx.deadline = Instant::now() + self.eng.config.op_timeout * factor;
        ctx
    }

    fn emit(&self, e: EngineEvent) {
        self.eng.events.emit(e);
    }

    async fn pause(&self, d: Duration) {
        if d.is_zero() {
            tokio::task::yield_now().await;
        } else {
            tokio::select! {
                () = tokio::time::sleep(d) => {}
                () = self.cancel.cancelled() => {}
            }
        }
    }

    /// Mutate state and persist it (compare-and-swap on the serial).
    async fn mutate<R>(&self, f: impl FnOnce(&mut StackState) -> R) -> Result<R, EngineError> {
        let mut g = self.store.lock().await;
        let r = f(&mut g);
        g.updated_at = OffsetDateTime::now_utc();
        let expected = g.serial;
        let new = self
            .eng
            .backend
            .save(&self.t.state_id(), &g, expected)
            .await?;
        g.serial = new;
        Ok(r)
    }

    fn resource_ref(&self, rec: &ResourceRecord) -> ResourceRef {
        ResourceRef {
            key: rec.key.clone(),
            external_id: rec.observed.as_ref().map(|o| o.external_id.clone()),
            adopted: rec.adopted,
            provider_data: rec.observed.as_ref().map(|o| o.provider_data.clone()),
        }
    }

    async fn observe_retry(
        &self,
        r: &ResourceRef,
        what: &str,
    ) -> Result<Option<Observed>, EngineError> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match self.session()?.observe(r, &self.ctx(what)).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    if is_cancel(&e) {
                        return Err(EngineError::Cancelled);
                    }
                    match self.eng.config.retry.decide(&e, attempt, false) {
                        RetryDecision::Retry(d) => self.pause(d).await,
                        _ => return Err(EngineError::Provider(e)),
                    }
                }
            }
        }
    }

    /// `discover` with the retry policy: one unanswered read must not abort a teardown.
    async fn discover_retry(
        &self,
        scope: &DiscoveryScope,
        what: &str,
    ) -> Result<Vec<Discovered>, EngineError> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match self.session()?.discover(scope, &self.ctx(what)).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    if is_cancel(&e) {
                        return Err(EngineError::Cancelled);
                    }
                    match self.eng.config.retry.decide(&e, attempt, false) {
                        RetryDecision::Retry(d) => self.pause(d).await,
                        _ => return Err(EngineError::Provider(e)),
                    }
                }
            }
        }
    }

    // ---- task construction ----

    async fn up_tasks(&self, plan: &Plan) -> Vec<Task> {
        let state = self.store.lock().await;
        let mut tasks: Vec<Task> = Vec::new();
        let mut apply_id: HashMap<ResourceKey, usize> = HashMap::new();
        let mut delete_id: HashMap<ResourceKey, usize> = HashMap::new();
        let mut next = 0usize;
        for s in &plan.steps {
            match s.action {
                Action::Noop => {}
                Action::Create | Action::Update => {
                    apply_id.insert(s.key.clone(), next);
                    next += 1;
                }
                Action::Replace => {
                    delete_id.insert(s.key.clone(), next);
                    apply_id.insert(s.key.clone(), next + 1);
                    next += 2;
                }
                Action::Delete => {
                    delete_id.insert(s.key.clone(), next);
                    next += 1;
                }
            }
        }
        for s in &plan.steps {
            let rec = state.resources.get(&s.key);
            if let Some(&id) = delete_id.get(&s.key) {
                let mut blockers = Vec::new();
                // Dependents recorded in state must be gone (or updated) before this goes.
                for other in state.resources.values() {
                    if other.depends_on.contains(&s.key) {
                        if let Some(&d) = delete_id.get(&other.key) {
                            blockers.push(d);
                        } else if let Some(&a) = apply_id.get(&other.key) {
                            blockers.push(a);
                        }
                    }
                }
                let (resource, adopted) = rec.map_or_else(
                    || (ResourceRef::from_key(s.key.clone()), false),
                    |r| (self.resource_ref(r), r.adopted),
                );
                tasks.push(Task {
                    id,
                    key: s.key.clone(),
                    kind: TaskKind::Delete { resource, adopted },
                    blockers,
                });
            }
            if let Some(&id) = apply_id.get(&s.key) {
                let mut blockers: Vec<usize> = s
                    .depends_on
                    .iter()
                    .filter_map(|d| apply_id.get(d).copied())
                    .collect();
                if let Some(&d) = delete_id.get(&s.key) {
                    blockers.push(d);
                }
                tasks.push(Task {
                    id,
                    key: s.key.clone(),
                    kind: TaskKind::Apply { step: s.clone() },
                    blockers,
                });
            }
        }
        tasks
    }

    async fn destroy_tasks(&self, externals: &HashMap<ResourceKey, ResourceRef>) -> Vec<Task> {
        let state = self.store.lock().await;
        let recs: Vec<&ResourceRecord> = state.resources.values().collect();
        let ids: HashMap<&ResourceKey, usize> =
            recs.iter().enumerate().map(|(i, r)| (&r.key, i)).collect();
        let mut tasks = Vec::new();
        for (i, rec) in recs.iter().enumerate() {
            let mut blockers: BTreeSet<usize> = BTreeSet::new();
            for other in &recs {
                if other.key == rec.key {
                    continue;
                }
                let known_edge = other.depends_on.contains(&rec.key);
                let rank_edge = (other.lifecycle == Lifecycle::Orphaned
                    || rec.lifecycle == Lifecycle::Orphaned)
                    && other.key.kind().delete_rank() < rec.key.kind().delete_rank();
                if (known_edge || rank_edge)
                    && let Some(&j) = ids.get(&other.key)
                {
                    blockers.insert(j);
                }
            }
            let resource = externals
                .get(&rec.key)
                .cloned()
                .map(|mut r| {
                    r.adopted = rec.adopted;
                    r
                })
                .unwrap_or_else(|| self.resource_ref(rec));
            tasks.push(Task {
                id: i,
                key: rec.key.clone(),
                kind: TaskKind::Delete {
                    resource,
                    adopted: rec.adopted,
                },
                blockers: blockers.into_iter().collect(),
            });
        }
        tasks
    }

    // ---- scheduler ----

    async fn schedule(
        &self,
        tasks: Vec<Task>,
    ) -> Result<BTreeMap<usize, (ResourceKey, TaskStatus)>, EngineError> {
        let limit = self
            .eng
            .config
            .max_concurrency
            .min(usize::try_from(self.caps().max_concurrent_ops).unwrap_or(1))
            .max(1);
        let mut status: HashMap<usize, TaskStatus> = HashMap::new();
        let mut names: BTreeMap<usize, ResourceKey> = BTreeMap::new();
        let mut pending: Vec<Task> = tasks;
        pending.sort_by_key(|t| t.id);
        for t in &pending {
            names.insert(t.id, t.key.clone());
        }
        let mut running: FuturesUnordered<BoxFuture<'_, (usize, Result<NodeResult, EngineError>)>> =
            FuturesUnordered::new();
        let mut fatal: Option<EngineError> = None;
        loop {
            let stop = fatal.is_some() || self.cancel.is_cancelled();
            if !stop {
                // Propagate failures to dependents, then start whatever is ready.
                let mut i = 0;
                while i < pending.len() {
                    let blocked_by = pending[i]
                        .blockers
                        .iter()
                        .find_map(|b| match status.get(b) {
                            Some(TaskStatus::Failed(_) | TaskStatus::Skipped) => Some(*b),
                            _ => None,
                        });
                    if let Some(b) = blocked_by {
                        let task = pending.remove(i);
                        if let Some(because) = names.get(&b) {
                            self.emit(EngineEvent::NodeSkipped {
                                key: task.key.clone(),
                                because: because.clone(),
                            });
                        }
                        status.insert(task.id, TaskStatus::Skipped);
                        i = 0;
                        continue;
                    }
                    i += 1;
                }
                let mut i = 0;
                while i < pending.len() && running.len() < limit {
                    let ready = pending[i]
                        .blockers
                        .iter()
                        .all(|b| matches!(status.get(b), Some(TaskStatus::Done)));
                    if ready {
                        let task = pending.remove(i);
                        let id = task.id;
                        running.push(Box::pin(async move { (id, self.run_task(task).await) }));
                    } else {
                        i += 1;
                    }
                }
            }
            if running.is_empty() {
                break;
            }
            if let Some((id, res)) = running.next().await {
                match res {
                    Ok(NodeResult::Done) => {
                        status.insert(id, TaskStatus::Done);
                    }
                    Ok(NodeResult::Failed(m)) => {
                        status.insert(id, TaskStatus::Failed(m));
                    }
                    Err(e) => {
                        status.insert(id, TaskStatus::Failed(e.to_string()));
                        if fatal.is_none() {
                            fatal = Some(e);
                        }
                    }
                }
            }
        }
        if let Some(e) = fatal {
            return Err(e);
        }
        if self.cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        // Anything still pending is stuck behind a cycle.
        for t in pending {
            status.insert(
                t.id,
                TaskStatus::Failed("blocked by a dependency cycle".into()),
            );
        }
        Ok(names
            .into_iter()
            .map(|(id, k)| {
                let s = status.remove(&id).unwrap_or(TaskStatus::Skipped);
                (id, (k, s))
            })
            .collect())
    }

    fn up_report(
        &self,
        plan: &Plan,
        results: &BTreeMap<usize, (ResourceKey, TaskStatus)>,
    ) -> RunReport {
        // The last task of a key decides its status (apply follows delete for replaces).
        let mut by_key: BTreeMap<&ResourceKey, Vec<&TaskStatus>> = BTreeMap::new();
        for (key, st) in results.values() {
            by_key.entry(key).or_default().push(st);
        }
        let mut nodes = BTreeMap::new();
        let mut failed = 0usize;
        let mut done = 0usize;
        for s in &plan.steps {
            let status = if s.action == Action::Noop {
                NodeStatus::Unchanged
            } else {
                let sts = by_key.get(&s.key).cloned().unwrap_or_default();
                if let Some(TaskStatus::Failed(m)) =
                    sts.iter().find(|t| matches!(t, TaskStatus::Failed(_)))
                {
                    failed += 1;
                    NodeStatus::Failed(m.clone())
                } else if sts.iter().any(|t| matches!(t, TaskStatus::Skipped)) {
                    failed += 1;
                    NodeStatus::Skipped
                } else {
                    done += 1;
                    match s.action {
                        Action::Create => NodeStatus::Created,
                        Action::Update => NodeStatus::Updated,
                        Action::Replace => NodeStatus::Replaced,
                        Action::Delete => NodeStatus::Deleted,
                        Action::Noop => NodeStatus::Unchanged,
                    }
                }
            };
            nodes.insert(s.key.clone(), status);
        }
        let outcome = match (failed, done) {
            (0, _) => RunOutcome::Succeeded,
            (_, 0) => RunOutcome::Failed,
            _ => RunOutcome::PartiallyApplied,
        };
        RunReport {
            op_id: self.op_id.clone(),
            plan_digest: plan.digest.clone(),
            nodes,
            orphans: Vec::new(),
            outcome,
        }
    }

    async fn run_task(&self, task: Task) -> Result<NodeResult, EngineError> {
        match task.kind {
            TaskKind::Apply { step } => self.apply_node(&step).await,
            TaskKind::Delete { resource, adopted } => {
                self.delete_node(&task.key, &resource, adopted).await
            }
        }
    }

    async fn fail_node(
        &self,
        key: &ResourceKey,
        kind: &str,
        message: String,
    ) -> Result<NodeResult, EngineError> {
        self.mutate(|st| {
            if let Some(rec) = st.resources.get_mut(key) {
                rec.lifecycle = Lifecycle::Failed;
                rec.last_error = Some(StoredError {
                    kind: kind.to_string(),
                    message: message.clone(),
                });
            }
        })
        .await?;
        self.emit(EngineEvent::NodeFailed {
            key: key.clone(),
            message: message.clone(),
        });
        Ok(NodeResult::Failed(message))
    }

    // ---- apply ----

    #[allow(clippy::too_many_lines)]
    async fn apply_node(&self, step: &PlanStep) -> Result<NodeResult, EngineError> {
        let key = &step.key;
        let Some(spec) = step.spec.clone() else {
            return Ok(NodeResult::Failed("plan step has no spec".into()));
        };
        self.emit(EngineEvent::NodeStarted {
            key: key.clone(),
            action: format!("{:?}", step.action).to_lowercase(),
        });
        let ownership = self.caps().ownership_for(key.kind());
        let adopted = spec.adopted_id().is_some();
        let shared = spec.is_shared();

        // Write-ahead intent, before the first cloud call.
        let (prior, deps) = self
            .mutate(|st| {
                let rec = st
                    .resources
                    .entry(key.clone())
                    .or_insert_with(|| ResourceRecord {
                        key: key.clone(),
                        lifecycle: Lifecycle::Intent,
                        spec_hash: String::new(),
                        desired_spec: None,
                        observed: None,
                        depends_on: Vec::new(),
                        ownership,
                        adopted,
                        shared,
                        op_id: None,
                        fallback_used: false,
                        last_error: None,
                    });
                rec.lifecycle = if rec.observed.is_some() {
                    Lifecycle::Updating
                } else {
                    Lifecycle::Intent
                };
                rec.spec_hash.clone_from(&step.spec_hash);
                rec.desired_spec = Some(spec.clone());
                rec.depends_on.clone_from(&step.depends_on);
                rec.ownership = ownership;
                rec.adopted = adopted;
                rec.shared = shared;
                rec.op_id = Some(self.op_id.clone());
                rec.last_error = None;
                let prior = rec.observed.clone();
                let deps: BTreeMap<ResourceKey, Option<Observed>> = step
                    .depends_on
                    .iter()
                    .map(|d| {
                        (
                            d.clone(),
                            st.resources.get(d).and_then(|r| r.observed.clone()),
                        )
                    })
                    .collect();
                (prior, deps)
            })
            .await?;
        let mut dependencies = BTreeMap::new();
        for (d, o) in deps {
            match o {
                Some(o) => {
                    dependencies.insert(d, o);
                }
                None => {
                    return self
                        .fail_node(
                            key,
                            "dependency",
                            format!("dependency {d} has no observed state"),
                        )
                        .await;
                }
            }
        }

        // Apply, with retries and the one planner-declared fallback.
        let runtime_secrets = match self.eng.runtime_secrets(&self.t.stack_id, &spec).await {
            Ok(s) => s,
            Err(m) => return self.fail_node(key, "secret_resolve", m).await,
        };
        let mut current = spec.clone();
        let mut fell_back = false;
        let mut attempt = 0u32;
        let outcome = loop {
            attempt += 1;
            let req = ApplyRequest {
                key: key.clone(),
                spec: current.clone(),
                spec_hash: step.spec_hash.clone(),
                marker: self.t.marker_base().for_resource(key, shared),
                prior: prior.clone(),
                dependencies: dependencies.clone(),
                runtime_secrets: runtime_secrets.clone(),
            };
            match self
                .session()?
                .apply(
                    &req,
                    &self.patient_ctx(
                        &format!("apply:{key}"),
                        patience(&current).max(self.eng.provider.patience(&current)),
                    ),
                )
                .await
            {
                Ok(o) => break o,
                Err(e) => {
                    if is_cancel(&e) {
                        return Err(EngineError::Cancelled);
                    }
                    let can_fall_back = !fell_back && fallback_spec(&current).is_some();
                    match self.eng.config.retry.decide(&e, attempt, can_fall_back) {
                        RetryDecision::Retry(d) => {
                            self.emit(EngineEvent::NodeRetry {
                                key: key.clone(),
                                attempt,
                                kind: e.kind.name().to_string(),
                            });
                            self.pause(d).await;
                        }
                        RetryDecision::Fallback => {
                            if let Some(f) = fallback_spec(&current) {
                                current = f;
                            }
                            fell_back = true;
                            attempt = 0;
                            self.emit(EngineEvent::NodeFallback { key: key.clone() });
                        }
                        RetryDecision::Fail => {
                            return self.fail_node(key, e.kind.name(), e.to_string()).await;
                        }
                    }
                }
            }
        };

        // Record what exists before anything else can go wrong.
        let mut obs = outcome.observed.clone();
        self.mutate(|st| {
            if let Some(rec) = st.resources.get_mut(key) {
                rec.observed = Some(obs.clone());
                rec.fallback_used = fell_back;
                rec.lifecycle = if prior.is_some() {
                    Lifecycle::Updating
                } else {
                    Lifecycle::Creating
                };
            }
        })
        .await?;
        if !outcome.secrets.is_empty()
            && let Err(msg) = self
                .eng
                .secrets
                .store(&self.t.stack_id, key, &outcome.secrets)
        {
            return self.fail_node(key, "secret_store", msg).await;
        }

        // Poll until the object settles.
        let r = ResourceRef {
            key: key.clone(),
            external_id: Some(obs.external_id.clone()),
            adopted,
            provider_data: Some(obs.provider_data.clone()),
        };
        let mut polls = 0u32;
        while !obs.status.is_terminal() {
            polls += 1;
            if polls
                > self
                    .eng
                    .config
                    .max_polls
                    .saturating_mul(patience(&current).max(self.eng.provider.patience(&current)))
            {
                return self
                    .fail_node(
                        key,
                        "timeout",
                        "resource did not become ready in time".into(),
                    )
                    .await;
            }
            self.pause(self.eng.config.poll_interval).await;
            match self.observe_retry(&r, &format!("poll:{key}")).await? {
                Some(o) => obs = o,
                None => {
                    return self
                        .fail_node(
                            key,
                            "vanished",
                            "resource disappeared while being created".into(),
                        )
                        .await;
                }
            }
        }
        if let scale0_provider_sdk::Status::Failed { reason } = &obs.status {
            let reason = reason.clone();
            self.mutate(|st| {
                if let Some(rec) = st.resources.get_mut(key) {
                    rec.observed = Some(obs.clone());
                }
            })
            .await?;
            return self
                .fail_node(key, "provider_reported_failure", reason)
                .await;
        }

        // Policy: never trust the provider's word on privacy or ownership.
        let org = self.t.org_id.to_string();
        let expect = Expect {
            key,
            spec: &spec,
            spec_hash: &step.spec_hash,
            stack: &self.t.stack_id,
            org: &org,
            env: &self.t.env,
            ownership,
            adopted,
        };
        if let Err(v) = check_observed(&expect, &obs) {
            self.emit(EngineEvent::PolicyViolation {
                key: key.clone(),
                message: v.0.clone(),
            });
            self.mutate(|st| {
                if let Some(rec) = st.resources.get_mut(key) {
                    rec.observed = Some(obs.clone());
                }
            })
            .await?;
            return self.fail_node(key, "policy_violation", v.0).await;
        }

        self.mutate(|st| {
            if let Some(rec) = st.resources.get_mut(key) {
                rec.observed = Some(obs.clone());
                rec.lifecycle = Lifecycle::Ready;
                rec.last_error = None;
            }
        })
        .await?;
        self.emit(EngineEvent::NodeReady { key: key.clone() });
        Ok(NodeResult::Done)
    }

    // ---- delete ----

    async fn delete_node(
        &self,
        key: &ResourceKey,
        resource: &ResourceRef,
        adopted: bool,
    ) -> Result<NodeResult, EngineError> {
        self.emit(EngineEvent::NodeStarted {
            key: key.clone(),
            action: "delete".into(),
        });
        if adopted {
            // Bring-your-own: stop tracking, never touch it.
            self.mutate(|st| {
                st.resources.remove(key);
            })
            .await?;
            self.emit(EngineEvent::NodeDeleted { key: key.clone() });
            return Ok(NodeResult::Done);
        }
        let shared = self
            .store
            .lock()
            .await
            .resources
            .get(key)
            .is_some_and(|r| r.shared);
        self.mutate(|st| {
            if let Some(rec) = st.resources.get_mut(key) {
                if rec.lifecycle != Lifecycle::Orphaned {
                    rec.lifecycle = Lifecycle::Deleting;
                }
                rec.op_id = Some(self.op_id.clone());
            }
        })
        .await?;
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            match self
                .session()?
                .delete(resource, &self.patient_ctx(&format!("delete:{key}"), SLOW))
                .await
            {
                Ok(()) => break,
                Err(e) => {
                    if is_cancel(&e) {
                        return Err(EngineError::Cancelled);
                    }
                    match self.eng.config.retry.decide(&e, attempt, false) {
                        RetryDecision::Retry(d) => {
                            self.emit(EngineEvent::NodeRetry {
                                key: key.clone(),
                                attempt,
                                kind: e.kind.name().to_string(),
                            });
                            self.pause(d).await;
                        }
                        _ => return self.fail_node(key, e.kind.name(), e.to_string()).await,
                    }
                }
            }
        }
        let mut polls = 0u32;
        loop {
            match self.observe_retry(resource, &format!("gone:{key}")).await? {
                None => break,
                Some(o) => {
                    // A shared object that others still use is preserved: we only left its owners.
                    let preserved = shared
                        && o.marker.as_ref().is_some_and(|m| {
                            !m.shared_by.is_empty() && !m.shared_by.contains(&self.t.stack_id)
                        });
                    if preserved {
                        break;
                    }
                }
            }
            polls += 1;
            if polls > self.eng.config.max_polls {
                return self
                    .fail_node(key, "timeout", "resource still exists after delete".into())
                    .await;
            }
            self.pause(self.eng.config.poll_interval).await;
        }
        self.mutate(|st| {
            st.resources.remove(key);
        })
        .await?;
        self.emit(EngineEvent::NodeDeleted { key: key.clone() });
        Ok(NodeResult::Done)
    }
}

impl From<StateError> for NodeResult {
    fn from(e: StateError) -> Self {
        Self::Failed(e.to_string())
    }
}
