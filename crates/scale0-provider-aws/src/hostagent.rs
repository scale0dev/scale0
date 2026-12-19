// SPDX-License-Identifier: BUSL-1.1
//! The agent that runs on an AWS host: it applies what the provider writes into the S3
//! channel with the *same Docker provider code* as local mode, answers in `observed/`, and
//! proves liveness with a heartbeat. Secrets are generated here (by the Docker provider)
//! and never leave the host (ADR-0023).

use crate::channel::{
    Answer, AnswerError, Desired, HostConfig, Intent, Outcome, answer_key, desired_key,
    heartbeat_key, host_root, now_ms, object_id,
};
use crate::error::from_sdk;
use aws_sdk_s3::Client;
use scale0_provider_docker::{BackendError, ContainerBackend, DockerConfig, DockerProvider};
use scale0_provider_sdk::{
    ApplyRequest, AuthSpec, Connection, ErrorKind, Exposure, MarkerBase, NetworkSpec, Observed,
    OpContext, OrgId, OwnershipMarker, Provider, ProviderData, ProviderError, ProviderId,
    ResourceKey, ResourceKind, ResourceRef, ResourceSpec, Session, StackId, Status, TraceFields,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const ACTIVE_POLL: Duration = Duration::from_secs(3);
const IDLE_POLL: Duration = Duration::from_secs(15);
const ACTIVE_WINDOW: Duration = Duration::from_secs(120);
const HEARTBEAT_EVERY: Duration = Duration::from_secs(30);
const REFRESH_EVERY: Duration = Duration::from_secs(20);
const BUSY_REFRESH_EVERY: Duration = Duration::from_secs(2);
const OP_BUDGET: Duration = Duration::from_secs(900);

fn rank(kind: ResourceKind) -> u8 {
    match kind {
        ResourceKind::Volume => 0,
        ResourceKind::Store => 1,
        ResourceKind::Workload => 2,
        ResourceKind::Ingress => 3,
        _ => 4,
    }
}

/// The agent. Build with [`HostAgent::start`], drive with [`HostAgent::run`].
#[derive(Default)]
struct Counters {
    puts: AtomicU64,
    gets: AtomicU64,
    lists: AtomicU64,
}

pub struct HostAgent {
    counters: Counters,
    started_ms: i64,
    cfg: HostConfig,
    s3: Client,
    session: Box<dyn Session>,
    /// object id → etag of the desired object last processed.
    seen: BTreeMap<String, String>,
    /// resources this process applied → what the Docker provider reported.
    applied: BTreeMap<ResourceKey, Observed>,
    last_change: Instant,
    key: crate::sealed::HostKey,
}

/// Where the host key lives (created on first start, mode 0600).
const KEY_PATH: &str = "/etc/scale0/agent.key";

/// Load the persisted host key, or create it. When the path is not writable (tests, desktops) the key
/// stays in memory for this process, which is safe: a new process simply publishes a new public key.
async fn load_or_create_key() -> crate::sealed::HostKey {
    if let Ok(b) = tokio::fs::read(KEY_PATH).await
        && let Ok(k) = crate::sealed::HostKey::from_bytes(&b)
    {
        return k;
    }
    let k = crate::sealed::HostKey::generate();
    if tokio::fs::write(KEY_PATH, k.to_bytes()).await.is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ =
                tokio::fs::set_permissions(KEY_PATH, std::fs::Permissions::from_mode(0o600)).await;
        }
    }
    k
}

impl HostAgent {
    /// Connects the local Docker provider for the host's tenant.
    ///
    /// # Errors
    /// When the container engine is not reachable.
    pub async fn start(
        cfg: HostConfig,
        s3: Client,
        backend: Arc<dyn ContainerBackend>,
    ) -> Result<Self, ProviderError> {
        let provider = DockerProvider::new(
            backend,
            DockerConfig {
                context_root: std::path::PathBuf::from("/var/lib/scale0"),
                ..DockerConfig::default()
            },
        );
        let op = op_for(&cfg, "connect");
        let session = provider
            .connect(
                &Connection {
                    provider: ProviderId::new("docker"),
                    region: "local".into(),
                    auth: AuthSpec::Ambient,
                    hosted: false,
                },
                &op,
            )
            .await?;
        Ok(Self {
            counters: Counters::default(),
            started_ms: now_ms(),
            cfg,
            s3,
            session,
            seen: BTreeMap::new(),
            applied: BTreeMap::new(),
            last_change: Instant::now(),
            key: load_or_create_key().await,
        })
    }

    /// Main loop; returns when `cancel` fires.
    pub async fn run(mut self, cancel: CancellationToken) {
        let mut last_beat: Option<Instant> = None;
        let mut last_refresh = Instant::now();
        loop {
            if last_beat.is_none_or(|t| t.elapsed() >= HEARTBEAT_EVERY) {
                match self.heartbeat().await {
                    Ok(()) => last_beat = Some(Instant::now()),
                    Err(e) => tracing::warn!(error = %e, "heartbeat failed"),
                }
            }
            match self.tick().await {
                Ok(true) => self.last_change = Instant::now(),
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, "channel poll failed"),
            }
            let busy = self.applied.values().any(|o| !o.status.is_terminal());
            if last_refresh.elapsed()
                >= if busy {
                    BUSY_REFRESH_EVERY
                } else {
                    REFRESH_EVERY
                }
            {
                last_refresh = Instant::now();
                if let Err(e) = self.refresh().await {
                    tracing::warn!(error = %e, "status refresh failed");
                }
            }
            let wait = if self.last_change.elapsed() < ACTIVE_WINDOW {
                ACTIVE_POLL
            } else {
                IDLE_POLL
            };
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    async fn heartbeat(&self) -> Result<(), ProviderError> {
        let body = serde_json::to_vec(&crate::channel::Heartbeat {
            at_ms: now_ms(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            s3_puts: self.counters.puts.load(Ordering::Relaxed),
            s3_gets: self.counters.gets.load(Ordering::Relaxed),
            s3_lists: self.counters.lists.load(Ordering::Relaxed),
            started_ms: self.started_ms,
            org_id: self.cfg.org_id.clone(),
            stack_id: self.cfg.stack_id.clone(),
            env: self.cfg.env.clone(),
            host_key: self.cfg.host_key.clone(),
            pubkey: self.key.public_b64(),
        })
        .map_err(|e| ProviderError::internal(e.to_string()))?;
        self.put(&heartbeat_key(&self.cfg.prefix, &self.cfg.host_id), body)
            .await
    }

    async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), ProviderError> {
        self.counters.puts.fetch_add(1, Ordering::Relaxed);
        self.s3
            .put_object()
            .bucket(&self.cfg.bucket)
            .key(key)
            .content_type("application/json")
            .body(body.into())
            .send()
            .await
            .map(|_| ())
            .map_err(|e| from_sdk("s3:PutObject", &e))
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, ProviderError> {
        self.counters.gets.fetch_add(1, Ordering::Relaxed);
        let o = self
            .s3
            .get_object()
            .bucket(&self.cfg.bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| from_sdk("s3:GetObject", &e))?;
        o.body
            .collect()
            .await
            .map(|b| b.into_bytes().to_vec())
            .map_err(|e| ProviderError::new(ErrorKind::Transient, e.to_string()))
    }

    /// One poll; returns whether anything was processed.
    async fn tick(&mut self) -> Result<bool, ProviderError> {
        let root = format!("{}desired/", host_root(&self.cfg.prefix, &self.cfg.host_id));
        let mut pending: Vec<(String, Desired, String)> = Vec::new();
        let mut token: Option<String> = None;
        loop {
            self.counters.lists.fetch_add(1, Ordering::Relaxed);
            let page = self
                .s3
                .list_objects_v2()
                .bucket(&self.cfg.bucket)
                .prefix(&root)
                .set_continuation_token(token.clone())
                .send()
                .await
                .map_err(|e| from_sdk("s3:ListObjectsV2", &e))?;
            for o in page.contents() {
                let (Some(key), Some(etag)) = (o.key(), o.e_tag()) else {
                    continue;
                };
                let id = key
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .trim_end_matches(".json")
                    .to_string();
                if self.seen.get(&id).map(String::as_str) == Some(etag) {
                    continue;
                }
                let bytes = self.get(key).await?;
                match serde_json::from_slice::<Desired>(&bytes) {
                    Ok(d) => pending.push((id, d, etag.to_string())),
                    Err(e) => tracing::warn!(object = %id, error = %e, "unreadable desired object"),
                }
            }
            token = page.next_continuation_token().map(str::to_string);
            if token.is_none() {
                break;
            }
        }
        // Dependencies first; deletions after applies of their dependents are already ordered
        // by the provider, which waits for each answer before sending the next.
        pending.sort_by_key(|(_, d, _)| (rank(d.key.kind()), d.seq));
        let any = !pending.is_empty();
        for (id, d, etag) in pending {
            let answer = self.process(&d).await;
            self.put_answer(&answer).await?;
            self.seen.insert(id, etag);
        }
        Ok(any)
    }

    async fn put_answer(&self, a: &Answer) -> Result<(), ProviderError> {
        let body = serde_json::to_vec(a).map_err(|e| ProviderError::internal(e.to_string()))?;
        self.put(
            &answer_key(&self.cfg.prefix, &self.cfg.host_id, &a.key),
            body,
        )
        .await
    }

    async fn process(&mut self, d: &Desired) -> Answer {
        let op = op_for(&self.cfg, &d.spec_hash);
        let result = match d.intent {
            Intent::Apply => self.apply(d, &op).await.map(Some),
            Intent::Delete => self.delete(d, &op).await.map(|()| None),
        };
        match result {
            Ok(observed) => {
                if let Some(o) = &observed {
                    self.applied.insert(d.key.clone(), o.clone());
                } else {
                    self.applied.remove(&d.key);
                }
                Answer {
                    key: d.key.clone(),
                    spec_hash: d.spec_hash.clone(),
                    outcome: if observed.is_some() {
                        Outcome::Applied
                    } else {
                        Outcome::Deleted
                    },
                    observed,
                    error: None,
                    at_ms: now_ms(),
                }
            }
            Err(e) => {
                tracing::warn!(resource = %d.key, error = %e, "apply failed");
                Answer {
                    key: d.key.clone(),
                    spec_hash: d.spec_hash.clone(),
                    outcome: Outcome::Failed,
                    observed: None,
                    error: Some(AnswerError {
                        kind: e.kind.clone(),
                        message: e.message.clone(),
                    }),
                    at_ms: now_ms(),
                }
            }
        }
    }

    async fn apply(&mut self, d: &Desired, op: &OpContext) -> Result<Observed, ProviderError> {
        let spec = d
            .spec
            .clone()
            .ok_or_else(|| ProviderError::internal("apply intent without a spec"))?;
        let mut deps = BTreeMap::new();
        for dep in spec.dependencies() {
            deps.insert(dep.clone(), self.dependency(&dep, d, op).await?);
        }
        let runtime_secrets = match &d.sealed {
            Some(s) => self.key.open(s).map_err(|e| {
                ProviderError::new(ErrorKind::Internal, format!("sealed secrets: {e}"))
            })?,
            None => BTreeMap::new(),
        };
        let req = ApplyRequest {
            key: d.key.clone(),
            spec,
            spec_hash: d.spec_hash.clone(),
            marker: d.marker.clone(),
            prior: self.applied.get(&d.key).cloned(),
            dependencies: deps,
            runtime_secrets,
        };
        Ok(self.session.apply(&req, op).await?.observed)
    }

    async fn delete(&mut self, d: &Desired, op: &OpContext) -> Result<(), ProviderError> {
        let known = self.applied.get(&d.key);
        self.session
            .delete(
                &ResourceRef {
                    key: d.key.clone(),
                    external_id: known.map(|o| o.external_id.clone()),
                    adopted: false,
                    provider_data: known.map(|o| o.provider_data.clone()),
                },
                op,
            )
            .await
    }

    /// What the Docker provider needs to know about a dependency. AWS-level resources
    /// (network, host, registry) have a host-local stand-in.
    async fn dependency(
        &mut self,
        dep: &ResourceKey,
        d: &Desired,
        op: &OpContext,
    ) -> Result<Observed, ProviderError> {
        match dep.kind() {
            ResourceKind::Network => {
                let mut marker = d.marker.clone();
                marker.resource_key = dep.clone();
                let req = ApplyRequest {
                    key: dep.clone(),
                    spec: ResourceSpec::Network(NetworkSpec {
                        name: dep.name().to_string(),
                        cidr: None,
                        shared: false,
                        adopt: None,
                        multi_zone: false,
                    }),
                    spec_hash: "host-network".into(),
                    marker,
                    prior: None,
                    dependencies: BTreeMap::new(),
                    runtime_secrets: BTreeMap::new(),
                };
                Ok(self.session.apply(&req, op).await?.observed)
            }
            ResourceKind::Host | ResourceKind::Registry => Ok(Observed {
                key: dep.clone(),
                external_id: self.cfg.host_id.clone(),
                status: Status::Ready,
                spec_hash: String::new(),
                exposure: Exposure::Private,
                outputs: scale0_provider_sdk::Outputs::default(),
                provider_data: ProviderData {
                    schema_version: 1,
                    value: serde_json::json!({ "name": self.cfg.host_id }),
                },
                marker: None,
            }),
            _ => {
                if let Some(o) = self.applied.get(dep) {
                    return Ok(o.clone());
                }
                let a = self
                    .read_answer(dep)
                    .await?
                    .and_then(|a| a.observed)
                    .ok_or_else(|| {
                        ProviderError::new(
                            ErrorKind::DependencyViolation,
                            format!("dependency {dep} is not applied on this host"),
                        )
                    })?;
                Ok(a)
            }
        }
    }

    async fn read_answer(&self, key: &ResourceKey) -> Result<Option<Answer>, ProviderError> {
        match self
            .get(&answer_key(&self.cfg.prefix, &self.cfg.host_id, key))
            .await
        {
            Ok(b) => Ok(serde_json::from_slice(&b).ok()),
            Err(e) if matches!(e.kind, ErrorKind::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Re-observes what this process applied and republishes answers whose status changed
    /// (for example a container the runtime put to sleep).
    async fn refresh(&mut self) -> Result<(), ProviderError> {
        let op = op_for(&self.cfg, "refresh");
        let keys: Vec<ResourceKey> = self.applied.keys().cloned().collect();
        for key in keys {
            let Some(prev) = self.applied.get(&key).cloned() else {
                continue;
            };
            let now = self
                .session
                .observe(
                    &ResourceRef {
                        key: key.clone(),
                        external_id: Some(prev.external_id.clone()),
                        adopted: false,
                        provider_data: Some(prev.provider_data.clone()),
                    },
                    &op,
                )
                .await?;
            if let Some(now) = now
                && (now.status != prev.status || now.outputs != prev.outputs)
            {
                let answer = Answer {
                    key: key.clone(),
                    spec_hash: prev.spec_hash.clone(),
                    outcome: Outcome::Applied,
                    observed: Some(now.clone()),
                    error: None,
                    at_ms: now_ms(),
                };
                self.put_answer(&answer).await?;
                self.applied.insert(key, now);
            }
        }
        Ok(())
    }
}

fn op_for(cfg: &HostConfig, token: &str) -> OpContext {
    OpContext {
        cancel: CancellationToken::new(),
        deadline: Instant::now() + OP_BUDGET,
        trace: TraceFields {
            stack_id: cfg.stack_id.clone(),
            provider: "aws-host".into(),
            region: cfg.region.clone(),
            op_id: format!("agent-{}", token.chars().take(12).collect::<String>()),
        },
        marker: MarkerBase {
            org_id: OrgId::new(cfg.org_id.clone()),
            stack_id: StackId::new(cfg.stack_id.clone()),
            env: cfg.env.clone(),
        },
        idempotency_token: token.to_string(),
    }
}

/// Convenience for the binary: map a backend error to the provider vocabulary.
#[must_use]
pub fn backend_error(e: &BackendError) -> ProviderError {
    ProviderError::new(ErrorKind::Unsupported, e.to_string())
}

#[allow(dead_code)]
fn _keep(_: OwnershipMarker, _: &str) {
    let _ = (desired_key, object_id);
}
