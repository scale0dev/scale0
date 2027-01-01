// SPDX-License-Identifier: BUSL-1.1
//! The Docker provider: [`Provider`] and [`Session`] over a [`ContainerBackend`].

use crate::backend::{
    BackendError, ContainerBackend, ContainerSpec, Health, HealthSpec, Labels, NetworkDef, ObjInfo,
    ObjKind, RunState,
};
use crate::build::hash_context;
use crate::names::{self, Scope};
use async_trait::async_trait;
use scale0_provider_sdk::{
    AccountInfo, ApiVersion, ApplyOutcome, ApplyRequest, AuthSpec, Branching, Capabilities,
    ColdStartClass, Confidence, Connection, CostEstimate, CostLine, CostRequest, Discovered,
    DiscoveryScope, ErrorKind, Exposure, GeneratedSecret, ImageSource, IngressSupport, Lifecycle,
    NetworkSupport, Observed, OpContext, OrgId, Outputs, OwnershipMarker, PreflightCheck,
    PreflightReport, PreflightRequest, Provider, ProviderData, ProviderError, ProviderId,
    ResourceKey, ResourceKind, ResourceRef, ResourceSpec, ScaleToZero, SecretValue, Session,
    StackId, Status, StoreSpec, StoreSupport, WorkloadSpec,
};
use scale0_spec::{ComputeModel, StoreKind};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

/// Provider id.
pub const DOCKER_PROVIDER_ID: &str = "docker";
/// Version of the `ProviderData` this provider writes.
pub const DATA_VERSION: u32 = 1;

const PG_USER: &str = "app";
const PG_DB: &str = "app";

/// Provider configuration.
#[derive(Debug, Clone)]
pub struct DockerConfig {
    /// Directory `build` contexts are relative to (the project root).
    pub context_root: PathBuf,
    /// Seconds a container gets to stop gracefully.
    pub stop_grace_secs: u64,
    /// Measured cold-start class (DOK-011): `SubSecond`, p95 192 ms over 30 wakes.
    pub cold_start: ColdStartClass,
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self {
            context_root: PathBuf::from("."),
            stop_grace_secs: 10,
            cold_start: ColdStartClass::SubSecond,
        }
    }
}

/// Honest capabilities of the Docker provider.
#[must_use]
pub fn capabilities(cold_start: ColdStartClass) -> Capabilities {
    let mut stores = BTreeMap::new();
    stores.insert(StoreKind::Postgres, StoreSupport::SelfHostedOnHost);
    stores.insert(StoreKind::Redis, StoreSupport::SelfHostedOnHost);
    let mut immutable = BTreeMap::new();
    immutable.insert(
        ResourceKind::Network,
        ["shared", "adopt"].into_iter().map(String::from).collect(),
    );
    immutable.insert(
        ResourceKind::Volume,
        ["name", "size_mb", "attach_to"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    immutable.insert(
        ResourceKind::Store,
        ["kind"].into_iter().map(String::from).collect(),
    );
    Capabilities {
        compute_models: [ComputeModel::HostAgent].into(),
        stores,
        gpu: None,
        spot: false,
        network: NetworkSupport {
            isolated: true,
            shared_mesh: true,
            adopt_existing: true,
            multi_zone: false,
        },
        ingress: IngressSupport::HostProxy,
        volumes: true,
        password: false,
        registry: false,
        scale_to_zero: ScaleToZero::ContainerLevel,
        cold_start,
        ownership: BTreeMap::new(),
        db_branching: Branching::None,
        regions: Some(["local".to_string()].into()),
        max_concurrent_ops: 4,
        immutable_fields: immutable,
    }
}

/// The local Docker provider.
#[derive(Clone)]
pub struct DockerProvider {
    backend: Arc<dyn ContainerBackend>,
    caps: Arc<Capabilities>,
    config: Arc<DockerConfig>,
}

impl DockerProvider {
    /// A provider over `backend`.
    #[must_use]
    pub fn new(backend: Arc<dyn ContainerBackend>, config: DockerConfig) -> Self {
        Self {
            backend,
            caps: Arc::new(capabilities(config.cold_start)),
            config: Arc::new(config),
        }
    }
}

fn map_err(e: BackendError) -> ProviderError {
    match e {
        BackendError::NotFound(m) => ProviderError::new(ErrorKind::NotFound, m),
        BackendError::Conflict(m) => ProviderError::new(ErrorKind::Conflict, m),
        BackendError::Unavailable(m) => ProviderError::new(
            ErrorKind::Transient,
            format!("container engine unavailable ({m}); is Docker running?"),
        ),
        BackendError::Invalid(m) => ProviderError::new(ErrorKind::InvalidSpec, m),
        BackendError::Other(m) => ProviderError::internal(m),
        BackendError::Provider(p) => p,
    }
}

#[async_trait]
impl Provider for DockerProvider {
    fn id(&self) -> ProviderId {
        ProviderId::new(DOCKER_PROVIDER_ID)
    }

    fn api_version(&self) -> ApiVersion {
        scale0_provider_sdk::API_VERSION
    }

    fn capabilities(&self) -> &Capabilities {
        &self.caps
    }

    fn provider_data_version(&self) -> u32 {
        DATA_VERSION
    }

    async fn connect(
        &self,
        conn: &Connection,
        op: &OpContext,
    ) -> Result<Box<dyn Session>, ProviderError> {
        if conn.provider.as_str() != DOCKER_PROVIDER_ID {
            return Err(ProviderError::new(
                ErrorKind::InvalidSpec,
                "connection is for a different provider",
            ));
        }
        match &conn.auth {
            AuthSpec::Ambient => {
                if conn.hosted {
                    return Err(ProviderError::new(
                        ErrorKind::Unauthenticated,
                        "ambient credentials are not allowed in hosted mode",
                    ));
                }
            }
            _ => {
                return Err(ProviderError::new(
                    ErrorKind::Unsupported,
                    "the docker provider only supports ambient (local socket) access",
                ));
            }
        }
        op.guard(async { self.backend.ping().await.map_err(map_err) })
            .await?;
        tracing::info!(
            provider = DOCKER_PROVIDER_ID,
            stack_id = %op.trace.stack_id,
            region = %op.trace.region,
            op_id = %op.trace.op_id,
            "connected"
        );
        Ok(Box::new(DockerSession {
            backend: Arc::clone(&self.backend),
            caps: Arc::clone(&self.caps),
            config: Arc::clone(&self.config),
            org: op.marker.org_id.clone(),
        }))
    }
}

/// Session bound to one tenant.
pub struct DockerSession {
    backend: Arc<dyn ContainerBackend>,
    caps: Arc<Capabilities>,
    config: Arc<DockerConfig>,
    org: OrgId,
}

/// The primary object of a resource and what is known about its sharing.
struct Located {
    primary: ObjInfo,
    members: Vec<StackId>,
}

fn container_kind(kind: ResourceKind) -> Option<ObjKind> {
    match kind {
        ResourceKind::Network => Some(ObjKind::Network),
        ResourceKind::Workload | ResourceKind::Store => Some(ObjKind::Container),
        ResourceKind::Host | ResourceKind::Volume | ResourceKind::Ingress => Some(ObjKind::Volume),
        ResourceKind::Registry | ResourceKind::Secret => None,
    }
}

fn wants_running(labels: &Labels) -> bool {
    match labels.get(names::L_KIND).map(String::as_str) {
        Some("store") => true,
        Some("workload") => labels
            .get(names::L_MIN_REPLICAS)
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|n| n > 0),
        _ => false,
    }
}

fn status_of(info: &ObjInfo) -> Status {
    if info.kind != ObjKind::Container {
        return Status::Ready;
    }
    let wanted = wants_running(&info.labels);
    match info.state {
        RunState::Running => match info.health {
            Health::Starting => Status::Creating,
            Health::Unhealthy => Status::Failed {
                reason: "health check is failing".into(),
            },
            Health::Healthy | Health::None => Status::Ready,
        },
        RunState::Created => {
            if wanted {
                Status::Creating
            } else {
                Status::Stopped
            }
        }
        RunState::Exited => match info.exit_code {
            Some(code) if wanted && code != 0 => Status::Failed {
                reason: format!("exited with status {code}"),
            },
            _ => Status::Stopped,
        },
    }
}

fn outputs_of(info: &ObjInfo, key: &ResourceKey) -> Outputs {
    let mut out = Outputs::default();
    match key.kind() {
        ResourceKind::Network => {
            out.endpoints.insert("internal".into(), info.name.clone());
        }
        ResourceKind::Workload | ResourceKind::Store => {
            if let (Some(alias), Some(port)) = (
                info.labels.get(names::L_ALIAS),
                info.labels.get(names::L_PORT),
            ) {
                out.endpoints
                    .insert("internal".into(), format!("{alias}:{port}"));
                if key.kind() == ResourceKind::Store {
                    let prefix = names::env_prefix(key.name());
                    out.env.insert(format!("{prefix}_HOST"), alias.clone());
                    out.env.insert(format!("{prefix}_PORT"), port.clone());
                    out.secret_names.push("password".into());
                }
            }
        }
        _ => {}
    }
    out
}

fn provider_data(name: &str) -> ProviderData {
    ProviderData {
        schema_version: DATA_VERSION,
        value: serde_json::json!({ "name": name }),
    }
}

fn dep_name(req: &ApplyRequest, key: &ResourceKey) -> Result<String, ProviderError> {
    req.dependencies
        .get(key)
        .and_then(|o| o.provider_data.value.get("name"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| {
            ProviderError::new(
                ErrorKind::InvalidSpec,
                format!("dependency {key} was not provided"),
            )
            .for_resource(&req.key)
        })
}

fn random_hex() -> Result<String, ProviderError> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw)
        .map_err(|e| ProviderError::internal(format!("entropy unavailable: {e}")))?;
    Ok(hex::encode(raw))
}

struct StoreImage {
    image: String,
    port: u16,
    data_path: &'static str,
}

fn store_image(s: &StoreSpec) -> Result<StoreImage, ProviderError> {
    match s.kind {
        StoreKind::Postgres => Ok(StoreImage {
            image: format!(
                "postgres:{}-alpine",
                s.version.clone().unwrap_or_else(|| "18".into())
            ),
            port: 5432,
            data_path: "/var/lib/postgresql",
        }),
        StoreKind::Redis => Ok(StoreImage {
            image: format!(
                "redis:{}-alpine",
                s.version.clone().unwrap_or_else(|| "7".into())
            ),
            port: 6379,
            data_path: "/data",
        }),
        other => Err(ProviderError::new(
            ErrorKind::Unsupported,
            format!("{other:?} stores are not supported"),
        )),
    }
}

impl DockerSession {
    async fn be<T>(
        &self,
        op: &OpContext,
        fut: impl Future<Output = Result<T, BackendError>>,
    ) -> Result<T, ProviderError> {
        op.guard(async { fut.await.map_err(map_err) }).await
    }

    fn check_tenant(&self, op: &OpContext) -> Result<(), ProviderError> {
        if op.marker.org_id == self.org {
            Ok(())
        } else {
            Err(ProviderError::new(
                ErrorKind::PermissionDenied {
                    missing: vec!["docker:AccessOtherTenant".into()],
                },
                "session is scoped to a different organization",
            ))
        }
    }

    async fn members(
        &self,
        op: &OpContext,
        org: &OrgId,
        key: &ResourceKey,
    ) -> Result<Vec<StackId>, ProviderError> {
        let key_s = key.to_string();
        let found = self
            .be(
                op,
                self.backend.list(
                    ObjKind::Volume,
                    &[
                        (names::L_ROLE, names::ROLE_MEMBER),
                        (names::L_ORG, org.as_str()),
                        (names::L_MEMBER_OF, key_s.as_str()),
                    ],
                ),
            )
            .await?;
        let mut stacks: Vec<StackId> = found
            .iter()
            .filter_map(|o| {
                o.labels
                    .get(names::L_STACK)
                    .map(|s| StackId::new(s.clone()))
            })
            .collect();
        stacks.sort();
        stacks.dedup();
        Ok(stacks)
    }

    async fn locate(
        &self,
        op: &OpContext,
        key: &ResourceKey,
    ) -> Result<Option<Located>, ProviderError> {
        let Some(kind) = container_kind(key.kind()) else {
            return Ok(None);
        };
        let scope = Scope::of(&op.marker);
        let name = scope.primary(key, false);
        if let Some(primary) = self.be(op, self.backend.get(kind, &name)).await? {
            return Ok(Some(Located {
                primary,
                members: Vec::new(),
            }));
        }
        if key.kind() == ResourceKind::Network {
            let shared = scope.primary(key, true);
            if let Some(primary) = self.be(op, self.backend.get(kind, &shared)).await? {
                let members = self.members(op, &op.marker.org_id, key).await?;
                if members.contains(&op.marker.stack_id) {
                    return Ok(Some(Located { primary, members }));
                }
            }
        }
        Ok(None)
    }

    fn observed(&self, located: &Located, key: &ResourceKey) -> Observed {
        let info = &located.primary;
        Observed {
            key: key.clone(),
            external_id: info.id.clone(),
            status: status_of(info),
            spec_hash: info.labels.get(names::L_HASH).cloned().unwrap_or_default(),
            exposure: Exposure::Private,
            outputs: outputs_of(info, key),
            provider_data: provider_data(&info.name),
            marker: names::marker_from(&info.labels, located.members.clone()),
        }
    }

    async fn located_after(
        &self,
        op: &OpContext,
        key: &ResourceKey,
    ) -> Result<Located, ProviderError> {
        self.locate(op, key).await?.ok_or_else(|| {
            ProviderError::internal("object vanished during apply").for_resource(key)
        })
    }

    // --- network ---------------------------------------------------------------------------

    async fn apply_network(
        &self,
        req: &ApplyRequest,
        op: &OpContext,
    ) -> Result<ApplyOutcome, ProviderError> {
        let ResourceSpec::Network(n) = &req.spec else {
            return Err(ProviderError::internal("not a network"));
        };
        if let Some(external) = &n.adopt {
            let found = self
                .be(op, self.backend.get(ObjKind::Network, external))
                .await?;
            let Some(o) = found else {
                return Err(ProviderError::new(
                    ErrorKind::NotFound,
                    format!("external network `{external}` does not exist"),
                )
                .for_resource(&req.key));
            };
            let mut outputs = Outputs::default();
            outputs.endpoints.insert("internal".into(), o.name.clone());
            return Ok(ApplyOutcome::new(Observed {
                key: req.key.clone(),
                external_id: external.clone(),
                status: Status::Ready,
                spec_hash: req.spec_hash.clone(),
                exposure: Exposure::Private,
                outputs,
                provider_data: ProviderData {
                    schema_version: DATA_VERSION,
                    value: serde_json::json!({ "name": o.name, "adopted": true }),
                },
                marker: None,
            }));
        }
        let scope = Scope::of(&op.marker);
        let name = scope.primary(&req.key, n.shared);
        let existing = self
            .be(op, self.backend.get(ObjKind::Network, &name))
            .await?;
        match existing {
            Some(o) => {
                let stored = o.labels.get(names::L_HASH).map(String::as_str);
                if !n.shared && stored != Some(req.spec_hash.as_str()) {
                    return Err(ProviderError::new(
                        ErrorKind::Conflict,
                        "network exists with a different spec; networks are replaced, not edited",
                    )
                    .for_resource(&req.key));
                }
            }
            None => {
                let def = NetworkDef {
                    name: name.clone(),
                    labels: names::labels_for(
                        &req.marker,
                        &req.spec_hash,
                        names::ROLE_PRIMARY,
                        DATA_VERSION,
                    ),
                    // The address range is advisory locally: the engine picks a free one so
                    // user networks never collide with other projects on the machine.
                    subnet: None,
                };
                match self.be(op, self.backend.create_network(&def)).await {
                    Ok(_) => {}
                    Err(e) if e.kind == ErrorKind::Conflict => {}
                    Err(e) => return Err(e.for_resource(&req.key)),
                }
            }
        }
        if n.shared {
            let mut labels = names::labels_for(
                &req.marker,
                &req.spec_hash,
                names::ROLE_MEMBER,
                DATA_VERSION,
            );
            labels.insert(names::L_MEMBER_OF.into(), req.key.to_string());
            self.be(
                op,
                self.backend
                    .create_volume(&scope.membership(&req.key), &labels),
            )
            .await?;
        }
        let located = self.located_after(op, &req.key).await?;
        Ok(ApplyOutcome::new(self.observed(&located, &req.key)))
    }

    // --- record-style resources (volume, host, ingress) ------------------------------------

    async fn apply_volumeish(
        &self,
        req: &ApplyRequest,
        op: &OpContext,
    ) -> Result<ApplyOutcome, ProviderError> {
        let scope = Scope::of(&op.marker);
        let name = scope.primary(&req.key, false);
        let mut labels = names::labels_for(
            &req.marker,
            &req.spec_hash,
            names::ROLE_PRIMARY,
            DATA_VERSION,
        );
        let is_data = matches!(req.spec, ResourceSpec::Volume(_));
        if let ResourceSpec::Ingress(i) = &req.spec {
            let mut hosts: Vec<String> = Vec::new();
            if i.default_domain || i.domains.is_empty() {
                hosts.push(format!("{}.localhost", i.name));
            }
            hosts.extend(i.domains.iter().cloned());
            labels.insert(names::L_ROUTE_HOST.into(), hosts.join(","));
            labels.insert(names::L_ROUTE_PORT.into(), i.port.to_string());
            labels.insert(names::L_ROUTE_TARGET.into(), i.target.name().to_string());
            labels.insert(names::L_ROUTE_TLS.into(), i.tls.to_string());
        }
        let existing = self
            .be(op, self.backend.get(ObjKind::Volume, &name))
            .await?;
        if let Some(o) = existing {
            if o.labels.get(names::L_HASH) == Some(&req.spec_hash) {
                let located = Located {
                    primary: o,
                    members: Vec::new(),
                };
                return Ok(ApplyOutcome::new(self.observed(&located, &req.key)));
            }
            if is_data {
                // Never replace a data volume behind the engine's back.
                return Err(ProviderError::new(
                    ErrorKind::Conflict,
                    "volume exists with a different spec; volumes are replaced, not edited",
                )
                .for_resource(&req.key));
            }
            self.be(op, self.backend.remove(ObjKind::Volume, &name))
                .await?;
        }
        self.be(op, self.backend.create_volume(&name, &labels))
            .await?;
        let located = self.located_after(op, &req.key).await?;
        Ok(ApplyOutcome::new(self.observed(&located, &req.key)))
    }

    // --- images ----------------------------------------------------------------------------

    async fn image_for(
        &self,
        req: &ApplyRequest,
        w: &WorkloadSpec,
        op: &OpContext,
    ) -> Result<(String, bool), ProviderError> {
        match &w.image {
            ImageSource::Image { reference } => {
                self.be(op, self.backend.ensure_image(reference)).await?;
                Ok((reference.clone(), false))
            }
            ImageSource::Build { context, digest } => {
                // A git URL is fetched by the daemon; only local paths are under `context_root`.
                let remote = context.starts_with("https://");
                let dir = if remote {
                    std::path::PathBuf::from(context)
                } else {
                    self.config.context_root.join(context)
                };
                // The engine normally supplies the digest; hash locally otherwise.
                let hash = if digest.len() >= 12 {
                    digest.clone()
                } else if remote {
                    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(context.as_bytes()))
                } else {
                    op.guard(async {
                        hash_context(dir.clone())
                            .await
                            .map_err(|e| ProviderError::new(ErrorKind::InvalidSpec, e))
                    })
                    .await
                    .map_err(|e| e.for_resource(&req.key))?
                };
                let scope = Scope::of(&op.marker);
                let tag = scope.image(&req.key, &hash[..12]);
                let present = self.be(op, self.backend.get(ObjKind::Image, &tag)).await?;
                if present.is_none() {
                    let mut labels = names::labels_for(
                        &req.marker,
                        &req.spec_hash,
                        names::ROLE_AUX,
                        DATA_VERSION,
                    );
                    labels.insert("scale0.build.context_hash".into(), hash.clone());
                    self.be(op, self.backend.build_image(dir, &tag, &labels))
                        .await
                        .map_err(|e| e.for_resource(&req.key))?;
                }
                Ok((tag, true))
            }
        }
    }

    /// Remove images of `key` other than `keep`.
    async fn prune_images(
        &self,
        op: &OpContext,
        key: &ResourceKey,
        keep: Option<&str>,
    ) -> Result<(), ProviderError> {
        let key_s = key.to_string();
        let images = self
            .be(
                op,
                self.backend.list(
                    ObjKind::Image,
                    &[
                        (names::L_MANAGED_BY, "scale0"),
                        (names::L_ORG, op.marker.org_id.as_str()),
                        (names::L_STACK, op.marker.stack_id.as_str()),
                        (names::L_ENV, op.marker.env.as_str()),
                        (names::L_KEY, key_s.as_str()),
                    ],
                ),
            )
            .await?;
        for img in images {
            if Some(img.name.as_str()) != keep {
                self.be(op, self.backend.remove(ObjKind::Image, &img.name))
                    .await?;
            }
        }
        Ok(())
    }

    // --- workloads -------------------------------------------------------------------------

    async fn consumer_env(
        &self,
        req: &ApplyRequest,
        w: &WorkloadSpec,
        op: &OpContext,
    ) -> Result<BTreeMap<String, String>, ProviderError> {
        let mut env = BTreeMap::new();
        for store_key in &w.consumes {
            let Some(dep) = req.dependencies.get(store_key) else {
                continue;
            };
            env.extend(dep.outputs.env.clone());
            let Some(container) = dep.provider_data.value.get("name").and_then(|v| v.as_str())
            else {
                continue;
            };
            let host = dep.outputs.env.iter().find(|(k, _)| k.ends_with("_HOST"));
            let port = dep.outputs.env.iter().find(|(k, _)| k.ends_with("_PORT"));
            let (Some((_, host)), Some((_, port))) = (host, port) else {
                continue;
            };
            let container_env = self
                .be(op, self.backend.container_env(container))
                .await
                .map_err(|e| e.for_resource(&req.key))?;
            let prefix = names::env_prefix(store_key.name());
            if let Some(pw) = container_env.get("POSTGRES_PASSWORD") {
                env.insert(
                    format!("{prefix}_URL"),
                    format!("postgres://{PG_USER}:{pw}@{host}:{port}/{PG_DB}"),
                );
            } else if let Some(pw) = container_env.get("REDIS_PASSWORD") {
                env.insert(
                    format!("{prefix}_URL"),
                    format!("redis://:{pw}@{host}:{port}"),
                );
            }
        }
        Ok(env)
    }

    async fn apply_workload(
        &self,
        req: &ApplyRequest,
        op: &OpContext,
    ) -> Result<ApplyOutcome, ProviderError> {
        let ResourceSpec::Workload(w) = &req.spec else {
            return Err(ProviderError::internal("not a workload"));
        };
        let scope = Scope::of(&op.marker);
        let cname = scope.primary(&req.key, false);
        let net = dep_name(req, &w.network)?;
        let mut mounts = Vec::new();
        for m in &w.volumes {
            mounts.push((dep_name(req, &m.volume)?, m.mount.clone()));
        }
        let (image, built) = self.image_for(req, w, op).await?;
        let want_running = w.min_replicas > 0;

        let mut was_running = false;
        let existing = self
            .be(op, self.backend.get(ObjKind::Container, &cname))
            .await?;
        if let Some(o) = existing {
            if o.labels.get(names::L_HASH) == Some(&req.spec_hash) {
                // Converged. The runtime owns sleep/wake, so the run state is left alone, except
                // that a container that was never started (a crash between create and start)
                // is started when it is meant to be up.
                if want_running && o.state == RunState::Created {
                    self.be(op, self.backend.start(&cname)).await?;
                }
                let located = self.located_after(op, &req.key).await?;
                return Ok(ApplyOutcome::new(self.observed(&located, &req.key)));
            }
            was_running = o.state == RunState::Running;
            self.be(op, self.backend.stop(&cname, self.config.stop_grace_secs))
                .await?;
            self.be(op, self.backend.remove(ObjKind::Container, &cname))
                .await?;
        }

        let mut env = w.env.clone();
        if let Some(p) = w.port {
            env.insert("PORT".into(), p.to_string());
        }
        env.extend(self.consumer_env(req, w, op).await?);
        // Runtime secrets: memory only, never in labels, state or logs.
        for (k, v) in &req.runtime_secrets {
            env.insert(k.clone(), v.expose().to_string());
        }
        scale0_provider_sdk::copy_variables(&w.env_from, &mut env)
            .map_err(|m| ProviderError::new(ErrorKind::InvalidSpec, m).for_resource(&req.key))?;

        let mut labels = names::labels_for(
            &req.marker,
            &req.spec_hash,
            names::ROLE_PRIMARY,
            DATA_VERSION,
        );
        labels.insert(names::L_ALIAS.into(), w.name.clone());
        labels.insert(names::L_MIN_REPLICAS.into(), w.min_replicas.to_string());
        if let Some(p) = w.port {
            labels.insert(names::L_PORT.into(), p.to_string());
        }
        if let Some(t) = w.idle_timeout_secs {
            labels.insert(names::L_IDLE_TIMEOUT.into(), t.to_string());
        }
        if let Some(h) = &w.healthcheck {
            labels.insert(names::L_HEALTH_PATH.into(), h.clone());
        }
        let (millicores, memory_mb) = w.size.resources();
        let spec = ContainerSpec {
            name: cname.clone(),
            image,
            cmd: w.command.clone(),
            env,
            labels,
            network: net,
            alias: w.name.clone(),
            mounts,
            publish_port: w.port,
            health: None,
            memory_mb: Some(u64::from(memory_mb)),
            millicores: Some(millicores),
        };
        match self.be(op, self.backend.create_container(&spec)).await {
            Ok(_) => {}
            Err(e) if e.kind == ErrorKind::Conflict => {}
            Err(e) => return Err(e.for_resource(&req.key)),
        }
        if want_running || was_running {
            self.be(op, self.backend.start(&cname)).await?;
        }
        if built {
            let tag = spec.image.clone();
            self.prune_images(op, &req.key, Some(&tag)).await?;
        } else {
            self.prune_images(op, &req.key, None).await?;
        }
        let located = self.located_after(op, &req.key).await?;
        Ok(ApplyOutcome::new(self.observed(&located, &req.key)))
    }

    // --- stores ----------------------------------------------------------------------------

    async fn apply_store(
        &self,
        req: &ApplyRequest,
        op: &OpContext,
    ) -> Result<ApplyOutcome, ProviderError> {
        let ResourceSpec::Store(s) = &req.spec else {
            return Err(ProviderError::internal("not a store"));
        };
        if s.shared {
            return Err(ProviderError::new(
                ErrorKind::Unsupported,
                "shared stores are not supported by the docker provider",
            )
            .for_resource(&req.key));
        }
        let img = store_image(s).map_err(|e| e.for_resource(&req.key))?;
        let scope = Scope::of(&op.marker);
        let cname = scope.primary(&req.key, false);
        let dname = scope.store_data(&req.key);
        let net = dep_name(req, &s.network)?;

        let existing = self
            .be(op, self.backend.get(ObjKind::Container, &cname))
            .await?;
        let mut password: Option<String> = None;
        if let Some(o) = &existing {
            let env = self.be(op, self.backend.container_env(&cname)).await?;
            password = env
                .get("POSTGRES_PASSWORD")
                .or_else(|| env.get("REDIS_PASSWORD"))
                .cloned();
            if o.labels.get(names::L_HASH) == Some(&req.spec_hash) {
                if o.state != RunState::Running {
                    self.be(op, self.backend.start(&cname)).await?;
                }
                return self.store_outcome(req, op, password).await;
            }
            self.be(op, self.backend.stop(&cname, self.config.stop_grace_secs))
                .await?;
            self.be(op, self.backend.remove(ObjKind::Container, &cname))
                .await?;
        }
        let password = match password {
            Some(p) => p,
            None => random_hex()?,
        };

        self.be(op, self.backend.ensure_image(&img.image)).await?;
        let mut data_labels =
            names::labels_for(&req.marker, &req.spec_hash, names::ROLE_AUX, DATA_VERSION);
        data_labels.insert(
            names::L_STORE_KIND.into(),
            format!("{:?}", s.kind).to_lowercase(),
        );
        self.be(op, self.backend.create_volume(&dname, &data_labels))
            .await?;

        let mut env = BTreeMap::new();
        let (cmd, health) = match s.kind {
            StoreKind::Postgres => {
                env.insert("POSTGRES_USER".into(), PG_USER.into());
                env.insert("POSTGRES_DB".into(), PG_DB.into());
                env.insert("POSTGRES_PASSWORD".into(), password.clone());
                (
                    None,
                    HealthSpec {
                        cmd: vec![
                            "CMD-SHELL".into(),
                            format!("pg_isready -U {PG_USER} -d {PG_DB}"),
                        ],
                        interval_secs: 1,
                        retries: 60,
                    },
                )
            }
            _ => {
                env.insert("REDIS_PASSWORD".into(), password.clone());
                (
                    Some(vec![
                        "sh".into(),
                        "-c".into(),
                        "exec redis-server --requirepass \"$REDIS_PASSWORD\"".into(),
                    ]),
                    HealthSpec {
                        cmd: vec![
                            "CMD-SHELL".into(),
                            "REDISCLI_AUTH=\"$REDIS_PASSWORD\" redis-cli ping | grep -q PONG"
                                .into(),
                        ],
                        interval_secs: 1,
                        retries: 60,
                    },
                )
            }
        };
        let mut labels = names::labels_for(
            &req.marker,
            &req.spec_hash,
            names::ROLE_PRIMARY,
            DATA_VERSION,
        );
        labels.insert(names::L_ALIAS.into(), s.name.clone());
        labels.insert(names::L_PORT.into(), img.port.to_string());
        labels.insert(
            names::L_STORE_KIND.into(),
            format!("{:?}", s.kind).to_lowercase(),
        );
        let (millicores, memory_mb) = s.size.resources();
        let spec = ContainerSpec {
            name: cname.clone(),
            image: img.image,
            cmd,
            env,
            labels,
            network: net,
            alias: s.name.clone(),
            mounts: vec![(dname, img.data_path.to_string())],
            // Stores never publish ports (DOK-005).
            publish_port: None,
            health: Some(health),
            memory_mb: Some(u64::from(memory_mb)),
            millicores: Some(millicores),
        };
        match self.be(op, self.backend.create_container(&spec)).await {
            Ok(_) => {}
            Err(e) if e.kind == ErrorKind::Conflict => {}
            Err(e) => return Err(e.for_resource(&req.key)),
        }
        self.be(op, self.backend.start(&cname)).await?;
        self.store_outcome(req, op, Some(password)).await
    }

    async fn store_outcome(
        &self,
        req: &ApplyRequest,
        op: &OpContext,
        password: Option<String>,
    ) -> Result<ApplyOutcome, ProviderError> {
        let located = self.located_after(op, &req.key).await?;
        let mut outcome = ApplyOutcome::new(self.observed(&located, &req.key));
        // The password is returned on every apply: it is stable for the life of the store, and
        // re-emitting it lets the engine recover it if a response was lost after creation.
        if let Some(p) = password {
            outcome.secrets.push(GeneratedSecret {
                name: "password".into(),
                value: SecretValue::new(p),
            });
        }
        Ok(outcome)
    }

    // --- delete helpers --------------------------------------------------------------------

    async fn remove_checked(
        &self,
        op: &OpContext,
        kind: ObjKind,
        name: &str,
        key: &ResourceKey,
    ) -> Result<(), ProviderError> {
        match self.be(op, self.backend.remove(kind, name)).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind == ErrorKind::Conflict => Err(ProviderError::new(
                ErrorKind::DependencyViolation,
                format!("{name} is still in use"),
            )
            .for_resource(key)),
            Err(e) => Err(e),
        }
    }

    async fn delete_network(&self, op: &OpContext, key: &ResourceKey) -> Result<(), ProviderError> {
        let scope = Scope::of(&op.marker);
        self.remove_checked(op, ObjKind::Network, &scope.primary(key, false), key)
            .await?;
        // Leave the shared network: drop this stack's membership; the last member removes it.
        self.be(
            op,
            self.backend.remove(ObjKind::Volume, &scope.membership(key)),
        )
        .await?;
        let shared = scope.primary(key, true);
        if self
            .be(op, self.backend.get(ObjKind::Network, &shared))
            .await?
            .is_some()
        {
            let members = self.members(op, &op.marker.org_id, key).await?;
            if members.is_empty() {
                self.remove_checked(op, ObjKind::Network, &shared, key)
                    .await?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Session for DockerSession {
    async fn preflight(
        &self,
        req: &PreflightRequest,
        op: &OpContext,
    ) -> Result<PreflightReport, ProviderError> {
        self.check_tenant(op)?;
        self.be(op, self.backend.ping()).await?;
        let mut checks = vec![PreflightCheck {
            name: "engine".into(),
            passed: true,
            message: None,
        }];
        for spec in &req.specs {
            if let Err(reason) = self.caps.check(spec) {
                checks.push(PreflightCheck {
                    name: format!("capability:{}", spec.kind().as_str()),
                    passed: false,
                    message: Some(reason),
                });
            }
        }
        Ok(PreflightReport {
            account: AccountInfo {
                provider: ProviderId::new(DOCKER_PROVIDER_ID),
                account: "local".into(),
                identity: "docker-engine".into(),
            },
            checks,
        })
    }

    async fn observe(
        &self,
        resource: &ResourceRef,
        op: &OpContext,
    ) -> Result<Option<Observed>, ProviderError> {
        self.check_tenant(op)?;
        if resource.adopted {
            let id = resource.external_id.clone().unwrap_or_default();
            let found = self.be(op, self.backend.get(ObjKind::Network, &id)).await?;
            return Ok(found.map(|o| {
                let mut outputs = Outputs::default();
                outputs.endpoints.insert("internal".into(), o.name.clone());
                Observed {
                    key: resource.key.clone(),
                    external_id: id.clone(),
                    status: Status::Ready,
                    spec_hash: String::new(),
                    exposure: Exposure::Private,
                    outputs,
                    provider_data: ProviderData {
                        schema_version: DATA_VERSION,
                        value: serde_json::json!({ "name": o.name, "adopted": true }),
                    },
                    marker: None,
                }
            }));
        }
        Ok(self
            .locate(op, &resource.key)
            .await?
            .map(|l| self.observed(&l, &resource.key)))
    }

    async fn apply(
        &self,
        req: &ApplyRequest,
        op: &OpContext,
    ) -> Result<ApplyOutcome, ProviderError> {
        self.check_tenant(op)?;
        tracing::info!(
            provider = DOCKER_PROVIDER_ID,
            stack_id = %op.trace.stack_id,
            region = %op.trace.region,
            op_id = %op.trace.op_id,
            resource = %req.key,
            "apply"
        );
        if let Err(reason) = self.caps.check(&req.spec) {
            return Err(ProviderError::new(ErrorKind::Unsupported, reason).for_resource(&req.key));
        }
        for dep in req.spec.dependencies() {
            if !req.dependencies.contains_key(&dep) {
                return Err(ProviderError::new(
                    ErrorKind::InvalidSpec,
                    format!("dependency {dep} was not provided"),
                )
                .for_resource(&req.key));
            }
        }
        match &req.spec {
            ResourceSpec::Network(_) => self.apply_network(req, op).await,
            ResourceSpec::Volume(_) | ResourceSpec::Host(_) | ResourceSpec::Ingress(_) => {
                self.apply_volumeish(req, op).await
            }
            ResourceSpec::Workload(_) => self.apply_workload(req, op).await,
            ResourceSpec::Store(_) => self.apply_store(req, op).await,
            _ => Err(
                ProviderError::new(ErrorKind::Unsupported, "resource kind is not supported")
                    .for_resource(&req.key),
            ),
        }
    }

    async fn delete(&self, resource: &ResourceRef, op: &OpContext) -> Result<(), ProviderError> {
        self.check_tenant(op)?;
        if resource.adopted {
            return Ok(());
        }
        let key = &resource.key;
        tracing::info!(
            provider = DOCKER_PROVIDER_ID,
            stack_id = %op.trace.stack_id,
            region = %op.trace.region,
            op_id = %op.trace.op_id,
            resource = %key,
            "delete"
        );
        let scope = Scope::of(&op.marker);
        match key.kind() {
            ResourceKind::Network => self.delete_network(op, key).await,
            ResourceKind::Workload => {
                let name = scope.primary(key, false);
                self.be(op, self.backend.stop(&name, self.config.stop_grace_secs))
                    .await
                    .or_else(|e| {
                        if e.kind == ErrorKind::NotFound {
                            Ok(())
                        } else {
                            Err(e)
                        }
                    })?;
                self.remove_checked(op, ObjKind::Container, &name, key)
                    .await?;
                self.prune_images(op, key, None).await
            }
            ResourceKind::Store => {
                let name = scope.primary(key, false);
                self.be(op, self.backend.stop(&name, self.config.stop_grace_secs))
                    .await
                    .or_else(|e| {
                        if e.kind == ErrorKind::NotFound {
                            Ok(())
                        } else {
                            Err(e)
                        }
                    })?;
                self.remove_checked(op, ObjKind::Container, &name, key)
                    .await?;
                self.remove_checked(op, ObjKind::Volume, &scope.store_data(key), key)
                    .await
            }
            ResourceKind::Volume | ResourceKind::Host | ResourceKind::Ingress => {
                self.remove_checked(op, ObjKind::Volume, &scope.primary(key, false), key)
                    .await
            }
            ResourceKind::Registry | ResourceKind::Secret => Ok(()),
        }
    }

    async fn discover(
        &self,
        scope: &DiscoveryScope,
        op: &OpContext,
    ) -> Result<Vec<Discovered>, ProviderError> {
        if scope.org_id != self.org {
            return Err(ProviderError::new(
                ErrorKind::PermissionDenied {
                    missing: vec!["docker:DiscoverOtherTenant".into()],
                },
                "session is scoped to a different organization",
            ));
        }
        let filter = [
            (names::L_MANAGED_BY, "scale0"),
            (names::L_ORG, scope.org_id.as_str()),
        ];
        let mut objects: Vec<ObjInfo> = Vec::new();
        for kind in ObjKind::ALL {
            objects.extend(self.be(op, self.backend.list(kind, &filter)).await?);
        }
        let mut members: BTreeMap<ResourceKey, BTreeSet<StackId>> = BTreeMap::new();
        for o in &objects {
            if o.labels.get(names::L_ROLE).map(String::as_str) == Some(names::ROLE_MEMBER)
                && let (Some(Ok(key)), Some(stack)) = (
                    o.labels
                        .get(names::L_MEMBER_OF)
                        .map(|k| k.parse::<ResourceKey>()),
                    o.labels.get(names::L_STACK),
                )
            {
                members
                    .entry(key)
                    .or_default()
                    .insert(StackId::new(stack.clone()));
            }
        }
        // One entry per resource; the primary object wins over auxiliaries.
        let mut chosen: BTreeMap<(StackId, ResourceKey), (bool, ObjInfo, Vec<StackId>)> =
            BTreeMap::new();
        for o in objects {
            let role = o.labels.get(names::L_ROLE).map(String::as_str);
            if role == Some(names::ROLE_MEMBER) {
                continue;
            }
            let shared = o.labels.contains_key(names::L_SHARED);
            let Some(marker) = names::marker_from(&o.labels, Vec::new()) else {
                continue;
            };
            let key = marker.resource_key.clone();
            let owners: Vec<StackId> = if shared {
                members
                    .get(&key)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let visible = match &scope.stack_id {
                None => true,
                Some(stack) => {
                    if shared {
                        owners.contains(stack)
                    } else {
                        &marker.stack_id == stack
                    }
                }
            };
            if !visible {
                continue;
            }
            if let Some(env) = &scope.env
                && &marker.env != env
            {
                continue;
            }
            let primary = role == Some(names::ROLE_PRIMARY);
            let id = (
                if shared {
                    StackId::new("")
                } else {
                    marker.stack_id.clone()
                },
                key,
            );
            match chosen.get(&id) {
                Some((true, _, _)) => {}
                _ => {
                    chosen.insert(id, (primary, o, owners));
                }
            }
        }
        let mut found = Vec::new();
        for ((_, key), (primary, info, owners)) in chosen {
            let Some(marker) = names::marker_from(&info.labels, owners) else {
                continue;
            };
            let status = if primary {
                status_of(&info)
            } else {
                Status::Failed {
                    reason: "incomplete: only auxiliary objects remain".into(),
                }
            };
            found.push(Discovered {
                resource: ResourceRef {
                    key,
                    external_id: Some(info.id.clone()),
                    adopted: false,
                    provider_data: Some(provider_data(&info.name)),
                },
                marker,
                external_id: info.id,
                status,
            });
        }
        Ok(found)
    }

    async fn lifecycle(
        &self,
        resource: &ResourceRef,
        action: Lifecycle,
        op: &OpContext,
    ) -> Result<Observed, ProviderError> {
        self.check_tenant(op)?;
        let key = &resource.key;
        if !matches!(key.kind(), ResourceKind::Host | ResourceKind::Workload) {
            return Err(ProviderError::new(
                ErrorKind::Unsupported,
                "only hosts and workloads have a lifecycle",
            )
            .for_resource(key));
        }
        let Some(located) = self.locate(op, key).await? else {
            return Err(
                ProviderError::new(ErrorKind::NotFound, "resource not found").for_resource(key),
            );
        };
        if key.kind() == ResourceKind::Workload {
            let name = located.primary.name.clone();
            match action {
                Lifecycle::Start => self.be(op, self.backend.start(&name)).await?,
                Lifecycle::Stop => {
                    self.be(op, self.backend.stop(&name, self.config.stop_grace_secs))
                        .await?;
                }
                Lifecycle::Restart => {
                    self.be(op, self.backend.stop(&name, self.config.stop_grace_secs))
                        .await?;
                    self.be(op, self.backend.start(&name)).await?;
                }
            }
        }
        let located = self.located_after(op, key).await?;
        Ok(self.observed(&located, key))
    }

    async fn estimate_cost(
        &self,
        req: &CostRequest,
        _op: &OpContext,
    ) -> Result<CostEstimate, ProviderError> {
        Ok(CostEstimate {
            lines: req
                .specs
                .iter()
                .map(|(key, _)| CostLine {
                    key: key.clone(),
                    hourly_micro_usd: 0,
                    note: "runs on this machine".into(),
                })
                .collect(),
            assumptions: vec!["local containers have no marginal cost".into()],
            confidence: Confidence::High,
            price_source: "local".into(),
        })
    }
}

/// Reconstructs the marker of an object for tests and tooling.
#[must_use]
pub fn marker_of(info: &ObjInfo) -> Option<OwnershipMarker> {
    names::marker_from(&info.labels, Vec::new())
}
