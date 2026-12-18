use async_trait::async_trait;
use bollard::Docker;
use bollard::exec::{CreateExecOptions, StartExecResults};
use bollard::models::{
    ContainerCreateBody, EndpointSettings, HostConfig, NetworkCreateRequest, PortBinding,
    VolumeCreateRequest,
};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, InspectContainerOptions, ListContainersOptionsBuilder,
    ListNetworksOptionsBuilder, ListVolumesOptionsBuilder, RemoveContainerOptionsBuilder,
    RemoveVolumeOptionsBuilder, StartContainerOptions, StopContainerOptionsBuilder,
};
use futures_util::StreamExt as _;
use rand::Rng as _;
use scale0_core::{
    AccountInfo, CoreError, CostBreakdown, DestroyReport, DriftEntry, DriftKind, NetworkResource,
    NetworkSpec, Provider, ProviderContext, QueueProvider, QuotaReport, ServiceKind,
    ServiceResource, ServiceRunState, ServiceSpec, StackState, StoreKind, StoreResource, StoreSpec,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Duration;

/// Local Docker-backed `Provider` (`provider = "local"`, also used by `scale0 dev`).
pub struct DockerProvider {
    docker: Docker,
    http: reqwest::Client,
    last_network: Mutex<Option<NetworkResource>>,
    injected_env_cache: Mutex<BTreeMap<String, String>>,
}

impl DockerProvider {
    pub fn new() -> Result<Self, CoreError> {
        let docker = Docker::connect_with_local_defaults().map_err(|e| CoreError::Provider {
            provider: "local".into(),
            message: format!("failed to connect to Docker daemon: {e}"),
        })?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("failed to build HTTP healthcheck client: {e}"),
            })?;
        Ok(Self {
            docker,
            http,
            last_network: Mutex::new(None),
            injected_env_cache: Mutex::new(BTreeMap::new()),
        })
    }

    #[must_use]
    pub fn docker(&self) -> &Docker {
        &self.docker
    }

    fn base_labels(ctx: &ProviderContext) -> HashMap<String, String> {
        let mut labels = HashMap::new();
        labels.insert("scale0.managed".into(), "true".into());
        labels.insert("scale0.org_id".into(), ctx.org_id.clone());
        labels.insert("scale0.stack_id".into(), ctx.stack_id.clone());
        labels.insert("scale0.stack_name".into(), ctx.stack_name.clone());
        labels.insert("scale0.env".into(), ctx.env_name.clone());
        labels
    }

    async fn ensure_volume(
        &self,
        name: &str,
        labels: HashMap<String, String>,
    ) -> Result<(), CoreError> {
        let req = VolumeCreateRequest {
            name: Some(name.to_string()),
            labels: Some(labels),
            ..Default::default()
        };
        self.docker
            .create_volume(req)
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("create_volume({name}) failed: {e}"),
            })?;
        Ok(())
    }

    async fn copy_volume_contents(
        &self,
        src_vol: &str,
        dst_vol: &str,
        labels: HashMap<String, String>,
    ) -> Result<(), CoreError> {
        let ctr_name = format!("scale0-cow-{}", hex::encode(rand::random::<[u8; 4]>()));
        let cfg = ContainerCreateBody {
            image: Some("alpine:latest".into()),
            cmd: Some(vec!["sh".into(), "-c".into(), "cp -a /src/. /dst/".into()]),
            labels: Some(labels),
            host_config: Some(HostConfig {
                binds: Some(vec![
                    format!("{src_vol}:/src:ro"),
                    format!("{dst_vol}:/dst"),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let opts = CreateContainerOptionsBuilder::default()
            .name(&ctr_name)
            .build();
        let created = self
            .docker
            .create_container(Some(opts), cfg)
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("branch volume copy container failed: {e}"),
            })?;
        self.docker
            .start_container(&created.id, None::<StartContainerOptions>)
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("start branch copy failed: {e}"),
            })?;
        let mut wait_stream = self.docker.wait_container(
            &created.id,
            None::<bollard::query_parameters::WaitContainerOptions>,
        );
        let _ = wait_stream.next().await;
        let _ = self
            .docker
            .remove_container(
                &created.id,
                Some(RemoveContainerOptionsBuilder::default().force(true).build()),
            )
            .await;
        Ok(())
    }

    pub async fn exec_capture(
        &self,
        container_id: &str,
        cmd: Vec<String>,
    ) -> Result<(i64, String), CoreError> {
        let exec = self
            .docker
            .create_exec(
                container_id,
                CreateExecOptions {
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    cmd: Some(cmd),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("create_exec failed: {e}"),
            })?;
        let mut output = String::new();
        if let StartExecResults::Attached {
            output: mut stream, ..
        } = self
            .docker
            .start_exec(&exec.id, None)
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("start_exec failed: {e}"),
            })?
        {
            while let Some(chunk) = stream.next().await {
                if let Ok(msg) = chunk {
                    output.push_str(&msg.to_string());
                }
            }
        }
        let info = self
            .docker
            .inspect_exec(&exec.id)
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("inspect_exec failed: {e}"),
            })?;
        Ok((info.exit_code.unwrap_or(-1), output))
    }

    async fn wait_for_exec_ok(
        &self,
        container_id: &str,
        cmd: Vec<String>,
        timeout: Duration,
    ) -> Result<(), CoreError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Ok((0, _)) = self.exec_capture(container_id, cmd.clone()).await {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(CoreError::Provider {
                    provider: "local".into(),
                    message: format!("container '{container_id}' readiness exec timed out"),
                });
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    async fn wait_for_http_health(
        &self,
        host_port: u16,
        path: &str,
        timeout: Duration,
    ) -> Result<(), CoreError> {
        let normalized = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let url = format!("http://127.0.0.1:{host_port}{normalized}");
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Ok(resp) = self.http.get(&url).send().await
                && resp.status().is_success()
            {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(CoreError::Provider {
                    provider: "local".into(),
                    message: format!("healthcheck timed out at {url}"),
                });
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    async fn inspect_host_port(
        &self,
        container_id: &str,
        container_port: u16,
    ) -> Result<Option<u16>, CoreError> {
        let info = self
            .docker
            .inspect_container(container_id, None::<InspectContainerOptions>)
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("inspect_container({container_id}) failed: {e}"),
            })?;
        let key = format!("{container_port}/tcp");
        let port = info
            .network_settings
            .and_then(|ns| ns.ports)
            .and_then(|ports| ports.get(&key).cloned())
            .flatten()
            .and_then(|bindings| bindings.first().cloned())
            .and_then(|b| b.host_port)
            .and_then(|p| p.parse::<u16>().ok());
        Ok(port)
    }

    pub async fn stop_and_remove_container(
        &self,
        container_id: &str,
        grace_secs: i64,
    ) -> Result<(), CoreError> {
        let _ = self
            .docker
            .stop_container(
                container_id,
                Some(
                    StopContainerOptionsBuilder::default()
                        .t(grace_secs.try_into().unwrap_or(30))
                        .build(),
                ),
            )
            .await;
        let _ = self
            .docker
            .remove_container(
                container_id,
                Some(RemoveContainerOptionsBuilder::default().force(true).build()),
            )
            .await;
        Ok(())
    }

    fn resolve_image_and_cmd(svc: &ServiceSpec) -> (String, Option<Vec<String>>) {
        if let Some(img) = &svc.image {
            return (img.clone(), svc.command.clone());
        }
        let port = svc.port.unwrap_or(8000);
        let cmd = svc.command.clone().unwrap_or_else(|| {
            vec![
                "node".into(),
                "-e".into(),
                format!(
                    "require('http').createServer((req,res)=>{{if(req.url==='/health'){{res.writeHead(200);res.end('ok');return;}}res.writeHead(200);res.end('scale0-ok');}}).listen({port},'0.0.0.0');"
                ),
            ]
        });
        ("node:22-alpine".into(), Some(cmd))
    }

    fn compute_digest(image: &str, svc: &ServiceSpec) -> String {
        let mut h = Sha256::new();
        h.update(image.as_bytes());
        if let Some(cmd) = &svc.command {
            h.update(cmd.join(" ").as_bytes());
        }
        format!("sha256:{}", hex::encode(h.finalize()))
    }

    pub async fn build_dockerfile_if_present(
        &self,
        ctx: &ProviderContext,
        svc: &ServiceSpec,
    ) -> Result<Option<String>, CoreError> {
        let Some(build_dir) = &svc.build_context else {
            return Ok(None);
        };
        let dockerfile = std::path::Path::new(build_dir).join("Dockerfile");
        if !dockerfile.exists() {
            return Ok(None);
        }
        let tag = format!(
            "scale0-local/{}-{}-{}:latest",
            ctx.stack_name, ctx.env_name, svc.name
        );
        let out = tokio::process::Command::new("docker")
            .args(["build", "-t", &tag, build_dir])
            .output()
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("docker build failed to spawn: {e}"),
            })?;
        if !out.status.success() {
            return Err(CoreError::Provider {
                provider: "local".into(),
                message: format!(
                    "docker build failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
            });
        }
        Ok(Some(tag))
    }
}

#[async_trait]
impl Provider for DockerProvider {
    fn name(&self) -> &'static str {
        "local"
    }

    async fn validate_credentials(&self, _ctx: &ProviderContext) -> Result<AccountInfo, CoreError> {
        self.docker.ping().await.map_err(|e| CoreError::Provider {
            provider: "local".into(),
            message: format!("Docker daemon unreachable: {e}"),
        })?;
        Ok(AccountInfo {
            provider: "local".into(),
            account_id: "docker-desktop".into(),
            identity_arn: "docker://local".into(),
        })
    }

    async fn check_quotas(
        &self,
        ctx: &ProviderContext,
        required_gpu_vcpus: u32,
        _needs_new_vpc: bool,
    ) -> Result<QuotaReport, CoreError> {
        let _ = self.validate_credentials(ctx).await?;
        Ok(QuotaReport {
            vpc_used: 0,
            vpc_limit: 100,
            gpu_vcpu_required: required_gpu_vcpus,
            gpu_vcpu_limit: 100,
            passed: true,
            message: None,
        })
    }

    async fn ensure_network(
        &self,
        ctx: &ProviderContext,
        net: &NetworkSpec,
    ) -> Result<NetworkResource, CoreError> {
        let docker_net_name = format!("scale0-net-{}", net.name);
        let mut filters: HashMap<String, Vec<String>> = HashMap::new();
        filters.insert("name".to_string(), vec![docker_net_name.clone()]);
        let existing = self
            .docker
            .list_networks(Some(
                ListNetworksOptionsBuilder::default()
                    .filters(&filters)
                    .build(),
            ))
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("list_networks failed: {e}"),
            })?;

        let net_id = if let Some(found) = existing
            .into_iter()
            .find(|n| n.name.as_deref() == Some(&docker_net_name))
        {
            found.id.unwrap_or_else(|| docker_net_name.clone())
        } else {
            let mut labels = Self::base_labels(ctx);
            labels.insert("scale0.network_name".into(), net.name.clone());
            let created = self
                .docker
                .create_network(NetworkCreateRequest {
                    name: docker_net_name.clone(),
                    driver: Some("bridge".into()),
                    labels: Some(labels),
                    ..Default::default()
                })
                .await
                .map_err(|e| CoreError::Provider {
                    provider: "local".into(),
                    message: format!("create_network({docker_net_name}) failed: {e}"),
                })?;
            created.id
        };

        let res = NetworkResource {
            network_id: docker_net_name,
            name: net.name.clone(),
            cidr: "172.28.0.0/16".into(),
            managed_by_scale0: net.existing_vpc_id.is_none(),
            subnet_ids: vec![net_id],
            public_sg_id: None,
            internal_sg_id: None,
        };
        if let Ok(mut guard) = self.last_network.lock() {
            *guard = Some(res.clone());
        }
        Ok(res)
    }

    async fn provision_store(
        &self,
        ctx: &ProviderContext,
        store: &StoreSpec,
    ) -> Result<StoreResource, CoreError> {
        let net_name = self
            .last_network
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .map(|n| n.network_id)
            .unwrap_or_else(|| format!("scale0-net-{}", store.network_id));

        let mut labels = Self::base_labels(ctx);
        labels.insert("scale0.service".into(), store.name.clone());
        labels.insert("scale0.store".into(), "true".into());

        let mut injected_env = BTreeMap::new();
        let ctr_name = format!("scale0-{}-{}-{}", ctx.stack_name, ctx.env_name, store.name);

        let name_filter: HashMap<String, Vec<String>> =
            HashMap::from([("name".to_string(), vec![ctr_name.clone()])]);
        let existing = self
            .docker
            .list_containers(Some(
                ListContainersOptionsBuilder::default()
                    .all(true)
                    .filters(&name_filter)
                    .build(),
            ))
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("list_containers failed: {e}"),
            })?;
        for old in existing {
            if let Some(id) = old.id
                && old
                    .names
                    .unwrap_or_default()
                    .iter()
                    .any(|n| n.trim_start_matches('/') == ctr_name)
            {
                self.stop_and_remove_container(&id, 5).await?;
            }
        }

        let mut aliases = vec![format!("{}.internal", store.name)];
        if store.shared {
            aliases.push(format!("{}.{}.internal", store.name, ctx.stack_name));
        }

        let mut endpoints_config = HashMap::new();
        endpoints_config.insert(
            net_name.clone(),
            EndpointSettings {
                aliases: Some(aliases),
                ..Default::default()
            },
        );

        let (image, env_vec, binds, ready_cmd, endpoint) = match store.kind {
            StoreKind::Postgres => {
                let vol_name = format!("scale0-vol-{}-{}-pg", ctx.stack_name, ctx.env_name);
                self.ensure_volume(&vol_name, labels.clone()).await?;
                if store.branching
                    && let Some(base_env) = &store.base_env
                {
                    let src_vol = format!("scale0-vol-{}-{base_env}-pg", ctx.stack_name);
                    let _ = self
                        .copy_volume_contents(&src_vol, &vol_name, labels.clone())
                        .await;
                }
                let mut pw_bytes = [0u8; 8];
                rand::rng().fill_bytes(&mut pw_bytes);
                let pw = hex::encode(pw_bytes);
                let db = ctx.stack_name.replace('-', "_");
                injected_env.insert(
                    "DATABASE_URL".into(),
                    format!("postgres://scale0:{pw}@postgres.internal:5432/{db}"),
                );
                (
                    "postgres:18-alpine".to_string(),
                    vec![
                        "POSTGRES_USER=scale0".to_string(),
                        format!("POSTGRES_PASSWORD={pw}"),
                        format!("POSTGRES_DB={db}"),
                        "PGDATA=/var/lib/postgresql/data/pgdata".to_string(),
                    ],
                    vec![format!("{vol_name}:/var/lib/postgresql/data")],
                    vec!["pg_isready".into(), "-U".into(), "scale0".into()],
                    "postgres.internal:5432".to_string(),
                )
            }
            StoreKind::Redis => {
                injected_env.insert("REDIS_URL".into(), "redis://redis.internal:6379".into());
                (
                    "redis:7-alpine".to_string(),
                    Vec::new(),
                    Vec::new(),
                    vec!["redis-cli".into(), "ping".into()],
                    "redis.internal:6379".to_string(),
                )
            }
            StoreKind::Queue => {
                let (img, port, scheme) = match store.queue_provider {
                    Some(QueueProvider::Nats) => ("nats:latest", 4222, "nats"),
                    _ => ("redis:7-alpine", 6379, "redis"),
                };
                injected_env.insert(
                    "QUEUE_URL".into(),
                    format!("{scheme}://{}.internal:{port}", store.name),
                );
                (
                    img.to_string(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    format!("{}.internal:{port}", store.name),
                )
            }
            StoreKind::Storage => {
                let vol_name = format!("scale0-vol-{}-{}-storage", ctx.stack_name, ctx.env_name);
                self.ensure_volume(&vol_name, labels.clone()).await?;
                let bucket = store
                    .bucket
                    .clone()
                    .unwrap_or_else(|| format!("{}-uploads", ctx.stack_name));
                injected_env.insert("S3_BUCKET".into(), bucket);
                return Ok(StoreResource {
                    store_id: vol_name.clone(),
                    name: store.name.clone(),
                    kind: store.kind,
                    internal_endpoint: "local://volume".into(),
                    injected_env,
                    external_ids: vec![vol_name],
                });
            }
        };

        let cfg = ContainerCreateBody {
            image: Some(image),
            env: Some(env_vec),
            labels: Some(labels),
            host_config: Some(HostConfig {
                binds: (!binds.is_empty()).then_some(binds),
                ..Default::default()
            }),
            networking_config: Some(bollard::models::NetworkingConfig {
                endpoints_config: Some(endpoints_config),
            }),
            ..Default::default()
        };
        let created = self
            .docker
            .create_container(
                Some(
                    CreateContainerOptionsBuilder::default()
                        .name(&ctr_name)
                        .build(),
                ),
                cfg,
            )
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("create store container '{ctr_name}' failed: {e}"),
            })?;

        self.docker
            .start_container(&created.id, None::<StartContainerOptions>)
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("start store '{ctr_name}' failed: {e}"),
            })?;

        if !ready_cmd.is_empty() {
            self.wait_for_exec_ok(&created.id, ready_cmd, Duration::from_secs(30))
                .await?;
        }

        if let Ok(mut cache) = self.injected_env_cache.lock() {
            for (k, v) in &injected_env {
                cache.insert(k.clone(), v.clone());
            }
        }

        Ok(StoreResource {
            store_id: created.id.clone(),
            name: store.name.clone(),
            kind: store.kind,
            internal_endpoint: endpoint,
            injected_env,
            external_ids: vec![created.id],
        })
    }

    async fn deploy_service(
        &self,
        ctx: &ProviderContext,
        svc: &ServiceSpec,
    ) -> Result<ServiceResource, CoreError> {
        let net_name = self
            .last_network
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .map(|n| n.network_id)
            .unwrap_or_else(|| format!("scale0-net-{}", svc.network_id));

        let built_tag = self.build_dockerfile_if_present(ctx, svc).await?;
        let (image, cmd) = if let Some(tag) = built_tag {
            (tag, svc.command.clone())
        } else {
            Self::resolve_image_and_cmd(svc)
        };

        let mut labels = Self::base_labels(ctx);
        labels.insert("scale0.service".into(), svc.name.clone());

        let mut binds = Vec::new();
        for vol in &svc.volumes {
            let vol_name = format!(
                "scale0-vol-{}-{}-{}",
                ctx.stack_name, ctx.env_name, vol.name
            );
            self.ensure_volume(&vol_name, labels.clone()).await?;
            binds.push(format!("{vol_name}:{}", vol.mount));
        }

        let mut merged_env = BTreeMap::new();
        if let Ok(cache) = self.injected_env_cache.lock() {
            merged_env.extend(cache.clone());
        }
        merged_env.extend(svc.env_vars.clone());
        let env_vec: Vec<String> = merged_env.iter().map(|(k, v)| format!("{k}={v}")).collect();

        let mut port_bindings: HashMap<String, Option<Vec<PortBinding>>> = HashMap::new();
        let mut exposed_ports: Vec<String> = Vec::new();
        if let Some(p) = svc.port
            && svc.kind == ServiceKind::Http
        {
            let key = format!("{p}/tcp");
            exposed_ports.push(key.clone());
            port_bindings.insert(
                key,
                Some(vec![PortBinding {
                    host_ip: Some("127.0.0.1".into()),
                    host_port: Some("0".into()),
                }]),
            );
        }

        let mut endpoints_config = HashMap::new();
        endpoints_config.insert(
            net_name.clone(),
            EndpointSettings {
                aliases: Some(vec![format!("{}.internal", svc.name)]),
                ..Default::default()
            },
        );

        let suffix = hex::encode(rand::random::<[u8; 3]>());
        let ctr_name = format!(
            "scale0-{}-{}-{}-{suffix}",
            ctx.stack_name, ctx.env_name, svc.name
        );

        let cfg = ContainerCreateBody {
            image: Some(image.clone()),
            cmd,
            env: Some(env_vec),
            labels: Some(labels),
            exposed_ports: (!exposed_ports.is_empty()).then_some(exposed_ports),
            host_config: Some(HostConfig {
                binds: (!binds.is_empty()).then_some(binds),
                port_bindings: (!port_bindings.is_empty()).then_some(port_bindings),
                ..Default::default()
            }),
            networking_config: Some(bollard::models::NetworkingConfig {
                endpoints_config: Some(endpoints_config),
            }),
            ..Default::default()
        };

        let created = self
            .docker
            .create_container(
                Some(
                    CreateContainerOptionsBuilder::default()
                        .name(&ctr_name)
                        .build(),
                ),
                cfg,
            )
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("create service '{ctr_name}' failed: {e}"),
            })?;

        self.docker
            .start_container(&created.id, None::<StartContainerOptions>)
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("start service '{ctr_name}' failed: {e}"),
            })?;

        let host_port = if let Some(p) = svc.port
            && svc.kind == ServiceKind::Http
        {
            let hp = self.inspect_host_port(&created.id, p).await?;
            if let (Some(actual), Some(hc)) = (hp, &svc.healthcheck) {
                self.wait_for_http_health(actual, hc, Duration::from_secs(15))
                    .await?;
            }
            hp
        } else {
            None
        };

        let image_digest = match self
            .docker
            .inspect_image(
                &image,
                None::<bollard::query_parameters::InspectImageOptions>,
            )
            .await
        {
            Ok(img_info) => img_info
                .id
                .unwrap_or_else(|| Self::compute_digest(&image, svc)),
            Err(_) => Self::compute_digest(&image, svc),
        };

        Ok(ServiceResource {
            service_id: format!("{}-{}", ctx.stack_name, svc.name),
            name: svc.name.clone(),
            external_id: created.id.clone(),
            internal_dns: format!("{}.internal", svc.name),
            host_port,
            public_url: host_port.map(|hp| format!("http://127.0.0.1:{hp}")),
            image_digest,
            state: ServiceRunState::Running,
            instance_type: format!("docker:{:?}", svc.size).to_lowercase(),
            gpu: svc.gpu,
            spot: svc.spot,
            external_ids: vec![created.id],
        })
    }

    async fn wake_service(
        &self,
        _ctx: &ProviderContext,
        service_id: &str,
    ) -> Result<ServiceResource, CoreError> {
        self.docker
            .start_container(service_id, None::<StartContainerOptions>)
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("wake start_container({service_id}) failed: {e}"),
            })?;
        let info = self
            .docker
            .inspect_container(service_id, None::<InspectContainerOptions>)
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("inspect_container({service_id}) failed: {e}"),
            })?;
        let host_port = info
            .network_settings
            .and_then(|ns| ns.ports)
            .and_then(|ports| {
                ports.values().flatten().find_map(|vec| {
                    vec.first()
                        .and_then(|b| b.host_port.as_deref())
                        .and_then(|p| p.parse::<u16>().ok())
                })
            });
        Ok(ServiceResource {
            service_id: service_id.into(),
            name: service_id.into(),
            external_id: service_id.into(),
            internal_dns: String::new(),
            host_port,
            public_url: host_port.map(|hp| format!("http://127.0.0.1:{hp}")),
            image_digest: String::new(),
            state: ServiceRunState::Running,
            instance_type: "docker".into(),
            gpu: None,
            spot: false,
            external_ids: vec![service_id.into()],
        })
    }

    async fn sleep_service(
        &self,
        _ctx: &ProviderContext,
        service_id: &str,
    ) -> Result<(), CoreError> {
        self.docker
            .stop_container(
                service_id,
                Some(StopContainerOptionsBuilder::default().t(10).build()),
            )
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("sleep stop_container({service_id}) failed: {e}"),
            })?;
        Ok(())
    }

    async fn destroy_stack(
        &self,
        ctx: &ProviderContext,
        state: &StackState,
    ) -> Result<DestroyReport, CoreError> {
        let mut deleted = Vec::new();
        let mut preserved = Vec::new();

        let filters: HashMap<String, Vec<String>> = HashMap::from([(
            "label".to_string(),
            vec![format!("scale0.stack_id={}", ctx.stack_id)],
        )]);
        let containers = self
            .docker
            .list_containers(Some(
                ListContainersOptionsBuilder::default()
                    .all(true)
                    .filters(&filters)
                    .build(),
            ))
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("list_containers failed: {e}"),
            })?;

        for c in containers {
            if let Some(id) = c.id {
                self.stop_and_remove_container(&id, 5).await?;
                deleted.push(id);
            }
        }

        let vols = self
            .docker
            .list_volumes(Some(
                ListVolumesOptionsBuilder::default()
                    .filters(&filters)
                    .build(),
            ))
            .await
            .map_err(|e| CoreError::Provider {
                provider: "local".into(),
                message: format!("list_volumes failed: {e}"),
            })?;
        if let Some(vol_list) = vols.volumes {
            for v in vol_list {
                let _ = self
                    .docker
                    .remove_volume(
                        &v.name,
                        Some(RemoveVolumeOptionsBuilder::default().force(true).build()),
                    )
                    .await;
                deleted.push(v.name);
            }
        }

        if let Some(net) = &state.network
            && let Ok(info) = self
                .docker
                .inspect_network(
                    &net.network_id,
                    None::<bollard::query_parameters::InspectNetworkOptions>,
                )
                .await
        {
            let has_peers = info.containers.as_ref().is_some_and(|map| !map.is_empty());
            if has_peers || !net.managed_by_scale0 {
                preserved.push(net.network_id.clone());
            } else {
                let _ = self.docker.remove_network(&net.network_id).await;
                deleted.push(net.network_id.clone());
            }
        }

        Ok(DestroyReport {
            deleted_resources: deleted,
            preserved_shared_resources: preserved,
        })
    }

    async fn estimate_hourly_cost(
        &self,
        _ctx: &ProviderContext,
        state: &StackState,
    ) -> Result<CostBreakdown, CoreError> {
        let running_count = state
            .services
            .values()
            .filter(|s| s.state == ServiceRunState::Running)
            .count();
        let compute_hourly = if state.provider == "local" {
            0.0
        } else {
            (running_count as f64) * 0.0168
        };
        Ok(CostBreakdown {
            compute_hourly_usd: compute_hourly,
            stores_hourly_usd: 0.0,
            network_hourly_usd: 0.0,
            gpu_hourly_usd: 0.0,
            total_hourly_usd: compute_hourly,
            monthly_estimate_usd: compute_hourly * 730.0,
        })
    }

    async fn detect_drift(
        &self,
        _ctx: &ProviderContext,
        state: &StackState,
    ) -> Result<Vec<DriftEntry>, CoreError> {
        let mut drift = Vec::new();
        for svc in state.services.values() {
            match self
                .docker
                .inspect_container(&svc.external_id, None::<InspectContainerOptions>)
                .await
            {
                Ok(info) => {
                    let is_running = info.state.and_then(|s| s.running).unwrap_or(false);
                    let expect_running = svc.state == ServiceRunState::Running;
                    if is_running != expect_running {
                        drift.push(DriftEntry {
                            resource_id: svc.external_id.clone(),
                            resource_type: "docker_container".into(),
                            drift_kind: DriftKind::StateMismatch,
                            details: format!(
                                "expected running={expect_running}, actual={is_running}"
                            ),
                        });
                    }
                }
                Err(_) => {
                    drift.push(DriftEntry {
                        resource_id: svc.external_id.clone(),
                        resource_type: "docker_container".into(),
                        drift_kind: DriftKind::Missing,
                        details: format!("container for '{}' missing", svc.name),
                    });
                }
            }
        }
        Ok(drift)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scale0_core::{MachinePreset, RuntimeType, StackMode};
    use tokio_util::sync::CancellationToken;

    #[tokio::test]
    async fn docker_provider_provisions_postgres_redis_service_and_tears_down_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = DockerProvider::new()?;
        let suffix = hex::encode(rand::random::<[u8; 3]>());
        let ctx = ProviderContext {
            org_id: "org-test".into(),
            stack_id: format!("stk-m2-{suffix}"),
            stack_name: format!("m2app{suffix}"),
            env_name: "staging".into(),
            region: "local".into(),
            mode: StackMode::Eco,
            cancel: CancellationToken::new(),
        };

        let acct = provider.validate_credentials(&ctx).await?;
        assert_eq!(acct.provider, "local");

        let net = provider
            .ensure_network(
                &ctx,
                &NetworkSpec {
                    name: format!("mesh-{suffix}"),
                    existing_vpc_id: None,
                },
            )
            .await?;

        let pg = provider
            .provision_store(
                &ctx,
                &StoreSpec {
                    name: "postgres".into(),
                    kind: StoreKind::Postgres,
                    version: Some("18".into()),
                    storage: None,
                    branching: false,
                    shared: false,
                    base_env: None,
                    queue_provider: None,
                    bucket: None,
                    network_id: net.network_id.clone(),
                },
            )
            .await?;
        assert!(
            pg.injected_env
                .get("DATABASE_URL")
                .is_some_and(|u| u.contains("postgres.internal:5432"))
        );

        let redis = provider
            .provision_store(
                &ctx,
                &StoreSpec {
                    name: "redis".into(),
                    kind: StoreKind::Redis,
                    version: None,
                    storage: None,
                    branching: false,
                    shared: false,
                    base_env: None,
                    queue_provider: None,
                    bucket: None,
                    network_id: net.network_id.clone(),
                },
            )
            .await?;
        assert_eq!(
            redis.injected_env.get("REDIS_URL").map(String::as_str),
            Some("redis://redis.internal:6379")
        );

        let api = provider
            .deploy_service(
                &ctx,
                &ServiceSpec {
                    name: "api".into(),
                    kind: ServiceKind::Http,
                    runtime_type: RuntimeType::Container,
                    build_context: None,
                    image: Some("node:22-alpine".into()),
                    command: Some(vec![
                        "node".into(),
                        "-e".into(),
                        "require('http').createServer((q,s)=>{s.writeHead(200);s.end('ok');}).listen(8000,'0.0.0.0');".into(),
                    ]),
                    port: Some(8000),
                    public: true,
                    domains: Vec::new(),
                    disable_default_domain: false,
                    static_ip: false,
                    healthcheck: Some("/health".into()),
                    grace_period_secs: 5,
                    size: MachinePreset::Small,
                    exact_instance: None,
                    gpu: None,
                    gpu_count: 0,
                    spot: false,
                    min_replicas: 0,
                    max_replicas: 2,
                    idle_timeout_secs: Some(60),
                    volumes: Vec::new(),
                    network_id: net.network_id.clone(),
                    env_vars: BTreeMap::new(),
                    secret_refs: BTreeMap::new(),
                },
            )
            .await?;
        let hp = api.host_port.ok_or("missing host_port")?;
        let body = reqwest::get(format!("http://127.0.0.1:{hp}/health"))
            .await?
            .text()
            .await?;
        assert_eq!(body, "ok");

        let mut stack_state = StackState::empty(
            ctx.stack_id.clone(),
            ctx.stack_name.clone(),
            "staging",
            "local",
            "local",
            StackMode::Eco,
        );
        stack_state.network = Some(net);
        stack_state.stores.insert("postgres".into(), pg);
        stack_state.stores.insert("redis".into(), redis);
        stack_state.services.insert("api".into(), api);

        let drift = provider.detect_drift(&ctx, &stack_state).await?;
        assert!(drift.is_empty());

        let report = provider.destroy_stack(&ctx, &stack_state).await?;
        assert!(!report.deleted_resources.is_empty());
        Ok(())
    }
}
