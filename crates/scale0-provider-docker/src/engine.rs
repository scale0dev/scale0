// SPDX-License-Identifier: BUSL-1.1
//! `BollardBackend`: the real Docker Engine API (ENG-03 §5).

use crate::backend::{
    BackendError, ContainerBackend, ContainerSpec, Filter, Health, Labels, NetworkDef, ObjInfo,
    ObjKind, RunState,
};
use async_trait::async_trait;
use bollard::Docker;
use bollard::models::{
    ContainerCreateBody, EndpointSettings, HealthConfig, HealthStatusEnum, HostConfig,
    NetworkCreateRequest, NetworkingConfig, PortBinding, VolumeCreateRequest,
};
use bollard::query_parameters::{
    BuildImageOptionsBuilder, CreateContainerOptionsBuilder, CreateImageOptionsBuilder,
    ListContainersOptionsBuilder, ListImagesOptionsBuilder, ListNetworksOptionsBuilder,
    ListVolumesOptionsBuilder, RemoveContainerOptionsBuilder, StopContainerOptionsBuilder,
};
use futures_util::StreamExt;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Docker Engine backend.
pub struct BollardBackend {
    docker: Docker,
    mutations: AtomicU64,
}

fn classify(e: bollard::errors::Error) -> BackendError {
    use bollard::errors::Error;
    match e {
        Error::DockerResponseServerError {
            status_code,
            message,
        } => match status_code {
            404 => BackendError::NotFound(message),
            409 => BackendError::Conflict(message),
            400 => BackendError::Invalid(message),
            500..=599 => BackendError::Other(format!("engine error {status_code}: {message}")),
            _ => BackendError::Other(format!("engine error {status_code}: {message}")),
        },
        other => BackendError::Unavailable(other.to_string()),
    }
}

fn filters(filter: Filter<'_>) -> HashMap<String, Vec<String>> {
    let labels: Vec<String> = filter
        .iter()
        .map(|(k, v)| {
            if v.is_empty() {
                (*k).to_string()
            } else {
                format!("{k}={v}")
            }
        })
        .collect();
    let mut m = HashMap::new();
    m.insert("label".to_string(), labels);
    m
}

fn to_labels(l: Option<HashMap<String, String>>) -> Labels {
    l.unwrap_or_default().into_iter().collect()
}

fn hm(l: &Labels) -> HashMap<String, String> {
    l.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn plain(kind: ObjKind, id: String, name: String, labels: Labels) -> ObjInfo {
    ObjInfo {
        kind,
        id,
        name,
        labels,
        state: RunState::Created,
        health: Health::None,
        host_port: None,
        exposed_beyond_loopback: false,
        exit_code: None,
    }
}

impl BollardBackend {
    /// Connect using the local defaults (`DOCKER_HOST`, the platform socket or named pipe).
    ///
    /// # Errors
    /// When the client cannot be constructed.
    pub fn connect() -> Result<Self, BackendError> {
        let docker = Docker::connect_with_defaults().map_err(classify)?;
        Ok(Self {
            docker,
            mutations: AtomicU64::new(0),
        })
    }

    fn bump(&self) {
        self.mutations.fetch_add(1, Ordering::Relaxed);
    }

    async fn inspect_container(&self, name: &str) -> Result<Option<ObjInfo>, BackendError> {
        let r = match self.docker.inspect_container(name, None).await {
            Ok(r) => r,
            Err(e) => {
                return match classify(e) {
                    BackendError::NotFound(_) => Ok(None),
                    other => Err(other),
                };
            }
        };
        let state = r.state.unwrap_or_default();
        let run = match state.running {
            Some(true) => RunState::Running,
            _ => {
                use bollard::models::ContainerStateStatusEnum as S;
                match state.status {
                    Some(S::CREATED) => RunState::Created,
                    _ => RunState::Exited,
                }
            }
        };
        let health = match state.health.and_then(|h| h.status) {
            Some(HealthStatusEnum::STARTING) => Health::Starting,
            Some(HealthStatusEnum::HEALTHY) => Health::Healthy,
            Some(HealthStatusEnum::UNHEALTHY) => Health::Unhealthy,
            _ => Health::None,
        };
        let mut host_port = None;
        let mut beyond = false;
        if let Some(ports) = r.network_settings.and_then(|n| n.ports) {
            for bindings in ports.into_values().flatten() {
                for b in bindings {
                    let ip = b.host_ip.unwrap_or_default();
                    if ip != "127.0.0.1" && ip != "::1" {
                        beyond = true;
                    }
                    if host_port.is_none() {
                        host_port = b.host_port.and_then(|p| p.parse::<u16>().ok());
                    }
                }
            }
        }
        let labels = to_labels(r.config.and_then(|c| c.labels));
        Ok(Some(ObjInfo {
            kind: ObjKind::Container,
            id: r.id.unwrap_or_default(),
            name: r
                .name
                .unwrap_or_default()
                .trim_start_matches('/')
                .to_string(),
            labels,
            state: run,
            health: if run == RunState::Running {
                health
            } else {
                Health::None
            },
            host_port: if run == RunState::Running {
                host_port
            } else {
                None
            },
            exposed_beyond_loopback: beyond,
            exit_code: if run == RunState::Exited {
                state.exit_code
            } else {
                None
            },
        }))
    }
}

fn split_reference(reference: &str) -> (String, String) {
    let after_slash = reference.rfind('/').map_or(0, |i| i + 1);
    match reference[after_slash..].rfind(':') {
        Some(i) => {
            let at = after_slash + i;
            (reference[..at].to_string(), reference[at + 1..].to_string())
        }
        None => (reference.to_string(), "latest".to_string()),
    }
}

fn tar_context(dir: &Path) -> Result<Vec<u8>, String> {
    const SKIPPED: [&str; 4] = [".git", ".scale0", "target", "node_modules"];
    fn add(builder: &mut tar::Builder<Vec<u8>>, root: &Path, dir: &Path) -> Result<(), String> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
            if kind.is_dir() {
                if SKIPPED.contains(&name.as_str()) {
                    continue;
                }
                add(builder, root, &path)?;
            } else if kind.is_file() {
                builder
                    .append_path_with_name(&path, rel)
                    .map_err(|e| format!("cannot add {}: {e}", path.display()))?;
            }
        }
        Ok(())
    }
    let mut builder = tar::Builder::new(Vec::new());
    add(&mut builder, dir, dir)?;
    builder
        .into_inner()
        .map_err(|e| format!("cannot finish the build context: {e}"))
}

#[async_trait]
impl ContainerBackend for BollardBackend {
    async fn ping(&self) -> Result<(), BackendError> {
        self.docker.ping().await.map(|_| ()).map_err(classify)
    }

    async fn list(&self, kind: ObjKind, filter: Filter<'_>) -> Result<Vec<ObjInfo>, BackendError> {
        let f = filters(filter);
        match kind {
            ObjKind::Container => {
                let opts = ListContainersOptionsBuilder::new()
                    .all(true)
                    .filters(&f)
                    .build();
                let list = self
                    .docker
                    .list_containers(Some(opts))
                    .await
                    .map_err(classify)?;
                let mut out = Vec::new();
                for c in list {
                    let id = c.id.unwrap_or_default();
                    if let Some(info) = self.inspect_container(&id).await? {
                        out.push(info);
                    }
                }
                Ok(out)
            }
            ObjKind::Network => {
                let opts = ListNetworksOptionsBuilder::new().filters(&f).build();
                let list = self
                    .docker
                    .list_networks(Some(opts))
                    .await
                    .map_err(classify)?;
                Ok(list
                    .into_iter()
                    .map(|n| {
                        plain(
                            ObjKind::Network,
                            n.id.unwrap_or_default(),
                            n.name.unwrap_or_default(),
                            to_labels(n.labels),
                        )
                    })
                    .collect())
            }
            ObjKind::Volume => {
                let opts = ListVolumesOptionsBuilder::new().filters(&f).build();
                let list = self
                    .docker
                    .list_volumes(Some(opts))
                    .await
                    .map_err(classify)?;
                Ok(list
                    .volumes
                    .unwrap_or_default()
                    .into_iter()
                    .map(|v| {
                        plain(
                            ObjKind::Volume,
                            v.name.clone(),
                            v.name,
                            v.labels.into_iter().collect(),
                        )
                    })
                    .collect())
            }
            ObjKind::Image => {
                let opts = ListImagesOptionsBuilder::new().filters(&f).build();
                let list = self
                    .docker
                    .list_images(Some(opts))
                    .await
                    .map_err(classify)?;
                Ok(list
                    .into_iter()
                    .map(|i| {
                        let name = i.repo_tags.first().cloned().unwrap_or_else(|| i.id.clone());
                        plain(ObjKind::Image, i.id, name, i.labels.into_iter().collect())
                    })
                    .collect())
            }
        }
    }

    async fn get(&self, kind: ObjKind, name: &str) -> Result<Option<ObjInfo>, BackendError> {
        let res: Result<Option<ObjInfo>, bollard::errors::Error> = match kind {
            ObjKind::Container => return self.inspect_container(name).await,
            ObjKind::Network => self.docker.inspect_network(name, None).await.map(|n| {
                Some(plain(
                    ObjKind::Network,
                    n.id.unwrap_or_default(),
                    n.name.unwrap_or_default(),
                    to_labels(n.labels),
                ))
            }),
            ObjKind::Volume => self.docker.inspect_volume(name).await.map(|v| {
                Some(plain(
                    ObjKind::Volume,
                    v.name.clone(),
                    v.name,
                    v.labels.into_iter().collect(),
                ))
            }),
            ObjKind::Image => self
                .docker
                .inspect_image(name, None::<bollard::query_parameters::InspectImageOptions>)
                .await
                .map(|i| {
                    Some(plain(
                        ObjKind::Image,
                        i.id.unwrap_or_default(),
                        name.to_string(),
                        to_labels(i.config.and_then(|c| c.labels)),
                    ))
                }),
        };
        match res {
            Ok(v) => Ok(v),
            Err(e) => match classify(e) {
                BackendError::NotFound(_) => Ok(None),
                other => Err(other),
            },
        }
    }

    async fn create_network(&self, def: &NetworkDef) -> Result<ObjInfo, BackendError> {
        let req = NetworkCreateRequest {
            name: def.name.clone(),
            driver: Some("bridge".into()),
            labels: Some(hm(&def.labels)),
            ..Default::default()
        };
        self.docker.create_network(req).await.map_err(classify)?;
        self.bump();
        self.get(ObjKind::Network, &def.name)
            .await?
            .ok_or_else(|| BackendError::Other("network vanished after creation".into()))
    }

    async fn create_volume(&self, name: &str, labels: &Labels) -> Result<ObjInfo, BackendError> {
        if let Some(existing) = self.get(ObjKind::Volume, name).await? {
            return Ok(existing);
        }
        let req = VolumeCreateRequest {
            name: Some(name.to_string()),
            labels: Some(hm(labels)),
            ..Default::default()
        };
        self.docker.create_volume(req).await.map_err(classify)?;
        self.bump();
        Ok(plain(
            ObjKind::Volume,
            name.to_string(),
            name.to_string(),
            labels.clone(),
        ))
    }

    async fn create_container(&self, spec: &ContainerSpec) -> Result<ObjInfo, BackendError> {
        let mut port_bindings = HashMap::new();
        let mut exposed = None;
        if let Some(p) = spec.publish_port {
            let key = format!("{p}/tcp");
            port_bindings.insert(
                key.clone(),
                Some(vec![PortBinding {
                    // Loopback only: nothing scale0 creates is reachable from the network.
                    host_ip: Some("127.0.0.1".into()),
                    host_port: Some("0".into()),
                }]),
            );
            exposed = Some(vec![key]);
        }
        let binds: Vec<String> = spec
            .mounts
            .iter()
            .map(|(vol, path)| format!("{vol}:{path}"))
            .collect();
        let host_config = HostConfig {
            network_mode: Some(spec.network.clone()),
            binds: if binds.is_empty() { None } else { Some(binds) },
            port_bindings: if port_bindings.is_empty() {
                None
            } else {
                Some(port_bindings)
            },
            memory: spec
                .memory_mb
                .and_then(|m| i64::try_from(m * 1024 * 1024).ok()),
            nano_cpus: spec.millicores.map(|m| i64::from(m) * 1_000_000),
            ..Default::default()
        };
        let mut endpoints = HashMap::new();
        endpoints.insert(
            spec.network.clone(),
            EndpointSettings {
                aliases: Some(vec![spec.alias.clone()]),
                ..Default::default()
            },
        );
        let body = ContainerCreateBody {
            image: Some(spec.image.clone()),
            cmd: spec.cmd.clone(),
            env: Some(spec.env.iter().map(|(k, v)| format!("{k}={v}")).collect()),
            labels: Some(hm(&spec.labels)),
            exposed_ports: exposed,
            healthcheck: spec.health.as_ref().map(|h| HealthConfig {
                test: Some(h.cmd.clone()),
                interval: i64::try_from(h.interval_secs.saturating_mul(1_000_000_000)).ok(),
                timeout: Some(5_000_000_000),
                retries: Some(i64::from(h.retries)),
                start_period: Some(0),
                start_interval: None,
            }),
            host_config: Some(host_config),
            networking_config: Some(NetworkingConfig {
                endpoints_config: Some(endpoints),
            }),
            ..Default::default()
        };
        let opts = CreateContainerOptionsBuilder::new()
            .name(&spec.name)
            .build();
        self.docker
            .create_container(Some(opts), body)
            .await
            .map_err(classify)?;
        self.bump();
        self.inspect_container(&spec.name)
            .await?
            .ok_or_else(|| BackendError::Other("container vanished after creation".into()))
    }

    async fn start(&self, name: &str) -> Result<(), BackendError> {
        self.docker
            .start_container(name, None)
            .await
            .map_err(classify)?;
        self.bump();
        Ok(())
    }

    async fn stop(&self, name: &str, grace_secs: u64) -> Result<(), BackendError> {
        let t = i32::try_from(grace_secs).unwrap_or(10);
        let opts = StopContainerOptionsBuilder::new().t(t).build();
        self.docker
            .stop_container(name, Some(opts))
            .await
            .map_err(classify)?;
        self.bump();
        Ok(())
    }

    async fn remove(&self, kind: ObjKind, name: &str) -> Result<(), BackendError> {
        let res = match kind {
            ObjKind::Container => {
                let opts = RemoveContainerOptionsBuilder::new()
                    .force(true)
                    .v(false)
                    .build();
                self.docker.remove_container(name, Some(opts)).await
            }
            ObjKind::Network => self.docker.remove_network(name).await,
            ObjKind::Volume => {
                self.docker
                    .remove_volume(name, None::<bollard::query_parameters::RemoveVolumeOptions>)
                    .await
            }
            ObjKind::Image => self
                .docker
                .remove_image(
                    name,
                    None::<bollard::query_parameters::RemoveImageOptions>,
                    None,
                )
                .await
                .map(|_| ()),
        };
        match res {
            Ok(()) => {
                self.bump();
                Ok(())
            }
            Err(e) => match classify(e) {
                BackendError::NotFound(_) => Ok(()),
                other => Err(other),
            },
        }
    }

    async fn ensure_image(&self, reference: &str) -> Result<(), BackendError> {
        if self.get(ObjKind::Image, reference).await?.is_some() {
            return Ok(());
        }
        let (image, tag) = split_reference(reference);
        let opts = CreateImageOptionsBuilder::new()
            .from_image(&image)
            .tag(&tag)
            .build();
        let mut stream = self.docker.create_image(Some(opts), None, None);
        while let Some(item) = stream.next().await {
            let info = item.map_err(classify)?;
            if let Some(detail) = info.error_detail
                && let Some(msg) = detail.message
            {
                return Err(BackendError::Other(format!("pulling {reference}: {msg}")));
            }
        }
        self.bump();
        Ok(())
    }

    async fn build_image(
        &self,
        context: PathBuf,
        tag: &str,
        labels: &Labels,
    ) -> Result<(), BackendError> {
        let remote = context.to_str().filter(|c| c.starts_with("https://"));
        let lbl: HashMap<String, String> = hm(labels);
        let mut opts = BuildImageOptionsBuilder::new()
            .dockerfile("Dockerfile")
            .t(tag)
            .labels(&lbl)
            .rm(true)
            .forcerm(true);
        let body = if let Some(url) = remote {
            opts = opts.remote(url);
            // The daemon ignores the body; bollard requires one.
            Vec::new()
        } else {
            let dir = context.clone();
            tokio::task::spawn_blocking(move || tar_context(&dir))
                .await
                .map_err(|e| BackendError::Other(format!("tar task failed: {e}")))?
                .map_err(BackendError::Invalid)?
        };
        let mut stream =
            self.docker
                .build_image(opts.build(), None, Some(bollard::body_full(body.into())));
        while let Some(item) = stream.next().await {
            let info = item.map_err(classify)?;
            if let Some(err) = info.error_detail.and_then(|d| d.message) {
                return Err(BackendError::Other(format!("build failed: {err}")));
            }
        }
        self.bump();
        Ok(())
    }

    async fn container_env(&self, name: &str) -> Result<BTreeMap<String, String>, BackendError> {
        let r = self
            .docker
            .inspect_container(name, None)
            .await
            .map_err(classify)?;
        Ok(r.config
            .and_then(|c| c.env)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|kv| {
                kv.split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
            })
            .collect())
    }

    async fn logs(
        &self,
        name: &str,
        tail: usize,
        follow: bool,
    ) -> Result<crate::backend::LogStream, BackendError> {
        let opts = bollard::query_parameters::LogsOptionsBuilder::new()
            .stdout(true)
            .stderr(true)
            .follow(follow)
            .tail(&tail.to_string())
            .build();
        let stream = self.docker.logs(name, Some(opts)).map(|item| match item {
            Ok(out) => Ok(String::from_utf8_lossy(&out.into_bytes())
                .trim_end_matches(['\n', '\r'])
                .to_string()),
            Err(e) => Err(classify(e)),
        });
        Ok(Box::pin(stream))
    }

    fn mutations(&self) -> u64 {
        self.mutations.load(Ordering::Relaxed)
    }
}
