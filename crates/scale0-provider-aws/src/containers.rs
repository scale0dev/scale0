// SPDX-License-Identifier: BUSL-1.1
//! `Workload` (`ManagedContainer`) → one Fargate service in the private subnets, with its task
//! definition, security group, execution role, log group and secret parameters.
//!
//! Every object is named from the ownership marker and the resource key, so `observe` and
//! `delete` need nothing else.

use crate::builds::{self, Build, Repo, Source};
use crate::common::{
    PROVIDER_DATA_VERSION, TAG_PART, TAG_SPEC_HASH, ignore_not_found, retry_dependency, tag_spec,
    tags_to_map,
};
use crate::connect::Bound;
use crate::iam;
use crate::network::{NetworkData, cluster_name};
use crate::provider::AwsOptions;
use crate::tags::{marker_from_tags, marker_tags, object_name};
use aws_sdk_ec2::types::ResourceType;
use aws_sdk_ecs::types::{
    AssignPublicIp, AwsVpcConfiguration, Compatibility, ContainerDefinition,
    DeploymentCircuitBreaker, DeploymentConfiguration, KeyValuePair, LaunchType, LogConfiguration,
    LogDriver, NetworkConfiguration, NetworkMode, PortMapping, Secret, Service, ServiceField, Tag,
};
use aws_sdk_ssm::types::ParameterType;
use scale0_provider_docker::names::env_prefix;
use scale0_provider_sdk::{
    ApplyOutcome, ApplyRequest, ErrorKind, Exposure, ImageSource, LogLine, Observed, OpContext,
    Outputs, ProviderData, ProviderError, ResourceKey, ResourceKind, Status, WorkloadSpec,
};
use scale0_spec::MachineSize;
use std::collections::BTreeMap;
use std::time::Duration;

/// The one container of a task.
pub const CONTAINER: &str = "app";
/// Service tag naming the task definition the last `apply` asked for.
const TAG_TASK: &str = "scale0:task";
const LOG_RETENTION_DAYS: i32 = 14;
/// User and database of a managed PostgreSQL, the same as the eco containers use.
pub const PG_USER: &str = "app";
pub const PG_DB: &str = "app";

/// `(cpu units, memory MiB)` of a Fargate task.
#[must_use]
pub fn task_size(size: MachineSize) -> (&'static str, &'static str) {
    match size {
        MachineSize::Nano => ("256", "512"),
        MachineSize::Micro => ("256", "1024"),
        MachineSize::Small => ("512", "1024"),
        MachineSize::Medium => ("1024", "2048"),
        MachineSize::Large => ("2048", "4096"),
        MachineSize::Xlarge => ("4096", "8192"),
    }
}

/// Names of everything one workload owns.
pub struct Names {
    pub cluster: String,
    pub service: String,
    pub role: String,
    pub group: String,
    pub log_group: String,
    pub params: String,
}

#[must_use]
pub fn names(op: &OpContext, key: &ResourceKey) -> Names {
    let service = object_name(&op.marker, "svc", key.name(), 255);
    Names {
        cluster: cluster_name(&op.marker),
        role: object_name(&op.marker, "exe", key.name(), 64),
        group: object_name(&op.marker, "wsg", key.name(), 255),
        log_group: format!("/scale0/{service}"),
        params: format!("/scale0/{service}/"),
        service,
    }
}

async fn pause(op: &OpContext, secs: u64) -> Result<(), ProviderError> {
    op.check()?;
    op.guard(async {
        tokio::time::sleep(Duration::from_secs(secs)).await;
        Ok(())
    })
    .await
}

fn built<T, E: std::fmt::Display>(r: Result<T, E>) -> Result<T, ProviderError> {
    r.map_err(|e| ProviderError::internal(e.to_string()))
}

const LOG_WINDOW_MS: i64 = 6 * 60 * 60 * 1000;
/// Pages of the log read; one page holds up to a megabyte or 10,000 events.
const LOG_PAGES: usize = 20;

/// The last `lines` lines of a workload's log group, oldest first (LOG-002).
pub async fn logs(
    b: &Bound,
    op: &OpContext,
    key: &ResourceKey,
    lines: u32,
) -> Result<Vec<LogLine>, ProviderError> {
    let n = names(op, key);
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
        - LOG_WINDOW_MS;
    let mut out: Vec<LogLine> = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..LOG_PAGES {
        let r = b
            .gate
            .read(
                op,
                "logs:FilterLogEvents",
                b.clients
                    .logs
                    .filter_log_events()
                    .log_group_name(&n.log_group)
                    .start_time(since)
                    .set_next_token(token.clone())
                    .send(),
            )
            .await;
        let page = match r {
            Ok(p) => p,
            Err(e)
                if matches!(e.kind, ErrorKind::NotFound)
                    || e.to_string().contains("ResourceNotFoundException") =>
            {
                return Ok(Vec::new());
            }
            Err(e) => return Err(e),
        };
        out.extend(page.events().iter().filter_map(|e| {
            Some(LogLine {
                at_ms: e.timestamp()?,
                text: e.message()?.trim_end().to_string(),
            })
        }));
        // Keep only what can still be wanted, so a long log does not grow without bound.
        let keep = usize::try_from(lines).unwrap_or(usize::MAX);
        if out.len() > keep.saturating_mul(2).max(1000) {
            out.drain(..out.len() - keep);
        }
        token = page.next_token().map(str::to_string);
        if token.is_none() {
            break;
        }
    }
    let keep = usize::try_from(lines).unwrap_or(usize::MAX);
    if out.len() > keep {
        out.drain(..out.len() - keep);
    }
    Ok(out)
}

/// The live service, or `None` when it was never created or is gone.
pub async fn describe(
    b: &Bound,
    op: &OpContext,
    n: &Names,
) -> Result<Option<Service>, ProviderError> {
    let r = b
        .gate
        .read(
            op,
            "ecs:DescribeServices",
            b.clients
                .ecs
                .describe_services()
                .cluster(&n.cluster)
                .services(&n.service)
                .include(ServiceField::Tags)
                .send(),
        )
        .await;
    match r {
        Ok(o) => Ok(o
            .services()
            .iter()
            .find(|s| s.status() != Some("INACTIVE"))
            .cloned()),
        // No cluster, or a connection without `containers`: there is no service.
        Err(e)
            if matches!(
                e.kind,
                ErrorKind::NotFound | ErrorKind::PermissionDenied { .. }
            ) || e.to_string().contains("ClusterNotFoundException") =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn service_tags(s: &Service) -> BTreeMap<String, String> {
    s.tags()
        .iter()
        .filter_map(|t| {
            Some((
                t.key()?.to_string(),
                t.value().unwrap_or_default().to_string(),
            ))
        })
        .collect()
}

/// What the service is doing, judged from its primary deployment.
fn status_of(s: &Service, wanted_task: Option<&String>) -> Status {
    if s.status() == Some("DRAINING") {
        return Status::Deleting;
    }
    let primary = s
        .deployments()
        .iter()
        .find(|d| d.status() == Some("PRIMARY"));
    let Some(primary) = primary else {
        return Status::Creating;
    };
    let rollout = primary.rollout_state().map(|r| r.as_str());
    if rollout == Some("FAILED") {
        return Status::Failed {
            reason: "the new version did not become healthy".into(),
        };
    }
    let settled = s.deployments().len() == 1
        && rollout != Some("IN_PROGRESS")
        && s.running_count() >= s.desired_count();
    if !settled {
        return Status::Creating;
    }
    // A rollback leaves a healthy service that runs something else.
    match wanted_task {
        Some(t) if primary.task_definition() != Some(t.as_str()) => Status::Failed {
            reason: "the new version did not become healthy; the previous one keeps serving".into(),
        },
        _ => Status::Ready,
    }
}

fn to_observed(key: &ResourceKey, n: &Names, s: &Service) -> Observed {
    let tags = service_tags(s);
    let status = if tags.contains_key(TAG_SPEC_HASH) {
        status_of(s, tags.get(TAG_TASK))
    } else {
        Status::Creating
    };
    Observed {
        key: key.clone(),
        external_id: key.to_string(),
        status,
        spec_hash: tags.get(TAG_SPEC_HASH).cloned().unwrap_or_default(),
        exposure: Exposure::Private,
        outputs: Outputs::default(),
        provider_data: ProviderData {
            schema_version: PROVIDER_DATA_VERSION,
            value: serde_json::json!({
                "cluster": n.cluster,
                "service": n.service,
                "security_group": s
                    .network_configuration()
                    .and_then(|c| c.awsvpc_configuration())
                    .map(|c| c.security_groups().to_vec())
                    .unwrap_or_default(),
                "port": tags.get("scale0:port"),
                "healthcheck": tags.get("scale0:healthcheck"),
            }),
        },
        marker: marker_from_tags(&tags),
    }
}

pub async fn observe(
    b: &Bound,
    op: &OpContext,
    key: &ResourceKey,
) -> Result<Option<Observed>, ProviderError> {
    let n = names(op, key);
    Ok(describe(b, op, &n).await?.map(|s| to_observed(key, &n, &s)))
}

fn network_of(req: &ApplyRequest, w: &WorkloadSpec) -> Result<NetworkData, ProviderError> {
    let data: Option<NetworkData> = req
        .dependencies
        .get(&w.network)
        .and_then(|o| serde_json::from_value(o.provider_data.value.clone()).ok());
    data.filter(|d| !d.private_subnets.is_empty() && d.tasks_security_group_id.is_some())
        .ok_or_else(|| {
            ProviderError::new(
                ErrorKind::InvalidSpec,
                "managed containers need a prod network with private subnets",
            )
        })
}

/// The image to run: the reference as written, or the digest of a build of the sources.
async fn image_of(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    req: &ApplyRequest,
    w: &WorkloadSpec,
) -> Result<String, ProviderError> {
    let (context, digest) = match &w.image {
        ImageSource::Image { reference } => return Ok(reference.clone()),
        ImageSource::Build { context, digest } => (context, digest),
    };
    let missing = || {
        ProviderError::new(
            ErrorKind::InvalidSpec,
            "a source build needs the stack's registry",
        )
    };
    let registry = w
        .registry
        .as_ref()
        .and_then(|k| req.dependencies.get(k))
        .ok_or_else(missing)?;
    let repo = Repo {
        name: registry.external_id.clone(),
        uri: registry
            .outputs
            .endpoints
            .get("repository")
            .cloned()
            .ok_or_else(missing)?,
        arn: registry
            .provider_data
            .value
            .get("arn")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
    };
    let source = if context.starts_with("https://") {
        builds::parse_git(context)?
    } else {
        Source::Archive {
            uri: crate::archive::upload(b, op, opts, context, digest).await?,
        }
    };
    // One tag per service and source version: services can share a repository.
    let version = if digest.len() >= 12 {
        digest.clone()
    } else {
        crate::archive::sha_hex(context.as_bytes())
    };
    let tag = format!("{}-{}", w.name, &version[..12]);
    loop {
        match builds::ensure_image(b, op, &repo, &source, &tag).await? {
            Build::Ready { image } => return Ok(image),
            Build::Building => pause(op, 10).await?,
        }
    }
}

/// Plain environment, secret values and the URLs of the databases the service uses.
async fn environment(
    b: &Bound,
    op: &OpContext,
    req: &ApplyRequest,
    w: &WorkloadSpec,
) -> Result<(BTreeMap<String, String>, BTreeMap<String, String>), ProviderError> {
    let mut plain = w.env.clone();
    let mut secret = BTreeMap::new();
    if let Some(p) = w.port {
        plain.insert("PORT".into(), p.to_string());
    }
    for store in &w.consumes {
        let Some(dep) = req.dependencies.get(store) else {
            continue;
        };
        plain.extend(dep.outputs.env.clone());
        let prefix = env_prefix(store.name());
        let (Some(host), Some(port)) = (
            dep.outputs.env.get(&format!("{prefix}_HOST")),
            dep.outputs.env.get(&format!("{prefix}_PORT")),
        ) else {
            continue;
        };
        let password = crate::database::password(b, op, store).await?;
        secret.insert(
            format!("{prefix}_URL"),
            format!("postgres://{PG_USER}:{password}@{host}:{port}/{PG_DB}?sslmode=require"),
        );
    }
    for (k, v) in &req.runtime_secrets {
        plain.remove(k);
        secret.insert(k.clone(), v.expose().to_string());
    }
    // A copy of a secret stays a secret.
    for (name, from) in &w.env_from {
        if let Some(value) = secret.get(from).cloned() {
            plain.remove(name);
            secret.insert(name.clone(), value);
        } else if let Some(value) = plain.get(from).cloned() {
            secret.remove(name);
            plain.insert(name.clone(), value);
        } else {
            return Err(ProviderError::new(
                ErrorKind::InvalidSpec,
                format!("`{name}` takes `{from}`, which the service is not given"),
            ));
        }
    }
    Ok((plain, secret))
}

/// Store the secret values as `SecureString` parameters; returns `name → parameter`.
async fn put_secrets(
    b: &Bound,
    op: &OpContext,
    n: &Names,
    secrets: &BTreeMap<String, String>,
) -> Result<Vec<Secret>, ProviderError> {
    let mut out = Vec::new();
    for (name, value) in secrets {
        let param = format!("{}{name}", n.params);
        b.gate
            .write(
                op,
                "ssm:PutParameter",
                b.clients
                    .ssm
                    .put_parameter()
                    .name(&param)
                    .value(value)
                    .r#type(ParameterType::SecureString)
                    .overwrite(true)
                    .send(),
            )
            .await?;
        out.push(built(
            Secret::builder().name(name).value_from(param).build(),
        )?);
    }
    Ok(out)
}

async fn ensure_log_group(
    b: &Bound,
    op: &OpContext,
    req: &ApplyRequest,
    n: &Names,
) -> Result<(), ProviderError> {
    let tags = marker_tags(&req.marker, &n.service);
    let r = b
        .gate
        .write(
            op,
            "logs:CreateLogGroup",
            b.clients
                .logs
                .create_log_group()
                .log_group_name(&n.log_group)
                .set_tags(Some(tags.into_iter().collect()))
                .send(),
        )
        .await;
    if let Err(e) = r
        && !matches!(e.kind, ErrorKind::Conflict)
    {
        return Err(e);
    }
    b.gate
        .write(
            op,
            "logs:PutRetentionPolicy",
            b.clients
                .logs
                .put_retention_policy()
                .log_group_name(&n.log_group)
                .retention_in_days(LOG_RETENTION_DAYS)
                .send(),
        )
        .await?;
    Ok(())
}

/// What ECS may do to start the task: pull the image, write logs, read its own parameters.
fn execution_policy(account: &str, region: &str, n: &Names) -> String {
    serde_json::json!({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["ecr:GetAuthorizationToken", "ecr:BatchGetImage",
                    "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": format!("arn:aws:logs:{region}:{account}:log-group:{}:*", n.log_group)},
        {"Effect": "Allow", "Action": "ssm:GetParameters",
         "Resource": format!("arn:aws:ssm:{region}:{account}:parameter{}*", n.params)}
    ]})
    .to_string()
}

/// The workload's own group; the ingress opens its port from the load balancer.
async fn ensure_group(
    b: &Bound,
    op: &OpContext,
    req: &ApplyRequest,
    n: &Names,
    vpc: &str,
) -> Result<String, ProviderError> {
    if let Some(id) = group_id(b, op, &n.group).await? {
        return Ok(id);
    }
    let mut tags = marker_tags(&req.marker, &n.group);
    tags.insert(TAG_PART.to_string(), "wsg".to_string());
    let out = b
        .gate
        .write(
            op,
            "ec2:CreateSecurityGroup",
            b.clients
                .ec2
                .create_security_group()
                .group_name(&n.group)
                .description("scale0 service")
                .vpc_id(vpc)
                .tag_specifications(tag_spec(ResourceType::SecurityGroup, &tags))
                .send(),
        )
        .await?;
    out.group_id()
        .map(str::to_string)
        .ok_or_else(|| ProviderError::internal("CreateSecurityGroup returned no id"))
}

/// The id of the security group called `name`, if it is scale0's.
pub async fn group_id(
    b: &Bound,
    op: &OpContext,
    name: &str,
) -> Result<Option<String>, ProviderError> {
    let out = b
        .gate
        .read(
            op,
            "ec2:DescribeSecurityGroups",
            b.clients
                .ec2
                .describe_security_groups()
                .filters(
                    aws_sdk_ec2::types::Filter::builder()
                        .name("group-name")
                        .values(name)
                        .build(),
                )
                .send(),
        )
        .await?;
    Ok(out
        .security_groups()
        .iter()
        .find(|g| tags_to_map(g.tags()).contains_key(crate::tags::TAG_MANAGED_BY))
        .and_then(|g| g.group_id())
        .map(str::to_string))
}

fn ecs_tags(tags: &BTreeMap<String, String>) -> Vec<Tag> {
    tags.iter()
        .map(|(k, v)| Tag::builder().key(k).value(v).build())
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn register(
    b: &Bound,
    op: &OpContext,
    w: &WorkloadSpec,
    n: &Names,
    image: String,
    role: &str,
    plain: BTreeMap<String, String>,
    secrets: Vec<Secret>,
    tags: &BTreeMap<String, String>,
) -> Result<String, ProviderError> {
    let (cpu, memory) = task_size(w.size);
    let log = built(
        LogConfiguration::builder()
            .log_driver(LogDriver::Awslogs)
            .options("awslogs-group", &n.log_group)
            .options("awslogs-region", &b.clients.region)
            .options("awslogs-stream-prefix", CONTAINER)
            .build(),
    )?;
    let mut container = ContainerDefinition::builder()
        .name(CONTAINER)
        .image(image)
        .essential(true)
        .set_command(w.command.clone())
        .log_configuration(log)
        .set_secrets(Some(secrets))
        .set_environment(Some(
            plain
                .into_iter()
                .map(|(k, v)| KeyValuePair::builder().name(k).value(v).build())
                .collect(),
        ));
    if let Some(p) = w.port {
        container =
            container.port_mappings(PortMapping::builder().container_port(i32::from(p)).build());
    }
    let out = b
        .gate
        .write(
            op,
            "ecs:RegisterTaskDefinition",
            b.clients
                .ecs
                .register_task_definition()
                .family(&n.service)
                .requires_compatibilities(Compatibility::Fargate)
                .network_mode(NetworkMode::Awsvpc)
                .cpu(cpu)
                .memory(memory)
                .execution_role_arn(role)
                .container_definitions(container.build())
                .set_tags(Some(ecs_tags(tags)))
                .send(),
        )
        .await?;
    out.task_definition()
        .and_then(|t| t.task_definition_arn())
        .map(str::to_string)
        .ok_or_else(|| ProviderError::internal("RegisterTaskDefinition returned no ARN"))
}

fn deployment_defaults() -> DeploymentConfiguration {
    DeploymentConfiguration::builder()
        .deployment_circuit_breaker(
            DeploymentCircuitBreaker::builder()
                .enable(true)
                .rollback(true)
                .build(),
        )
        .maximum_percent(200)
        .minimum_healthy_percent(100)
        .build()
}

pub async fn apply(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    req: &ApplyRequest,
    w: &WorkloadSpec,
) -> Result<ApplyOutcome, ProviderError> {
    let net = network_of(req, w)?;
    let n = names(op, &req.key);
    let existing = describe(b, op, &n).await?;
    if let Some(s) = &existing {
        if s.status() == Some("DRAINING") {
            return Err(ProviderError::new(
                ErrorKind::Transient,
                "the previous service is still draining",
            ));
        }
        if service_tags(s).get(TAG_SPEC_HASH) == Some(&req.spec_hash) {
            return Ok(ApplyOutcome::new(to_observed(&req.key, &n, s)));
        }
    }
    let image = image_of(b, op, opts, req, w).await?;
    let (plain, secret) = environment(b, op, req, w).await?;
    let secrets = put_secrets(b, op, &n, &secret).await?;
    ensure_log_group(b, op, req, &n).await?;
    let new_role = !iam::role_exists(b, op, &n.role).await?;
    let role = iam::ensure_service_role(
        b,
        op,
        &req.marker,
        &n.role,
        "ecs-tasks.amazonaws.com",
        &execution_policy(&b.identity.account, &b.clients.region, &n),
        opts.permissions_boundary.as_deref(),
    )
    .await?;
    // A new role is not usable for a few seconds; a task started too early fails for good.
    if new_role {
        pause(op, 10).await?;
    }
    let group = ensure_group(b, op, req, &n, &net.vpc_id).await?;

    let mut tags = marker_tags(&req.marker, &n.service);
    if let Some(p) = w.port {
        tags.insert("scale0:port".into(), p.to_string());
    }
    if let Some(h) = &w.healthcheck {
        tags.insert("scale0:healthcheck".into(), h.clone());
    }
    let task = register(b, op, w, &n, image, &role, plain, secrets, &tags).await?;
    let desired = i32::try_from(w.min_replicas.max(1)).unwrap_or(1);
    let ecs = &b.clients.ecs;

    let arn = if let Some(s) = &existing {
        b.gate
            .write(
                op,
                "ecs:UpdateService",
                ecs.update_service()
                    .cluster(&n.cluster)
                    .service(&n.service)
                    .task_definition(&task)
                    .desired_count(desired)
                    // A rotated secret changes no task field, yet tasks must restart.
                    .force_new_deployment(true)
                    .send(),
            )
            .await?;
        s.service_arn().unwrap_or_default().to_string()
    } else {
        let mut vpc = AwsVpcConfiguration::builder()
            .assign_public_ip(AssignPublicIp::Disabled)
            .set_security_groups(Some(
                net.tasks_security_group_id
                    .iter()
                    .cloned()
                    .chain([group])
                    .collect(),
            ));
        for (id, _) in &net.private_subnets {
            vpc = vpc.subnets(id);
        }
        let network = NetworkConfiguration::builder()
            .awsvpc_configuration(built(vpc.build())?)
            .build();
        let out = b
            .gate
            .write(
                op,
                "ecs:CreateService",
                ecs.create_service()
                    .cluster(&n.cluster)
                    .service_name(&n.service)
                    .task_definition(&task)
                    .desired_count(desired)
                    .launch_type(LaunchType::Fargate)
                    .network_configuration(network)
                    .deployment_configuration(deployment_defaults())
                    .set_tags(Some(ecs_tags(&tags)))
                    .send(),
            )
            .await?;
        out.service()
            .and_then(|s| s.service_arn())
            .map(str::to_string)
            .ok_or_else(|| ProviderError::internal("CreateService returned no ARN"))?
    };
    // Commit point.
    let mut commit = tags;
    commit.insert(TAG_SPEC_HASH.into(), req.spec_hash.clone());
    commit.insert(TAG_TASK.into(), task);
    b.gate
        .write(
            op,
            "ecs:TagResource",
            ecs.tag_resource()
                .resource_arn(arn)
                .set_tags(Some(ecs_tags(&commit)))
                .send(),
        )
        .await?;
    let s = describe(b, op, &n).await?.ok_or_else(|| {
        ProviderError::new(ErrorKind::Transient, "the service is not visible yet")
    })?;
    Ok(ApplyOutcome::new(to_observed(&req.key, &n, &s)))
}

async fn delete_service(b: &Bound, op: &OpContext, n: &Names) -> Result<(), ProviderError> {
    let Some(s) = describe(b, op, n).await? else {
        return Ok(());
    };
    if s.status() != Some("DRAINING") {
        ignore_not_found(
            b.gate
                .write(
                    op,
                    "ecs:DeleteService",
                    b.clients
                        .ecs
                        .delete_service()
                        .cluster(&n.cluster)
                        .service(&n.service)
                        .force(true)
                        .send(),
                )
                .await
                .map(|_| ()),
        )?;
    }
    // The tasks' network interfaces block the security group and subnets until they stop.
    while describe(b, op, n).await?.is_some() {
        pause(op, 5).await?;
    }
    Ok(())
}

async fn delete_task_definitions(
    b: &Bound,
    op: &OpContext,
    n: &Names,
) -> Result<(), ProviderError> {
    use aws_sdk_ecs::types::TaskDefinitionStatus as S;
    let ecs = &b.clients.ecs;
    for status in [S::Active, S::Inactive] {
        let listed = b
            .gate
            .read(
                op,
                "ecs:ListTaskDefinitions",
                ecs.list_task_definitions()
                    .family_prefix(&n.service)
                    .status(status.clone())
                    .send(),
            )
            .await;
        let listed = match listed {
            Ok(l) => l,
            Err(e) if matches!(e.kind, ErrorKind::PermissionDenied { .. }) => return Ok(()),
            Err(e) => return Err(e),
        };
        for arn in listed.task_definition_arns() {
            if status == S::Active {
                b.gate
                    .write(
                        op,
                        "ecs:DeregisterTaskDefinition",
                        ecs.deregister_task_definition().task_definition(arn).send(),
                    )
                    .await?;
            }
            b.gate
                .write(
                    op,
                    "ecs:DeleteTaskDefinitions",
                    ecs.delete_task_definitions().task_definitions(arn).send(),
                )
                .await?;
        }
    }
    Ok(())
}

async fn delete_parameters(b: &Bound, op: &OpContext, n: &Names) -> Result<(), ProviderError> {
    let listed = b
        .gate
        .read(
            op,
            "ssm:GetParametersByPath",
            b.clients
                .ssm
                .get_parameters_by_path()
                .path(n.params.trim_end_matches('/'))
                .send(),
        )
        .await;
    let listed = match listed {
        Ok(l) => l,
        Err(e) if matches!(e.kind, ErrorKind::PermissionDenied { .. }) => return Ok(()),
        Err(e) => return Err(e),
    };
    for p in listed.parameters() {
        if let Some(name) = p.name() {
            ignore_not_found(
                b.gate
                    .write(
                        op,
                        "ssm:DeleteParameter",
                        b.clients.ssm.delete_parameter().name(name).send(),
                    )
                    .await
                    .map(|_| ()),
            )?;
        }
    }
    // Ten per page: go again until none are left.
    if listed.next_token().is_some() {
        return Box::pin(delete_parameters(b, op, n)).await;
    }
    Ok(())
}

/// Remove everything the workload owns, the running tasks first. Safe on partial leftovers.
pub async fn delete(b: &Bound, op: &OpContext, key: &ResourceKey) -> Result<(), ProviderError> {
    if key.kind() != ResourceKind::Workload {
        return Ok(());
    }
    let n = names(op, key);
    delete_service(b, op, &n).await?;
    delete_task_definitions(b, op, &n).await?;
    if let Some(group) = group_id(b, op, &n.group).await? {
        retry_dependency(op, || async {
            ignore_not_found(
                b.gate
                    .write(
                        op,
                        "ec2:DeleteSecurityGroup",
                        b.clients
                            .ec2
                            .delete_security_group()
                            .group_id(&group)
                            .send(),
                    )
                    .await
                    .map(|_| ()),
            )
        })
        .await?;
    }
    delete_parameters(b, op, &n).await?;
    let logs = b
        .gate
        .write(
            op,
            "logs:DeleteLogGroup",
            b.clients
                .logs
                .delete_log_group()
                .log_group_name(&n.log_group)
                .send(),
        )
        .await;
    match logs {
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind,
                ErrorKind::NotFound | ErrorKind::PermissionDenied { .. }
            ) => {}
        Err(e) => return Err(e),
    }
    iam::delete(b, op, &n.role).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prod005_sizes_are_valid_fargate_combinations() {
        for s in [MachineSize::Nano, MachineSize::Small, MachineSize::Large] {
            let (cpu, mem) = task_size(s);
            assert!(mem.parse::<u32>().unwrap_or(0) >= 2 * cpu.parse::<u32>().unwrap_or(u32::MAX));
        }
    }
}
