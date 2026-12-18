// SPDX-License-Identifier: BUSL-1.1
//! `Host` → one EC2 instance running the scale0 host agent (ENG-03 AWS §6).

use crate::channel::{Channel, HostConfig, artifact_key, host_id};
use crate::common::{
    PROVIDER_DATA_VERSION, Scope, TAG_PART, TAG_SPEC_HASH, ec2_tags, tag_spec, tags_to_map,
};
use crate::connect::Bound;
use crate::iam;
use crate::network::NetworkData;
use crate::provider::AwsOptions;
use crate::tags::{client_token, marker_from_tags, marker_tags};
use aws_sdk_ec2::types::{
    BlockDeviceMapping, EbsBlockDevice, Filter, HttpTokensState, IamInstanceProfileSpecification,
    Instance, InstanceMetadataEndpointState, InstanceMetadataOptionsRequest, InstanceStateName,
    InstanceType, LocationType, ResourceType, VolumeType,
};
use base64::Engine as _;
use scale0_provider_sdk::{
    ApplyOutcome, ApplyRequest, ErrorKind, Exposure, HostSpec, Lifecycle, Observed, OpContext,
    Outputs, ProviderData, ProviderError, ResourceKey, Status,
};
use scale0_spec::MachineSize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Duration;

const AMI_PARAM: &str = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64";

#[must_use]
pub fn instance_type(spec: &HostSpec) -> String {
    if let Some(i) = &spec.instance {
        return i.clone();
    }
    match spec.size {
        MachineSize::Nano => "t3.nano",
        MachineSize::Micro => "t3.micro",
        MachineSize::Small => "t3.small",
        MachineSize::Medium => "t3.medium",
        MachineSize::Large => "t3.large",
        MachineSize::Xlarge => "t3.xlarge",
    }
    .to_string()
}

fn disk_gib(spec: &HostSpec) -> i32 {
    i32::try_from(spec.disk_mb.div_ceil(1024).max(8)).unwrap_or(8)
}

fn user_data(cfg: &HostConfig, sha: &str) -> Result<String, ProviderError> {
    let json = serde_json::to_string(cfg).map_err(|e| ProviderError::internal(e.to_string()))?;
    let artifact = artifact_key(&cfg.prefix, sha);
    let script = format!(
        r#"#!/bin/bash
set -euo pipefail
exec > >(tee -a /var/log/scale0-bootstrap.log) 2>&1
dnf install -y docker
systemctl enable --now docker
mkdir -p /etc/scale0 /opt/scale0
cat > /etc/scale0/host.json <<'JSON'
{json}
JSON
aws s3 cp "s3://{bucket}/{artifact}" /opt/scale0/host-agent.gz --region {region}
gunzip -f /opt/scale0/host-agent.gz
echo "{sha}  /opt/scale0/host-agent" | sha256sum -c -
chmod 0755 /opt/scale0/host-agent
cat > /etc/systemd/system/scale0-host.service <<'UNIT'
[Unit]
Description=scale0 host agent
After=docker.service network-online.target
Requires=docker.service
[Service]
Environment=AWS_REGION={region}
ExecStart=/opt/scale0/host-agent /etc/scale0/host.json
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now scale0-host
"#,
        bucket = cfg.bucket,
        region = cfg.region,
    );
    Ok(base64::engine::general_purpose::STANDARD.encode(script))
}

/// Uploads the agent binary (content-addressed) and returns its SHA-256.
async fn publish_agent(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    bucket: &str,
) -> Result<String, ProviderError> {
    let path = opts.agent_binary.as_ref().ok_or_else(|| {
        ProviderError::new(
            ErrorKind::InvalidSpec,
            "no host agent binary is configured (AwsOptions::agent_binary)",
        )
    })?;
    let bytes = tokio::fs::read(path).await.map_err(|e| {
        ProviderError::new(
            ErrorKind::InvalidSpec,
            format!("cannot read the host agent binary: {e}"),
        )
    })?;
    let sha = hex::encode(Sha256::digest(&bytes));
    let packed = tokio::task::spawn_blocking(move || {
        use std::io::Write as _;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(&bytes)?;
        enc.finish()
    })
    .await
    .map_err(|e| ProviderError::internal(e.to_string()))?
    .map_err(|e| ProviderError::internal(format!("compressing the host agent: {e}")))?;
    let key = artifact_key(&opts.channel_prefix, &sha);
    let have = b
        .gate
        .read(
            op,
            "s3:HeadObject",
            b.clients.s3.head_object().bucket(bucket).key(&key).send(),
        )
        .await;
    match have {
        Ok(_) => {}
        Err(e) if matches!(e.kind, ErrorKind::NotFound) => {
            b.gate
                .write(
                    op,
                    "s3:PutObject",
                    b.clients
                        .s3
                        .put_object()
                        .bucket(bucket)
                        .key(&key)
                        .body(packed.into())
                        .customize()
                        .config_override(
                            aws_sdk_s3::config::Config::builder().timeout_config(
                                aws_config::timeout::TimeoutConfig::builder()
                                    .operation_attempt_timeout(Duration::from_secs(600))
                                    .build(),
                            ),
                        )
                        .send(),
                )
                .await?;
        }
        Err(e) => return Err(e),
    }
    Ok(sha)
}

pub async fn find(
    b: &Bound,
    op: &OpContext,
    scope: &Scope,
) -> Result<Vec<Instance>, ProviderError> {
    let mut f = scope.ec2_filters(Some("host"));
    f.push(
        Filter::builder()
            .name("instance-state-name")
            .set_values(Some(
                ["pending", "running", "stopping", "stopped", "shutting-down"]
                    .map(String::from)
                    .to_vec(),
            ))
            .build(),
    );
    let r = b
        .gate
        .read(
            op,
            "ec2:DescribeInstances",
            b.clients
                .ec2
                .describe_instances()
                .set_filters(Some(f))
                .send(),
        )
        .await?;
    Ok(r.reservations()
        .iter()
        .flat_map(|r| r.instances().to_vec())
        .collect())
}

fn state_of(i: &Instance) -> Option<InstanceStateName> {
    i.state().and_then(|s| s.name().cloned())
}

async fn observed_of(
    ch: Option<&Channel<'_>>,
    op: &OpContext,
    key: &ResourceKey,
    i: &Instance,
    hash: Option<&str>,
) -> Result<Observed, ProviderError> {
    let tags = tags_to_map(i.tags());
    let alive = match ch {
        Some(c) => c.agent_alive(op).await?,
        None => true,
    };
    let status = match state_of(i) {
        Some(InstanceStateName::Running) if alive => Status::Ready,
        Some(InstanceStateName::Running | InstanceStateName::Pending) => Status::Creating,
        Some(InstanceStateName::Stopped) => Status::Stopped,
        Some(InstanceStateName::Stopping) => Status::Updating,
        _ => Status::Deleting,
    };
    let ip = i.public_ip_address().map(str::to_string);
    let mut outputs = Outputs::default();
    if let Some(ip) = &ip {
        outputs.endpoints.insert("public_ip".into(), ip.clone());
    }
    if let Some(d) = i.public_dns_name().filter(|d| !d.is_empty()) {
        outputs.endpoints.insert("public_dns".into(), d.to_string());
    }
    Ok(Observed {
        key: key.clone(),
        external_id: i.instance_id().unwrap_or_default().to_string(),
        status,
        spec_hash: hash
            .map(str::to_string)
            .or_else(|| tags.get(TAG_SPEC_HASH).cloned())
            .unwrap_or_default(),
        exposure: if ip.is_some() {
            Exposure::public(vec![80, 443])
        } else {
            Exposure::Private
        },
        outputs,
        provider_data: ProviderData {
            schema_version: PROVIDER_DATA_VERSION,
            value: serde_json::json!({
                "instance_id": i.instance_id(),
                "instance_type": i.instance_type().map(|t| t.as_str().to_string()),
                "availability_zone": i.placement().and_then(|p| p.availability_zone()),
                "subnet_id": i.subnet_id(),
                "public_ip": ip,
                "private_ip": i.private_ip_address(),
                "host_id": tags.get("Name"),
            }),
        },
        marker: marker_from_tags(&tags),
    })
}

pub async fn observe(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    scope: &Scope,
    key: &ResourceKey,
) -> Result<Option<Observed>, ProviderError> {
    let found = find(b, op, scope).await?;
    let Some(i) = found.first() else {
        return Ok(None);
    };
    let hid = host_id(&op.marker, key);
    let ch = opts.channel_bucket.as_deref().map(|bucket| Channel {
        b,
        bucket,
        prefix: &opts.channel_prefix,
        host_id: hid,
    });
    Ok(Some(observed_of(ch.as_ref(), op, key, i, None).await?))
}

async fn wait_state(
    b: &Bound,
    op: &OpContext,
    scope: &Scope,
    want: &[InstanceStateName],
) -> Result<Instance, ProviderError> {
    loop {
        let found = find(b, op, scope).await?;
        if let Some(i) = found.first()
            && state_of(i).is_some_and(|s| want.contains(&s))
        {
            return Ok(i.clone());
        }
        op.guard(async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            Ok(())
        })
        .await?;
    }
}

async fn wait_agent(ch: &Channel<'_>, op: &OpContext) -> Result<(), ProviderError> {
    loop {
        if ch.agent_alive(op).await? {
            return Ok(());
        }
        op.guard(async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(())
        })
        .await?;
    }
}

#[allow(clippy::too_many_lines)]
pub async fn apply(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    scope: &Scope,
    req: &ApplyRequest,
    spec: &HostSpec,
) -> Result<ApplyOutcome, ProviderError> {
    let bucket = opts.channel_bucket.as_deref().ok_or_else(|| {
        ProviderError::new(
            ErrorKind::InvalidSpec,
            "a host needs the channel bucket (AwsOptions::channel_bucket)",
        )
    })?;
    let net: NetworkData = req
        .dependencies
        .get(&spec.network)
        .and_then(|o| serde_json::from_value(o.provider_data.value.clone()).ok())
        .ok_or_else(|| {
            ProviderError::new(
                ErrorKind::InvalidSpec,
                "the host's network was not provided",
            )
        })?;
    let hid = host_id(&op.marker, &req.key);
    let ch = Channel {
        b,
        bucket,
        prefix: &opts.channel_prefix,
        host_id: hid.clone(),
    };
    let ec2 = &b.clients.ec2;
    let wanted_type = instance_type(spec);

    let existing = find(b, op, scope).await?;
    let instance =
        if let Some(i) = existing.into_iter().next() {
            let have = i.instance_type().map(|t| t.as_str().to_string());
            if have.as_deref() != Some(wanted_type.as_str()) {
                return Err(ProviderError::new(
                    ErrorKind::InvalidSpec,
                    "instance type is immutable; replace the host to change it",
                ));
            }
            if matches!(state_of(&i), Some(InstanceStateName::Stopped)) {
                b.gate
                    .write(
                        op,
                        "ec2:StartInstances",
                        ec2.start_instances()
                            .instance_ids(i.instance_id().unwrap_or_default())
                            .send(),
                    )
                    .await?;
            }
            i
        } else {
            // Role and profile first (the instance cannot start without them).
            let policy = iam::host_policy(bucket, &opts.channel_prefix, &hid);
            iam::ensure(
                b,
                op,
                &req.marker,
                &hid,
                &policy,
                opts.permissions_boundary.as_deref(),
            )
            .await?;
            let sha = publish_agent(b, op, opts, bucket).await?;
            let cfg = HostConfig {
                bucket: bucket.to_string(),
                prefix: opts.channel_prefix.clone(),
                host_id: hid.clone(),
                region: b.clients.region.clone(),
                org_id: op.marker.org_id.as_str().to_string(),
                stack_id: op.marker.stack_id.as_str().to_string(),
                env: op.marker.env.clone(),
            };
            let ami = b
                .gate
                .read(
                    op,
                    "ssm:GetParameter",
                    b.clients.ssm.get_parameter().name(AMI_PARAM).send(),
                )
                .await?
                .parameter()
                .and_then(|p| p.value())
                .map(str::to_string)
                .ok_or_else(|| ProviderError::internal("AMI parameter has no value"))?;
            // Pick a subnet whose zone offers the instance type.
            let offered = b
                .gate
                .read(
                    op,
                    "ec2:DescribeInstanceTypeOfferings",
                    ec2.describe_instance_type_offerings()
                        .location_type(LocationType::AvailabilityZone)
                        .filters(
                            Filter::builder()
                                .name("instance-type")
                                .values(&wanted_type)
                                .build(),
                        )
                        .send(),
                )
                .await?;
            let zones: Vec<&str> = offered
                .instance_type_offerings()
                .iter()
                .filter_map(|o| o.location())
                .collect();
            let (subnet_id, _) = net
                .subnets
                .iter()
                .find(|(_, az)| zones.contains(&az.as_str()))
                .ok_or_else(|| {
                    ProviderError::new(
                        ErrorKind::CapacityUnavailable,
                        format!("{wanted_type} is not offered in the network's zones"),
                    )
                })?;
            let mut tags = marker_tags(&req.marker, &hid);
            tags.insert(TAG_PART.into(), "host".into());
            tags.insert(TAG_SPEC_HASH.into(), req.spec_hash.clone());
            // A client token pins ALL parameters of a launch for hours, so everything that shapes the
            // launch (subnet, image, agent build) is part of it; a retry of the same launch still
            // gets the same token and therefore the same instance.
            let token = client_token(
                &op.marker,
                &req.key,
                &format!("{}|{subnet_id}|{ami}|{sha}", req.spec_hash),
            );
            let mut attempt = 0u32;
            loop {
                let r = b
                    .gate
                    .write(
                        op,
                        "ec2:RunInstances",
                        ec2.run_instances()
                            .image_id(&ami)
                            .instance_type(InstanceType::from(wanted_type.as_str()))
                            .min_count(1)
                            .max_count(1)
                            .client_token(&token)
                            .subnet_id(subnet_id)
                            .security_group_ids(&net.security_group_id)
                            .iam_instance_profile(
                                IamInstanceProfileSpecification::builder()
                                    .name(&hid)
                                    .build(),
                            )
                            .metadata_options(
                                InstanceMetadataOptionsRequest::builder()
                                    .http_tokens(HttpTokensState::Required)
                                    .http_put_response_hop_limit(1)
                                    .http_endpoint(InstanceMetadataEndpointState::Enabled)
                                    .build(),
                            )
                            .block_device_mappings(
                                BlockDeviceMapping::builder()
                                    .device_name("/dev/xvda")
                                    .ebs(
                                        EbsBlockDevice::builder()
                                            .volume_size(disk_gib(spec))
                                            .volume_type(VolumeType::Gp3)
                                            .encrypted(true)
                                            .delete_on_termination(true)
                                            .build(),
                                    )
                                    .build(),
                            )
                            .tag_specifications(tag_spec(ResourceType::Instance, &tags))
                            .tag_specifications(tag_spec(ResourceType::Volume, &tags))
                            .user_data(user_data(&cfg, &sha)?)
                            .send(),
                    )
                    .await;
                match r {
                    Ok(o) => {
                        break o.instances().first().cloned().ok_or_else(|| {
                            ProviderError::internal("RunInstances returned nothing")
                        })?;
                    }
                    // The new instance profile has not propagated yet.
                    Err(e) if matches!(e.kind, ErrorKind::Transient) && attempt < 20 => {
                        attempt += 1;
                        op.guard(async {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            Ok(())
                        })
                        .await?;
                    }
                    Err(e) => return Err(e),
                }
            }
        };

    // Non-blocking: boot and agent start-up are observed, not awaited (the engine polls).
    let have = tags_to_map(instance.tags()).get(TAG_SPEC_HASH).cloned();
    if have.as_deref() != Some(req.spec_hash.as_str()) {
        let mut upd = BTreeMap::new();
        upd.insert(TAG_SPEC_HASH.to_string(), req.spec_hash.clone());
        b.gate
            .write(
                op,
                "ec2:CreateTags",
                ec2.create_tags()
                    .resources(instance.instance_id().unwrap_or_default())
                    .set_tags(Some(ec2_tags(&upd)))
                    .send(),
            )
            .await?;
    }
    Ok(ApplyOutcome::new(
        observed_of(Some(&ch), op, &req.key, &instance, Some(&req.spec_hash)).await?,
    ))
}

pub async fn delete(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    scope: &Scope,
    key: &ResourceKey,
) -> Result<(), ProviderError> {
    let hid = host_id(&op.marker, key);
    if let Some(bucket) = opts.channel_bucket.as_deref() {
        Channel {
            b,
            bucket,
            prefix: &opts.channel_prefix,
            host_id: hid.clone(),
        }
        .purge(op)
        .await?;
    }
    let found = find(b, op, scope).await?;
    let ids: Vec<String> = found
        .iter()
        .filter_map(|i| i.instance_id().map(str::to_string))
        .collect();
    if !ids.is_empty() {
        b.gate
            .write(
                op,
                "ec2:TerminateInstances",
                b.clients
                    .ec2
                    .terminate_instances()
                    .set_instance_ids(Some(ids))
                    .send(),
            )
            .await?;
        loop {
            if find(b, op, scope).await?.is_empty() {
                break;
            }
            op.guard(async {
                tokio::time::sleep(Duration::from_secs(4)).await;
                Ok(())
            })
            .await?;
        }
    }
    iam::delete(b, op, &hid).await
}

pub async fn lifecycle(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    scope: &Scope,
    key: &ResourceKey,
    action: Lifecycle,
) -> Result<Observed, ProviderError> {
    let found = find(b, op, scope).await?;
    let i = found.first().ok_or_else(|| {
        ProviderError::new(ErrorKind::NotFound, "the host does not exist").for_resource(key)
    })?;
    let id = i.instance_id().unwrap_or_default().to_string();
    let ec2 = &b.clients.ec2;
    let hid = host_id(&op.marker, key);
    let ch = opts.channel_bucket.as_deref().map(|bucket| Channel {
        b,
        bucket,
        prefix: &opts.channel_prefix,
        host_id: hid,
    });
    match action {
        Lifecycle::Stop => {
            b.gate
                .write(
                    op,
                    "ec2:StopInstances",
                    ec2.stop_instances().instance_ids(&id).send(),
                )
                .await?;
            wait_state(b, op, scope, &[InstanceStateName::Stopped]).await?;
        }
        Lifecycle::Start => {
            if matches!(state_of(i), Some(InstanceStateName::Stopped)) {
                b.gate
                    .write(
                        op,
                        "ec2:StartInstances",
                        ec2.start_instances().instance_ids(&id).send(),
                    )
                    .await?;
            }
            wait_state(b, op, scope, &[InstanceStateName::Running]).await?;
            if let Some(c) = &ch {
                wait_agent(c, op).await?;
            }
        }
        Lifecycle::Restart => {
            b.gate
                .write(
                    op,
                    "ec2:RebootInstances",
                    ec2.reboot_instances().instance_ids(&id).send(),
                )
                .await?;
            wait_state(b, op, scope, &[InstanceStateName::Running]).await?;
            if let Some(c) = &ch {
                wait_agent(c, op).await?;
            }
        }
    }
    let found = find(b, op, scope).await?;
    let i = found
        .first()
        .ok_or_else(|| ProviderError::internal("host vanished"))?;
    observed_of(ch.as_ref(), op, key, i, None).await
}
