// SPDX-License-Identifier: BUSL-1.1
//! `Store` (managed PostgreSQL) → one Multi-AZ RDS instance in the private subnets, reachable
//! from the stack's tasks only (ENG-12 §5). The password lives in a `SecureString` parameter.

use crate::common::{
    PROVIDER_DATA_VERSION, TAG_PART, TAG_SPEC_HASH, ignore_not_found, retry_dependency, tag_spec,
};
use crate::connect::Bound;
use crate::containers::{PG_DB, PG_USER, group_id};
use crate::network::NetworkData;
use crate::tags::{marker_from_tags, marker_tags, object_name};
use aws_sdk_ec2::types::{IpPermission, ResourceType, UserIdGroupPair};
use aws_sdk_rds::types::{DbInstance, Tag};
use aws_sdk_ssm::types::ParameterType;
use scale0_provider_docker::names::env_prefix;
use scale0_provider_sdk::{
    ApplyOutcome, ApplyRequest, ErrorKind, Exposure, Observed, OpContext, Outputs, ProviderData,
    ProviderError, ResourceKey, Status, StoreSpec,
};
use scale0_spec::{MachineSize, StoreKind};
use std::collections::BTreeMap;
use std::time::Duration;

const PORT: i32 = 5432;
const DEFAULT_MAJOR: &str = "18";

/// The instance identifier: letters, digits and single hyphens, at most 63 characters.
#[must_use]
pub fn instance_id(op: &OpContext, key: &ResourceKey) -> String {
    let mut name = object_name(&op.marker, "db", key.name(), 63);
    while name.contains("--") {
        name = name.replace("--", "-");
    }
    name.trim_end_matches('-').to_string()
}

fn password_param(id: &str) -> String {
    format!("/scale0/{id}/password")
}

#[must_use]
pub fn instance_class(size: MachineSize) -> &'static str {
    match size {
        MachineSize::Nano | MachineSize::Micro | MachineSize::Small => "db.t4g.micro",
        MachineSize::Medium => "db.t4g.medium",
        MachineSize::Large | MachineSize::Xlarge => "db.m7g.large",
    }
}

fn storage_gib(spec: &StoreSpec) -> i32 {
    let gib = spec.storage_mb.unwrap_or(0).div_ceil(1024).max(20);
    i32::try_from(gib).unwrap_or(i32::MAX)
}

/// The password of the store `key`.
pub async fn password(
    b: &Bound,
    op: &OpContext,
    key: &ResourceKey,
) -> Result<String, ProviderError> {
    let out = b
        .gate
        .read(
            op,
            "ssm:GetParameter",
            b.clients
                .ssm
                .get_parameter()
                .name(password_param(&instance_id(op, key)))
                .with_decryption(true)
                .send(),
        )
        .await?;
    out.parameter()
        .and_then(|p| p.value())
        .map(str::to_string)
        .ok_or_else(|| ProviderError::internal("the database password is missing"))
}

async fn ensure_password(b: &Bound, op: &OpContext, id: &str) -> Result<String, ProviderError> {
    let name = password_param(id);
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|e| ProviderError::internal(e.to_string()))?;
    let created = b
        .gate
        .write(
            op,
            "ssm:PutParameter",
            b.clients
                .ssm
                .put_parameter()
                .name(&name)
                .value(hex::encode(bytes))
                .r#type(ParameterType::SecureString)
                .overwrite(false)
                .send(),
        )
        .await;
    match created {
        Ok(_) => {}
        // A retried apply keeps the password the first one chose.
        Err(e) if matches!(e.kind, ErrorKind::Conflict) => {}
        Err(e) => return Err(e),
    }
    let out = b
        .gate
        .read(
            op,
            "ssm:GetParameter",
            b.clients
                .ssm
                .get_parameter()
                .name(&name)
                .with_decryption(true)
                .send(),
        )
        .await?;
    out.parameter()
        .and_then(|p| p.value())
        .map(str::to_string)
        .ok_or_else(|| ProviderError::internal("the database password is missing"))
}

pub async fn describe(
    b: &Bound,
    op: &OpContext,
    id: &str,
) -> Result<Option<DbInstance>, ProviderError> {
    let r = b
        .gate
        .read(
            op,
            "rds:DescribeDBInstances",
            b.clients
                .rds
                .describe_db_instances()
                .db_instance_identifier(id)
                .send(),
        )
        .await;
    match r {
        Ok(o) => Ok(o.db_instances().first().cloned()),
        Err(e)
            if matches!(
                e.kind,
                ErrorKind::NotFound | ErrorKind::PermissionDenied { .. }
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn tags_of(db: &DbInstance) -> BTreeMap<String, String> {
    db.tag_list()
        .iter()
        .filter_map(|t| {
            Some((
                t.key()?.to_string(),
                t.value().unwrap_or_default().to_string(),
            ))
        })
        .collect()
}

fn to_observed(key: &ResourceKey, id: &str, db: &DbInstance) -> Observed {
    let tags = tags_of(db);
    let state = db.db_instance_status().unwrap_or_default();
    let mut outputs = Outputs::default();
    let endpoint = db.endpoint().and_then(|e| e.address());
    if let Some(host) = endpoint {
        let prefix = env_prefix(key.name());
        outputs.env.insert(format!("{prefix}_HOST"), host.into());
        outputs
            .env
            .insert(format!("{prefix}_PORT"), PORT.to_string());
        outputs
            .endpoints
            .insert("internal".into(), format!("{host}:{PORT}"));
    }
    let status = match state {
        "available" if tags.contains_key(TAG_SPEC_HASH) && endpoint.is_some() => Status::Ready,
        "deleting" => Status::Deleting,
        "failed" | "incompatible-parameters" | "incompatible-network" | "storage-full" => {
            Status::Failed {
                reason: format!("the database is {state}"),
            }
        }
        _ => Status::Creating,
    };
    Observed {
        key: key.clone(),
        external_id: key.to_string(),
        status,
        spec_hash: tags.get(TAG_SPEC_HASH).cloned().unwrap_or_default(),
        exposure: if db.publicly_accessible() == Some(true) {
            Exposure::public(vec![5432])
        } else {
            Exposure::Private
        },
        outputs,
        provider_data: ProviderData {
            schema_version: PROVIDER_DATA_VERSION,
            value: serde_json::json!({ "instance": id }),
        },
        marker: marker_from_tags(&tags),
    }
}

pub async fn observe(
    b: &Bound,
    op: &OpContext,
    key: &ResourceKey,
) -> Result<Option<Observed>, ProviderError> {
    let id = instance_id(op, key);
    Ok(describe(b, op, &id)
        .await?
        .map(|db| to_observed(key, &id, &db)))
}

/// The database's own group: 5432 from the stack's tasks.
async fn ensure_group(
    b: &Bound,
    op: &OpContext,
    req: &ApplyRequest,
    id: &str,
    net: &NetworkData,
    tasks: &str,
) -> Result<String, ProviderError> {
    let ec2 = &b.clients.ec2;
    let name = format!("{id}-sg");
    let group = if let Some(g) = group_id(b, op, &name).await? {
        g
    } else {
        let mut tags = marker_tags(&req.marker, &name);
        tags.insert(TAG_PART.to_string(), "dbsg".to_string());
        b.gate
            .write(
                op,
                "ec2:CreateSecurityGroup",
                ec2.create_security_group()
                    .group_name(&name)
                    .description("scale0 database")
                    .vpc_id(&net.vpc_id)
                    .tag_specifications(tag_spec(ResourceType::SecurityGroup, &tags))
                    .send(),
            )
            .await?
            .group_id()
            .ok_or_else(|| ProviderError::internal("CreateSecurityGroup returned no id"))?
            .to_string()
    };
    let from_tasks = IpPermission::builder()
        .ip_protocol("tcp")
        .from_port(PORT)
        .to_port(PORT)
        .user_id_group_pairs(UserIdGroupPair::builder().group_id(tasks).build())
        .build();
    let r = b
        .gate
        .write(
            op,
            "ec2:AuthorizeSecurityGroupIngress",
            ec2.authorize_security_group_ingress()
                .group_id(&group)
                .ip_permissions(from_tasks)
                .send(),
        )
        .await;
    match r {
        Ok(_) => Ok(group),
        Err(e) if matches!(e.kind, ErrorKind::Conflict) => Ok(group),
        Err(e) => Err(e),
    }
}

pub async fn apply(
    b: &Bound,
    op: &OpContext,
    req: &ApplyRequest,
    spec: &StoreSpec,
) -> Result<ApplyOutcome, ProviderError> {
    let invalid = |m: &str| ProviderError::new(ErrorKind::InvalidSpec, m.to_string());
    if spec.kind != StoreKind::Postgres {
        return Err(ProviderError::new(
            ErrorKind::Unsupported,
            "only PostgreSQL is a managed store",
        ));
    }
    let net: NetworkData = req
        .dependencies
        .get(&spec.network)
        .and_then(|o| serde_json::from_value(o.provider_data.value.clone()).ok())
        .filter(|d: &NetworkData| !d.private_subnets.is_empty())
        .ok_or_else(|| invalid("a managed database needs a prod network with private subnets"))?;
    let tasks = net
        .tasks_security_group_id
        .clone()
        .ok_or_else(|| invalid("the network has no task group"))?;
    let id = instance_id(op, &req.key);
    let rds = &b.clients.rds;
    let tags: Vec<Tag> = marker_tags(&req.marker, &id)
        .into_iter()
        .map(|(k, v)| Tag::builder().key(k).value(v).build())
        .collect();
    let existing = describe(b, op, &id).await?;
    let arn = if let Some(db) = &existing {
        if tags_of(db).get(TAG_SPEC_HASH) == Some(&req.spec_hash) {
            return Ok(ApplyOutcome::new(to_observed(&req.key, &id, db)));
        }
        b.gate
            .write(
                op,
                "rds:ModifyDBInstance",
                rds.modify_db_instance()
                    .db_instance_identifier(&id)
                    .db_instance_class(instance_class(spec.size))
                    .allocated_storage(storage_gib(spec))
                    .apply_immediately(true)
                    .send(),
            )
            .await?;
        db.db_instance_arn().unwrap_or_default().to_string()
    } else {
        let password = ensure_password(b, op, &id).await?;
        let group = ensure_group(b, op, req, &id, &net, &tasks).await?;
        let mut subnet_group = rds
            .create_db_subnet_group()
            .db_subnet_group_name(&id)
            .db_subnet_group_description("scale0 database")
            .set_tags(Some(tags.clone()));
        for (subnet, _) in &net.private_subnets {
            subnet_group = subnet_group.subnet_ids(subnet);
        }
        match b
            .gate
            .write(op, "rds:CreateDBSubnetGroup", subnet_group.send())
            .await
        {
            Ok(_) => {}
            Err(e) if matches!(e.kind, ErrorKind::Conflict) => {}
            Err(e) => return Err(e),
        }
        let major = spec
            .version
            .as_deref()
            .and_then(|v| v.split('.').next())
            .unwrap_or(DEFAULT_MAJOR);
        let out = b
            .gate
            .write(
                op,
                "rds:CreateDBInstance",
                rds.create_db_instance()
                    .db_instance_identifier(&id)
                    .db_instance_class(instance_class(spec.size))
                    .engine("postgres")
                    .engine_version(major)
                    .master_username(PG_USER)
                    .master_user_password(password)
                    .db_name(PG_DB)
                    .allocated_storage(storage_gib(spec))
                    .storage_type("gp3")
                    .storage_encrypted(true)
                    .multi_az(true)
                    .publicly_accessible(false)
                    .backup_retention_period(7)
                    .copy_tags_to_snapshot(true)
                    .db_subnet_group_name(&id)
                    .vpc_security_group_ids(group)
                    .set_tags(Some(tags))
                    .send(),
            )
            .await?;
        out.db_instance()
            .and_then(|d| d.db_instance_arn())
            .map(str::to_string)
            .ok_or_else(|| ProviderError::internal("CreateDBInstance returned no ARN"))?
    };
    // Commit point: what was asked for has been sent; `observe` waits for `available`.
    b.gate
        .write(
            op,
            "rds:AddTagsToResource",
            rds.add_tags_to_resource()
                .resource_name(arn)
                .tags(
                    Tag::builder()
                        .key(TAG_SPEC_HASH)
                        .value(&req.spec_hash)
                        .build(),
                )
                .send(),
        )
        .await?;
    let db = describe(b, op, &id).await?.ok_or_else(|| {
        ProviderError::new(ErrorKind::Transient, "the database is not visible yet")
    })?;
    let mut observed = to_observed(&req.key, &id, &db);
    if existing.is_some() {
        // A change takes a moment to show in the status.
        observed.status = Status::Creating;
    }
    Ok(ApplyOutcome::new(observed))
}

/// Delete the instance with its backups and no final snapshot, then what was built around it.
pub async fn delete(b: &Bound, op: &OpContext, key: &ResourceKey) -> Result<(), ProviderError> {
    let id = instance_id(op, key);
    let rds = &b.clients.rds;
    while let Some(db) = describe(b, op, &id).await? {
        if db.db_instance_status() != Some("deleting") {
            let r = b
                .gate
                .write(
                    op,
                    "rds:DeleteDBInstance",
                    rds.delete_db_instance()
                        .db_instance_identifier(&id)
                        .skip_final_snapshot(true)
                        .delete_automated_backups(true)
                        .send(),
                )
                .await;
            match r {
                Ok(_) => {}
                // Busy (being created or modified): try again when it settles.
                Err(e) if matches!(e.kind, ErrorKind::DependencyViolation) => {}
                Err(e) if matches!(e.kind, ErrorKind::NotFound) => break,
                Err(e) => return Err(e),
            }
        }
        op.check()?;
        op.guard(async {
            tokio::time::sleep(Duration::from_secs(15)).await;
            Ok(())
        })
        .await?;
    }
    let subnet_group = b
        .gate
        .write(
            op,
            "rds:DeleteDBSubnetGroup",
            rds.delete_db_subnet_group()
                .db_subnet_group_name(&id)
                .send(),
        )
        .await;
    match subnet_group {
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind,
                ErrorKind::NotFound | ErrorKind::PermissionDenied { .. }
            ) => {}
        Err(e) => return Err(e),
    }
    if let Some(group) = group_id(b, op, &format!("{id}-sg")).await? {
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
    let param = b
        .gate
        .write(
            op,
            "ssm:DeleteParameter",
            b.clients
                .ssm
                .delete_parameter()
                .name(password_param(&id))
                .send(),
        )
        .await;
    match param {
        Ok(_) => Ok(()),
        Err(e)
            if matches!(
                e.kind,
                ErrorKind::NotFound | ErrorKind::PermissionDenied { .. }
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}
