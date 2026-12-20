// SPDX-License-Identifier: BUSL-1.1
//! Instance role + instance profile of a host (ENG-03 AWS §6 "Instance profile").
//! Both live under the path `/scale0/`, carry the permissions boundary when one is configured,
//! and the role's inline policy confines the host to its own mailbox prefix.

use crate::common::Scope;
use crate::connect::Bound;
use crate::discover::Object;
use crate::tags::marker_tags;
use aws_sdk_iam::types::Tag;
use scale0_provider_sdk::{ErrorKind, OpContext, OwnershipMarker, ProviderError};
use std::collections::BTreeMap;

pub const IAM_PATH: &str = "/scale0/";

/// What a host may do (spec §10, "host role").
#[must_use]
pub fn host_policy(bucket: &str, prefix: &str, host_id: &str) -> String {
    serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
             "Resource": format!("arn:aws:s3:::{bucket}/{prefix}/hosts/{host_id}/*")},
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": format!("arn:aws:s3:::{bucket}/{prefix}/artifacts/*")},
            {"Effect": "Allow", "Action": "s3:ListBucket",
             "Resource": format!("arn:aws:s3:::{bucket}"),
             "Condition": {"StringLike": {"s3:prefix": [
                 format!("{prefix}/hosts/{host_id}/*"), format!("{prefix}/artifacts/*")]}}},
            {"Effect": "Allow",
             "Action": ["ecr:GetAuthorizationToken", "ecr:BatchGetImage",
                        "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"],
             "Resource": "*"}
        ]
    })
    .to_string()
}

const TRUST: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#;

fn iam_tags(tags: &BTreeMap<String, String>) -> Result<Vec<Tag>, ProviderError> {
    tags.iter()
        .map(|(k, v)| {
            Tag::builder()
                .key(k)
                .value(v)
                .build()
                .map_err(|e| ProviderError::internal(e.to_string()))
        })
        .collect()
}

fn is_not_found<T>(r: &Result<T, ProviderError>) -> bool {
    matches!(r, Err(e) if matches!(e.kind, ErrorKind::NotFound))
}

/// Creates (or converges) the role and profile; returns the profile name.
pub async fn ensure(
    b: &Bound,
    op: &OpContext,
    marker: &OwnershipMarker,
    name: &str,
    policy: &str,
    boundary: Option<&str>,
) -> Result<(), ProviderError> {
    let iam = &b.clients.iam;
    let g = &b.gate;
    let tags = marker_tags(marker, name);

    if role_arn(b, op, name).await?.is_none() {
        let mut c = iam
            .create_role()
            .role_name(name)
            .path(IAM_PATH)
            .assume_role_policy_document(TRUST)
            .description("scale0 host instance role")
            .set_tags(Some(iam_tags(&tags)?));
        if let Some(bd) = boundary {
            c = c.permissions_boundary(bd);
        }
        match g.write(op, "iam:CreateRole", c.send()).await {
            Ok(_) => {}
            Err(e) if matches!(e.kind, ErrorKind::Conflict) => {}
            Err(e) => return Err(e),
        }
    }
    g.write(
        op,
        "iam:PutRolePolicy",
        iam.put_role_policy()
            .role_name(name)
            .policy_name("scale0-host")
            .policy_document(policy)
            .send(),
    )
    .await?;

    let have_profile = profile_roles(b, op, name).await?;
    let attached = if have_profile.is_none() {
        match g
            .write(
                op,
                "iam:CreateInstanceProfile",
                iam.create_instance_profile()
                    .instance_profile_name(name)
                    .path(IAM_PATH)
                    .set_tags(Some(iam_tags(&tags)?))
                    .send(),
            )
            .await
        {
            Ok(_) => false,
            Err(e) if matches!(e.kind, ErrorKind::Conflict) => false,
            Err(e) => return Err(e),
        }
    } else {
        have_profile.is_some_and(|rs| rs.iter().any(|r| r == name))
    };
    if !attached {
        match g
            .write(
                op,
                "iam:AddRoleToInstanceProfile",
                iam.add_role_to_instance_profile()
                    .instance_profile_name(name)
                    .role_name(name)
                    .send(),
            )
            .await
        {
            Ok(_) => {}
            // Already attached by a retried call: AWS answers with a quota error.
            Err(e)
                if matches!(
                    e.kind,
                    ErrorKind::QuotaExceeded { .. } | ErrorKind::Conflict
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Creates (or converges) a role a managed service assumes, under `/scale0/`; returns its ARN.
pub async fn ensure_service_role(
    b: &Bound,
    op: &OpContext,
    marker: &OwnershipMarker,
    name: &str,
    service: &str,
    policy: &str,
    boundary: Option<&str>,
) -> Result<String, ProviderError> {
    let iam = &b.clients.iam;
    let g = &b.gate;
    let arn = match role_arn(b, op, name).await? {
        Some(arn) => arn,
        None => {
            let trust = serde_json::json!({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                               "Action": "sts:AssumeRole"}]
            })
            .to_string();
            let mut c = iam
                .create_role()
                .role_name(name)
                .path(IAM_PATH)
                .assume_role_policy_document(trust)
                .description("scale0 service role")
                .set_tags(Some(iam_tags(&marker_tags(marker, name))?));
            if let Some(bd) = boundary {
                c = c.permissions_boundary(bd);
            }
            match g.write(op, "iam:CreateRole", c.send()).await {
                Ok(o) => o.role().map(|r| r.arn().to_string()),
                Err(e) if matches!(e.kind, ErrorKind::Conflict) => role_arn(b, op, name).await?,
                Err(e) => return Err(e),
            }
            .ok_or_else(|| ProviderError::internal("role has no ARN"))?
        }
    };
    g.write(
        op,
        "iam:PutRolePolicy",
        iam.put_role_policy()
            .role_name(name)
            .policy_name("scale0-service")
            .policy_document(policy)
            .send(),
    )
    .await?;
    Ok(arn)
}

/// Whether the role exists, looked up through `ListRoles` under our path.
///
/// `GetRole` on a name that does not exist answers `AccessDenied` (not `NoSuchEntity`) under a
/// path-scoped policy, because IAM cannot resolve the path to authorize it. Listing is allowed by
/// the access role and pages until the name is found.
/// Whether the role exists.
pub async fn role_exists(b: &Bound, op: &OpContext, name: &str) -> Result<bool, ProviderError> {
    Ok(role_arn(b, op, name).await?.is_some())
}

async fn role_arn(b: &Bound, op: &OpContext, name: &str) -> Result<Option<String>, ProviderError> {
    let mut marker: Option<String> = None;
    loop {
        let page = b
            .gate
            .read(
                op,
                "iam:ListRoles",
                b.clients
                    .iam
                    .list_roles()
                    .path_prefix(IAM_PATH)
                    .set_marker(marker.clone())
                    .send(),
            )
            .await?;
        if let Some(r) = page.roles().iter().find(|r| r.role_name() == name) {
            return Ok(Some(r.arn().to_string()));
        }
        match page.marker() {
            Some(m) if page.is_truncated() => marker = Some(m.to_string()),
            _ => return Ok(None),
        }
    }
}

/// The role names attached to the instance profile, or `None` when it does not exist (same
/// `ListInstanceProfiles` reasoning as [`role_arn`]).
async fn profile_roles(
    b: &Bound,
    op: &OpContext,
    name: &str,
) -> Result<Option<Vec<String>>, ProviderError> {
    let mut marker: Option<String> = None;
    loop {
        let page = b
            .gate
            .read(
                op,
                "iam:ListInstanceProfiles",
                b.clients
                    .iam
                    .list_instance_profiles()
                    .path_prefix(IAM_PATH)
                    .set_marker(marker.clone())
                    .send(),
            )
            .await?;
        if let Some(p) = page
            .instance_profiles()
            .iter()
            .find(|p| p.instance_profile_name() == name)
        {
            return Ok(Some(
                p.roles()
                    .iter()
                    .map(|r| r.role_name().to_string())
                    .collect(),
            ));
        }
        match page.marker() {
            Some(m) if page.is_truncated() => marker = Some(m.to_string()),
            _ => return Ok(None),
        }
    }
}

/// Removes profile and role (idempotent; also cleans up orphans of a crashed apply).
pub async fn delete(b: &Bound, op: &OpContext, name: &str) -> Result<(), ProviderError> {
    let iam = &b.clients.iam;
    let g = &b.gate;
    if let Some(attached) = profile_roles(b, op, name).await? {
        for r in &attached {
            let res = g
                .write(
                    op,
                    "iam:RemoveRoleFromInstanceProfile",
                    iam.remove_role_from_instance_profile()
                        .instance_profile_name(name)
                        .role_name(r)
                        .send(),
                )
                .await
                .map(|_| ());
            if !is_not_found(&res) {
                res?;
            }
        }
        let res = g
            .write(
                op,
                "iam:DeleteInstanceProfile",
                iam.delete_instance_profile()
                    .instance_profile_name(name)
                    .send(),
            )
            .await
            .map(|_| ());
        if !is_not_found(&res) {
            res?;
        }
    }
    if role_arn(b, op, name).await?.is_none() {
        return Ok(());
    }
    let policies = g
        .read(
            op,
            "iam:ListRolePolicies",
            iam.list_role_policies().role_name(name).send(),
        )
        .await;
    if is_not_found(&policies) {
        return Ok(());
    }
    for p in policies?.policy_names() {
        let res = g
            .write(
                op,
                "iam:DeleteRolePolicy",
                iam.delete_role_policy()
                    .role_name(name)
                    .policy_name(p)
                    .send(),
            )
            .await
            .map(|_| ());
        if !is_not_found(&res) {
            res?;
        }
    }
    let res = g
        .write(
            op,
            "iam:DeleteRole",
            iam.delete_role().role_name(name).send(),
        )
        .await
        .map(|_| ());
    if is_not_found(&res) { Ok(()) } else { res }
}

/// Roles and instance profiles of the scope, for discovery.
pub async fn list(b: &Bound, op: &OpContext, scope: &Scope) -> Result<Vec<Object>, ProviderError> {
    let iam = &b.clients.iam;
    let g = &b.gate;
    let mut out = Vec::new();
    let mine = |tags: &BTreeMap<String, String>| {
        scope.pairs().iter().all(|(k, v)| tags.get(*k) == Some(v))
    };
    let roles = g
        .read(
            op,
            "iam:ListRoles",
            iam.list_roles().path_prefix(IAM_PATH).send(),
        )
        .await?;
    for r in roles.roles() {
        let tags: BTreeMap<String, String> = g
            .read(
                op,
                "iam:ListRoleTags",
                iam.list_role_tags().role_name(r.role_name()).send(),
            )
            .await?
            .tags()
            .iter()
            .map(|t| (t.key().to_string(), t.value().to_string()))
            .collect();
        if mine(&tags) {
            out.push(Object {
                service: "iam",
                kind: "role",
                id: r.role_name().to_string(),
                tags,
            });
        }
    }
    let profiles = g
        .read(
            op,
            "iam:ListInstanceProfiles",
            iam.list_instance_profiles().path_prefix(IAM_PATH).send(),
        )
        .await?;
    for p in profiles.instance_profiles() {
        let tags: BTreeMap<String, String> = g
            .read(
                op,
                "iam:ListInstanceProfileTags",
                iam.list_instance_profile_tags()
                    .instance_profile_name(p.instance_profile_name())
                    .send(),
            )
            .await?
            .tags()
            .iter()
            .map(|t| (t.key().to_string(), t.value().to_string()))
            .collect();
        if mine(&tags) {
            out.push(Object {
                service: "iam",
                kind: "instance-profile",
                id: p.instance_profile_name().to_string(),
                tags,
            });
        }
    }
    Ok(out)
}
