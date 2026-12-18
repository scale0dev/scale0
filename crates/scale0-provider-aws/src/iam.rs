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

    let have_role = g
        .read(op, "iam:GetRole", iam.get_role().role_name(name).send())
        .await;
    if is_not_found(&have_role) {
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
    } else {
        have_role?;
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

    let have_profile = g
        .read(
            op,
            "iam:GetInstanceProfile",
            iam.get_instance_profile()
                .instance_profile_name(name)
                .send(),
        )
        .await;
    let attached = if is_not_found(&have_profile) {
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
        have_profile?
            .instance_profile()
            .is_some_and(|p| p.roles().iter().any(|r| r.role_name() == name))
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

/// Removes profile and role (idempotent; also cleans up orphans of a crashed apply).
pub async fn delete(b: &Bound, op: &OpContext, name: &str) -> Result<(), ProviderError> {
    let iam = &b.clients.iam;
    let g = &b.gate;
    let profile = g
        .read(
            op,
            "iam:GetInstanceProfile",
            iam.get_instance_profile()
                .instance_profile_name(name)
                .send(),
        )
        .await;
    if !is_not_found(&profile) {
        let profile = profile?;
        for r in profile
            .instance_profile()
            .map(|p| p.roles())
            .unwrap_or_default()
        {
            let res = g
                .write(
                    op,
                    "iam:RemoveRoleFromInstanceProfile",
                    iam.remove_role_from_instance_profile()
                        .instance_profile_name(name)
                        .role_name(r.role_name())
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
