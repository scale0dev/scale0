// SPDX-License-Identifier: BUSL-1.1
//! `Registry` → one ECR repository with a keep-last lifecycle policy (ENG-03 AWS §5.5).

use crate::builds::{self, Repo};
use crate::common::{PROVIDER_DATA_VERSION, Scope, TAG_SPEC_HASH};
use crate::connect::Bound;
use crate::tags::{marker_from_tags, marker_tags, object_name};
use aws_sdk_ecr::types::{ImageScanningConfiguration, ImageTagMutability, Tag};
use scale0_provider_sdk::{
    ApplyOutcome, ApplyRequest, ErrorKind, Exposure, Observed, OpContext, Outputs, ProviderData,
    ProviderError, RegistrySpec, ResourceKey, Status,
};
use std::collections::BTreeMap;

#[must_use]
pub fn repo_name(op: &OpContext, name: &str) -> String {
    object_name(&op.marker, "reg", name, 255)
}

fn lifecycle_policy(keep_last: u32) -> String {
    serde_json::json!({
        "rules": [{
            "rulePriority": 1,
            "description": "keep the most recent images",
            "selection": {
                "tagStatus": "any",
                "countType": "imageCountMoreThan",
                "countNumber": keep_last.max(1)
            },
            "action": { "type": "expire" }
        }]
    })
    .to_string()
}

async fn tags_of(
    b: &Bound,
    op: &OpContext,
    arn: &str,
) -> Result<BTreeMap<String, String>, ProviderError> {
    let out = b
        .gate
        .read(
            op,
            "ecr:ListTagsForResource",
            b.clients
                .ecr
                .list_tags_for_resource()
                .resource_arn(arn)
                .send(),
        )
        .await?;
    Ok(out
        .tags()
        .iter()
        .map(|t| (t.key().to_string(), t.value().to_string()))
        .collect())
}

async fn describe(
    b: &Bound,
    op: &OpContext,
    name: &str,
) -> Result<Option<aws_sdk_ecr::types::Repository>, ProviderError> {
    match b
        .gate
        .read(
            op,
            "ecr:DescribeRepositories",
            b.clients
                .ecr
                .describe_repositories()
                .repository_names(name)
                .send(),
        )
        .await
    {
        Ok(o) => Ok(o.repositories().first().cloned()),
        Err(e) if matches!(e.kind, ErrorKind::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

fn to_observed(
    key: &ResourceKey,
    repo: &aws_sdk_ecr::types::Repository,
    tags: &BTreeMap<String, String>,
) -> Observed {
    let uri = repo.repository_uri().unwrap_or_default().to_string();
    let mut outputs = Outputs::default();
    outputs.endpoints.insert("repository".to_string(), uri);
    let converged = tags.contains_key(TAG_SPEC_HASH);
    Observed {
        key: key.clone(),
        external_id: repo.repository_name().unwrap_or_default().to_string(),
        status: if converged {
            Status::Ready
        } else {
            Status::Creating
        },
        spec_hash: tags.get(TAG_SPEC_HASH).cloned().unwrap_or_default(),
        exposure: Exposure::Private,
        outputs,
        provider_data: ProviderData {
            schema_version: PROVIDER_DATA_VERSION,
            value: serde_json::json!({ "arn": repo.repository_arn() }),
        },
        marker: marker_from_tags(tags),
    }
}

pub async fn observe(
    b: &Bound,
    op: &OpContext,
    key: &ResourceKey,
    name: &str,
) -> Result<Option<Observed>, ProviderError> {
    let Some(repo) = describe(b, op, &repo_name(op, name)).await? else {
        return Ok(None);
    };
    let tags = tags_of(b, op, repo.repository_arn().unwrap_or_default()).await?;
    Ok(Some(to_observed(key, &repo, &tags)))
}

pub async fn apply(
    b: &Bound,
    op: &OpContext,
    req: &ApplyRequest,
    spec: &RegistrySpec,
    boundary: Option<&str>,
    archive_bucket: Option<&str>,
) -> Result<ApplyOutcome, ProviderError> {
    let ecr = &b.clients.ecr;
    let name = repo_name(op, req.key.name());
    let repo = match describe(b, op, &name).await? {
        Some(r) => {
            // A repository with our name but somebody else's tags is not ours to touch.
            let tags = tags_of(b, op, r.repository_arn().unwrap_or_default()).await?;
            match marker_from_tags(&tags) {
                Some(m) if m.resource_key == req.marker.resource_key => {}
                _ => {
                    return Err(ProviderError::new(
                        ErrorKind::Conflict,
                        format!("repository `{name}` exists but is not owned by this resource"),
                    ));
                }
            }
            r
        }
        None => {
            let mut tags: Vec<Tag> = Vec::new();
            for (k, v) in marker_tags(&req.marker, &name) {
                tags.push(
                    Tag::builder()
                        .key(k)
                        .value(v)
                        .build()
                        .map_err(|e| ProviderError::internal(e.to_string()))?,
                );
            }
            let out = b
                .gate
                .write(
                    op,
                    "ecr:CreateRepository",
                    ecr.create_repository()
                        .repository_name(&name)
                        .image_tag_mutability(ImageTagMutability::Mutable)
                        .image_scanning_configuration(
                            ImageScanningConfiguration::builder()
                                .scan_on_push(true)
                                .build(),
                        )
                        .set_tags(Some(tags))
                        .send(),
                )
                .await;
            match out {
                Ok(o) => o
                    .repository()
                    .cloned()
                    .ok_or_else(|| ProviderError::internal("CreateRepository returned nothing"))?,
                // Lost a race with our own retry: adopt it.
                Err(e) if matches!(e.kind, ErrorKind::Conflict) => describe(b, op, &name)
                    .await?
                    .ok_or_else(|| ProviderError::internal("repository vanished"))?,
                Err(e) => return Err(e),
            }
        }
    };
    b.gate
        .write(
            op,
            "ecr:PutLifecyclePolicy",
            ecr.put_lifecycle_policy()
                .repository_name(&name)
                .lifecycle_policy_text(lifecycle_policy(spec.keep_last))
                .send(),
        )
        .await?;
    let arn = repo.repository_arn().unwrap_or_default().to_string();
    if spec.builder {
        builds::ensure_builder(
            b,
            op,
            &req.marker,
            req.key.name(),
            &Repo {
                name: name.clone(),
                uri: repo.repository_uri().unwrap_or_default().to_string(),
                arn: arn.clone(),
            },
            boundary,
            archive_bucket,
        )
        .await?;
    }
    b.gate
        .write(
            op,
            "ecr:TagResource",
            ecr.tag_resource()
                .resource_arn(&arn)
                .tags(
                    Tag::builder()
                        .key(TAG_SPEC_HASH)
                        .value(&req.spec_hash)
                        .build()
                        .map_err(|e| ProviderError::internal(e.to_string()))?,
                )
                .send(),
        )
        .await?;
    let tags = tags_of(b, op, &arn).await?;
    Ok(ApplyOutcome::new(to_observed(&req.key, &repo, &tags)))
}

pub async fn delete(b: &Bound, op: &OpContext, key: &str) -> Result<(), ProviderError> {
    let name = repo_name(op, key);
    // The builder first: a crashed delete then still finds the repository.
    builds::delete_builder(b, op, key, &name).await?;
    let Some(repo) = describe(b, op, &name).await? else {
        return Ok(());
    };
    // Only delete what carries our markers.
    let tags = tags_of(b, op, repo.repository_arn().unwrap_or_default()).await?;
    if marker_from_tags(&tags).is_none() {
        return Err(ProviderError::new(
            ErrorKind::Conflict,
            format!("repository `{name}` has no scale0 marker; refusing to delete"),
        ));
    }
    match b
        .gate
        .write(
            op,
            "ecr:DeleteRepository",
            b.clients
                .ecr
                .delete_repository()
                .repository_name(&name)
                .force(true)
                .send(),
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(e) if matches!(e.kind, ErrorKind::NotFound) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Every scale0 repository of the scope (for discovery), with its marker tags.
pub async fn list(
    b: &Bound,
    op: &OpContext,
    scope: &Scope,
) -> Result<Vec<(String, BTreeMap<String, String>)>, ProviderError> {
    let mut out = Vec::new();
    let mut token: Option<String> = None;
    loop {
        let page = b
            .gate
            .read(
                op,
                "ecr:DescribeRepositories",
                b.clients
                    .ecr
                    .describe_repositories()
                    .set_next_token(token.clone())
                    .send(),
            )
            .await?;
        for r in page.repositories() {
            // Skip foreign repositories cheaply by the name prefix before reading tags.
            let name = r.repository_name().unwrap_or_default();
            if !name.starts_with("s0-") {
                continue;
            }
            let tags = tags_of(b, op, r.repository_arn().unwrap_or_default()).await?;
            let mine = scope.pairs().iter().all(|(k, v)| tags.get(*k) == Some(v));
            if mine {
                out.push((name.to_string(), tags));
            }
        }
        token = page.next_token().map(str::to_string);
        if token.is_none() {
            return Ok(out);
        }
    }
}
