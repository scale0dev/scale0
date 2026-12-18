// SPDX-License-Identifier: BUSL-1.1
//! Shared helpers: tag scopes, tag filters and dependency-aware retry.

use crate::tags::{TAG_ENV, TAG_KEY, TAG_MANAGED_BY, TAG_ORG, TAG_STACK};
use aws_sdk_ec2::types::{Filter, ResourceType, Tag, TagSpecification};
use scale0_provider_sdk::{
    ErrorKind, MANAGED_BY, MarkerBase, OpContext, ProviderError, ResourceKey,
};
use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

/// Tag marking which part of a multi-object resource an AWS object is.
pub const TAG_PART: &str = "scale0:part";
/// Tag holding the spec hash a resource was last fully converged to (the commit point).
pub const TAG_SPEC_HASH: &str = "scale0:spec_hash";
/// `provider_data` schema version of this provider (ENG-01 §4).
pub const PROVIDER_DATA_VERSION: u32 = 1;

/// Which objects belong to which scale0 resource.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    /// `None` selects every scale0-managed object (sweeps and leak reports only).
    pub org: Option<String>,
    pub stack: Option<String>,
    pub env: Option<String>,
    pub key: Option<String>,
}

impl Scope {
    #[must_use]
    pub fn of(base: &MarkerBase, key: &ResourceKey) -> Self {
        Self {
            org: Some(base.org_id.as_str().to_string()),
            stack: Some(base.stack_id.as_str().to_string()),
            env: Some(base.env.clone()),
            key: Some(key.to_string()),
        }
    }

    /// `(tag key, value)` pairs every object in this scope carries.
    #[must_use]
    pub fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut v = vec![(TAG_MANAGED_BY, MANAGED_BY.to_string())];
        if let Some(o) = &self.org {
            v.push((TAG_ORG, o.clone()));
        }
        if let Some(s) = &self.stack {
            v.push((TAG_STACK, s.clone()));
        }
        if let Some(e) = &self.env {
            v.push((TAG_ENV, e.clone()));
        }
        if let Some(k) = &self.key {
            v.push((TAG_KEY, k.clone()));
        }
        v
    }

    /// EC2 `tag:` filters selecting this scope, optionally narrowed to one part.
    #[must_use]
    pub fn ec2_filters(&self, part: Option<&str>) -> Vec<Filter> {
        let mut f: Vec<Filter> = self
            .pairs()
            .into_iter()
            .map(|(k, v)| Filter::builder().name(format!("tag:{k}")).values(v).build())
            .collect();
        if let Some(p) = part {
            f.push(
                Filter::builder()
                    .name(format!("tag:{TAG_PART}"))
                    .values(p)
                    .build(),
            );
        }
        f
    }
}

#[must_use]
pub fn ec2_tags(tags: &BTreeMap<String, String>) -> Vec<Tag> {
    tags.iter()
        .map(|(k, v)| Tag::builder().key(k).value(v).build())
        .collect()
}

#[must_use]
pub fn tag_spec(rt: ResourceType, tags: &BTreeMap<String, String>) -> TagSpecification {
    TagSpecification::builder()
        .resource_type(rt)
        .set_tags(Some(ec2_tags(tags)))
        .build()
}

#[must_use]
pub fn tags_to_map(tags: &[Tag]) -> BTreeMap<String, String> {
    tags.iter()
        .filter_map(|t| {
            Some((
                t.key()?.to_string(),
                t.value().unwrap_or_default().to_string(),
            ))
        })
        .collect()
}

/// Retries `f` while it fails with `DependencyViolation` (AWS releases dependents
/// asynchronously), until the operation deadline.
pub async fn retry_dependency<F, Fut>(op: &OpContext, mut f: F) -> Result<(), ProviderError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), ProviderError>>,
{
    let mut delay = Duration::from_secs(2);
    loop {
        match f().await {
            Err(e) if matches!(e.kind, ErrorKind::DependencyViolation) => {
                op.check()?;
                op.guard(async {
                    tokio::time::sleep(delay).await;
                    Ok(())
                })
                .await?;
                delay = (delay * 2).min(Duration::from_secs(10));
            }
            other => return other,
        }
    }
}

/// Treat `NotFound` as success (delete is idempotent).
pub fn ignore_not_found(r: Result<(), ProviderError>) -> Result<(), ProviderError> {
    match r {
        Err(e) if matches!(e.kind, ErrorKind::NotFound) => Ok(()),
        other => other,
    }
}
