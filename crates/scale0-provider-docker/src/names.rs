// SPDX-License-Identifier: BUSL-1.1
//! Deterministic object names and the label schema (ENG-03 §3, DOK-003/004).

use crate::backend::Labels;
use scale0_provider_sdk::{
    MANAGED_BY, MarkerBase, OrgId, OwnershipMarker, ResourceKey, ResourceKind, StackId,
};
use sha2::{Digest, Sha256};

pub const L_MANAGED_BY: &str = "scale0.managed_by";
pub const L_ORG: &str = "scale0.org_id";
pub const L_STACK: &str = "scale0.stack_id";
pub const L_ENV: &str = "scale0.env";
pub const L_KEY: &str = "scale0.resource_key";
pub const L_HASH: &str = "scale0.spec_hash";
pub const L_KIND: &str = "scale0.kind";
pub const L_ROLE: &str = "scale0.role";
pub const L_DATA_VERSION: &str = "scale0.provider_data_version";
pub const L_MEMBER_OF: &str = "scale0.member_of";
pub const L_SHARED: &str = "scale0.shared";
pub const L_PORT: &str = "scale0.port";
pub const L_ALIAS: &str = "scale0.alias";
pub const L_STORE_KIND: &str = "scale0.store_kind";
pub const L_MIN_REPLICAS: &str = "scale0.sleep.min_replicas";
pub const L_IDLE_TIMEOUT: &str = "scale0.sleep.idle_timeout";
pub const L_HEALTH_PATH: &str = "scale0.health.path";
pub const L_ROUTE_HOST: &str = "scale0.route.host";
pub const L_ROUTE_PORT: &str = "scale0.route.port";
pub const L_ROUTE_TARGET: &str = "scale0.route.target";
pub const L_ROUTE_TLS: &str = "scale0.route.tls";

/// Role of an object within a resource.
pub const ROLE_PRIMARY: &str = "primary";
pub const ROLE_AUX: &str = "aux";
pub const ROLE_MEMBER: &str = "member";

fn short_hash(parts: &[&str], len: usize) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0]);
    }
    let mut hex = hex::encode(h.finalize());
    hex.truncate(len);
    hex
}

/// Engine-safe form of a logical name.
fn slug(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if out != name {
        out.push('-');
        out.push_str(&short_hash(&[name], 6));
    }
    out
}

/// Who owns an object: one stack, or every stack of an org (shared resources).
#[derive(Debug, Clone)]
pub struct Scope {
    pub org: OrgId,
    pub stack: StackId,
    pub env: String,
}

impl Scope {
    #[must_use]
    pub fn of(base: &MarkerBase) -> Self {
        Self {
            org: base.org_id.clone(),
            stack: base.stack_id.clone(),
            env: base.env.clone(),
        }
    }

    fn stack_tag(&self) -> String {
        short_hash(&[self.org.as_str(), self.stack.as_str(), &self.env], 10)
    }

    fn org_tag(&self, key: &ResourceKey) -> String {
        short_hash(&[self.org.as_str(), &key.to_string()], 10)
    }

    /// Name of the primary object of `key`.
    #[must_use]
    pub fn primary(&self, key: &ResourceKey, shared: bool) -> String {
        let abbr = match key.kind() {
            ResourceKind::Network => "net",
            ResourceKind::Host => "host",
            ResourceKind::Workload => "wl",
            ResourceKind::Store => "st",
            ResourceKind::Volume => "vol",
            ResourceKind::Ingress => "ing",
            ResourceKind::Registry => "reg",
            ResourceKind::Secret => "sec",
        };
        let owner = if shared {
            format!("sh{}", self.org_tag(key))
        } else {
            self.stack_tag()
        };
        format!("s0-{owner}-{abbr}-{}", slug(key.name()))
    }

    /// Data volume of a store.
    #[must_use]
    pub fn store_data(&self, key: &ResourceKey) -> String {
        format!("s0-{}-std-{}", self.stack_tag(), slug(key.name()))
    }

    /// Tag of a built image for the given context hash.
    #[must_use]
    pub fn image(&self, key: &ResourceKey, ctx_hash: &str) -> String {
        format!(
            "s0-{}-img-{}:{ctx_hash}",
            self.stack_tag(),
            slug(key.name())
        )
    }

    /// Membership record of this stack in a shared resource.
    #[must_use]
    pub fn membership(&self, key: &ResourceKey) -> String {
        format!(
            "s0-{}-mem-{}",
            self.stack_tag(),
            short_hash(&[&key.to_string()], 10)
        )
    }
}

/// Labels carried by every object of a resource.
#[must_use]
pub fn labels_for(
    marker: &OwnershipMarker,
    spec_hash: &str,
    role: &str,
    data_version: u32,
) -> Labels {
    let mut l = Labels::new();
    l.insert(L_MANAGED_BY.into(), MANAGED_BY.into());
    l.insert(L_ORG.into(), marker.org_id.to_string());
    l.insert(L_STACK.into(), marker.stack_id.to_string());
    l.insert(L_ENV.into(), marker.env.clone());
    l.insert(L_KEY.into(), marker.resource_key.to_string());
    l.insert(L_KIND.into(), marker.resource_key.kind().as_str().into());
    l.insert(L_HASH.into(), spec_hash.into());
    l.insert(L_ROLE.into(), role.into());
    l.insert(L_DATA_VERSION.into(), data_version.to_string());
    if !marker.shared_by.is_empty() {
        l.insert(L_SHARED.into(), "true".into());
    }
    l
}

/// The marker recorded in `labels`, with `shared_by` filled in by the caller.
#[must_use]
pub fn marker_from(labels: &Labels, shared_by: Vec<StackId>) -> Option<OwnershipMarker> {
    if labels.get(L_MANAGED_BY).map(String::as_str) != Some(MANAGED_BY) {
        return None;
    }
    Some(OwnershipMarker {
        managed_by: MANAGED_BY.into(),
        org_id: OrgId::new(labels.get(L_ORG)?.clone()),
        stack_id: StackId::new(labels.get(L_STACK)?.clone()),
        env: labels.get(L_ENV)?.clone(),
        resource_key: labels.get(L_KEY)?.parse().ok()?,
        shared_by,
    })
}

/// Upper-case environment-variable prefix for a resource name.
#[must_use]
pub fn env_prefix(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}
