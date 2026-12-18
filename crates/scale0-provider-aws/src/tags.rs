// SPDX-License-Identifier: BUSL-1.1
//! Ownership tags, deterministic names and client tokens (ENG-03 §2).

use scale0_provider_sdk::{MANAGED_BY, MarkerBase, OrgId, OwnershipMarker, ResourceKey, StackId};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const TAG_MANAGED_BY: &str = "scale0:managed_by";
pub const TAG_ORG: &str = "scale0:org_id";
pub const TAG_STACK: &str = "scale0:stack_id";
pub const TAG_ENV: &str = "scale0:env";
pub const TAG_KEY: &str = "scale0:resource_key";
pub const TAG_SHARED_BY: &str = "scale0:shared_by";

fn sha_hex(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0u8]);
    }
    hex::encode(h.finalize())
}

/// First 10 hex characters of `sha256(org|stack|env)`: the stable prefix of every object name.
#[must_use]
pub fn env_hash(base: &MarkerBase) -> String {
    sha_hex(&[base.org_id.as_str(), base.stack_id.as_str(), &base.env])[..10].to_string()
}

/// `s0-<h10>-<abbr>-<name>`, lower case, at most `max` characters, only `[a-z0-9-]`.
#[must_use]
pub fn object_name(base: &MarkerBase, abbr: &str, name: &str, max: usize) -> String {
    let clean: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let full = format!("s0-{}-{abbr}-{clean}", env_hash(base));
    full.chars()
        .take(max)
        .collect::<String>()
        .trim_end_matches('-')
        .to_string()
}

/// EC2 `ClientToken`: stable for (stack, resource, spec), so a retried `RunInstances` returns the
/// instance the lost first attempt created.
#[must_use]
pub fn client_token(base: &MarkerBase, key: &ResourceKey, spec_hash: &str) -> String {
    let h = sha_hex(&[
        base.org_id.as_str(),
        base.stack_id.as_str(),
        &base.env,
        &key.to_string(),
        spec_hash,
    ]);
    format!("s0-{}", &h[..32])
}

/// The tags every taggable object carries.
#[must_use]
pub fn marker_tags(m: &OwnershipMarker, name: &str) -> BTreeMap<String, String> {
    let mut t = BTreeMap::new();
    t.insert("Name".to_string(), name.to_string());
    t.insert(TAG_MANAGED_BY.to_string(), m.managed_by.clone());
    t.insert(TAG_ORG.to_string(), m.org_id.to_string());
    t.insert(TAG_STACK.to_string(), m.stack_id.to_string());
    t.insert(TAG_ENV.to_string(), m.env.clone());
    t.insert(TAG_KEY.to_string(), m.resource_key.to_string());
    if !m.shared_by.is_empty() {
        let list: Vec<String> = m.shared_by.iter().map(ToString::to_string).collect();
        t.insert(TAG_SHARED_BY.to_string(), list.join(","));
    }
    t
}

/// Rebuild a marker from an object's tags; `None` unless it is scale0's.
#[must_use]
pub fn marker_from_tags(tags: &BTreeMap<String, String>) -> Option<OwnershipMarker> {
    if tags.get(TAG_MANAGED_BY).map(String::as_str) != Some(MANAGED_BY) {
        return None;
    }
    let key = tags.get(TAG_KEY)?.parse::<ResourceKey>().ok()?;
    Some(OwnershipMarker {
        managed_by: MANAGED_BY.to_string(),
        org_id: OrgId::new(tags.get(TAG_ORG)?.clone()),
        stack_id: StackId::new(tags.get(TAG_STACK)?.clone()),
        env: tags.get(TAG_ENV)?.clone(),
        resource_key: key,
        shared_by: tags
            .get(TAG_SHARED_BY)
            .map(|s| {
                s.split(',')
                    .filter(|p| !p.is_empty())
                    .map(|p| StackId::new(p.to_string()))
                    .collect()
            })
            .unwrap_or_default(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn base() -> MarkerBase {
        MarkerBase {
            org_id: OrgId::new("org-1"),
            stack_id: StackId::new("stk-1"),
            env: "default".into(),
        }
    }

    #[test]
    fn names_are_deterministic_dns_safe_and_bounded() {
        let a = object_name(&base(), "vpc", "My Net_1", 40);
        assert_eq!(a, object_name(&base(), "vpc", "My Net_1", 40));
        assert!(a.starts_with("s0-"));
        assert!(
            a.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        );
        assert!(object_name(&base(), "vpc", &"x".repeat(200), 40).len() <= 40);
        let mut other = base();
        other.env = "prod".into();
        assert_ne!(a, object_name(&other, "vpc", "My Net_1", 40));
    }

    #[test]
    fn client_tokens_follow_the_spec_hash() {
        let k = ResourceKey::new(scale0_provider_sdk::ResourceKind::Host, "primary");
        let t1 = client_token(&base(), &k, "h1");
        assert_eq!(t1, client_token(&base(), &k, "h1"));
        assert_ne!(t1, client_token(&base(), &k, "h2"));
        assert!(t1.len() <= 64);
    }

    #[test]
    fn tags_round_trip_and_foreign_objects_are_not_ours() {
        let k = ResourceKey::new(scale0_provider_sdk::ResourceKind::Network, "net");
        let m = base().for_resource(&k, true);
        let tags = marker_tags(&m, "n");
        assert_eq!(marker_from_tags(&tags).unwrap(), m);
        let mut foreign = tags.clone();
        foreign.insert(TAG_MANAGED_BY.into(), "terraform".into());
        assert!(marker_from_tags(&foreign).is_none());
        assert!(marker_from_tags(&BTreeMap::new()).is_none());
    }
}
