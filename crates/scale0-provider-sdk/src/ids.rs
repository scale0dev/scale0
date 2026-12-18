// SPDX-License-Identifier: Apache-2.0
//! Stable identities: resource keys and tenant/stack ids.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;
use std::str::FromStr;

macro_rules! string_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Wrap a raw identifier.
            #[must_use]
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            /// Borrow the raw identifier.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<&str> for $name {
            fn from(v: &str) -> Self {
                Self::new(v)
            }
        }
    };
}

string_id!(
    /// Identifier of a provider implementation, e.g. `docker`.
    ProviderId
);
string_id!(
    /// Tenant (organization) identifier.
    OrgId
);
string_id!(
    /// Stack identifier, generated once per stack/environment.
    StackId
);

/// What a resource is. Used for capability checks, deletion ordering and keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResourceKind {
    Network,
    Host,
    Workload,
    Store,
    Volume,
    Ingress,
    Registry,
    Secret,
}

impl ResourceKind {
    /// Every kind, in a stable order.
    pub const ALL: [Self; 8] = [
        Self::Network,
        Self::Host,
        Self::Workload,
        Self::Store,
        Self::Volume,
        Self::Ingress,
        Self::Registry,
        Self::Secret,
    ];

    /// Lowercase name used in keys and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Host => "host",
            Self::Workload => "workload",
            Self::Store => "store",
            Self::Volume => "volume",
            Self::Ingress => "ingress",
            Self::Registry => "registry",
            Self::Secret => "secret",
        }
    }

    /// Relative deletion order for resources whose dependencies are unknown (lower deletes first).
    #[must_use]
    pub const fn delete_rank(self) -> u8 {
        match self {
            Self::Ingress => 0,
            Self::Workload => 1,
            Self::Store => 2,
            Self::Volume => 3,
            Self::Host => 4,
            Self::Registry => 5,
            Self::Secret => 6,
            Self::Network => 7,
        }
    }
}

impl FromStr for ResourceKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| format!("unknown resource kind `{s}`"))
    }
}

/// Deterministic logical identity of a resource inside a stack: `<kind>/<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ResourceKey {
    kind: ResourceKind,
    name: String,
}

impl ResourceKey {
    /// Build a key.
    #[must_use]
    pub fn new(kind: ResourceKind, name: impl Into<String>) -> Self {
        Self {
            kind,
            name: name.into(),
        }
    }

    /// The resource kind.
    #[must_use]
    pub const fn kind(&self) -> ResourceKind {
        self.kind
    }

    /// The logical name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for ResourceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.kind.as_str(), self.name)
    }
}

impl FromStr for ResourceKey {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (kind, name) = s
            .split_once('/')
            .ok_or_else(|| format!("resource key `{s}` must look like `kind/name`"))?;
        if name.is_empty() {
            return Err(format!("resource key `{s}` has an empty name"));
        }
        Ok(Self::new(kind.parse()?, name))
    }
}

impl Serialize for ResourceKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ResourceKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_round_trips_as_a_string_and_works_as_a_map_key() {
        let key = ResourceKey::new(ResourceKind::Workload, "api");
        assert_eq!(key.to_string(), "workload/api");
        let json = serde_json::to_string(&key).unwrap_or_default();
        assert_eq!(json, "\"workload/api\"");
        let back: ResourceKey = serde_json::from_str(&json).unwrap();
        assert_eq!(back, key);

        let mut map = std::collections::BTreeMap::new();
        map.insert(key.clone(), 1);
        let json = serde_json::to_string(&map).unwrap();
        let back: std::collections::BTreeMap<ResourceKey, i32> =
            serde_json::from_str(&json).unwrap();
        assert_eq!(back.get(&key), Some(&1));
    }

    #[test]
    fn invalid_keys_are_rejected() {
        for bad in ["", "workload", "workload/", "nope/api"] {
            assert!(bad.parse::<ResourceKey>().is_err(), "{bad}");
        }
    }

    #[test]
    fn names_may_contain_slashes_after_the_first() {
        let key: ResourceKey = "store/a/b".parse().unwrap();
        assert_eq!(key.name(), "a/b");
    }
}
