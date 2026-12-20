// SPDX-License-Identifier: BUSL-1.1
//! Access capabilities (ENG-03 AWS section 10): the customer decides which parts of scale0 their
//! access role may do. Each stack needs a set of capabilities; the preflight reports any that the
//! connection was not granted as a typed, actionable failure instead of a raw `AccessDenied`.

use scale0_provider_sdk::{ErrorKind, ProviderError, ResourceSpec, StorePlacement};
use scale0_spec::{ComputeModel, StoreKind};
use std::collections::BTreeSet;

/// Every capability id. The customer-facing policy source `infra/aws-capabilities.json` (private
/// repository) must define exactly these; a test there enforces it.
pub const ALL: &[&str] = &[
    "core",
    "compute",
    "registry",
    "postgres",
    "redis",
    "domains",
    "gpu",
    "containers",
];

/// Capabilities a resource spec needs, `core` excluded (it is always present).
#[must_use]
pub fn required_by(spec: &ResourceSpec) -> BTreeSet<&'static str> {
    let mut need = BTreeSet::new();
    match spec {
        ResourceSpec::Network(n) => {
            if n.multi_zone {
                need.insert("containers");
            }
        }
        ResourceSpec::Host(h) => {
            need.insert("compute");
            if h.gpu.is_some() {
                need.insert("gpu");
            }
        }
        ResourceSpec::Workload(w) => {
            need.insert("compute");
            if w.compute_model == ComputeModel::ManagedContainer {
                need.insert("containers");
            }
            if w.gpu.is_some() {
                need.insert("gpu");
            }
        }
        ResourceSpec::Store(s) => {
            need.insert("compute");
            if s.placement == StorePlacement::Managed {
                need.insert("containers");
            }
            match s.kind {
                StoreKind::Postgres => {
                    need.insert("postgres");
                }
                StoreKind::Redis => {
                    need.insert("redis");
                }
                StoreKind::Queue | StoreKind::Storage => {}
            }
        }
        ResourceSpec::Volume(_) => {
            need.insert("compute");
        }
        ResourceSpec::Ingress(i) => {
            if !i.domains.is_empty() {
                need.insert("domains");
            }
        }
        ResourceSpec::Registry(_) => {
            need.insert("registry");
        }
        _ => {}
    }
    need
}

/// The capabilities missing from `granted` for `specs`. `granted = None` means "not restricted"
/// (a connection that predates capabilities, or the local CLI with ambient credentials).
#[must_use]
pub fn missing<'a>(
    granted: Option<&BTreeSet<String>>,
    specs: impl IntoIterator<Item = &'a ResourceSpec>,
) -> BTreeSet<&'static str> {
    let Some(granted) = granted else {
        return BTreeSet::new();
    };
    specs
        .into_iter()
        .flat_map(required_by)
        .filter(|c| !granted.contains(*c))
        .collect()
}

/// Whether `cap` is granted (`None`: unrestricted).
#[must_use]
pub fn granted(set: Option<&BTreeSet<String>>, cap: &str) -> bool {
    set.is_none_or(|s| s.contains(cap))
}

/// The message shown for a missing capability.
#[must_use]
pub fn remediation(cap: &str) -> String {
    format!(
        "this stack needs the `{cap}` capability, which this cloud connection was not granted. \
         Open the connection in the dashboard, add `{cap}`, and update the access stack (or re-run the \
         Terraform module with `{cap}` in `capabilities`)."
    )
}

/// Result of listing something that belongs to an optional capability. Listing is still attempted
/// when the capability is not granted (objects from before it was removed must be found if the role
/// can still see them); only then does an access denial mean "nothing visible".
///
/// # Errors
/// Any failure of a granted capability, and any non-permission failure.
pub fn optional<T>(
    listed: Result<Vec<T>, ProviderError>,
    granted: bool,
) -> Result<Vec<T>, ProviderError> {
    match listed {
        Err(e) if !granted && matches!(e.kind, ErrorKind::PermissionDenied { .. }) => {
            Ok(Vec::new())
        }
        other => other,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn missing_is_empty_when_unrestricted_or_granted() {
        assert!(missing(None, std::iter::empty()).is_empty());
        let g: BTreeSet<String> = ALL.iter().map(|s| (*s).to_string()).collect();
        assert!(missing(Some(&g), std::iter::empty()).is_empty());
    }

    #[test]
    fn granted_is_true_only_for_listed_or_unrestricted() {
        let core: BTreeSet<String> = ["core".to_string()].into();
        assert!(granted(None, "registry"));
        assert!(granted(Some(&core), "core"));
        assert!(!granted(Some(&core), "registry"));
    }

    #[test]
    fn remediation_names_the_capability() {
        assert!(remediation("redis").contains("`redis`"));
    }

    #[test]
    fn a_denial_is_empty_only_without_the_capability() {
        let denied = || -> Result<Vec<u8>, ProviderError> {
            Err(ProviderError::new(
                ErrorKind::PermissionDenied { missing: vec![] },
                "denied",
            ))
        };
        assert_eq!(optional(denied(), false).ok(), Some(vec![]));
        assert!(optional(denied(), true).is_err());
        let other = Err::<Vec<u8>, _>(ProviderError::new(ErrorKind::Unsupported, "x"));
        assert!(optional(other, false).is_err());
    }
}
