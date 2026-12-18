// SPDX-License-Identifier: BUSL-1.1
//! Policy checks the engine applies to every provider answer (ENG-01 §7).
//!
//! The engine never trusts a provider: privacy, ownership and echo of the spec hash are verified.

use scale0_provider_sdk::{
    Exposure, Observed, OwnershipMarker, OwnershipMode, ResourceKey, ResourceSpec, StackId,
};

/// What a policy check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation(pub String);

/// Everything the checks need to know about the expected state of one resource.
pub struct Expect<'a> {
    pub key: &'a ResourceKey,
    pub spec: &'a ResourceSpec,
    pub spec_hash: &'a str,
    pub stack: &'a StackId,
    pub org: &'a str,
    pub env: &'a str,
    pub ownership: OwnershipMode,
    pub adopted: bool,
}

/// Check one observed object.
///
/// # Errors
/// The first [`Violation`] found.
pub fn check_observed(e: &Expect<'_>, obs: &Observed) -> Result<(), Violation> {
    if &obs.key != e.key {
        return Err(Violation(format!(
            "provider answered for {} when {} was requested",
            obs.key, e.key
        )));
    }
    if obs.spec_hash != e.spec_hash {
        return Err(Violation(format!(
            "{} reports spec hash `{}` but `{}` was requested",
            e.key, obs.spec_hash, e.spec_hash
        )));
    }
    check_exposure(e.key, e.spec, &obs.exposure)?;
    if !e.adopted && e.ownership == OwnershipMode::Tags {
        match &obs.marker {
            None => {
                return Err(Violation(format!(
                    "{} carries no ownership marker, so it could not be found or cleaned up later",
                    e.key
                )));
            }
            Some(m) => check_marker(e, m)?,
        }
    }
    Ok(())
}

/// A resource may only be reachable publicly on ports its spec declares.
///
/// # Errors
/// A [`Violation`] naming the offending ports.
pub fn check_exposure(
    key: &ResourceKey,
    spec: &ResourceSpec,
    actual: &Exposure,
) -> Result<(), Violation> {
    let Exposure::Public { ports } = actual else {
        return Ok(());
    };
    let declared = spec.declared_public_ports();
    if declared.is_empty() {
        return Err(Violation(format!(
            "{key} is publicly reachable but its spec declares it private"
        )));
    }
    let extra: Vec<u16> = ports
        .iter()
        .copied()
        .filter(|p| !declared.contains(p))
        .collect();
    if extra.is_empty() {
        Ok(())
    } else {
        Err(Violation(format!(
            "{key} is publicly reachable on undeclared port(s) {extra:?}"
        )))
    }
}

fn check_marker(e: &Expect<'_>, m: &OwnershipMarker) -> Result<(), Violation> {
    let ok = m.managed_by == scale0_provider_sdk::MANAGED_BY
        && m.org_id.as_str() == e.org
        && m.env == e.env
        && &m.resource_key == e.key
        && (m.stack_id == *e.stack || m.shared_by.contains(e.stack));
    if !ok {
        return Err(Violation(format!(
            "{} has an ownership marker that does not match this stack",
            e.key
        )));
    }
    if e.spec.is_shared() && !m.shared_by.contains(e.stack) {
        return Err(Violation(format!(
            "{} is shared but this stack is missing from its owner list",
            e.key
        )));
    }
    Ok(())
}
