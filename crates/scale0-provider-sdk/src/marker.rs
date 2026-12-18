// SPDX-License-Identifier: Apache-2.0
//! Ownership markers: how every cloud object is tied back to its stack (ENG-01 P7).

use crate::ids::{OrgId, ResourceKey, StackId};
use serde::{Deserialize, Serialize};

/// Value of [`OwnershipMarker::managed_by`].
pub const MANAGED_BY: &str = "scale0";

/// Marker a provider MUST attach to every object it creates, in the cloud's native
/// queryable metadata (tags, labels, ...), so `discover` can enumerate it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipMarker {
    pub managed_by: String,
    pub org_id: OrgId,
    pub stack_id: StackId,
    pub env: String,
    pub resource_key: ResourceKey,
    /// Stacks sharing this object (for example a shared network). Providers union this set on
    /// `apply` and remove the caller on `delete`, deleting only when it becomes empty.
    pub shared_by: Vec<StackId>,
}

/// The per-operation part of a marker; the resource key is added per resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkerBase {
    pub org_id: OrgId,
    pub stack_id: StackId,
    pub env: String,
}

impl MarkerBase {
    /// Complete the marker for one resource.
    #[must_use]
    pub fn for_resource(&self, key: &ResourceKey, shared: bool) -> OwnershipMarker {
        OwnershipMarker {
            managed_by: MANAGED_BY.to_string(),
            org_id: self.org_id.clone(),
            stack_id: self.stack_id.clone(),
            env: self.env.clone(),
            resource_key: key.clone(),
            shared_by: if shared {
                vec![self.stack_id.clone()]
            } else {
                Vec::new()
            },
        }
    }
}
