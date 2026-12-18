// SPDX-License-Identifier: BUSL-1.1
//! Tag sweep and leak report (ENG-03 AWS §7): removes everything scale0-owned that a filter
//! selects, children first, and reports what survived.

use crate::provider::AwsSession;
use scale0_provider_sdk::{
    Discovered, MarkerBase, OpContext, OwnershipMarker, ProviderError, ResourceKind, ResourceRef,
    Session,
};

/// Result of a sweep.
#[derive(Debug, Default)]
pub struct SweepReport {
    pub removed: Vec<Discovered>,
    /// Objects that still exist after the sweep: leaks. Non-empty means failure.
    pub leaked: Vec<Discovered>,
    pub errors: Vec<(String, String)>,
}

fn order(kind: ResourceKind) -> u8 {
    match kind {
        ResourceKind::Ingress => 0,
        ResourceKind::Workload => 1,
        ResourceKind::Store => 2,
        ResourceKind::Volume => 3,
        ResourceKind::Host => 4,
        ResourceKind::Registry => 5,
        ResourceKind::Network => 6,
        _ => 7,
    }
}

fn op_for(op: &OpContext, m: &OwnershipMarker) -> OpContext {
    let mut o = op.clone();
    o.marker = MarkerBase {
        org_id: m.org_id.clone(),
        stack_id: m.stack_id.clone(),
        env: m.env.clone(),
    };
    o
}

impl AwsSession {
    /// Everything scale0-managed in this account and region (a leak report).
    ///
    /// # Errors
    /// When discovery itself fails.
    pub async fn leak_report(&self, op: &OpContext) -> Result<Vec<Discovered>, ProviderError> {
        self.discover_everything(op).await
    }

    /// Destroys every discovered object whose marker satisfies `select`. Only objects that carry
    /// scale0's ownership tags are ever candidates.
    ///
    /// # Errors
    /// When the initial discovery fails; per-object failures are collected in the report.
    pub async fn sweep(
        &self,
        op: &OpContext,
        select: &(dyn Fn(&OwnershipMarker) -> bool + Sync),
    ) -> Result<SweepReport, ProviderError> {
        let mut found: Vec<Discovered> = self
            .discover_everything(op)
            .await?
            .into_iter()
            .filter(|d| select(&d.marker))
            .collect();
        found.sort_by_key(|d| order(d.resource.key.kind()));
        let mut report = SweepReport::default();
        for d in &found {
            let r: ResourceRef = d.resource.clone();
            match self.delete(&r, &op_for(op, &d.marker)).await {
                Ok(()) => report.removed.push(d.clone()),
                Err(e) => report
                    .errors
                    .push((format!("{}", d.resource.key), e.to_string())),
            }
        }
        report.leaked = self
            .discover_everything(op)
            .await?
            .into_iter()
            .filter(|d| select(&d.marker))
            .collect();
        Ok(report)
    }
}
