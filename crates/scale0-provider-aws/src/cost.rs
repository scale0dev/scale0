// SPDX-License-Identifier: BUSL-1.1
//! Cost model (ENG-03 AWS §9): fallback list prices with explicit assumptions.

use crate::connect::Bound;
use scale0_provider_sdk::{
    Confidence, CostEstimate, CostLine, CostRequest, OpContext, ProviderError, ResourceSpec,
};

/// Price per hour in micro-USD for a resource spec (us-east-1 list prices).
fn hourly_micro_usd(spec: &ResourceSpec) -> (u64, &'static str) {
    match spec {
        ResourceSpec::Network(_) => (0, "VPC, subnets, route table, security group and internet gateway are free"),
        ResourceSpec::Registry(_) => (0, "ECR storage is billed per GB-month; an empty repository is free"),
        _ => (0, "not priced yet"),
    }
}

pub async fn estimate(
    _b: &Bound,
    _op: &OpContext,
    req: &CostRequest,
) -> Result<CostEstimate, ProviderError> {
    let lines = req
        .specs
        .iter()
        .map(|(key, spec)| {
            let (h, note) = hourly_micro_usd(spec);
            CostLine {
                key: key.clone(),
                hourly_micro_usd: h,
                note: note.to_string(),
            }
        })
        .collect();
    Ok(CostEstimate {
        lines,
        assumptions: vec!["us-east-1 on-demand list prices".to_string()],
        confidence: Confidence::Medium,
        price_source: "built-in fallback table".to_string(),
    })
}
