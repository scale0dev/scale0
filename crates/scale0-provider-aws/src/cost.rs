// SPDX-License-Identifier: BUSL-1.1
//! Cost model (ENG-03 AWS §9): us-east-1 on-demand list prices, with every assumption stated.
//! Prices are a documented fallback table, checked against the AWS Price List in M3 (see
//! `docs/progress/M3.md`); `price_source` says so.

use crate::connect::Bound;
use crate::host::instance_type;
use scale0_provider_sdk::{
    Confidence, CostEstimate, CostLine, CostRequest, OpContext, ProviderError, ResourceSpec,
};

/// EC2 on-demand price per hour, micro-USD (1 USD = 1_000_000).
#[must_use]
pub fn ec2_hourly_micro_usd(instance_type: &str) -> Option<u64> {
    Some(match instance_type {
        "t3.nano" => 5_200,
        "t3.micro" => 10_400,
        "t3.small" => 20_800,
        "t3.medium" => 41_600,
        "t3.large" => 83_200,
        "t3.xlarge" => 166_400,
        _ => return None,
    })
}

/// gp3 storage: USD 0.08 per GiB-month, a month being 730 hours.
const GP3_MICRO_PER_GIB_HOUR: f64 = 80_000.0 / 730.0;
/// Public IPv4 address in use: USD 0.005 per hour.
const IPV4_MICRO_PER_HOUR: u64 = 5_000;
/// Channel requests of an idle host: a heartbeat `PUT` every 30 s and a `LIST` every 15 s
/// at USD 0.005 per 1000 requests.
const CHANNEL_MICRO_PER_HOUR: u64 = 1_800;

fn line(spec: &ResourceSpec) -> (u64, String) {
    match spec {
        ResourceSpec::Host(h) => {
            let t = instance_type(h);
            let gib = h.disk_mb.div_ceil(1024).max(8);
            let ec2 = ec2_hourly_micro_usd(&t).unwrap_or(0);
            // Rounding to whole micro-dollars is intended.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let ebs = (gib as f64 * GP3_MICRO_PER_GIB_HOUR).round() as u64;
            let ip = if h.public { IPV4_MICRO_PER_HOUR } else { 0 };
            (
                ec2 + ebs + ip + CHANNEL_MICRO_PER_HOUR,
                format!(
                    "{t} on-demand + {gib} GiB gp3 + public IPv4 + channel requests{}",
                    if ec2 == 0 {
                        " (instance type not in the price table: not counted)"
                    } else {
                        ""
                    }
                ),
            )
        }
        ResourceSpec::Network(_) => (
            0,
            "VPC, subnets, route table, security group and internet gateway are free".into(),
        ),
        ResourceSpec::Registry(_) => (
            0,
            "ECR storage is billed per GB-month; an empty repository is free".into(),
        ),
        ResourceSpec::Workload(_)
        | ResourceSpec::Store(_)
        | ResourceSpec::Volume(_)
        | ResourceSpec::Ingress(_) => (0, "runs on the host; its cost is the host's".into()),
        _ => (0, "not priced".into()),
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
            let (h, note) = line(spec);
            CostLine {
                key: key.clone(),
                hourly_micro_usd: h,
                note,
            }
        })
        .collect();
    Ok(CostEstimate {
        lines,
        assumptions: vec![
            "us-east-1 on-demand Linux prices, USD, 730 hours per month".to_string(),
            "gp3 root volume at USD 0.08 per GiB-month, no provisioned IOPS or throughput".to_string(),
            "one auto-assigned public IPv4 per public host at USD 0.005 per hour".to_string(),
            "idle channel traffic: heartbeat every 30 s, listing every 15 s".to_string(),
            "data transfer, ECR storage, taxes, support plans and free-tier credits are not modelled".to_string(),
        ],
        confidence: Confidence::Medium,
        price_source: "built-in us-east-1 price table".to_string(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use scale0_provider_sdk::{HostSpec, ResourceKey, ResourceKind};
    use scale0_spec::MachineSize;

    #[test]
    fn idle_small_host_matches_the_documented_figure() {
        let h = HostSpec {
            name: "h".into(),
            network: ResourceKey::new(ResourceKind::Network, "n"),
            size: MachineSize::Small,
            instance: None,
            spot: false,
            gpu: None,
            gpu_count: 0,
            disk_mb: 8 * 1024,
            public: true,
        };
        let (micro, _) = line(&ResourceSpec::Host(h));
        let month = micro as f64 * 730.0 / 1_000_000.0;
        assert!((month - 20.8).abs() < 0.5, "monthly {month}");
    }
}
