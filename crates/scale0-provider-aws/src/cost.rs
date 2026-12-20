// SPDX-License-Identifier: BUSL-1.1
//! Cost model (ENG-03 AWS §9): us-east-1 on-demand list prices, with every assumption stated.
//! Prices are a documented fallback table, checked against the AWS Price List in M3 (see
//! `docs/progress/M3.md`); `price_source` says so.

use crate::connect::Bound;
use crate::containers::task_size;
use crate::database::instance_class;
use crate::host::instance_type;
use scale0_provider_sdk::{
    Confidence, CostEstimate, CostLine, CostRequest, OpContext, ProviderError, ResourceSpec,
    StorePlacement, WorkloadSpec,
};
use scale0_spec::{ComputeModel, MachineSize};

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

// Production mode (ENG-12 section 7), micro-USD per hour.
const NAT_MICRO_PER_HOUR: u64 = 45_000;
const BALANCER_MICRO_PER_HOUR: u64 = 22_500;
const FARGATE_VCPU_MICRO_PER_HOUR: u64 = 40_480;
const FARGATE_GIB_MICRO_PER_HOUR: u64 = 4_445;

fn database_hourly_micro_usd(size: MachineSize) -> u64 {
    match instance_class(size) {
        "db.t4g.micro" => 32_000,
        "db.t4g.medium" => 129_000,
        _ => 336_000,
    }
}

fn fargate(w: &WorkloadSpec) -> (u64, String) {
    let (cpu, memory) = task_size(w.size);
    let units = |v: &str| v.parse::<u64>().unwrap_or(0);
    let tasks = u64::from(w.min_replicas.max(1));
    let each = units(cpu) * FARGATE_VCPU_MICRO_PER_HOUR / 1024
        + units(memory) * FARGATE_GIB_MICRO_PER_HOUR / 1024;
    (
        each * tasks,
        format!("{tasks} Fargate task(s) of {cpu} CPU units and {memory} MiB, never asleep"),
    )
}

/// `prod` says whether the stack has a production network, which decides what an ingress is.
fn line(spec: &ResourceSpec, prod: bool) -> (u64, String) {
    match spec {
        ResourceSpec::Network(n) if n.multi_zone => (
            NAT_MICRO_PER_HOUR + IPV4_MICRO_PER_HOUR,
            "NAT gateway and its public address; data is extra at USD 0.045 per GB".into(),
        ),
        ResourceSpec::Workload(w) if w.compute_model == ComputeModel::ManagedContainer => {
            fargate(w)
        }
        ResourceSpec::Store(s) if s.placement == StorePlacement::Managed => {
            let gib = s.storage_mb.unwrap_or(0).div_ceil(1024).max(20);
            // gp3 at USD 0.23 per GiB-month for two zones.
            (
                database_hourly_micro_usd(s.size) + gib * 230_000 / 730,
                format!("Multi-AZ {} and {gib} GiB", instance_class(s.size)),
            )
        }
        ResourceSpec::Ingress(_) if prod => (
            BALANCER_MICRO_PER_HOUR + 2 * IPV4_MICRO_PER_HOUR,
            "load balancer and its two public addresses; traffic is extra".into(),
        ),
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
    let prod = req
        .specs
        .iter()
        .any(|(_, s)| matches!(s, ResourceSpec::Network(n) if n.multi_zone));
    let lines = req
        .specs
        .iter()
        .map(|(key, spec)| {
            let (h, note) = line(spec, prod);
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
        let (micro, _) = line(&ResourceSpec::Host(h), false);
        let month = micro as f64 * 730.0 / 1_000_000.0;
        assert!((month - 20.8).abs() < 0.5, "monthly {month}");
    }

    #[test]
    fn prod001_an_idle_prod_app_is_priced() {
        let network = ResourceSpec::Network(scale0_provider_sdk::NetworkSpec {
            name: "n".into(),
            cidr: None,
            shared: false,
            adopt: None,
            multi_zone: true,
        });
        let database = database_hourly_micro_usd(MachineSize::Small);
        let ingress = BALANCER_MICRO_PER_HOUR + 2 * IPV4_MICRO_PER_HOUR;
        let (nat, _) = line(&network, true);
        let month = (nat + database + ingress + 24_700) as f64 * 730.0 / 1_000_000.0;
        assert!((70.0..130.0).contains(&month), "monthly {month}");
    }
}
