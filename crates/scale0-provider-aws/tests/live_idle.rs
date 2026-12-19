// SPDX-License-Identifier: BUSL-1.1
//! AWS-020: hold ONE idle eco host (network + host only) for `SCALE0_IDLE_MINUTES` and record
//! what it consumed: instance-hours, volume GiB, public IPv4, and the agent's own S3 request
//! counters. `scripts/measure-idle-cost.sh` prices the record with the AWS Price List API and
//! compares it with the cost model.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::AwsLiveHarness;
use scale0_provider_aws::channel::{Channel, host_id};
use scale0_provider_conformance::{ProviderHarness, samples};
use scale0_provider_sdk::{ApplyRequest, OrgId, ResourceRef, StackId};
use std::collections::BTreeMap;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live AWS sandbox: run with --ignored and SCALE0_SANDBOX_BUCKET"]
async fn one_idle_host_is_measured() {
    let minutes: u64 = std::env::var("SCALE0_IDLE_MINUTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);
    let h = AwsLiveHarness::connect("live").await;
    let org = OrgId::new("org-idle");
    let mut op = common::op();
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(minutes * 60 + 1200);
    op.marker.org_id = org.clone();
    op.marker.stack_id = StackId::new("stk-idle");
    let provider = h.provider();
    let session = provider.connect(&h.connection(&org), &op).await.unwrap();

    let mut applied = BTreeMap::new();
    for (key, spec) in samples::standard_stack()
        .into_iter()
        .filter(|(k, _)| k == &samples::net_key() || k == &samples::host_key())
    {
        let deps = spec
            .dependencies()
            .into_iter()
            .filter_map(|d| {
                applied
                    .get(&d)
                    .map(|o: &scale0_provider_sdk::Observed| (d, o.clone()))
            })
            .collect();
        let req = ApplyRequest {
            key: key.clone(),
            spec,
            spec_hash: format!("idle-{key}"),
            marker: op.marker.for_resource(&key, false),
            prior: None,
            dependencies: deps,
            runtime_secrets: Default::default(),
        };
        let mut o = session.apply(&req, &op).await.unwrap().observed;
        let r = ResourceRef::from_key(key.clone());
        for _ in 0..200 {
            if o.status.is_terminal() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
            if let Some(n) = session.observe(&r, &op).await.unwrap() {
                o = n;
            }
        }
        assert!(o.status.is_terminal(), "{key} never became ready");
        applied.insert(key, o);
    }
    let host = applied.get(&samples::host_key()).unwrap().clone();
    let t0 = std::time::Instant::now();
    let hb0 = heartbeat(&h, &op).await;
    eprintln!("idle: host ready, holding {minutes} min");
    tokio::time::sleep(Duration::from_secs(minutes * 60)).await;
    let hb1 = heartbeat(&h, &op).await;
    let secs = t0.elapsed().as_secs_f64();
    let m = serde_json::json!({
        "window_seconds": secs,
        "instance_type": host.provider_data.value["instance_type"],
        "volume_gib": 20,
        "public_ipv4": host.outputs.endpoints.contains_key("public_ip"),
        "puts": hb1.s3_puts - hb0.s3_puts,
        "gets": hb1.s3_gets - hb0.s3_gets,
        "lists": hb1.s3_lists - hb0.s3_lists,
    });
    std::fs::write(
        "idle-measurement.json",
        serde_json::to_vec_pretty(&m).unwrap(),
    )
    .unwrap();
    eprintln!("idle: {m}");

    for (key, o) in applied.iter().collect::<Vec<_>>().into_iter().rev() {
        session
            .delete(
                &ResourceRef {
                    key: key.clone(),
                    external_id: Some(o.external_id.clone()),
                    adopted: false,
                    provider_data: Some(o.provider_data.clone()),
                },
                &op,
            )
            .await
            .unwrap();
    }
    h.between_runs();
}

async fn heartbeat(
    h: &AwsLiveHarness,
    op: &scale0_provider_sdk::OpContext,
) -> scale0_provider_aws::channel::Heartbeat {
    let provider =
        scale0_provider_aws::AwsProvider::new(scale0_provider_aws::AwsOptions::default());
    let session = provider
        .connect_aws(&common::connection(), op)
        .await
        .unwrap();
    let bound = session.bound();
    let ch = Channel {
        b: bound,
        bucket: &h.live.bucket,
        prefix: &h.prefix,
        host_id: host_id(&op.marker, &samples::host_key()),
    };
    ch.heartbeat(op).await.unwrap().expect("heartbeat")
}
