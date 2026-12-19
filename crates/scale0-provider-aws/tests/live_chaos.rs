// SPDX-License-Identifier: BUSL-1.1
//! Chaos: a child process runs `up` and is killed hard (no cleanup, no Drop) at three points
//! of the apply; a fresh process then resumes to completion, tears everything down, and the
//! leak report must be empty.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::AwsLiveHarness;
use scale0_provider_conformance::{ProviderHarness, samples};
use scale0_provider_sdk::{
    ApplyRequest, DiscoveryScope, Observed, OrgId, ResourceKey, ResourceRef, ResourceSpec, StackId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

const ORG: &str = "org-chaos";

fn op_for(h: &AwsLiveHarness) -> scale0_provider_sdk::OpContext {
    let _ = h;
    let mut op = common::op();
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(1500);
    op.marker.org_id = OrgId::new(ORG);
    op.marker.stack_id = StackId::new("stk-chaos");
    op
}

fn stack(caps: &scale0_provider_sdk::Capabilities) -> Vec<(ResourceKey, ResourceSpec)> {
    let mut specs: Vec<_> = samples::standard_stack()
        .into_iter()
        .filter(|(_, s)| caps.supports(s))
        .collect();
    let present: BTreeSet<ResourceKey> = specs.iter().map(|(k, _)| k.clone()).collect();
    for (_, s) in &mut specs {
        if let ResourceSpec::Workload(w) = s {
            w.consumes.retain(|c| present.contains(c));
            if w.registry.as_ref().is_some_and(|r| !present.contains(r)) {
                w.registry = None;
            }
        }
    }
    specs
}

/// Applies the whole stack, polling every resource to a terminal status (what the engine does).
async fn up(h: &AwsLiveHarness) -> BTreeMap<ResourceKey, Observed> {
    let op = op_for(h);
    let provider = h.provider();
    let session = provider
        .connect(&h.connection(&OrgId::new(ORG)), &op)
        .await
        .unwrap();
    let mut applied: BTreeMap<ResourceKey, Observed> = BTreeMap::new();
    for (key, spec) in stack(provider.capabilities()) {
        let deps = spec
            .dependencies()
            .into_iter()
            .filter_map(|d| applied.get(&d).map(|o| (d, o.clone())))
            .collect();
        let req = ApplyRequest {
            key: key.clone(),
            spec: spec.clone(),
            spec_hash: format!("chaos-{key}"),
            marker: op.marker.for_resource(&key, false),
            prior: None,
            dependencies: deps,
            runtime_secrets: Default::default(),
        };
        let mut tries = 0;
        let mut o = loop {
            match session.apply(&req, &op).await {
                Ok(o) => break o.observed,
                Err(e) if tries < 4 => {
                    tries += 1;
                    eprintln!("retry {key}: {e}");
                }
                Err(e) => panic!("{key}: {e}"),
            }
        };
        let r = ResourceRef::from_key(key.clone());
        let mut polls = 0;
        while !o.status.is_terminal() && polls < 300 {
            tokio::time::sleep(Duration::from_secs(3)).await;
            polls += 1;
            if let Some(n) = session.observe(&r, &op).await.unwrap() {
                o = n;
            }
        }
        eprintln!("up: {key} {:?}", o.status);
        applied.insert(key, o);
    }
    applied
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "child process of the chaos run"]
async fn chaos_child() {
    let h = AwsLiveHarness::connect("live").await;
    up(&h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live AWS sandbox: run with --ignored and SCALE0_SANDBOX_BUCKET"]
async fn killed_mid_apply_then_resumed_converges_without_leaks() {
    let h = AwsLiveHarness::connect("live").await;
    let exe = std::env::current_exe().unwrap();
    // Kill points: during the network, while the host boots, while workloads are applied.
    for secs in [12u64, 55, 110] {
        let mut child = std::process::Command::new(&exe)
            .args(["--exact", "chaos_child", "--ignored", "--nocapture"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        tokio::time::sleep(Duration::from_secs(secs)).await;
        child.kill().unwrap();
        let _ = child.wait();
        eprintln!("chaos: killed the apply after {secs}s");
    }
    // Resume from scratch in this process: must converge on what the dead ones left behind.
    let applied = up(&h).await;
    assert!(applied.values().all(|o| o.status.is_terminal()));

    let op = op_for(&h);
    let provider = h.provider();
    let session = provider
        .connect(&h.connection(&OrgId::new(ORG)), &op)
        .await
        .unwrap();
    // Dependency order, as the engine does: dependents first (ingress, workload, store, volume, ...).
    let order = stack(provider.capabilities());
    for (key, _) in order.iter().rev() {
        let Some(o) = applied.get(key) else { continue };
        let target = ResourceRef {
            key: key.clone(),
            external_id: Some(o.external_id.clone()),
            adopted: false,
            provider_data: Some(o.provider_data.clone()),
        };
        // What the engine does: a dependent still being removed is retried after its hint.
        let mut tries = 0u32;
        loop {
            match session.delete(&target, &op).await {
                Ok(()) => break,
                Err(e)
                    if tries < 40 && !matches!(e.retry, scale0_provider_sdk::RetryHint::Never) =>
                {
                    tries += 1;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                Err(e) => panic!("delete {key}: {e:?}"),
            }
        }
    }
    let left = session
        .discover(
            &DiscoveryScope {
                org_id: OrgId::new(ORG),
                stack_id: Some(op.marker.stack_id.clone()),
                env: Some(op.marker.env.clone()),
            },
            &op,
        )
        .await
        .unwrap();
    assert!(left.is_empty(), "leaked after chaos: {left:?}");
    h.between_runs();
}
