// SPDX-License-Identifier: BUSL-1.1
//! Live: the standard stack up -> HTTP request -> down, N times, each followed by a leak check.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::AwsLiveHarness;
use scale0_provider_conformance::{ProviderHarness, samples};
use scale0_provider_sdk::{
    ApplyRequest, DiscoveryScope, Observed, OrgId, ResourceKey, ResourceRef, StackId,
};
use std::collections::BTreeMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn http_status(ip: &str) -> Option<String> {
    let mut s = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::net::TcpStream::connect((ip, 80)),
    )
    .await
    .ok()?
    .ok()?;
    s.write_all(b"GET / HTTP/1.0\r\nHost: probe.invalid\r\n\r\n")
        .await
        .ok()?;
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(std::time::Duration::from_secs(10), s.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .map(str::to_string)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live AWS sandbox: run with --ignored and SCALE0_SANDBOX_BUCKET"]
async fn standard_stack_cycles_leave_nothing() {
    let cycles: usize = std::env::var("SCALE0_CYCLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let h = AwsLiveHarness::connect("live").await;
    for cycle in 1..=cycles {
        let org = OrgId::new(format!("org-cycle{cycle}"));
        let mut op = common::op();
        op.deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1500);
        op.marker.org_id = org.clone();
        op.marker.stack_id = StackId::new("stk-cycle");
        let provider = h.provider();
        let caps = provider.capabilities().clone();
        let session = provider.connect(&h.connection(&org), &op).await.unwrap();
        let stack: Vec<_> = samples::standard_stack()
            .into_iter()
            .filter(|(_, s)| caps.supports(s))
            .collect();
        let present: std::collections::BTreeSet<ResourceKey> =
            stack.iter().map(|(k, _)| k.clone()).collect();
        let stack: Vec<_> = stack
            .into_iter()
            .map(|(k, mut s)| {
                if let scale0_provider_sdk::ResourceSpec::Workload(w) = &mut s {
                    w.consumes.retain(|c| present.contains(c));
                    if w.registry.as_ref().is_some_and(|r| !present.contains(r)) {
                        w.registry = None;
                    }
                }
                (k, s)
            })
            .collect();
        let mut applied: BTreeMap<ResourceKey, Observed> = BTreeMap::new();
        let mut ip = None;
        for (key, spec) in &stack {
            let deps = spec
                .dependencies()
                .into_iter()
                .filter_map(|d| applied.get(&d).map(|o| (d, o.clone())))
                .collect();
            let req = ApplyRequest {
                key: key.clone(),
                spec: spec.clone(),
                spec_hash: format!("h-{key}"),
                marker: op.marker.for_resource(key, false),
                prior: None,
                dependencies: deps,
                runtime_secrets: Default::default(),
            };
            let mut tries = 0;
            let out = loop {
                match session.apply(&req, &op).await {
                    Ok(o) => break o,
                    Err(e)
                        if matches!(
                            e.kind,
                            scale0_provider_sdk::ErrorKind::Transient
                                | scale0_provider_sdk::ErrorKind::Throttled
                        ) && tries < 4 =>
                    {
                        tries += 1;
                        eprintln!("cycle {cycle}: {key} retry after {e}");
                    }
                    Err(e) => panic!("cycle {cycle} {key}: {e}"),
                }
            };
            if let Some(i) = out.observed.outputs.endpoints.get("public_ip") {
                ip = Some(i.clone());
            }
            let mut observed = out.observed;
            let r = ResourceRef::from_key(key.clone());
            let mut polls = 0;
            while !observed.status.is_terminal() && polls < 200 {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                polls += 1;
                if let Some(o) = session.observe(&r, &op).await.unwrap() {
                    observed = o;
                }
            }
            eprintln!("cycle {cycle}: {key} {:?}", observed.status);
            applied.insert(key.clone(), observed);
        }
        let host_ref = ResourceRef::from_key(samples::host_key());
        for _ in 0..60 {
            if ip.is_some() {
                break;
            }
            if let Some(o) = session.observe(&host_ref, &op).await.unwrap() {
                ip = o.outputs.endpoints.get("public_ip").cloned();
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        let ip = ip.expect("host has a public ip");
        let status = http_status(&ip).await;
        eprintln!("cycle {cycle}: GET http://<host>/ -> {status:?}");
        assert!(
            status.is_some_and(|s| s.starts_with("HTTP/")),
            "the proxy did not answer on port 80"
        );
        for (key, _) in stack.iter().rev() {
            let o = &applied[key];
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
                .unwrap_or_else(|e| panic!("cycle {cycle} delete {key}: {e}"));
        }
        let left = session
            .discover(
                &DiscoveryScope {
                    org_id: org,
                    stack_id: Some(op.marker.stack_id.clone()),
                    env: Some(op.marker.env.clone()),
                },
                &op,
            )
            .await
            .unwrap();
        assert!(left.is_empty(), "cycle {cycle} leaked: {left:?}");
        eprintln!("cycle {cycle}: discover() == 0");
    }
    h.between_runs();
}
