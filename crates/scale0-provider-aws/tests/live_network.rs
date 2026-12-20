// SPDX-License-Identifier: BUSL-1.1
//! Live: network + registry lifecycle through the public provider API, then a leak sweep.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use scale0_provider_aws::{AwsOptions, AwsProvider};
use scale0_provider_sdk::{
    ApplyRequest, DiscoveryScope, NetworkSpec, Provider, RegistrySpec, ResourceKey, ResourceKind,
    ResourceRef, ResourceSpec, Status,
};
use std::collections::BTreeMap;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live AWS sandbox: run with --ignored and SCALE0_SANDBOX_BUCKET"]
async fn network_and_registry_converge_and_leave_nothing() {
    let _live = common::live().await;
    let op = common::op();
    let provider = AwsProvider::new(AwsOptions::default());
    let session = provider.connect(&common::connection(), &op).await.unwrap();

    let nk = ResourceKey::new(ResourceKind::Network, "net");
    let rk = ResourceKey::new(ResourceKind::Registry, "images");
    let ops = vec![
        (
            nk.clone(),
            ResourceSpec::Network(NetworkSpec {
                name: "net".into(),
                cidr: None,
                shared: false,
                adopt: None,
                multi_zone: true,
            }),
        ),
        (
            rk.clone(),
            ResourceSpec::Registry(RegistrySpec {
                name: "images".into(),
                keep_last: 5,
                builder: false,
            }),
        ),
    ];
    let scope = DiscoveryScope {
        org_id: op.marker.org_id.clone(),
        stack_id: Some(op.marker.stack_id.clone()),
        env: Some(op.marker.env.clone()),
    };
    // start clean (a previous aborted run)
    for (k, _) in ops.iter().rev() {
        session
            .delete(&ResourceRef::from_key(k.clone()), &op)
            .await
            .unwrap();
    }
    let mut observed = Vec::new();
    for (k, spec) in &ops {
        let req = ApplyRequest {
            key: k.clone(),
            spec: spec.clone(),
            spec_hash: "hash-1".into(),
            marker: op.marker.for_resource(k, false),
            prior: None,
            dependencies: BTreeMap::new(),
            runtime_secrets: Default::default(),
        };
        let out = session.apply(&req, &op).await.unwrap();
        assert_eq!(out.observed.status, Status::Ready, "{k}");
        // idempotent re-apply changes nothing
        let again = session.apply(&req, &op).await.unwrap();
        assert_eq!(again.observed.external_id, out.observed.external_id);
        observed.push(out.observed);
    }
    let seen = session.discover(&scope, &op).await.unwrap();
    assert_eq!(seen.len(), 2, "{seen:?}");
    for o in &observed {
        let again = session
            .observe(&ResourceRef::from_key(o.key.clone()), &op)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again.spec_hash, "hash-1");
    }
    for (k, _) in ops.iter().rev() {
        session
            .delete(&ResourceRef::from_key(k.clone()), &op)
            .await
            .unwrap();
        // delete is idempotent
        session
            .delete(&ResourceRef::from_key(k.clone()), &op)
            .await
            .unwrap();
    }
    let left = session.discover(&scope, &op).await.unwrap();
    assert!(left.is_empty(), "leaked: {left:?}");
}
