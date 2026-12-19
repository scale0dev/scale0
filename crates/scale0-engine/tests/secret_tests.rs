// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! ADR-0027: runtime secret references are versioned into the desired state, resolved at apply
//! time, and never persisted.
mod common;

use async_trait::async_trait;
use common::{BASE, Fixture, opts, stack, target};
use scale0_engine::{EngineError, NodeStatus};
use scale0_provider_sdk::{SecretResolver, SecretValue, StackId};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const SECRET: &str = "sk_live_super_secret_value";

#[derive(Default)]
struct Resolver {
    versions: Mutex<BTreeMap<String, String>>,
    asked_values: Mutex<Vec<String>>,
}

#[async_trait]
impl SecretResolver for Resolver {
    async fn version(&self, _s: &StackId, r: &str) -> Result<String, String> {
        self.versions
            .lock()
            .unwrap()
            .get(r)
            .cloned()
            .ok_or_else(|| "unknown secret".to_string())
    }

    async fn value(&self, _s: &StackId, r: &str) -> Result<SecretValue, String> {
        self.asked_values.lock().unwrap().push(r.to_string());
        Ok(SecretValue::new(SECRET))
    }
}

fn resolver(version: &str) -> Arc<Resolver> {
    let r = Arc::new(Resolver::default());
    r.versions
        .lock()
        .unwrap()
        .insert("vault://prod/stripe".into(), version.into());
    r
}

#[tokio::test]
async fn rotating_a_secret_redeploys_the_workload_and_nothing_else() {
    let fx = Fixture::new();
    let s = stack(BASE);
    let r = resolver("v1");

    let first = fx
        .engine()
        .with_secret_resolver(r.clone())
        .up(&target(), &s, &opts())
        .await
        .unwrap();
    assert!(first.ok(), "{:?}", first.failures());

    // Same version: a no-op.
    let before = fx.cloud.mutation_count();
    let again = fx
        .engine()
        .with_secret_resolver(r.clone())
        .up(&target(), &s, &opts())
        .await
        .unwrap();
    assert!(again.nodes.values().all(|n| *n == NodeStatus::Unchanged));
    assert_eq!(fx.cloud.mutation_count(), before);

    // Rotation: only the workload that uses the secret changes.
    r.versions
        .lock()
        .unwrap()
        .insert("vault://prod/stripe".into(), "v2".into());
    let rotated = fx
        .engine()
        .with_secret_resolver(r.clone())
        .up(&target(), &s, &opts())
        .await
        .unwrap();
    assert!(rotated.ok(), "{:?}", rotated.failures());
    let changed: Vec<String> = rotated
        .nodes
        .iter()
        .filter(|(_, n)| **n != NodeStatus::Unchanged)
        .map(|(k, _)| k.to_string())
        .collect();
    // The workload and what is wired to it (its ingress); the network and stores are untouched.
    assert!(changed.iter().any(|k| k == "workload/api"), "{changed:?}");
    assert!(
        changed.iter().all(|k| k.ends_with("/api")),
        "only the api workload and its ingress change: {changed:?}"
    );
    assert!(
        r.asked_values
            .lock()
            .unwrap()
            .iter()
            .all(|a| a == "vault://prod/stripe"),
        "values are requested by the bare reference, without the version suffix"
    );
}

#[tokio::test]
async fn the_secret_value_is_never_persisted_or_emitted() {
    let fx = Fixture::new();
    let r = resolver("v1");
    let rep = fx
        .engine()
        .with_secret_resolver(r)
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    assert!(rep.ok());
    let raw = fx.backend.raw(&target().state_id()).expect("state saved");
    assert!(!raw.contains(SECRET), "state must not hold the value");
    assert!(
        raw.contains("vault://prod/stripe#v1"),
        "the versioned reference is recorded"
    );
    let events = format!("{:?}", fx.events.events());
    assert!(!events.contains(SECRET), "events must not hold the value");
}

#[tokio::test]
async fn an_unresolvable_reference_stops_the_run_before_anything_changes() {
    let fx = Fixture::new();
    let empty = Arc::new(Resolver::default());
    let err = fx
        .engine()
        .with_secret_resolver(empty)
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::SecretResolve(_)), "{err}");
    assert_eq!(fx.cloud.mutation_count(), 0);
}
