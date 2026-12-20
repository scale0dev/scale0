// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! Executor behaviour: locking, retry table, policy, destroy, shared/adopted, cancellation, secrecy.

mod common;

use common::{BASE, Fixture, opts, stack, target};
use scale0_engine::{
    DriftKind, EngineError, EngineEvent, Lifecycle, NodeStatus, RunOptions, StateBackend,
    StateError,
};
use scale0_provider_conformance::{
    Defect, FakeCloud, FakeConfig, FaultMode, FaultPlan, full_capabilities,
};
use scale0_provider_sdk::{ErrorKind, Provider, ResourceKey, StackId};
use std::time::Duration;

fn key(s: &str) -> ResourceKey {
    s.parse().unwrap()
}

fn count_events(fx: &Fixture, f: impl Fn(&EngineEvent) -> bool) -> usize {
    fx.events.events().iter().filter(|e| f(e)).count()
}

// ENG-S-006 -------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn concurrent_runs_on_one_stack_one_wins_and_the_other_sees_the_holder() {
    let fx = Fixture::new();
    fx.cloud.set_latency(Duration::from_millis(50));
    let s = stack(BASE);
    let (e1, e2) = (fx.engine(), fx.engine());
    let (t, o) = (target(), opts());
    let (a, b) = tokio::join!(e1.up(&t, &s, &o), e2.up(&t, &s, &o));
    let (ok, err) = match (a, b) {
        (Ok(r), Err(e)) | (Err(e), Ok(r)) => (r, e),
        other => panic!("expected exactly one winner, got {:?}", other.0.is_ok()),
    };
    assert!(ok.ok());
    match err {
        EngineError::State(StateError::Locked(h)) => assert_eq!(h.operation, "up"),
        other => panic!("expected Locked, got {other:?}"),
    }
    assert_eq!(fx.cloud.max_duplicates(), 1);
    // The lock is released afterwards.
    fx.engine().up(&target(), &s, &opts()).await.unwrap();
}

#[tokio::test]
async fn a_stale_serial_is_a_conflict() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    let st = fx.state().await.unwrap();
    let err = fx
        .backend
        .save(&target().state_id(), &st, st.serial - 1)
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::Conflict { .. }));
}

// ENG-S-008 -------------------------------------------------------------------------------------

#[tokio::test]
async fn transient_errors_are_retried_up_to_the_limit() {
    let fx = Fixture::new();
    for _ in 0..4 {
        fx.cloud.script_error(ErrorKind::Transient);
    }
    let r = fx
        .engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    assert!(r.ok(), "{:?}", r.failures());
    assert_eq!(
        count_events(&fx, |e| matches!(e, EngineEvent::NodeRetry { .. })),
        4
    );

    let fx = Fixture::new();
    // Two independent roots (network, registry) share the scripted failures.
    for _ in 0..10 {
        fx.cloud.script_error(ErrorKind::Throttled);
    }
    let r = fx
        .engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    assert!(!r.ok());
    assert!(r.nodes.values().any(|n| matches!(n, NodeStatus::Failed(_))));
    // Everything depending on the failed network is skipped, not attempted.
    assert_eq!(r.nodes[&key("workload/api")], NodeStatus::Skipped);
}

#[tokio::test]
async fn permanent_errors_fail_the_node_without_retrying() {
    for kind in [
        ErrorKind::PermissionDenied {
            missing: vec!["x".into()],
        },
        ErrorKind::QuotaExceeded {
            quota: "q".into(),
            hint_url: None,
        },
        ErrorKind::InvalidSpec,
        ErrorKind::Conflict,
        ErrorKind::Internal,
    ] {
        let fx = Fixture::new();
        fx.cloud.script_error(kind.clone());
        let r = fx
            .engine()
            .up(&target(), &stack(BASE), &opts())
            .await
            .unwrap();
        assert!(!r.ok(), "{kind:?}");
        assert_eq!(
            count_events(&fx, |e| matches!(e, EngineEvent::NodeRetry { .. })),
            0,
            "{kind:?} must not be retried"
        );
        // Re-running converges once the fault is gone.
        let r = fx
            .engine()
            .up(&target(), &stack(BASE), &opts())
            .await
            .unwrap();
        assert!(r.ok(), "{kind:?}: {:?}", r.failures());
        assert_eq!(fx.cloud.max_duplicates(), 1);
    }
}

#[tokio::test]
async fn expired_credentials_get_one_refresh_retry() {
    let fx = Fixture::new();
    fx.cloud.script_error(ErrorKind::Unauthenticated);
    assert!(
        fx.engine()
            .up(&target(), &stack(BASE), &opts())
            .await
            .unwrap()
            .ok()
    );

    let fx = Fixture::new();
    for _ in 0..4 {
        fx.cloud.script_error(ErrorKind::Unauthenticated);
    }
    assert!(
        !fx.engine()
            .up(&target(), &stack(BASE), &opts())
            .await
            .unwrap()
            .ok()
    );
}

#[tokio::test]
async fn capacity_unavailable_falls_back_from_spot_exactly_once() {
    const NO_API: &str = r#"
name = "shop"
provider = "fake"
region = "r1"
mode = "prod"

[services.postgres]
version = "18"
storage = "1GB"
"#;
    let with_api =
        format!("{NO_API}\n[services.api]\nimage = \"acme/api:1\"\nport = 8000\nspot = true\n");
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(NO_API), &opts())
        .await
        .unwrap();
    fx.cloud.script_error(ErrorKind::CapacityUnavailable);
    let r = fx
        .engine()
        .up(&target(), &stack(&with_api), &opts())
        .await
        .unwrap();
    assert!(r.ok(), "{:?}", r.failures());
    assert_eq!(
        count_events(&fx, |e| matches!(e, EngineEvent::NodeFallback { .. })),
        1
    );
    let st = fx.state().await.unwrap();
    assert!(st.resources[&key("workload/api")].fallback_used);

    // A second capacity failure after the fallback is final.
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(NO_API), &opts())
        .await
        .unwrap();
    fx.cloud.script_error(ErrorKind::CapacityUnavailable);
    fx.cloud.script_error(ErrorKind::CapacityUnavailable);
    let r = fx
        .engine()
        .up(&target(), &stack(&with_api), &opts())
        .await
        .unwrap();
    assert!(!r.ok());
}

// ENG-S-009 -------------------------------------------------------------------------------------

#[tokio::test]
async fn a_provider_that_exposes_a_store_is_caught_and_the_store_stays_tracked() {
    let fx = Fixture::with_cloud(FakeCloud::with_defects([Defect::ExposesStores]));
    let r = fx
        .engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    assert!(!r.ok());
    assert!(matches!(
        r.nodes[&key("store/postgres")],
        NodeStatus::Failed(_)
    ));
    assert!(count_events(&fx, |e| matches!(e, EngineEvent::PolicyViolation { .. })) >= 1);
    let st = fx.state().await.unwrap();
    let rec = &st.resources[&key("store/postgres")];
    assert_eq!(rec.lifecycle, Lifecycle::Failed);
    assert_eq!(rec.last_error.as_ref().unwrap().kind, "policy_violation");
    // The offending object is tracked, so teardown still removes it (no orphan).
    fx.engine().destroy(&target(), &opts()).await.unwrap();
    assert_eq!(fx.cloud.total_objects(), 0);
}

#[tokio::test]
async fn missing_markers_and_wrong_spec_hashes_fail_the_node() {
    for defect in [Defect::NoMarker, Defect::WrongSpecHash] {
        let fx = Fixture::with_cloud(FakeCloud::with_defects([defect]));
        let r = fx
            .engine()
            .up(&target(), &stack(BASE), &opts())
            .await
            .unwrap();
        assert!(!r.ok(), "{defect:?}");
        assert!(
            count_events(&fx, |e| matches!(e, EngineEvent::PolicyViolation { .. })) >= 1,
            "{defect:?}"
        );
    }
}

// ENG-S-010 / 011 -------------------------------------------------------------------------------

#[tokio::test]
async fn destroy_removes_everything_and_discover_is_empty_afterwards() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    let r = fx.engine().destroy(&target(), &opts()).await.unwrap();
    assert!(r.ok());
    assert_eq!(fx.cloud.total_objects(), 0);
    assert!(fx.state().await.unwrap().resources.is_empty());
    assert!(r.orphans.is_empty());
}

#[tokio::test]
async fn destroy_finds_and_reports_orphans_missing_from_state() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    let mut st = fx.state().await.unwrap();
    st.resources.remove(&key("workload/api"));
    st.resources.remove(&key("store/redis"));
    fx.backend
        .save(&target().state_id(), &st, st.serial)
        .await
        .unwrap();
    let r = fx.engine().destroy(&target(), &opts()).await.unwrap();
    assert!(r.ok(), "{:?}", r.failures());
    let mut orphans = r.orphans.clone();
    orphans.sort();
    assert_eq!(orphans, vec![key("workload/api"), key("store/redis")]);
    assert_eq!(fx.cloud.total_objects(), 0);
    assert_eq!(
        count_events(&fx, |e| matches!(e, EngineEvent::OrphanFound { .. })),
        2
    );
}

#[tokio::test]
async fn destroy_never_reports_success_while_objects_remain() {
    let fx = Fixture::with_cloud(FakeCloud::with_defects([Defect::DeleteLeaks]));
    fx.engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    let err = fx.engine().destroy(&target(), &opts()).await.unwrap_err();
    match err {
        EngineError::Leak(report) => {
            assert!(!report.leaked.is_empty());
            assert!(report.leaked.iter().all(|l| !l.external_id.is_empty()));
        }
        other => panic!("expected Leak, got {other:?}"),
    }
    assert!(count_events(&fx, |e| matches!(e, EngineEvent::LeakDetected { .. })) >= 1);
    assert!(fx.cloud.total_objects() > 0);
}

// ENG-S-012 -------------------------------------------------------------------------------------

#[tokio::test]
async fn an_adopted_network_is_never_modified_or_deleted() {
    let fx = Fixture::new();
    let id = fx.cloud.seed_external_network("ext-net-1");
    let toml = format!("{BASE}\n[network]\nexisting = \"{id}\"\n");
    let r = fx
        .engine()
        .up(&target(), &stack(&toml), &opts())
        .await
        .unwrap();
    assert!(r.ok(), "{:?}", r.failures());
    let r = fx.engine().destroy(&target(), &opts()).await.unwrap();
    assert!(r.ok(), "{:?}", r.failures());
    assert!(
        fx.cloud.external_exists(&id),
        "adopted network must survive destroy"
    );
    assert_eq!(fx.cloud.total_objects(), 0);
}

#[tokio::test]
async fn a_shared_network_is_deleted_only_by_the_last_stack() {
    let fx = Fixture::new();
    let toml = format!("{BASE}\n[network]\nname = \"mesh\"\n");
    let s = stack(&toml);
    let mut ta = target();
    ta.stack_id = StackId::new("stack-a");
    let mut tb = target();
    tb.stack_id = StackId::new("stack-b");
    assert!(fx.engine().up(&ta, &s, &opts()).await.unwrap().ok());
    let rb = fx.engine().up(&tb, &s, &opts()).await.unwrap();
    assert!(rb.ok(), "{:?}", rb.failures());

    fx.engine().destroy(&ta, &opts()).await.unwrap();
    let still: Vec<_> = fx
        .cloud
        .objects_of(&StackId::new("stack-a"))
        .into_iter()
        .map(|(k, _, _)| k.to_string())
        .collect();
    assert!(
        still.contains(&"network/mesh".to_string()),
        "B still uses the mesh"
    );

    fx.engine().destroy(&tb, &opts()).await.unwrap();
    let left: Vec<_> = [StackId::new("stack-a"), StackId::new("stack-b")]
        .iter()
        .flat_map(|st| fx.cloud.objects_of(st))
        .map(|(k, id, _)| format!("{k} {id}"))
        .collect();
    assert_eq!(
        fx.cloud.total_objects(),
        0,
        "the last stack removes the mesh: {left:?}"
    );
}

// ENG-S-013 -------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn cancelling_stops_the_run_and_leaves_resumable_state() {
    let fx = Fixture::new();
    fx.cloud.set_latency(Duration::from_millis(100));
    let s = stack(BASE);
    let token = tokio_util::sync::CancellationToken::new();
    let o = RunOptions {
        cancel: token.clone(),
        ..RunOptions::default()
    };
    let started = tokio::time::Instant::now();
    let (eng, t) = (fx.engine(), target());
    let (res, ()) = tokio::join!(eng.up(&t, &s, &o), async {
        tokio::time::sleep(Duration::from_millis(250)).await;
        token.cancel();
    });
    assert!(matches!(res, Err(EngineError::Cancelled)), "{res:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "cancel must be prompt"
    );
    assert!(fx.state().await.is_some(), "state was persisted");

    // Resuming converges with no duplicates.
    let r = fx.engine().up(&target(), &s, &opts()).await.unwrap();
    assert!(r.ok(), "{:?}", r.failures());
    assert_eq!(fx.cloud.max_duplicates(), 1);
}

// ENG-S-016 -------------------------------------------------------------------------------------

#[tokio::test]
async fn generated_secrets_reach_the_sink_but_never_state_or_events() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    let values = fx.secrets.values();
    assert!(!values.is_empty(), "the fake generates a database password");
    let raw = fx.backend.raw(&target().state_id()).unwrap();
    let events = format!("{:?}", fx.events.events());
    for v in &values {
        assert!(v.len() >= 8);
        assert!(!raw.contains(v.as_str()), "secret leaked into state");
        assert!(!events.contains(v.as_str()), "secret leaked into events");
    }
    assert!(!raw.to_lowercase().contains("\"password\":"));
}

#[tokio::test]
async fn a_failing_secret_store_fails_the_node() {
    let fx = Fixture::new();
    fx.secrets.set_failing(true);
    let r = fx
        .engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    assert!(!r.ok());
}

// Preflight / drift / misc -------------------------------------------------------------------------

#[tokio::test]
async fn failing_preflight_stops_before_anything_is_created() {
    let cfg = FakeConfig {
        max_objects: Some(3),
        ..FakeConfig::default()
    };
    let fx = Fixture::with_cloud(FakeCloud::with(cfg, full_capabilities()));
    let err = fx
        .engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::PreflightFailed(_)), "{err:?}");
    assert_eq!(fx.cloud.total_objects(), 0);
}

#[tokio::test]
async fn drift_reports_missing_and_unmanaged_resources() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    assert!(
        fx.engine()
            .drift(&target(), &opts())
            .await
            .unwrap()
            .is_empty()
    );

    // Unmanaged: the cloud has it, state forgot it.
    let mut st = fx.state().await.unwrap();
    st.resources.remove(&key("store/redis"));
    fx.backend
        .save(&target().state_id(), &st, st.serial)
        .await
        .unwrap();
    let d = fx.engine().drift(&target(), &opts()).await.unwrap();
    assert!(
        d.iter()
            .any(|x| x.key == key("store/redis") && x.kind == DriftKind::Unmanaged)
    );

    // Missing: state has it, the cloud lost it.
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    let t = target();
    let ctx = scale0_provider_sdk::OpContext {
        cancel: tokio_util::sync::CancellationToken::new(),
        deadline: tokio::time::Instant::now() + Duration::from_secs(60),
        trace: scale0_provider_sdk::TraceFields {
            stack_id: t.stack_id.to_string(),
            provider: "fake".into(),
            region: "r1".into(),
            op_id: "test".into(),
        },
        marker: scale0_provider_sdk::MarkerBase {
            org_id: t.org_id.clone(),
            stack_id: t.stack_id.clone(),
            env: t.env.clone(),
        },
        idempotency_token: "test".into(),
    };
    let session = fx.cloud.connect(&t.connection, &ctx).await.unwrap();
    let r = scale0_provider_sdk::ResourceRef::from_key(key("ingress/api"));
    session.delete(&r, &ctx).await.unwrap();
    while session.observe(&r, &ctx).await.unwrap().is_some() {}
    let d = fx.engine().drift(&t, &opts()).await.unwrap();
    assert!(
        d.iter()
            .any(|x| x.key == key("ingress/api") && x.kind == DriftKind::Missing)
    );
    // And `up` re-creates it.
    let r = fx.engine().up(&t, &stack(BASE), &opts()).await.unwrap();
    assert!(r.ok(), "{:?}", r.failures());
}

#[tokio::test]
async fn state_of_another_provider_is_refused() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    let mut st = fx.state().await.unwrap();
    st.provider = scale0_provider_sdk::ProviderId::new("other");
    fx.backend
        .save(&target().state_id(), &st, st.serial)
        .await
        .unwrap();
    let err = fx
        .engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::ProviderMismatch { .. }));
}

/// ENG-S-008: a momentary failure of any provider call during a destroy, discovery included, is
/// retried; giving up would leave resources running. The injector also counts state saves, and
/// a state that cannot be saved does stop the run (by design, it stays resumable).
#[tokio::test]
async fn a_transient_provider_error_does_not_abort_a_destroy() {
    let mut finished = 0;
    for at_call in 1..=40 {
        let fx = Fixture::new();
        let up = fx
            .engine()
            .up(&target(), &stack(BASE), &opts())
            .await
            .unwrap();
        assert!(up.ok(), "{:?}", up.failures());
        fx.cloud.faults().arm(FaultPlan {
            at_call,
            mode: FaultMode::ErrorBefore(ErrorKind::Transient),
        });
        match fx.engine().destroy(&target(), &opts()).await {
            Err(EngineError::State(_)) => {}
            down => {
                let failures = down.map(|r| format!("{:?}", r.failures()));
                assert_eq!(failures.as_deref().ok(), Some("[]"), "call {at_call}");
                assert_eq!(
                    fx.cloud.total_objects(),
                    0,
                    "left over after call {at_call}"
                );
                finished += 1;
            }
        }
    }
    assert!(
        finished >= 10,
        "only {finished} provider calls were exercised"
    );
}
