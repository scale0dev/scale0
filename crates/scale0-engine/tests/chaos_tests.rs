// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! ENG-S-005: a fault after every provider call and every state persist; re-running converges
//! with zero duplicates and zero leaks.

mod common;

use common::{BASE, Fixture, opts, stack, target};
use scale0_engine::{MemoryBackend, NodeStatus};
use scale0_provider_conformance::{FaultMode, FaultPlan};
use scale0_provider_sdk::ErrorKind;

fn modes() -> Vec<(&'static str, FaultMode)> {
    vec![
        ("crash-before", FaultMode::CrashBefore),
        ("crash-after", FaultMode::CrashAfter),
        ("error-before", FaultMode::ErrorBefore(ErrorKind::Internal)),
        ("error-after", FaultMode::ErrorAfter(ErrorKind::Internal)),
    ]
}

/// Calls (provider calls + state saves) a clean `up` makes.
async fn up_calls(toml: &str) -> (u64, usize) {
    let fx = Fixture::new();
    fx.cloud.faults().reset();
    let r = fx
        .engine()
        .up(&target(), &stack(toml), &opts())
        .await
        .unwrap();
    assert!(r.ok());
    (fx.cloud.faults().calls(), fx.cloud.total_objects())
}

async fn converge_up(fx: &Fixture, toml: &str, ctx: &str) {
    let s = stack(toml);
    fx.cloud.faults().revive();
    let mut ok = false;
    for _ in 0..3 {
        if let Ok(r) = fx.engine().up(&target(), &s, &opts()).await
            && r.ok()
        {
            ok = true;
            break;
        }
    }
    assert!(ok, "{ctx}: up did not converge");
    assert_eq!(fx.cloud.max_duplicates(), 1, "{ctx}: duplicate resources");
    let before = fx.cloud.mutation_count();
    let r = fx.engine().up(&target(), &s, &opts()).await.unwrap();
    assert!(
        r.nodes.values().all(|n| *n == NodeStatus::Unchanged),
        "{ctx}"
    );
    assert_eq!(fx.cloud.mutation_count(), before, "{ctx}: not idempotent");
}

#[tokio::test]
async fn up_converges_after_a_fault_at_every_call() {
    let (calls, objects) = up_calls(BASE).await;
    assert!(calls > 20, "suspiciously few calls: {calls}");
    for n in 1..=calls {
        for (name, mode) in modes() {
            let ctx = format!("fault #{n}/{calls} {name}");
            let fx = Fixture::new();
            fx.cloud.faults().arm(FaultPlan { at_call: n, mode });
            let _ = fx.engine().up(&target(), &stack(BASE), &opts()).await;
            converge_up(&fx, BASE, &ctx).await;
            assert_eq!(fx.cloud.total_objects(), objects, "{ctx}: object count");
        }
    }
}

async fn destroy_calls() -> u64 {
    let fx = Fixture::new();
    let _ = fx
        .engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    fx.cloud.faults().reset();
    fx.engine().destroy(&target(), &opts()).await.unwrap();
    fx.cloud.faults().calls()
}

#[tokio::test]
async fn destroy_converges_after_a_fault_at_every_call() {
    let calls = destroy_calls().await;
    assert!(calls > 10, "suspiciously few calls: {calls}");
    for n in 1..=calls {
        for (name, mode) in modes() {
            let ctx = format!("destroy fault #{n}/{calls} {name}");
            let fx = Fixture::new();
            fx.engine()
                .up(&target(), &stack(BASE), &opts())
                .await
                .unwrap();
            fx.cloud.faults().arm(FaultPlan { at_call: n, mode });
            let _ = fx.engine().destroy(&target(), &opts()).await;
            fx.cloud.faults().revive();
            let mut ok = false;
            for _ in 0..3 {
                if fx.engine().destroy(&target(), &opts()).await.is_ok() {
                    ok = true;
                    break;
                }
            }
            assert!(ok, "{ctx}: destroy did not converge");
            assert_eq!(fx.cloud.total_objects(), 0, "{ctx}: leaked objects");
            let st = fx.state().await.unwrap();
            assert!(st.resources.is_empty(), "{ctx}: state not empty");
        }
    }
}

#[tokio::test]
async fn sweep_recovers_from_lost_state_after_faults() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    let mut fx = fx;
    fx.backend = MemoryBackend::new(); // state is gone
    fx.cloud.faults().reset();
    fx.engine().sweep(&target(), &opts()).await.unwrap();
    let calls = fx.cloud.faults().calls();
    for n in 1..=calls {
        for (name, mode) in modes() {
            let ctx = format!("sweep fault #{n}/{calls} {name}");
            let mut fx = Fixture::new();
            fx.engine()
                .up(&target(), &stack(BASE), &opts())
                .await
                .unwrap();
            fx.backend = MemoryBackend::new();
            fx.cloud.faults().arm(FaultPlan { at_call: n, mode });
            let _ = fx.engine().sweep(&target(), &opts()).await;
            fx.cloud.faults().revive();
            let mut ok = false;
            for _ in 0..3 {
                if fx.engine().sweep(&target(), &opts()).await.is_ok() {
                    ok = true;
                    break;
                }
            }
            assert!(ok, "{ctx}: sweep did not converge");
            assert_eq!(fx.cloud.total_objects(), 0, "{ctx}: leaked objects");
        }
    }
}

/// The sweep must be able to see a broken provider; otherwise a green run proves nothing.
#[tokio::test]
async fn chaos_sweep_detects_a_provider_that_duplicates_on_retry() {
    use scale0_provider_conformance::{Defect, FakeCloud};
    let (calls, _) = up_calls(BASE).await;
    let mut detected = false;
    for n in 1..=calls {
        let fx = Fixture::with_cloud(FakeCloud::with_defects([Defect::DuplicateOnReapply]));
        fx.cloud.faults().arm(FaultPlan {
            at_call: n,
            mode: FaultMode::CrashAfter,
        });
        let _ = fx.engine().up(&target(), &stack(BASE), &opts()).await;
        fx.cloud.faults().revive();
        let _ = fx.engine().up(&target(), &stack(BASE), &opts()).await;
        if fx.cloud.max_duplicates() > 1 {
            detected = true;
            break;
        }
    }
    assert!(
        detected,
        "the chaos sweep never noticed the duplicating provider"
    );
}
