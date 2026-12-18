// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use scale0_engine::{
    LocalFileBackend, LockHolder, MemoryBackend, StackState, StateBackend, StateError, StateId,
};
use scale0_provider_sdk::{OrgId, ProviderId, StackId};
use std::time::Duration;
use time::OffsetDateTime;

fn st() -> StackState {
    StackState::empty(
        StackId::new("api"),
        OrgId::new("acme"),
        "prod",
        ProviderId::new("fake"),
        "r1",
    )
}

fn holder(op: &str) -> LockHolder {
    LockHolder {
        op_id: op.into(),
        operation: "up".into(),
        pid: std::process::id(),
        acquired_at: OffsetDateTime::now_utc(),
    }
}

async fn contract(b: &dyn StateBackend) {
    let id = StateId::new("acme/api:prod");
    assert_eq!(id.as_str(), "acme_api_prod");
    assert!(b.load(&id).await.unwrap().is_none());

    // ENG-S-CAS: first save needs expected 0, stale writers lose.
    let s1 = b.save(&id, &st(), 0).await.unwrap();
    assert_eq!(s1, 1);
    let loaded = b.load(&id).await.unwrap().unwrap();
    assert_eq!(loaded.serial, 1);
    let err = b.save(&id, &st(), 0).await.unwrap_err();
    assert!(matches!(
        err,
        StateError::Conflict {
            expected: 0,
            found: 1
        }
    ));
    assert_eq!(b.save(&id, &loaded, 1).await.unwrap(), 2);

    // Lock is exclusive and released on drop.
    let g = b
        .lock(&id, &holder("a"), Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(g.holder().op_id, "a");
    let busy = b
        .lock(&id, &holder("b"), Duration::from_secs(30))
        .await
        .err()
        .unwrap();
    match busy {
        StateError::Locked(h) => assert_eq!(h.op_id, "a"),
        other => panic!("expected Locked, got {other:?}"),
    }
    drop(g);
    b.lock(&id, &holder("c"), Duration::from_secs(30))
        .await
        .unwrap();
}

#[tokio::test]
async fn memory_backend_honors_the_contract() {
    contract(&MemoryBackend::new()).await;
}

#[tokio::test]
async fn local_backend_honors_the_contract() {
    let dir = tempfile::tempdir().unwrap();
    contract(&LocalFileBackend::new(dir.path())).await;
}

#[tokio::test]
async fn local_backend_leaves_no_temp_files_and_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let id = StateId::new("s");
    LocalFileBackend::new(dir.path())
        .save(&id, &st(), 0)
        .await
        .unwrap();
    let again = LocalFileBackend::new(dir.path());
    assert_eq!(again.load(&id).await.unwrap().unwrap().serial, 1);
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
}

#[tokio::test]
async fn local_backend_reports_corrupt_state() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("s.state.json"), "{not json").unwrap();
    let err = LocalFileBackend::new(dir.path())
        .load(&StateId::new("s"))
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::Corrupt(_)));
}

#[tokio::test]
async fn concurrent_saves_one_wins() {
    let dir = tempfile::tempdir().unwrap();
    let b = LocalFileBackend::new(dir.path());
    let id = StateId::new("s");
    let mut handles = Vec::new();
    for _ in 0..8 {
        let b = b.clone();
        let id = id.clone();
        handles.push(tokio::spawn(async move { b.save(&id, &st(), 0).await }));
    }
    let mut ok = 0;
    for h in handles {
        if h.await.unwrap().is_ok() {
            ok += 1;
        }
    }
    assert_eq!(ok, 1);
}
