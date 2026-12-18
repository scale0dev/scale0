// SPDX-License-Identifier: BUSL-1.1
//! The shared conformance suite for [`StateBackend`] implementations (ADR-0015, ENG-02).
//!
//! Every backend (memory, local file, S3, Postgres) must pass [`run`]. The suite reports the first
//! violated rule as an `Err` so it can be called from tests of any crate without `assert!`.

use crate::error::StateError;
use crate::state::{LockHolder, StackState, StateBackend, StateId};
use scale0_provider_sdk::{OrgId, ProviderId, StackId};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;

/// What the backend under test can do beyond the core contract.
#[derive(Debug, Clone, Copy)]
pub struct SuiteOptions {
    /// Locks expire after their TTL, so a holder that vanished without releasing is replaced
    /// (S3, Postgres). Local and memory backends detect dead holders another way.
    pub expiring_locks: bool,
    /// TTL used by the expiry checks (keep short for live backends).
    pub short_ttl: Duration,
}

impl Default for SuiteOptions {
    fn default() -> Self {
        Self {
            expiring_locks: false,
            short_ttl: Duration::from_secs(2),
        }
    }
}

fn sample() -> StackState {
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

fn fail<T>(msg: impl Into<String>) -> Result<T, String> {
    Err(msg.into())
}

/// Run every rule against `backend`. `id_prefix` keeps concurrent runs apart on shared storage.
///
/// # Errors
/// A description of the first violated rule.
pub async fn run(
    backend: Arc<dyn StateBackend>,
    id_prefix: &str,
    opts: SuiteOptions,
) -> Result<(), String> {
    let b = backend.as_ref();
    let id = StateId::new(&format!("{id_prefix}-cas"));

    // Absent state loads as None.
    if b.load(&id).await.map_err(|e| e.to_string())?.is_some() {
        return fail("a fresh id must load as None");
    }
    // First save needs expected serial 0 and yields 1.
    let s1 = b.save(&id, &sample(), 0).await.map_err(|e| e.to_string())?;
    if s1 != 1 {
        return fail(format!("first save must return serial 1, got {s1}"));
    }
    let loaded = b
        .load(&id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("saved state did not load")?;
    if loaded.serial != 1 {
        return fail("loaded serial must be 1");
    }
    // A stale writer loses and learns the real serial.
    match b.save(&id, &sample(), 0).await {
        Err(StateError::Conflict {
            expected: 0,
            found: 1,
        }) => {}
        other => return fail(format!("stale save must conflict (0 vs 1), got {other:?}")),
    }
    // The right serial wins.
    if b.save(&id, &loaded, 1).await.map_err(|e| e.to_string())? != 2 {
        return fail("second save must return serial 2");
    }
    // Saving with a serial ahead of the stored one also conflicts.
    if b.save(&id, &loaded, 9).await.is_ok() {
        return fail("a serial from the future must not be accepted");
    }

    // Racing writers: exactly one wins.
    let race = StateId::new(&format!("{id_prefix}-race"));
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let b2 = Arc::clone(&backend);
        let id2 = race.clone();
        tasks.push(tokio::spawn(async move {
            b2.save(&id2, &sample(), 0).await.is_ok()
        }));
    }
    let mut winners = 0;
    for t in tasks {
        if t.await.map_err(|e| e.to_string())? {
            winners += 1;
        }
    }
    if winners != 1 {
        return fail(format!("exactly one racing writer may win, {winners} did"));
    }

    // Lock: exclusive, names the holder, released on drop.
    let lid = StateId::new(&format!("{id_prefix}-lock"));
    let ttl = Duration::from_secs(60);
    let g = b
        .lock(&lid, &holder("a"), ttl)
        .await
        .map_err(|e| e.to_string())?;
    if g.holder().op_id != "a" {
        return fail("guard must report its holder");
    }
    match b.lock(&lid, &holder("b"), ttl).await {
        Err(StateError::Locked(h)) if h.op_id == "a" => {}
        other => {
            return fail(format!(
                "second locker must see Locked(a), got {:?}",
                other.err()
            ));
        }
    }
    // Racing lockers: exactly one wins.
    drop(g);
    let rl = StateId::new(&format!("{id_prefix}-lockrace"));
    let mut tasks = Vec::new();
    for i in 0..6 {
        let b2 = Arc::clone(&backend);
        let id2 = rl.clone();
        tasks.push(tokio::spawn(async move {
            b2.lock(&id2, &holder(&format!("r{i}")), Duration::from_secs(60))
                .await
                .ok()
        }));
    }
    let mut guards = Vec::new();
    for t in tasks {
        if let Some(g) = t.await.map_err(|e| e.to_string())? {
            guards.push(g);
        }
    }
    if guards.len() != 1 {
        return fail(format!(
            "exactly one racing locker may win, {} did",
            guards.len()
        ));
    }
    drop(guards);
    // After release anyone can lock again.
    let again = b
        .lock(&rl, &holder("again"), ttl)
        .await
        .map_err(|e| format!("lock after release failed: {e}"))?;
    drop(again);

    if opts.expiring_locks {
        // A holder that vanished without releasing (crash) is replaced once its TTL passed.
        let xid = StateId::new(&format!("{id_prefix}-expire"));
        let crashed = b
            .lock(&xid, &holder("crashed"), opts.short_ttl)
            .await
            .map_err(|e| e.to_string())?;
        crashed.simulate_crash();
        if b.lock(&xid, &holder("early"), opts.short_ttl).await.is_ok() {
            return fail("a lock must not be taken before its TTL expired");
        }
        tokio::time::sleep(opts.short_ttl + Duration::from_secs(1)).await;
        let taken = b
            .lock(&xid, &holder("takeover"), opts.short_ttl)
            .await
            .map_err(|e| format!("expired lock was not taken over: {e}"))?;
        if taken.holder().op_id != "takeover" {
            return fail("takeover guard must report the new holder");
        }
    }
    Ok(())
}
