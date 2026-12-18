// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod common;

use common::{BASE, Fixture, opts, stack, target};
use scale0_engine::{NodeStatus, RunOutcome};

#[tokio::test]
async fn up_creates_everything_then_is_a_noop() {
    let fx = Fixture::new();
    let s = stack(BASE);
    let report = fx.engine().up(&target(), &s, &opts()).await.unwrap();
    assert!(report.ok(), "{:?}", report.failures());
    assert!(report.nodes.values().all(|n| *n == NodeStatus::Created));
    let live = fx.cloud.objects_of(&target().stack_id);
    assert_eq!(live.len(), report.nodes.len());
    assert_eq!(fx.cloud.max_duplicates(), 1);

    let before = fx.cloud.mutation_count();
    let again = fx.engine().up(&target(), &s, &opts()).await.unwrap();
    assert_eq!(again.outcome, RunOutcome::Succeeded);
    assert!(again.nodes.values().all(|n| *n == NodeStatus::Unchanged));
    assert_eq!(fx.cloud.mutation_count(), before, "no-op must not mutate");
}
