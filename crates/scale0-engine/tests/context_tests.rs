// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! ADR-0021: a changed build context changes the desired state.

mod common;

use common::{BASE, Fixture, opts, stack, target};
use scale0_engine::{Action, Engine, EngineConfig};
use scale0_provider_sdk::ResourceKey;
use std::sync::Arc;

fn engine_in(fx: &Fixture, root: &std::path::Path) -> Engine {
    Engine::new(
        Arc::new(fx.cloud.handle()),
        Arc::new(fx.backend.clone()),
        fx.secrets.clone(),
        fx.events.clone(),
        EngineConfig {
            project_root: Some(root.to_path_buf()),
            ..EngineConfig::for_tests()
        },
    )
}

#[tokio::test]
async fn editing_a_build_context_updates_the_workload_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("Dockerfile"), "FROM scratch\n").unwrap();
    let fx = Fixture::new();
    let s = stack(BASE);
    engine_in(&fx, dir.path())
        .up(&target(), &s, &opts())
        .await
        .unwrap();

    let p = engine_in(&fx, dir.path())
        .plan(&target(), &s)
        .await
        .unwrap();
    assert!(p.is_noop(), "unchanged sources must not change anything");

    std::fs::write(dir.path().join("app.py"), "print('v2')\n").unwrap();
    let p = engine_in(&fx, dir.path())
        .plan(&target(), &s)
        .await
        .unwrap();
    let key: ResourceKey = "workload/api".parse().unwrap();
    let step = p.steps.iter().find(|s| s.key == key).unwrap();
    assert_eq!(step.action, Action::Update);
    let network: ResourceKey = "network/shop".parse().unwrap();
    assert_eq!(
        p.steps.iter().find(|s| s.key == network).unwrap().action,
        Action::Noop
    );
}

#[tokio::test]
async fn an_unreadable_context_is_a_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::new();
    let toml = BASE.replace("build = \".\"", "build = \"missing\"");
    let err = engine_in(&fx, dir.path())
        .plan(&target(), &stack(&toml))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("missing"), "{err}");
}
