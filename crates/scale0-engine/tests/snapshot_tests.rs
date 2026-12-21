// SPDX-License-Identifier: BUSL-1.1
//! Restore points (ENG-12 §10) over the fake provider.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod common;

use common::{Fixture, opts, stack, target};
use scale0_engine::{EngineError, RunOptions, restore_token};
use scale0_provider_sdk::{ResourceKey, ResourceKind};

const PROD: &str = r#"
name = "shop"
provider = "fake"
region = "r1"
mode = "prod"

[services.api]
image = "registry.example/api:1"
port = 8000
public = true

[services.api.env]
LOG_LEVEL = "info"

[services.postgres]
version = "18"
"#;

fn database() -> ResourceKey {
    ResourceKey::new(ResourceKind::Store, "postgres")
}

fn changed() -> String {
    PROD.replace("\"info\"", "\"debug\"")
}

#[tokio::test]
async fn snap001_a_restore_point_precedes_every_change_to_a_reader() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(PROD), &opts())
        .await
        .unwrap();
    let taken = |h: &[String]| h.iter().filter(|e| e.starts_with("backup ")).count();
    assert_eq!(
        taken(&fx.cloud.history()),
        0,
        "a first deploy saves nothing"
    );

    fx.engine()
        .up(&target(), &stack(PROD), &opts())
        .await
        .unwrap();
    assert_eq!(taken(&fx.cloud.history()), 0, "nothing changed");

    let before = fx.cloud.history().len();
    let report = fx
        .engine()
        .up(&target(), &stack(&changed()), &opts())
        .await
        .unwrap();
    assert!(report.ok(), "{:?}", report.failures());
    let since = fx.cloud.history().split_off(before);
    assert_eq!(since[0], "backup store/postgres", "{since:?}");
    assert!(since.iter().any(|e| e == "apply workload/api"), "{since:?}");
}

#[tokio::test]
async fn snap001_a_failed_restore_point_stops_the_deploy() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(PROD), &opts())
        .await
        .unwrap();
    fx.cloud.refuse_backups();
    let before = fx.cloud.mutation_count();
    let history = fx.cloud.history().len();
    let failed = fx.engine().up(&target(), &stack(&changed()), &opts()).await;
    assert!(
        matches!(failed, Err(EngineError::Provider(_))),
        "{failed:?}"
    );
    assert_eq!(fx.cloud.mutation_count(), before);
    assert_eq!(fx.cloud.history().len(), history, "nothing was applied");
}

#[tokio::test]
async fn snap002_restore_needs_confirmation_and_a_known_restore_point() {
    let fx = Fixture::new();
    let engine = fx.engine();
    engine.up(&target(), &stack(PROD), &opts()).await.unwrap();
    engine
        .up(&target(), &stack(&changed()), &opts())
        .await
        .unwrap();
    let points = engine.backups(&target(), &database()).await.unwrap();
    let id = points[0].id.clone();

    let unconfirmed = engine.restore(&target(), &database(), &id, &opts()).await;
    let token = restore_token(&target(), &database(), &id);
    match unconfirmed {
        Err(EngineError::ConfirmationRequired { digest, .. }) => assert_eq!(digest, token),
        other => panic!("{other:?}"),
    }

    let confirmed = |token: String| RunOptions {
        confirmation: Some(token),
        ..opts()
    };
    let unknown = engine
        .restore(
            &target(),
            &database(),
            "nope",
            &confirmed(restore_token(&target(), &database(), "nope")),
        )
        .await;
    assert!(
        matches!(unknown, Err(EngineError::Provider(_))),
        "{unknown:?}"
    );

    engine
        .restore(&target(), &database(), &id, &confirmed(token))
        .await
        .unwrap();
    assert_eq!(
        fx.cloud.history().last().map(String::as_str),
        Some(format!("restore store/postgres {id}").as_str())
    );
}
