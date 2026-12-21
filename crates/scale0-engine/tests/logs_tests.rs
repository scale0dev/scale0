// SPDX-License-Identifier: BUSL-1.1
//! Workload logs (ENG-06 section 17) over the fake provider.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod common;

use common::{Fixture, opts, stack, target};
use scale0_provider_sdk::{ResourceKey, ResourceKind};

const CONFIG: &str = r#"
name = "shop"
provider = "fake"
region = "r1"

[services.api]
image = "registry.example/api:1"
port = 8000
"#;

#[tokio::test]
async fn log001_the_newest_lines_come_back_oldest_first() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(CONFIG), &opts())
        .await
        .unwrap();
    let api = ResourceKey::new(ResourceKind::Workload, "api");
    for n in 1..=5 {
        fx.cloud.write_log(&api.to_string(), &format!("line {n}"));
    }
    let lines = fx.engine().logs(&target(), &api, 3).await.unwrap();
    let text: Vec<&str> = lines.iter().map(|l| l.text.as_str()).collect();
    assert_eq!(text, ["line 3", "line 4", "line 5"]);
    assert!(lines.windows(2).all(|w| w[0].at_ms < w[1].at_ms));

    let none = ResourceKey::new(ResourceKind::Workload, "worker");
    assert!(
        fx.engine()
            .logs(&target(), &none, 3)
            .await
            .unwrap()
            .is_empty()
    );
}
