// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! ENG-S-002 (capability gating), ENG-S-003 (determinism), ENG-S-004 (diff), ENG-S-015 (gating).

mod common;

use common::{BASE, Fixture, opts, stack, target};
use scale0_engine::{Action, EngineError, NodeStatus, PlanError, plan};
use scale0_provider_conformance::{FakeCloud, FakeConfig, full_capabilities};
use scale0_provider_sdk::ResourceKey;

fn act(p: &scale0_engine::Plan, key: &str) -> Action {
    let k: ResourceKey = key.parse().unwrap();
    p.steps
        .iter()
        .find(|s| s.key == k)
        .unwrap_or_else(|| {
            panic!(
                "no step for {key}: {:?}",
                p.steps
                    .iter()
                    .map(|s| s.key.to_string())
                    .collect::<Vec<_>>()
            )
        })
        .action
}

const PROD: &str = r#"
name = "shop"
provider = "fake"
region = "r1"
mode = "prod"

[services.api]
image = "acme/api:1"
port = 8000
public = true

[services.postgres]
version = "18"
storage = "1GB"

[services.storage]
bucket = "uploads-a"
"#;

#[tokio::test]
async fn unsupported_capability_fails_before_any_provider_call() {
    let mut caps = full_capabilities();
    caps.compute_models
        .remove(&scale0_spec::ComputeModel::ManagedContainer);
    let fx = Fixture::with_cloud(FakeCloud::with(FakeConfig::default(), caps));
    fx.cloud.faults().reset();
    let err = fx
        .engine()
        .up(&target(), &stack(PROD), &opts())
        .await
        .unwrap_err();
    match err {
        EngineError::Plan(PlanError::Unsupported {
            provider,
            key,
            reason,
        }) => {
            assert_eq!(provider, "fake");
            assert_eq!(key.kind().as_str(), "workload");
            assert!(reason.contains("ManagedContainer"), "{reason}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
    assert_eq!(
        fx.cloud.faults().calls(),
        0,
        "planning must not call the provider"
    );
    assert_eq!(fx.cloud.total_objects(), 0);
}

#[tokio::test]
async fn unsupported_region_is_a_plan_error() {
    let mut caps = full_capabilities();
    caps.regions = Some(["eu-1".to_string()].into());
    let p = plan(&stack(BASE), None, "fake", &caps).unwrap_err();
    assert!(matches!(p, PlanError::Region { .. }), "{p:?}");
}

#[test]
fn plans_are_deterministic() {
    let caps = full_capabilities();
    for toml in [BASE, PROD] {
        let s = stack(toml);
        let a = serde_json::to_string(&plan(&s, None, "fake", &caps).unwrap()).unwrap();
        for _ in 0..20 {
            let b = serde_json::to_string(&plan(&s, None, "fake", &caps).unwrap()).unwrap();
            assert_eq!(a, b);
        }
    }
}

#[test]
fn plan_is_dependency_ordered() {
    let p = plan(&stack(BASE), None, "fake", &full_capabilities()).unwrap();
    let pos = |k: &str| {
        let k: ResourceKey = k.parse().unwrap();
        p.steps.iter().position(|s| s.key == k).unwrap()
    };
    for s in &p.steps {
        for d in &s.depends_on {
            let dp = p.steps.iter().position(|x| &x.key == d).unwrap();
            assert!(dp < pos(&s.key.to_string()), "{d} must precede {}", s.key);
        }
    }
    assert!(p.steps.iter().all(|s| s.action == Action::Create));
}

#[test]
fn eco_packs_stores_on_a_host_and_prod_uses_managed_ones() {
    let caps = full_capabilities();
    let eco = plan(&stack(BASE), None, "fake", &caps).unwrap();
    assert!(
        eco.steps
            .iter()
            .any(|s| s.key.to_string() == "host/primary")
    );
    let prod = plan(&stack(PROD), None, "fake", &caps).unwrap();
    assert!(!prod.steps.iter().any(|s| s.key.kind().as_str() == "host"));
}

#[tokio::test]
async fn diff_selects_the_right_action_per_node() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();

    // Unchanged config: everything is a no-op.
    let p = fx.engine().plan(&target(), &stack(BASE)).await.unwrap();
    assert!(p.is_noop());

    // Env change: only the workload is updated (nothing depends on it except its ingress).
    let changed = BASE.replace("LOG_LEVEL = \"info\"", "LOG_LEVEL = \"debug\"");
    let p = fx.engine().plan(&target(), &stack(&changed)).await.unwrap();
    assert_eq!(act(&p, "workload/api"), Action::Update);
    assert_eq!(act(&p, "ingress/api"), Action::Update);
    assert_eq!(act(&p, "network/shop"), Action::Noop);
    assert_eq!(act(&p, "store/postgres"), Action::Noop);
    assert!(!p.steps.iter().any(|s| s.destructive));

    // Removing a store deletes it and flags the plan destructive.
    let without_redis = BASE.replace("[services.redis]\n", "");
    let p = fx
        .engine()
        .plan(&target(), &stack(&without_redis))
        .await
        .unwrap();
    assert_eq!(act(&p, "store/redis"), Action::Delete);
    assert!(p.steps.iter().any(|s| s.destructive));
}

#[tokio::test]
async fn immutable_change_replaces_and_cascades_to_dependents() {
    let fx = Fixture::new();
    let a = format!("{BASE}\n[services.storage]\nbucket = \"uploads-a\"\n");
    fx.engine()
        .up(&target(), &stack(&a), &opts())
        .await
        .unwrap();
    let b = a.replace("uploads-a", "uploads-b");
    let p = fx.engine().plan(&target(), &stack(&b)).await.unwrap();
    assert_eq!(act(&p, "store/storage"), Action::Replace);
    assert_eq!(
        act(&p, "workload/api"),
        Action::Replace,
        "consumers are rebuilt"
    );
    assert_eq!(act(&p, "store/postgres"), Action::Noop);
    let s = p
        .steps
        .iter()
        .find(|s| s.key.to_string() == "store/storage")
        .unwrap();
    assert!(s.destructive);
    assert_eq!(s.changed_fields, vec!["bucket".to_string()]);

    // And executing it converges without duplicates, in dependency order.
    let r = fx
        .engine()
        .up(&target(), &stack(&b), &opts())
        .await
        .unwrap();
    assert!(r.ok(), "{:?}", r.failures());
    assert_eq!(
        r.nodes[&"store/storage".parse().unwrap()],
        NodeStatus::Replaced
    );
    assert_eq!(fx.cloud.max_duplicates(), 1);
    assert!(
        fx.engine()
            .plan(&target(), &stack(&b))
            .await
            .unwrap()
            .is_noop()
    );
}

#[tokio::test]
async fn renaming_the_network_moves_everything_in_dependency_order() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(BASE), &opts())
        .await
        .unwrap();
    let renamed = format!("{BASE}\n[network]\nname = \"mesh\"\n");
    let p = fx.engine().plan(&target(), &stack(&renamed)).await.unwrap();
    assert_eq!(act(&p, "network/mesh"), Action::Create);
    assert_eq!(act(&p, "network/shop"), Action::Delete);
    let r = fx
        .engine()
        .up(&target(), &stack(&renamed), &opts())
        .await
        .unwrap();
    assert!(r.ok(), "{:?}", r.failures());
    let live: Vec<String> = fx
        .cloud
        .objects_of(&target().stack_id)
        .into_iter()
        .map(|(k, _, _)| k.to_string())
        .collect();
    assert!(live.contains(&"network/mesh".to_string()));
    assert!(!live.contains(&"network/shop".to_string()));
}

#[tokio::test]
async fn destructive_plans_on_prod_need_the_plan_digest() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(PROD), &opts())
        .await
        .unwrap();
    let changed = PROD.replace("uploads-a", "uploads-b");
    let s = stack(&changed);

    let err = fx.engine().up(&target(), &s, &opts()).await.unwrap_err();
    let EngineError::ConfirmationRequired { digest, keys } = err else {
        panic!("expected ConfirmationRequired");
    };
    assert!(!keys.is_empty());
    let before = fx.cloud.mutation_count();

    let mut wrong = opts();
    wrong.confirmation = Some("nope".into());
    assert!(matches!(
        fx.engine().up(&target(), &s, &wrong).await.unwrap_err(),
        EngineError::ConfirmationRequired { .. }
    ));
    assert_eq!(
        fx.cloud.mutation_count(),
        before,
        "refusal must change nothing"
    );

    let mut right = opts();
    right.confirmation = Some(digest);
    let r = fx.engine().up(&target(), &s, &right).await.unwrap();
    assert!(r.ok(), "{:?}", r.failures());
}

#[tokio::test]
async fn non_destructive_prod_changes_need_no_confirmation() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(PROD), &opts())
        .await
        .unwrap();
    let changed = PROD.replace("acme/api:1", "acme/api:2");
    let r = fx
        .engine()
        .up(&target(), &stack(&changed), &opts())
        .await
        .unwrap();
    assert!(r.ok());
}

#[tokio::test]
async fn destroying_a_protected_environment_needs_the_destroy_token() {
    let fx = Fixture::new();
    fx.engine()
        .up(&target(), &stack(PROD), &opts())
        .await
        .unwrap();
    let mut o = opts();
    o.protected = true;
    assert!(matches!(
        fx.engine().destroy(&target(), &o).await.unwrap_err(),
        EngineError::ConfirmationRequired { .. }
    ));
    assert!(fx.cloud.total_objects() > 0);
    o.confirmation = Some(scale0_engine::destroy_token(&target()));
    fx.engine().destroy(&target(), &o).await.unwrap();
    assert_eq!(fx.cloud.total_objects(), 0);
}

#[test]
fn dependency_cycles_are_plan_errors() {
    // Hand-built graph: two workloads consuming each other cannot be ordered.
    use scale0_provider_conformance::samples;
    use scale0_provider_sdk::{ResourceKind, ResourceSpec};
    use scale0_spec::ComputeModel;
    let a = ResourceKey::new(ResourceKind::Workload, "a");
    let b = ResourceKey::new(ResourceKind::Workload, "b");
    let mut wa = samples::workload("a", ComputeModel::ManagedContainer);
    wa.consumes = vec![b.clone()];
    let mut wb = samples::workload("b", ComputeModel::ManagedContainer);
    wb.consumes = vec![a.clone()];
    let specs: std::collections::BTreeMap<_, _> = [
        (
            samples::net_key(),
            ResourceSpec::Network(samples::network("net")),
        ),
        (a, ResourceSpec::Workload(wa)),
        (b, ResourceSpec::Workload(wb)),
    ]
    .into();
    let err = scale0_engine::plan::dependency_order(&specs).unwrap_err();
    assert!(matches!(err, PlanError::Cycle(_)), "{err:?}");
}
