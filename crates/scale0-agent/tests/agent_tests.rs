// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! RT-009 (lifecycle), RT-011 (stateless recovery), RT-010 (command idempotency), offline.

mod common;

use common::{agent_over, deployed, probe};
use scale0_agent::{AgentError, Command, CommandKind};
use scale0_provider_docker::backend::{ContainerBackend, ObjKind, RunState};
use std::sync::atomic::Ordering;
use std::time::Duration;

#[tokio::test]
async fn wake_waits_for_health_and_is_idempotent_and_sleep_is_idempotent() {
    let backend = deployed().await;
    let p = probe(Some(3));
    let agent = agent_over(&backend, p.clone(), Duration::from_secs(5));

    let svc = agent.services().await.unwrap();
    assert_eq!(svc.len(), 1);
    assert!(!svc[0].running, "created asleep");

    let addr = agent.wake_service("web").await.unwrap();
    assert!(
        p.calls.load(Ordering::SeqCst) > 3,
        "the wake waited for the health check"
    );
    assert_eq!(addr.ip().to_string(), "127.0.0.1");

    let before = backend.mutations();
    assert_eq!(agent.wake_service("web").await.unwrap(), addr);
    assert_eq!(
        backend.mutations(),
        before,
        "waking an awake service changes nothing"
    );

    agent.sleep_service("web").await.unwrap();
    let after_sleep = backend.mutations();
    assert_eq!(after_sleep, before + 1);
    agent.sleep_service("web").await.unwrap();
    assert_eq!(
        backend.mutations(),
        after_sleep,
        "sleeping twice stops once"
    );
    let c = backend
        .list(ObjKind::Container, &[("scale0.kind", "workload")])
        .await
        .unwrap();
    assert_eq!(c[0].state, RunState::Exited);

    assert!(matches!(
        agent.wake_service("nope").await,
        Err(AgentError::UnknownService(_))
    ));
}

#[tokio::test]
async fn a_service_that_never_becomes_healthy_is_stopped_and_reported() {
    let backend = deployed().await;
    let agent = agent_over(&backend, probe(None), Duration::from_millis(200));
    let err = agent.wake_service("web").await.unwrap_err();
    assert!(matches!(err, AgentError::Unhealthy(..)), "{err}");
    let c = backend
        .list(ObjKind::Container, &[("scale0.kind", "workload")])
        .await
        .unwrap();
    assert_eq!(
        c[0].state,
        RunState::Exited,
        "an unhealthy container is not left running"
    );
}

#[tokio::test]
async fn routes_and_state_are_rebuilt_from_labels_by_a_brand_new_agent() {
    let backend = deployed().await;
    let first = agent_over(&backend, probe(Some(0)), Duration::from_secs(5));
    let set = first.route_set().await.unwrap();
    assert_eq!(set.routes.len(), 1);
    assert_eq!(set.routes[0].host, "web.localhost");
    assert_eq!(set.routes[0].service, "web");
    assert_eq!(set.services[0].idle_timeout_secs, Some(30));
    assert_eq!(set.services[0].min_replicas, 0);
    assert_eq!(set.services[0].running_at, None);

    let addr = first.wake_service("web").await.unwrap();
    drop(first); // the agent "dies"; nothing is persisted anywhere

    let second = agent_over(&backend, probe(Some(0)), Duration::from_secs(5));
    let set = second.route_set().await.unwrap();
    assert_eq!(
        set.services[0].running_at,
        Some(addr),
        "recovered the running service"
    );
    assert_eq!(
        second.services().await.unwrap()[0].health_path.as_deref(),
        Some("/health")
    );
}

#[tokio::test]
async fn a_repeated_command_id_executes_once_and_unknown_commands_are_answered() {
    let backend = deployed().await;
    let agent = agent_over(&backend, probe(Some(0)), Duration::from_secs(5));
    let wake = Command {
        id: "c-1".into(),
        kind: CommandKind::Wake {
            service: "web".into(),
        },
    };
    let first = agent.execute(&wake).await;
    assert_eq!(first.status, "ok");
    let mutations = backend.mutations();
    let again = agent.execute(&wake).await;
    assert_eq!(again, first, "same id, same recorded result");
    assert_eq!(backend.mutations(), mutations, "the replay did not execute");

    let unknown = Command {
        id: "c-2".into(),
        kind: CommandKind::Unsupported,
    };
    assert_eq!(agent.execute(&unknown).await.status, "unsupported");

    let failing = Command {
        id: "c-3".into(),
        kind: CommandKind::Sleep {
            service: "ghost".into(),
        },
    };
    assert_eq!(agent.execute(&failing).await.status, "failed");
}
