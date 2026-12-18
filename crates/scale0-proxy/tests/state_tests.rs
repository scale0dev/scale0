// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! RT-002 (atomic swap) and RT-006 (stream-aware reaper, injected time).

mod common;

use common::FakeWaker;
use scale0_proxy::{Proxy, ProxyConfig, Route, RouteSet, ServiceDef, ServiceState};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn set(generation: u64, idle: Option<u64>, min: u32) -> RouteSet {
    RouteSet {
        generation,
        routes: vec![Route {
            host: "a.localhost".into(),
            service: "a".into(),
        }],
        services: vec![ServiceDef {
            name: "a".into(),
            idle_timeout_secs: idle,
            min_replicas: min,
            running_at: None,
        }],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rt002_readers_never_see_a_mixed_table_and_stale_pushes_are_rejected() {
    let waker = FakeWaker::new("127.0.0.1:9".parse().unwrap());
    let proxy = Proxy::new(waker, ProxyConfig::default());
    let table = |g: u64| RouteSet {
        generation: g,
        routes: (0..10)
            .map(|i| Route {
                host: format!("h{i}.localhost"),
                service: format!("svc{g}"),
            })
            .collect(),
        services: vec![ServiceDef {
            name: format!("svc{g}"),
            idle_timeout_secs: None,
            min_replicas: 0,
            running_at: None,
        }],
    };
    proxy.set_routes(&table(1)).unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..8 {
        let p = proxy.clone();
        let stop = stop.clone();
        readers.push(std::thread::spawn(move || {
            let mut checks = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let t = p.routes().load();
                let want = format!("svc{}", t.generation);
                for i in 0..10 {
                    let svc = t
                        .lookup(&format!("h{i}.localhost"))
                        .expect("every host is present");
                    assert_eq!(svc.name(), want, "mixed generations in one snapshot");
                }
                checks += 1;
            }
            checks
        }));
    }
    for g in 2..=3000 {
        proxy.set_routes(&table(g)).unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    let total: u64 = readers.into_iter().map(|r| r.join().unwrap()).sum();
    assert!(total > 1000, "readers barely ran: {total}");
    let err = proxy.set_routes(&table(5)).unwrap_err();
    assert_eq!((err.offered, err.live), (5, 3000));
    // Re-pushing the live generation is an idempotent no-op, not an error.
    proxy.set_routes(&table(3000)).unwrap();
}

#[tokio::test(start_paused = true)]
async fn rt006_idle_services_sleep_and_open_streams_or_activity_prevent_it() {
    let waker = FakeWaker::new("127.0.0.1:9".parse().unwrap());
    let proxy = Proxy::new(waker.clone(), ProxyConfig::default());
    proxy.set_routes(&set(1, Some(60), 0)).unwrap();
    let svc = proxy.routes().load().lookup("a.localhost").unwrap().clone();

    svc.ensure_awake().await.unwrap();
    assert_eq!(svc.state(), ServiceState::Awake);

    // Not idle long enough.
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(proxy.reap_once().await, 0);
    assert_eq!(svc.state(), ServiceState::Awake);

    // Activity resets the clock.
    svc.touch();
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(proxy.reap_once().await, 0);

    // An open stream (WebSocket / SSE) blocks sleeping however long it lasts.
    let stream = svc.open_stream();
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert_eq!(proxy.reap_once().await, 0);
    assert_eq!(svc.state(), ServiceState::Awake);

    // Closing it restarts the idle clock; then the service sleeps.
    drop(stream);
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(proxy.reap_once().await, 0);
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(proxy.reap_once().await, 1);
    assert_eq!(svc.state(), ServiceState::Sleeping);
    assert_eq!(waker.sleeps.load(Ordering::SeqCst), 1);

    // A request wakes it again.
    svc.ensure_awake().await.unwrap();
    assert_eq!(waker.wakes.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn rt006_services_that_must_stay_up_never_sleep() {
    let waker = FakeWaker::new("127.0.0.1:9".parse().unwrap());
    let proxy = Proxy::new(waker.clone(), ProxyConfig::default());
    proxy.set_routes(&set(1, Some(10), 1)).unwrap();
    let svc = proxy.routes().load().lookup("a.localhost").unwrap().clone();
    svc.ensure_awake().await.unwrap();
    tokio::time::advance(Duration::from_secs(10_000)).await;
    assert_eq!(proxy.reap_once().await, 0);
    assert_eq!(waker.sleeps.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn a_route_swap_keeps_awake_services_awake() {
    let waker = FakeWaker::new("127.0.0.1:9".parse().unwrap());
    let proxy = Proxy::new(waker.clone(), ProxyConfig::default());
    proxy.set_routes(&set(1, Some(60), 0)).unwrap();
    proxy
        .routes()
        .load()
        .lookup("a.localhost")
        .unwrap()
        .ensure_awake()
        .await
        .unwrap();
    proxy.set_routes(&set(2, Some(120), 0)).unwrap();
    let svc = proxy.routes().load().lookup("a.localhost").unwrap().clone();
    assert_eq!(svc.state(), ServiceState::Awake);
    assert_eq!(waker.wakes.load(Ordering::SeqCst), 1);
}
