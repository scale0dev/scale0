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
            also_at: Vec::new(),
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
            also_at: Vec::new(),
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

/// FLT-020: the copies of a service take turns, a copy that cannot be reached leaves the turns and
/// the rest carry on, and a new table with other copies replaces them without waking anything again.
#[tokio::test(start_paused = true)]
async fn flt020_copies_take_turns_and_an_unreachable_copy_leaves_the_rotation() {
    let first: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    let b: std::net::SocketAddr = "127.0.0.2:9".parse().unwrap();
    let c: std::net::SocketAddr = "127.0.0.3:9".parse().unwrap();
    let waker = FakeWaker::new(first);
    let proxy = Proxy::new(waker.clone(), ProxyConfig::default());
    let with = |generation: u64, also: Vec<std::net::SocketAddr>| {
        let mut s = set(generation, None, 1);
        s.services[0].also_at = also;
        s
    };
    proxy.set_routes(&with(1, vec![b, c])).unwrap();
    let svc = proxy.routes().load().lookup("a.localhost").unwrap().clone();
    let mut seen = Vec::new();
    for _ in 0..6 {
        seen.push(svc.ensure_awake().await.unwrap());
    }
    assert_eq!(seen, [first, b, c, first, b, c]);
    assert_eq!(
        waker.wakes.load(Ordering::SeqCst),
        1,
        "one wake for all copies"
    );

    svc.mark_unreachable(b);
    assert_eq!(
        svc.state(),
        ServiceState::Awake,
        "the service itself stays up"
    );
    let seen: Vec<_> = [(); 4]
        .iter()
        .map(|()| svc.awake_upstream().unwrap())
        .collect();
    assert!(!seen.contains(&b), "{seen:?}");
    assert!(seen.contains(&first) && seen.contains(&c));

    // A new table with one copy fewer: nothing wakes again, the rotation shrinks.
    proxy.set_routes(&with(2, vec![c])).unwrap();
    assert_eq!(svc.replicas(), vec![c]);
    assert_eq!(waker.wakes.load(Ordering::SeqCst), 1);
}
