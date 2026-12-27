// SPDX-License-Identifier: BUSL-1.1
//! DOM-004, offline half: which names get certificates. Issuance itself is RT-012 (Pebble) and
//! the live gate.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{FakeWaker, spawn_upstream};
use scale0_proxy::auto::{AutoTls, Reachable, SelfProbe};
use scale0_proxy::tls::{AcmeConfig, DirCertStore, SniResolver};
use scale0_proxy::{Proxy, ProxyConfig, Route, RouteSet, ServiceDef};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

async fn get(addr: std::net::SocketAddr, host: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

struct Never(Mutex<Vec<String>>);

#[async_trait::async_trait]
impl Reachable for Never {
    async fn reaches(&self, name: &str, _: &Proxy) -> bool {
        self.0.lock().unwrap().push(name.to_string());
        false
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dom004_only_names_that_reach_the_host_are_ordered() {
    let upstream = spawn_upstream().await;
    let proxy = Proxy::new(
        FakeWaker::new(upstream),
        ProxyConfig {
            sole_service_suffixes: &[".scale0.app"],
            ..ProxyConfig::default()
        },
    );
    proxy
        .set_routes(&RouteSet {
            generation: 1,
            services: vec![ServiceDef {
                name: "web".into(),
                idle_timeout_secs: Some(60),
                min_replicas: 0,
                running_at: None,
                also_at: Vec::new(),
            }],
            routes: vec![
                Route {
                    host: "web.localhost".into(),
                    service: "web".into(),
                },
                Route {
                    host: "shop.example.com".into(),
                    service: "web".into(),
                },
            ],
        })
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let p = proxy.clone();
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move { p.serve(listener, false, c).await });

    get(addr, "web.localhost").await;
    assert!(get(addr, "evil.example").await.contains("404"));
    assert!(proxy.named_hosts().is_empty());
    // A custom domain the config routes is certified like an app name.
    get(addr, "shop.example.com").await;
    assert_eq!(proxy.named_hosts(), ["shop.example.com"]);
    get(addr, "Shop.scale0.app").await;
    assert_eq!(proxy.named_hosts(), ["shop.example.com", "shop.scale0.app"]);
    // Forged names cannot grow the list without bound.
    for n in 0..40 {
        get(addr, &format!("x{n}.scale0.app")).await;
    }
    assert!(proxy.named_hosts().len() <= 16);

    // A name that does not lead here is never taken to the CA (there is none to reach).
    let never = Arc::new(Never(Mutex::default()));
    let dir = tempfile::tempdir().unwrap();
    let auto = AutoTls {
        acme: AcmeConfig::new("http://127.0.0.1:9/directory"),
        store: Arc::new(DirCertStore::new(dir.path())),
        resolver: Arc::new(SniResolver::new()),
        reachable: never.clone(),
    };
    let mut due = HashMap::new();
    auto.pass(&proxy, &mut due).await;
    assert_eq!(never.0.lock().unwrap().len(), proxy.named_hosts().len());
    assert!(auto.resolver.domains().is_empty());
    // And it is not asked again at once.
    auto.pass(&proxy, &mut due).await;
    assert_eq!(never.0.lock().unwrap().len(), proxy.named_hosts().len());

    // However long it has failed to lead here, it is asked again within a minute.
    for (at, wait) in due.values_mut() {
        (*at, *wait) = (tokio::time::Instant::now(), Duration::from_secs(3600));
    }
    auto.pass(&proxy, &mut due).await;
    let soon = tokio::time::Instant::now() + Duration::from_secs(60);
    assert!(
        due.values()
            .all(|(at, wait)| *at <= soon && wait.as_secs() <= 60)
    );

    // The probe recognises this proxy, and only this proxy.
    assert!(SelfProbe.reaches(&addr.to_string(), &proxy).await);
    assert!(!SelfProbe.reaches(&upstream.to_string(), &proxy).await);
    cancel.cancel();
}

#[tokio::test]
async fn dom004_routed_names_are_listed_when_asked_for() {
    let upstream = spawn_upstream().await;
    for certify_routed in [false, true] {
        let proxy = Proxy::new(
            FakeWaker::new(upstream),
            ProxyConfig {
                certify_routed,
                ..ProxyConfig::default()
            },
        );
        proxy
            .set_routes(&RouteSet {
                generation: 1,
                services: vec![ServiceDef {
                    name: "web".into(),
                    idle_timeout_secs: None,
                    min_replicas: 1,
                    running_at: None,
                    also_at: Vec::new(),
                }],
                routes: ["b.example.com", "a.example.com"]
                    .map(|host| Route {
                        host: host.into(),
                        service: "web".into(),
                    })
                    .into(),
            })
            .unwrap();
        let expected: &[&str] = if certify_routed {
            &["a.example.com", "b.example.com"]
        } else {
            &[]
        };
        assert_eq!(proxy.named_hosts(), expected);
    }
}
