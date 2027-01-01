// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! RT-002..RT-008 against a real HTTP stack on loopback.

mod common;

use bytes::Bytes;
use common::Harness;
use http_body_util::{BodyExt, Full};
use hyper::StatusCode;
use scale0_proxy::{ProxyConfig, Route, RouteSet, ServiceDef, ServiceState};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn rt003_a_request_to_a_sleeping_service_is_replayed_unchanged_after_the_wake() {
    let h = Harness::new(ProxyConfig::default()).await;
    assert_eq!(h.proxy.services()[0].state, ServiceState::Sleeping);
    let (status, _, body) = h
        .request(
            "POST",
            "web.localhost",
            "/echo/a%20b?x=1&y=2",
            &[("x-custom", "kept"), ("content-type", "application/json")],
            br#"{"hello":"world"}"#.to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("POST /echo/a%20b?x=1&y=2\n"), "{body}");
    assert!(body.contains("x-custom: kept"), "{body}");
    assert!(body.contains("content-type: application/json"), "{body}");
    assert!(body.ends_with("--\n{\"hello\":\"world\"}"), "{body}");
    assert_eq!(h.waker.wakes.load(Ordering::SeqCst), 1);
    assert_eq!(h.proxy.services()[0].state, ServiceState::Awake);

    // Awake: no further wake.
    let (status, ..) = h
        .request("GET", "web.localhost", "/echo", &[], vec![])
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.waker.wakes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn rt004_fifty_concurrent_requests_share_one_wake() {
    let h = Harness::new(ProxyConfig::default()).await;
    *h.waker.delay.lock().unwrap() = Duration::from_millis(300);
    let mut tasks = Vec::new();
    for i in 0..50 {
        let addr = h.addr;
        tasks.push(tokio::spawn(async move {
            let client =
                hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                    .build_http::<Full<Bytes>>();
            let req = hyper::Request::builder()
                .uri(format!("http://{addr}/echo?i={i}"))
                .header("host", "web.localhost")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            let status = resp.status();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&body).into_owned(), i)
        }));
    }
    for t in tasks {
        let (status, body, i) = t.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert!(
            body.contains(&format!("i={i}")),
            "request {i} got another response: {body}"
        );
    }
    assert_eq!(h.waker.wakes.load(Ordering::SeqCst), 1, "exactly one wake");
}

#[tokio::test]
async fn rt005_failures_timeouts_and_oversized_bodies_never_hang() {
    // Wake error -> 502, and the service can be woken again later.
    let h = Harness::new(ProxyConfig::default()).await;
    h.waker.fail.store(true, Ordering::SeqCst);
    let (status, ..) = h
        .request("GET", "web.localhost", "/echo", &[], vec![])
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(h.proxy.services()[0].state, ServiceState::Sleeping);
    h.waker.fail.store(false, Ordering::SeqCst);
    let (status, ..) = h
        .request("GET", "web.localhost", "/echo", &[], vec![])
        .await;
    assert_eq!(status, StatusCode::OK);

    // Slow wake -> 504 with Retry-After; the wake still completes in the background.
    let h = Harness::new(ProxyConfig {
        wake_timeout: Duration::from_millis(100),
        ..ProxyConfig::default()
    })
    .await;
    *h.waker.delay.lock().unwrap() = Duration::from_millis(600);
    let started = Instant::now();
    let (status, headers, _) = h
        .request("GET", "web.localhost", "/echo", &[], vec![])
        .await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert!(headers.contains_key("retry-after"));
    assert!(started.elapsed() < Duration::from_secs(2));
    tokio::time::sleep(Duration::from_millis(700)).await;
    let (status, ..) = h
        .request("GET", "web.localhost", "/echo", &[], vec![])
        .await;
    assert_eq!(status, StatusCode::OK, "the background wake finished");

    // Oversized body while sleeping -> 413 before any wake.
    let h = Harness::new(ProxyConfig {
        max_buffered_body: 1024,
        ..ProxyConfig::default()
    })
    .await;
    let (status, ..) = h
        .request("POST", "web.localhost", "/echo", &[], vec![b'x'; 4096])
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        h.waker.wakes.load(Ordering::SeqCst),
        0,
        "no wake for a rejected body"
    );
}

#[tokio::test]
async fn tpl006_only_the_proxy_says_who_signed_in() {
    let h = Harness::new(ProxyConfig::default()).await;
    let spoofed = [("x-forwarded-user", "intruder")];
    let (_, _, body) = h
        .request("GET", "web.localhost", "/echo", &spoofed, vec![])
        .await;
    assert!(!body.contains("x-forwarded-user"), "{body}");

    h.proxy
        .set_passwords([("web".to_string(), "open sesame".to_string())].into());
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let (_, headers, _) = h
        .request(
            "POST",
            "web.localhost",
            "/__scale0/sign-in",
            &form,
            b"next=%2F&password=open+sesame".to_vec(),
        )
        .await;
    let cookie = headers["set-cookie"].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap();
    let (_, _, body) = h
        .request(
            "GET",
            "web.localhost",
            "/echo",
            &[("cookie", cookie), ("x-forwarded-user", "intruder")],
            vec![],
        )
        .await;
    assert!(body.contains("x-forwarded-user: owner"), "{body}");
    assert!(!body.contains("intruder"), "{body}");
}

#[tokio::test]
async fn rt007_headers_are_rewritten_and_hop_by_hop_headers_stripped() {
    let h = Harness::new(ProxyConfig::default()).await;
    let (_, _, body) = h
        .request(
            "GET",
            "web.localhost:8080",
            "/echo",
            &[
                ("connection", "keep-alive, x-private"),
                ("x-private", "secret"),
                ("keep-alive", "timeout=5"),
                ("te", "trailers"),
                ("x-forwarded-for", "203.0.113.9"),
            ],
            vec![],
        )
        .await;
    assert!(!body.contains("x-private"), "{body}");
    assert!(!body.contains("keep-alive"), "{body}");
    assert!(!body.contains("\nte:"), "{body}");
    assert!(
        body.contains("x-forwarded-for: 203.0.113.9, 127.0.0.1"),
        "{body}"
    );
    assert!(body.contains("x-forwarded-proto: http"), "{body}");
    assert!(
        body.contains("x-forwarded-host: web.localhost:8080"),
        "{body}"
    );
}

#[tokio::test]
async fn rt007_streaming_responses_are_not_buffered_and_hold_the_service_awake() {
    let h = Harness::new(ProxyConfig::default()).await;
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let req = hyper::Request::builder()
        .uri(format!("http://{}/sse", h.addr))
        .header("host", "web.localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let started = Instant::now();
    let mut resp = client.request(req).await.unwrap().into_body();
    let first = resp.frame().await.unwrap().unwrap();
    let first_at = started.elapsed();
    assert_eq!(first.into_data().unwrap(), Bytes::from("data: 0\n\n"));
    // The stream takes ~450 ms in total; the first chunk must arrive long before the end.
    assert!(
        first_at < Duration::from_millis(400),
        "buffered: first chunk after {first_at:?}"
    );
    assert_eq!(
        h.proxy.services()[0].active_streams,
        1,
        "an open stream keeps the service busy"
    );
    let mut rest = Vec::new();
    while let Some(f) = resp.frame().await {
        if let Ok(f) = f
            && let Ok(d) = f.into_data()
        {
            rest.push(d);
        }
    }
    assert_eq!(rest.len(), 2);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.proxy.services()[0].active_streams, 0);
}

#[tokio::test]
async fn rt007_websocket_style_upgrades_are_tunnelled_in_both_directions() {
    let h = Harness::new(ProxyConfig::default()).await;
    let mut s = tokio::net::TcpStream::connect(h.addr).await.unwrap();
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: web.localhost\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 512];
    let mut got = String::new();
    while !got.contains("\r\n\r\n") {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "connection closed during the handshake: {got}");
        got.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(got.starts_with("HTTP/1.1 101"), "{got}");
    s.write_all(b"ping-through-the-tunnel").await.unwrap();
    let mut echoed = vec![0u8; 22];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"ping-through-the-tunne");
    assert_eq!(
        h.proxy.services()[0].active_streams,
        1,
        "an open tunnel is a stream"
    );
    drop(s);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(h.proxy.services()[0].active_streams, 0);
}

#[tokio::test]
async fn rt008_unknown_hosts_get_a_fixed_404() {
    let h = Harness::new(ProxyConfig::default()).await;
    for host in ["nope.localhost", "web.localhost.evil.com", ""] {
        let (status, _, body) = h.request("GET", host, "/echo", &[], vec![]).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{host}");
        assert_eq!(body, "unknown host");
    }
    assert_eq!(h.waker.wakes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn rt003_a_dead_upstream_is_detected_and_the_service_is_woken_again() {
    let h = Harness::new(ProxyConfig::default()).await;
    let (status, ..) = h
        .request("GET", "web.localhost", "/echo", &[], vec![])
        .await;
    assert_eq!(status, StatusCode::OK);
    // Tell the proxy the service lives at a port nobody listens on, as if the container died.
    let dead: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
    h.proxy
        .set_routes(&RouteSet {
            generation: 2,
            routes: vec![Route {
                host: "web.localhost".into(),
                service: "web".into(),
            }],
            services: vec![ServiceDef {
                name: "web".into(),
                idle_timeout_secs: Some(30),
                min_replicas: 0,
                running_at: None,
                also_at: Vec::new(),
            }],
        })
        .unwrap();
    h.proxy
        .routes()
        .load()
        .lookup("web.localhost")
        .unwrap()
        .mark_unreachable(h.waker.upstream);
    h.proxy
        .routes()
        .load()
        .lookup("web.localhost")
        .unwrap()
        .adopt_running(dead);
    let (status, ..) = h
        .request("GET", "web.localhost", "/echo", &[], vec![])
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the request survives the dead upstream"
    );
    assert_eq!(h.waker.wakes.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_unknown_host_reaches_the_sole_service_only_under_a_configured_suffix() {
    let name = "ec2-192-0-2-1.compute-1.amazonaws.com";

    let h = Harness::new(ProxyConfig::default()).await;
    let (status, ..) = h.request("GET", name, "/echo", &[], vec![]).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "off by default");

    let h = Harness::new(ProxyConfig {
        sole_service_suffixes: &[".compute-1.amazonaws.com"],
        ..ProxyConfig::default()
    })
    .await;
    for host in [
        "192.0.2.1",
        "probe.invalid",
        "compute-1.amazonaws.com.evil.example",
    ] {
        let (status, ..) = h.request("GET", host, "/echo", &[], vec![]).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{host}");
    }
    assert_eq!(
        h.waker.wakes.load(Ordering::SeqCst),
        0,
        "scans wake nothing"
    );
    let (status, ..) = h.request("GET", name, "/echo", &[], vec![]).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn rt020_a_paused_name_answers_with_a_page_and_wakes_nothing() {
    let h = Harness::new(ProxyConfig::default()).await;
    h.proxy.set_parked([
        "Paused.Example.Test".to_string(),
        "web.localhost".to_string(),
    ]);
    let (status, headers, body) = h
        .request("GET", "paused.example.test", "/anything", &[], vec![])
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("This app is paused"), "{body}");
    assert!(
        headers
            .iter()
            .any(|(k, v)| k.as_str() == "cache-control" && v == "no-store")
    );
    // A name with a route is served by the route even when it is also listed.
    let (status, ..) = h
        .request("GET", "web.localhost", "/echo", &[], vec![])
        .await;
    assert_eq!(status, StatusCode::OK);
    // A name nobody knows is still a plain 404.
    let (status, _, body) = h
        .request("GET", "other.example.test", "/", &[], vec![])
        .await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::NOT_FOUND, "unknown host")
    );
    // Lifting the pause removes the page.
    h.proxy.set_parked(Vec::new());
    let (status, ..) = h
        .request("GET", "paused.example.test", "/", &[], vec![])
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rt021_requests_are_counted_per_service() {
    let h = Harness::new(ProxyConfig::default()).await;
    for _ in 0..3 {
        let (status, ..) = h
            .request("GET", "web.localhost", "/echo", &[], vec![])
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let web = h
        .proxy
        .services()
        .into_iter()
        .find(|s| s.name == "web")
        .map(|s| s.requests);
    assert_eq!(web, Some(3));
}

#[tokio::test]
async fn rt020_a_moving_name_says_when_to_try_again() {
    let h = Harness::new(ProxyConfig::default()).await;
    h.proxy.set_moving(["Moving.Example.Test".to_string()]);
    let (status, headers, _) = h
        .request("POST", "moving.example.test", "/orders", &[], vec![])
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k.as_str() == "retry-after" && v == "15")
    );
    h.proxy.set_moving(Vec::new());
    let (status, ..) = h
        .request("GET", "moving.example.test", "/", &[], vec![])
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
