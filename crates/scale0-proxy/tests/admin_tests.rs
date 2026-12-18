// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! RT-001 / RT-002 over the loopback admin API.

mod common;

use bytes::Bytes;
use common::FakeWaker;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioExecutor;
use scale0_proxy::{Proxy, ProxyConfig, admin};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

async fn call(
    addr: std::net::SocketAddr,
    method: Method,
    path: &str,
    proto: Option<&str>,
    body: &str,
) -> (StatusCode, serde_json::Value) {
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let mut b = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"));
    if let Some(p) = proto {
        b = b.header("x-scale0-proto", p);
    }
    let resp = client
        .request(b.body(Full::new(Bytes::from(body.to_string()))).unwrap())
        .await
        .unwrap();
    assert!(
        resp.headers().contains_key("x-scale0-proto"),
        "responses carry the version"
    );
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn versioning_and_generation_checks_over_http() {
    let proxy = Proxy::new(
        FakeWaker::new("127.0.0.1:9".parse().unwrap()),
        ProxyConfig::default(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    tokio::spawn(admin::serve(proxy.clone(), listener, cancel.clone()));

    let routes = |g: u64| {
        format!(
            r#"{{"generation":{g},"routes":[{{"host":"a.localhost","service":"a"}}],
                "services":[{{"name":"a","idle_timeout_secs":30,"future_field":true}}],"extra":1}}"#
        )
    };
    // Same major: accepted for any minor, unknown fields ignored.
    for v in ["1.0", "1.9"] {
        let (s, _) = call(addr, Method::PUT, "/v1/routes", Some(v), &routes(1)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    // Different major: 426 with both versions.
    let (s, body) = call(addr, Method::PUT, "/v1/routes", Some("2.0"), &routes(2)).await;
    assert_eq!(s, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(body["ours"], "1.0");
    assert_eq!(body["theirs"], "2.0");
    assert_eq!(
        proxy.routes().load().generation,
        1,
        "a rejected push changes nothing"
    );

    // Newer generation applies; older is rejected with 409.
    let (s, _) = call(addr, Method::PUT, "/v1/routes", Some("1.0"), &routes(5)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, body) = call(addr, Method::PUT, "/v1/routes", Some("1.0"), &routes(4)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(
        (body["offered"].as_u64(), body["live"].as_u64()),
        (Some(4), Some(5))
    );

    let (s, body) = call(addr, Method::GET, "/v1/services", Some("1.0"), "").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body["generation"], 5);
    assert_eq!(body["services"][0]["state"], "sleeping");

    let (s, _) = call(addr, Method::PUT, "/v1/routes", Some("1.0"), "not json").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    cancel.cancel();
}
