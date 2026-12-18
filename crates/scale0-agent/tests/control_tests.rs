// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! RT-010: the outbound control channel against a test control plane.

mod common;

use bytes::Bytes;
use common::{agent_over, deployed, probe};
use futures_util::StreamExt;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use scale0_agent::control::{Backoff, ControlClient, ControlConfig};
use scale0_provider_docker::backend::ContainerBackend as _;
use scale0_provider_sdk::SecretValue;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct Plane {
    registrations: Vec<(Instant, String)>,
    streams: usize,
    results: Vec<(String, String)>,
    auth_ok: bool,
}

type Body = UnsyncBoxBody<Bytes, Infallible>;

fn plain(status: StatusCode) -> Response<Body> {
    let mut r = Response::new(BodyExt::boxed_unsync(Full::new(Bytes::new())));
    *r.status_mut() = status;
    r
}

async fn route(
    plane: Arc<Mutex<Plane>>,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if auth.as_deref() != Some("Bearer test-token") {
        return Ok(plain(StatusCode::UNAUTHORIZED));
    }
    plane.lock().unwrap().auth_ok = true;
    let path = req.uri().path().to_string();
    if path == "/v1/hosts/register" {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        plane
            .lock()
            .unwrap()
            .registrations
            .push((Instant::now(), String::from_utf8_lossy(&body).into_owned()));
        return Ok(plain(StatusCode::OK));
    }
    if path.starts_with("/v1/commands/") && path.ends_with("/result") {
        let id = path
            .trim_start_matches("/v1/commands/")
            .trim_end_matches("/result")
            .to_string();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        plane
            .lock()
            .unwrap()
            .results
            .push((id, String::from_utf8_lossy(&body).into_owned()));
        return Ok(plain(StatusCode::OK));
    }
    if path == "/v1/hosts/h-1/commands" {
        let n = {
            let mut p = plane.lock().unwrap();
            p.streams += 1;
            p.streams
        };
        // First connection: deliver commands (one of them twice) and then drop the stream.
        // Later connections: stay open and idle.
        let events: Vec<String> = if n == 1 {
            [
                r#"{"id":"c1","kind":"wake","service":"web"}"#,
                r#"{"id":"c1","kind":"wake","service":"web"}"#,
                r#"{"id":"c2","kind":"teleport","where":"mars"}"#,
            ]
            .iter()
            .map(|d| format!("event: command\ndata: {d}\n\n"))
            .collect()
        } else {
            vec![": hello\n\n".to_string()]
        };
        let hold = n != 1;
        let stream = futures_util::stream::iter(events)
            .then(|e| async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                Ok::<_, Infallible>(Frame::data(Bytes::from(e)))
            })
            .chain(futures_util::stream::once(async move {
                if hold {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                }
                Ok(Frame::data(Bytes::new()))
            }));
        let mut r = Response::new(BodyExt::boxed_unsync(StreamBody::new(stream.boxed())));
        r.headers_mut()
            .insert("content-type", "text/event-stream".parse().unwrap());
        return Ok(r);
    }
    Ok(plain(StatusCode::NOT_FOUND))
}

async fn spawn_plane() -> (std::net::SocketAddr, Arc<Mutex<Plane>>) {
    let plane = Arc::new(Mutex::new(Plane::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let p = plane.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                return;
            };
            let p = p.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| route(p.clone(), req));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, plane)
}

#[tokio::test]
async fn registers_executes_once_per_id_and_reconnects_with_bounded_backoff() {
    let (addr, plane) = spawn_plane().await;
    let backend = deployed().await;
    let deployed_mutations = backend.mutations();
    let agent = Arc::new(agent_over(&backend, probe(Some(0)), Duration::from_secs(5)));
    let client = ControlClient::new(ControlConfig {
        base_url: format!("http://{addr}"),
        host_id: "h-1".into(),
        token: SecretValue::new("test-token"),
        backoff: Backoff {
            min: Duration::from_millis(100),
            max: Duration::from_millis(400),
        },
        healthy_after: Duration::from_secs(60),
    });
    let cancel = CancellationToken::new();
    let task = {
        let (agent, cancel) = (agent.clone(), cancel.clone());
        tokio::spawn(async move { client.run(&agent, cancel).await })
    };

    // Wait for: first session (3 results) and a reconnect.
    let started = Instant::now();
    loop {
        {
            let p = plane.lock().unwrap();
            if p.results.len() >= 3 && p.registrations.len() >= 2 {
                break;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "channel did not converge"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cancel.cancel();
    task.await.unwrap();

    let p = plane.lock().unwrap();
    assert!(p.auth_ok);
    assert!(p.registrations[0].1.contains("h-1"));
    // c1 was delivered twice: both deliveries are answered with the same result, but the
    // service was woken only once (one start of the container).
    let c1: Vec<_> = p.results.iter().filter(|(id, _)| id == "c1").collect();
    assert_eq!(c1.len(), 2);
    assert_eq!(c1[0].1, c1[1].1, "same id -> same recorded result");
    assert!(c1[0].1.contains("\"ok\""), "{}", c1[0].1);
    let c2: Vec<_> = p.results.iter().filter(|(id, _)| id == "c2").collect();
    assert_eq!(c2.len(), 1);
    assert!(c2[0].1.contains("unsupported"), "{}", c2[0].1);
    // Reconnect honoured the backoff floor (min/2 = 50 ms) and did not exceed the cap by much.
    let gap = p.registrations[1].0.duration_since(p.registrations[0].0);
    assert!(
        gap >= Duration::from_millis(50),
        "reconnected too fast: {gap:?}"
    );
    assert!(
        gap < Duration::from_secs(3),
        "reconnect took too long: {gap:?}"
    );
    drop(p);
    assert_eq!(
        backend.mutations(),
        deployed_mutations + 1,
        "one start for two deliveries of the same command"
    );
}

#[tokio::test]
async fn a_server_that_rejects_the_token_never_receives_commands() {
    let (addr, plane) = spawn_plane().await;
    let backend = deployed().await;
    let agent = Arc::new(agent_over(&backend, probe(Some(0)), Duration::from_secs(5)));
    let client = ControlClient::new(ControlConfig {
        base_url: format!("http://{addr}"),
        host_id: "h-1".into(),
        token: SecretValue::new("wrong"),
        backoff: Backoff {
            min: Duration::from_millis(20),
            max: Duration::from_millis(40),
        },
        healthy_after: Duration::from_secs(60),
    });
    let cancel = CancellationToken::new();
    let c2 = cancel.clone();
    let a2 = agent.clone();
    let task = tokio::spawn(async move { client.run(&a2, c2).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    cancel.cancel();
    task.await.unwrap();
    let p = plane.lock().unwrap();
    assert!(!p.auth_ok);
    assert!(p.results.is_empty());
}
