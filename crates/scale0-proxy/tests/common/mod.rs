// SPDX-License-Identifier: BUSL-1.1
#![allow(dead_code, clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! Test fixtures: a fake waker, an upstream HTTP server and a proxy listening on loopback.

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use scale0_proxy::{Proxy, ProxyConfig, Route, RouteSet, ServiceDef, WakeError, Waker};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

pub struct FakeWaker {
    pub upstream: SocketAddr,
    pub wakes: AtomicUsize,
    pub sleeps: AtomicUsize,
    pub delay: std::sync::Mutex<Duration>,
    pub fail: AtomicBool,
}

impl FakeWaker {
    pub fn new(upstream: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            upstream,
            wakes: AtomicUsize::new(0),
            sleeps: AtomicUsize::new(0),
            delay: std::sync::Mutex::new(Duration::ZERO),
            fail: AtomicBool::new(false),
        })
    }
}

#[async_trait]
impl Waker for FakeWaker {
    async fn wake(&self, _service: &str) -> Result<SocketAddr, WakeError> {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        let d = *self.delay.lock().unwrap();
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(WakeError::Failed("boom".into()));
        }
        Ok(self.upstream)
    }

    async fn sleep(&self, _service: &str) -> Result<(), WakeError> {
        self.sleeps.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

type UpBody = UnsyncBoxBody<Bytes, std::convert::Infallible>;

async fn upstream_handler(
    mut req: Request<Incoming>,
) -> Result<Response<UpBody>, std::convert::Infallible> {
    let path = req.uri().path().to_string();
    match path.as_str() {
        "/sse" => {
            let stream = futures_util::stream::unfold(0u32, |n| async move {
                if n >= 3 {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
                Some((
                    Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from(format!(
                        "data: {n}\n\n"
                    )))),
                    n + 1,
                ))
            });
            let mut r = Response::new(BodyExt::boxed_unsync(StreamBody::new(stream.boxed())));
            r.headers_mut()
                .insert("content-type", "text/event-stream".parse().unwrap());
            Ok(r)
        }
        "/ws" => {
            let on = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                if let Ok(up) = on.await {
                    let mut io = TokioIo::new(up);
                    let (mut r, mut w) = tokio::io::split(&mut io);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                }
            });
            let mut r = Response::new(BodyExt::boxed_unsync(Full::new(Bytes::new())));
            *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
            r.headers_mut()
                .insert("connection", "upgrade".parse().unwrap());
            r.headers_mut().insert("upgrade", "echo".parse().unwrap());
            Ok(r)
        }
        _ => {
            let (parts, body) = req.into_parts();
            let bytes = body
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            let mut headers = serde_json_like(&parts.headers);
            headers.sort();
            let text = format!(
                "{} {}\n{}\n--\n{}",
                parts.method,
                parts.uri,
                headers.join("\n"),
                String::from_utf8_lossy(&bytes)
            );
            Ok(Response::new(BodyExt::boxed_unsync(Full::new(
                Bytes::from(text),
            ))))
        }
    }
}

fn serde_json_like(h: &hyper::HeaderMap) -> Vec<String> {
    h.iter()
        .map(|(k, v)| format!("{}: {}", k, v.to_str().unwrap_or("?")))
        .collect()
}

/// An HTTP/1 upstream on a loopback port.
pub async fn spawn_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(upstream_handler);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

pub struct Harness {
    pub proxy: Proxy,
    pub addr: SocketAddr,
    pub waker: Arc<FakeWaker>,
    pub cancel: CancellationToken,
}

impl Harness {
    pub async fn new(config: ProxyConfig) -> Self {
        let upstream = spawn_upstream().await;
        let waker = FakeWaker::new(upstream);
        let proxy = Proxy::new(waker.clone(), config);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let p = proxy.clone();
        let c = cancel.clone();
        tokio::spawn(async move { p.serve(listener, false, c).await });
        proxy
            .set_routes(&RouteSet {
                generation: 1,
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
        Self {
            proxy,
            addr,
            waker,
            cancel,
        }
    }

    /// Send a request with `Host: host` and return status, headers and body text.
    pub async fn request(
        &self,
        method: &str,
        host: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: Vec<u8>,
    ) -> (StatusCode, hyper::HeaderMap, String) {
        let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
            .build_http::<Full<Bytes>>();
        let mut b = Request::builder()
            .method(method)
            .uri(format!("http://{}{}", self.addr, path))
            .header("host", host);
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        let resp = client
            .request(b.body(Full::new(Bytes::from(body))).unwrap())
            .await
            .unwrap();
        let (parts, body) = resp.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        (
            parts.status,
            parts.headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
