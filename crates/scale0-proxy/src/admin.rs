// SPDX-License-Identifier: BUSL-1.1
//! Loopback admin API (agent -> proxy), protocol v1 (ENG-04 §1).
//!
//! `PUT /v1/routes` replaces the table (generation-checked); `GET /v1/services` reports state.

use crate::body::{ProxyBody, full};
use crate::proto::{self, HEADER, SUPPORTED};
use crate::routes::RouteSet;
use crate::server::Proxy;
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use std::convert::Infallible;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const MAX_BODY: usize = 4 * 1024 * 1024;

fn json(status: StatusCode, value: &serde_json::Value) -> Response<ProxyBody> {
    let mut r = Response::new(full(value.to_string()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Ok(v) = HeaderValue::from_str(&SUPPORTED.to_string()) {
        r.headers_mut().insert(HEADER, v);
    }
    r
}

/// Handle one admin request.
pub async fn handle(proxy: &Proxy, req: Request<Incoming>) -> Response<ProxyBody> {
    let peer = req
        .headers()
        .get(HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if let Err(m) = proto::negotiate(peer.as_deref()) {
        return json(
            StatusCode::UPGRADE_REQUIRED,
            &serde_json::json!({
                "error": "protocol_mismatch",
                "ours": m.ours.to_string(),
                "theirs": m.theirs,
            }),
        );
    }
    match (req.method(), req.uri().path()) {
        (&Method::PUT, "/v1/routes") => {
            let body = match Limited::new(req.into_body(), MAX_BODY).collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => {
                    return json(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        &serde_json::json!({"error": "body_too_large"}),
                    );
                }
            };
            let set: RouteSet = match serde_json::from_slice(&body) {
                Ok(s) => s,
                Err(e) => {
                    return json(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({"error": "invalid_routes", "message": e.to_string()}),
                    );
                }
            };
            match proxy.set_routes(&set) {
                Ok(()) => json(
                    StatusCode::OK,
                    &serde_json::json!({"generation": set.generation}),
                ),
                Err(e) => json(
                    StatusCode::CONFLICT,
                    &serde_json::json!({
                        "error": "stale_generation",
                        "offered": e.offered,
                        "live": e.live,
                    }),
                ),
            }
        }
        (&Method::GET, "/v1/services") => json(
            StatusCode::OK,
            &serde_json::json!({
                "generation": proxy.routes().load().generation,
                "services": proxy.services(),
            }),
        ),
        _ => json(
            StatusCode::NOT_FOUND,
            &serde_json::json!({"error": "not_found"}),
        ),
    }
}

#[derive(Clone)]
struct AdminService(Proxy);

impl tower::Service<Request<Incoming>> for AdminService {
    type Response = Response<ProxyBody>;
    type Error = Infallible;
    type Future = futures_util::future::BoxFuture<'static, Result<Self::Response, Infallible>>;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Incoming>) -> Self::Future {
        let proxy = self.0.clone();
        Box::pin(async move { Ok(handle(&proxy, req).await) })
    }
}

/// Serve the admin API on `listener` (bind it to loopback) until `cancel` fires.
pub async fn serve(proxy: Proxy, listener: TcpListener, cancel: CancellationToken) {
    loop {
        let (stream, _) = tokio::select! {
            () = cancel.cancelled() => return,
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(_) => continue,
            },
        };
        let svc = AdminService(proxy.clone());
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            let conn =
                builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(svc));
            tokio::select! {
                () = cancel.cancelled() => {}
                _ = conn => {}
            }
        });
    }
}
