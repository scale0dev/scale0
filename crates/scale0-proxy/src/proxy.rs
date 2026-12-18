use crate::ProxyError;
use crate::reaper::{ActiveStreamGuard, ActivityTracker};
use crate::routing::{RouteState, RouterState, ServiceRoute};
use crate::tls::AcmeChallengeStore;
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{CONNECTION, CONTENT_LENGTH, HOST, HeaderValue, RETRY_AFTER, UPGRADE};
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use scale0_agent::pb::scale0_agent_client::Scale0AgentClient;
use scale0_agent::pb::{SleepRequest, WakeRequest};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock, watch};

pub type ProxyBoxBody = BoxBody<Bytes, hyper::Error>;

#[derive(Debug, Default)]
pub struct ProxyMetrics {
    pub requests_total: AtomicU64,
    pub cold_wakes_total: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub upstream_errors_total: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub requests_total: u64,
    pub cold_wakes_total: u64,
    pub active_streams: usize,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub upstream_errors_total: u64,
}

#[async_trait]
pub trait WakeSleepBackend: Send + Sync {
    async fn wake(
        &self,
        service_key: &str,
        container_id: &str,
        container_port: u32,
        health_path: &str,
        timeout: Duration,
    ) -> Result<SocketAddr, ProxyError>;

    async fn sleep(
        &self,
        service_key: &str,
        container_id: &str,
        grace_period_secs: u32,
    ) -> Result<(), ProxyError>;
}

/// Production backend delegating `Wake` and `Sleep` RPCs over gRPC to `scale0-agent`.
pub struct AgentGrpcBackend {
    endpoint: String,
    client: RwLock<Option<Scale0AgentClient<tonic::transport::Channel>>>,
}

impl AgentGrpcBackend {
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            client: RwLock::new(None),
        }
    }

    async fn client(&self) -> Result<Scale0AgentClient<tonic::transport::Channel>, ProxyError> {
        if let Some(existing) = self.client.read().await.as_ref() {
            return Ok(existing.clone());
        }
        let mut guard = self.client.write().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        let connected = Scale0AgentClient::connect(self.endpoint.clone())
            .await
            .map_err(|e| {
                ProxyError::WakeFailed(format!("connect agent '{}' failed: {e}", self.endpoint))
            })?;
        *guard = Some(connected.clone());
        Ok(connected)
    }
}

#[async_trait]
impl WakeSleepBackend for AgentGrpcBackend {
    async fn wake(
        &self,
        service_key: &str,
        container_id: &str,
        container_port: u32,
        health_path: &str,
        timeout: Duration,
    ) -> Result<SocketAddr, ProxyError> {
        let mut client = self.client().await?;
        let resp = client
            .wake(WakeRequest {
                service_id: service_key.to_string(),
                container_id: container_id.to_string(),
                container_port,
                health_path: health_path.to_string(),
                timeout_ms: u32::try_from(timeout.as_millis()).unwrap_or(15_000),
            })
            .await
            .map_err(|e| ProxyError::WakeFailed(format!("Wake RPC failed: {e}")))?
            .into_inner();
        resp.upstream_addr.parse::<SocketAddr>().map_err(|e| {
            ProxyError::WakeFailed(format!(
                "invalid upstream_addr '{}': {e}",
                resp.upstream_addr
            ))
        })
    }

    async fn sleep(
        &self,
        service_key: &str,
        container_id: &str,
        grace_period_secs: u32,
    ) -> Result<(), ProxyError> {
        let mut client = self.client().await?;
        client
            .sleep(SleepRequest {
                service_id: service_key.to_string(),
                container_id: container_id.to_string(),
                grace_period_secs,
            })
            .await
            .map_err(|e| ProxyError::WakeFailed(format!("Sleep RPC failed: {e}")))?;
        Ok(())
    }
}

struct GuardedBody {
    inner: Incoming,
    metrics: Arc<ProxyMetrics>,
    _guard: ActiveStreamGuard,
}

impl Body for GuardedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &poll
            && let Some(data) = frame.data_ref()
        {
            self.metrics
                .bytes_out
                .fetch_add(u64::try_from(data.len()).unwrap_or(0), Ordering::Relaxed);
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub max_buffered_body_bytes: usize,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            max_buffered_body_bytes: 10 * 1024 * 1024,
        }
    }
}

type WakeResult = Result<SocketAddr, String>;

/// Edge reverse proxy supporting `ArcSwap` hot swaps, singleflight cold wakes, SSE/WS streams, and ACME HTTP-01.
#[derive(Clone)]
pub struct ReverseProxy {
    router: RouterState,
    tracker: Arc<ActivityTracker>,
    backend: Arc<dyn WakeSleepBackend>,
    acme: AcmeChallengeStore,
    client: Client<HttpConnector, ProxyBoxBody>,
    metrics: Arc<ProxyMetrics>,
    in_flight_wakes: Arc<Mutex<HashMap<String, watch::Receiver<Option<WakeResult>>>>>,
    config: ProxyConfig,
}

impl ReverseProxy {
    #[must_use]
    pub fn new(
        router: RouterState,
        tracker: Arc<ActivityTracker>,
        backend: Arc<dyn WakeSleepBackend>,
        acme: AcmeChallengeStore,
        config: ProxyConfig,
    ) -> Self {
        let connector = HttpConnector::new();
        let client = Client::builder(TokioExecutor::new()).build(connector);
        Self {
            router,
            tracker,
            backend,
            acme,
            client,
            metrics: Arc::new(ProxyMetrics::default()),
            in_flight_wakes: Arc::new(Mutex::new(HashMap::new())),
            config,
        }
    }

    #[must_use]
    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            requests_total: self.metrics.requests_total.load(Ordering::Relaxed),
            cold_wakes_total: self.metrics.cold_wakes_total.load(Ordering::Relaxed),
            active_streams: self.tracker.global_active_streams(),
            bytes_in: self.metrics.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.metrics.bytes_out.load(Ordering::Relaxed),
            upstream_errors_total: self.metrics.upstream_errors_total.load(Ordering::Relaxed),
        }
    }

    fn text_response(status: StatusCode, msg: &str) -> Response<ProxyBoxBody> {
        let mut resp = Response::new(
            Full::new(Bytes::from(msg.to_string()))
                .map_err(|never| match never {})
                .boxed(),
        );
        *resp.status_mut() = status;
        resp
    }

    async fn collect_buffered_body(
        &self,
        body: Incoming,
        content_length_hint: Option<usize>,
    ) -> Result<Bytes, Response<ProxyBoxBody>> {
        let max = self.config.max_buffered_body_bytes;
        if let Some(len) = content_length_hint
            && len > max
        {
            let mut resp = Self::text_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "service waking; request body exceeds buffer limit",
            );
            resp.headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("2"));
            return Err(resp);
        }

        let mut incoming = body;
        let mut buf = Vec::new();
        while let Some(frame_res) = incoming.frame().await {
            let frame = match frame_res {
                Ok(f) => f,
                Err(e) => {
                    return Err(Self::text_response(
                        StatusCode::BAD_REQUEST,
                        &format!("failed reading request body: {e}"),
                    ));
                }
            };
            if let Ok(chunk) = frame.into_data() {
                if buf.len().saturating_add(chunk.len()) > max {
                    let mut resp = Self::text_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "service waking; buffered request body limit exceeded",
                    );
                    resp.headers_mut()
                        .insert(RETRY_AFTER, HeaderValue::from_static("2"));
                    return Err(resp);
                }
                self.metrics
                    .bytes_in
                    .fetch_add(u64::try_from(chunk.len()).unwrap_or(0), Ordering::Relaxed);
                buf.extend_from_slice(&chunk);
            }
        }
        Ok(Bytes::from(buf))
    }

    async fn ensure_awake(&self, route: &ServiceRoute) -> Result<SocketAddr, StatusCode> {
        // Fast path if active.
        if let Some(r) = self.router.load().get(&route.service_key)
            && let RouteState::Active { upstream } = r.state
        {
            return Ok(upstream);
        }

        enum Role {
            Leader(watch::Sender<Option<WakeResult>>),
            Follower(watch::Receiver<Option<WakeResult>>),
            AlreadyAwake(SocketAddr),
        }

        let role = {
            let mut in_flight = self.in_flight_wakes.lock().await;
            if let Some(r) = self.router.load().get(&route.service_key)
                && let RouteState::Active { upstream } = r.state
            {
                Role::AlreadyAwake(upstream)
            } else if let Some(rx) = in_flight.get(&route.service_key) {
                Role::Follower(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                in_flight.insert(route.service_key.clone(), rx);
                self.tracker.set_in_flight_wake(&route.service_key, true);
                Role::Leader(tx)
            }
        };

        match role {
            Role::AlreadyAwake(addr) => Ok(addr),
            Role::Follower(mut rx) => {
                let wait = rx.wait_for(|v| v.is_some());
                match tokio::time::timeout(route.wake_timeout, wait).await {
                    Ok(Ok(guard)) => match guard.as_ref() {
                        Some(Ok(addr)) => Ok(*addr),
                        Some(Err(_)) | None => Err(StatusCode::BAD_GATEWAY),
                    },
                    _ => Err(StatusCode::GATEWAY_TIMEOUT),
                }
            }
            Role::Leader(tx) => {
                let wake_fut = self.backend.wake(
                    &route.service_key,
                    &route.container_id,
                    route.container_port,
                    &route.health_path,
                    route.wake_timeout,
                );
                let result = tokio::time::timeout(route.wake_timeout, wake_fut).await;
                let outcome: Result<SocketAddr, StatusCode> = match result {
                    Ok(Ok(addr)) => {
                        self.metrics
                            .cold_wakes_total
                            .fetch_add(1, Ordering::Relaxed);
                        self.router.swap_upstream(&route.service_key, addr, None);
                        Ok(addr)
                    }
                    Ok(Err(err)) => {
                        tracing::error!(service = %route.service_key, error = %err, "cold wake failed");
                        Err(StatusCode::BAD_GATEWAY)
                    }
                    Err(_) => {
                        tracing::error!(service = %route.service_key, "cold wake timed out");
                        Err(StatusCode::GATEWAY_TIMEOUT)
                    }
                };

                self.tracker.set_in_flight_wake(&route.service_key, false);
                {
                    let mut in_flight = self.in_flight_wakes.lock().await;
                    in_flight.remove(&route.service_key);
                }
                match outcome {
                    Ok(addr) => {
                        let _ = tx.send(Some(Ok(addr)));
                        Ok(addr)
                    }
                    Err(code) => {
                        let _ = tx.send(Some(Err(format!("wake failed: {code}"))));
                        Err(code)
                    }
                }
            }
        }
    }

    pub async fn handle(&self, mut req: Request<Incoming>) -> Response<ProxyBoxBody> {
        self.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

        // Handle ACME HTTP-01 challenge before host routing.
        if let Some(token) = req
            .uri()
            .path()
            .strip_prefix("/.well-known/acme-challenge/")
        {
            if let Some(key_auth) = self.acme.get(token) {
                return Self::text_response(StatusCode::OK, &key_auth);
            }
            return Self::text_response(StatusCode::NOT_FOUND, "acme challenge token not found");
        }

        let host = req
            .headers()
            .get(HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_string();

        let route = {
            let table = self.router.load();
            table.match_host(&host).cloned()
        };
        let Some(route) = route else {
            return Self::text_response(
                StatusCode::NOT_FOUND,
                &format!("no route registered for host '{host}'"),
            );
        };

        self.tracker.touch(&route.service_key);

        let is_upgrade = req.headers().contains_key(UPGRADE);
        let client_on_upgrade = is_upgrade.then(|| hyper::upgrade::on(&mut req));

        let (parts, body) = req.into_parts();
        let content_len = parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok());

        let (upstream, outbound_body): (SocketAddr, ProxyBoxBody) = match route.state {
            RouteState::Active { upstream } => (upstream, body.boxed()),
            RouteState::Sleeping => {
                let buffered = match self.collect_buffered_body(body, content_len).await {
                    Ok(b) => b,
                    Err(resp) => return resp,
                };
                match self.ensure_awake(&route).await {
                    Ok(addr) => (
                        addr,
                        Full::new(buffered).map_err(|never| match never {}).boxed(),
                    ),
                    Err(code) => {
                        self.metrics
                            .upstream_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Self::text_response(code, "failed waking sleeping service");
                    }
                }
            }
        };

        let guard = self.tracker.acquire_stream(&route.service_key);
        let path_and_query = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        let uri_str = format!("http://{upstream}{path_and_query}");
        let Ok(upstream_uri) = uri_str.parse::<hyper::Uri>() else {
            return Self::text_response(StatusCode::BAD_GATEWAY, "invalid upstream URI");
        };

        if let Some(client_up) = client_on_upgrade {
            return self
                .forward_upgrade(parts, upstream, upstream_uri, client_up, guard)
                .await;
        }

        let mut upstream_req = Request::builder().method(parts.method).uri(upstream_uri);
        if let Some(headers_mut) = upstream_req.headers_mut() {
            for (name, val) in &parts.headers {
                headers_mut.insert(name, val.clone());
            }
        }
        let Ok(built_req) = upstream_req.body(outbound_body) else {
            return Self::text_response(
                StatusCode::BAD_GATEWAY,
                "failed building upstream request",
            );
        };

        match self.client.request(built_req).await {
            Ok(res) => {
                let (res_parts, res_body) = res.into_parts();
                let guarded = GuardedBody {
                    inner: res_body,
                    metrics: Arc::clone(&self.metrics),
                    _guard: guard,
                };
                Response::from_parts(res_parts, BodyExt::boxed(guarded))
            }
            Err(err) => {
                self.metrics
                    .upstream_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                Self::text_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("upstream connection error: {err}"),
                )
            }
        }
    }

    async fn forward_upgrade(
        &self,
        parts: hyper::http::request::Parts,
        upstream_addr: SocketAddr,
        upstream_uri: hyper::Uri,
        client_on_upgrade: hyper::upgrade::OnUpgrade,
        guard: ActiveStreamGuard,
    ) -> Response<ProxyBoxBody> {
        let Ok(stream) = TcpStream::connect(upstream_addr).await else {
            self.metrics
                .upstream_errors_total
                .fetch_add(1, Ordering::Relaxed);
            return Self::text_response(
                StatusCode::BAD_GATEWAY,
                "upstream websocket connect failed",
            );
        };
        let io = TokioIo::new(stream);
        let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(io).await else {
            return Self::text_response(
                StatusCode::BAD_GATEWAY,
                "upstream websocket handshake failed",
            );
        };
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });

        let mut req_builder = Request::builder().method(parts.method).uri(upstream_uri);
        if let Some(headers_mut) = req_builder.headers_mut() {
            for (name, val) in &parts.headers {
                headers_mut.insert(name, val.clone());
            }
            if !headers_mut.contains_key(CONNECTION) {
                headers_mut.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
            }
        }
        let Ok(req) = req_builder.body(
            Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed(),
        ) else {
            return Self::text_response(StatusCode::BAD_GATEWAY, "invalid upgrade request");
        };

        let Ok(mut upstream_res) = sender.send_request(req).await else {
            return Self::text_response(StatusCode::BAD_GATEWAY, "upstream upgrade request failed");
        };

        if upstream_res.status() == StatusCode::SWITCHING_PROTOCOLS {
            let upstream_on_upgrade = hyper::upgrade::on(&mut upstream_res);
            tokio::spawn(async move {
                let _hold_guard = guard;
                if let (Ok(client_upgraded), Ok(upstream_upgraded)) =
                    (client_on_upgrade.await, upstream_on_upgrade.await)
                {
                    let mut c_io = TokioIo::new(client_upgraded);
                    let mut u_io = TokioIo::new(upstream_upgraded);
                    let _ = tokio::io::copy_bidirectional(&mut c_io, &mut u_io).await;
                }
            });
            let (res_parts, _) = upstream_res.into_parts();
            Response::from_parts(
                res_parts,
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            )
        } else {
            let (res_parts, res_body) = upstream_res.into_parts();
            let guarded = GuardedBody {
                inner: res_body,
                metrics: Arc::clone(&self.metrics),
                _guard: guard,
            };
            Response::from_parts(res_parts, BodyExt::boxed(guarded))
        }
    }
}
