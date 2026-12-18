use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use hyper::header::{CONNECTION, HOST, RETRY_AFTER, UPGRADE};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject as _;
use scale0_proxy::{
    AcmeChallengeStore, ActivityTracker, ProxyConfig, ProxyError, ReverseProxy, RouteState,
    RouterState, ServiceRoute, TlsManager, WakeSleepBackend, spawn_http_proxy, spawn_https_proxy,
    spawn_idle_reaper,
};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

struct MockWakeBackend {
    upstream: SocketAddr,
    wake_delay: Duration,
    wake_calls: AtomicUsize,
    sleep_calls: AtomicUsize,
}

impl MockWakeBackend {
    fn new(upstream: SocketAddr, wake_delay: Duration) -> Self {
        Self {
            upstream,
            wake_delay,
            wake_calls: AtomicUsize::new(0),
            sleep_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl WakeSleepBackend for MockWakeBackend {
    async fn wake(
        &self,
        _service_key: &str,
        _container_id: &str,
        _container_port: u32,
        _health_path: &str,
        _timeout: Duration,
    ) -> Result<SocketAddr, ProxyError> {
        self.wake_calls.fetch_add(1, Ordering::SeqCst);
        if !self.wake_delay.is_zero() {
            tokio::time::sleep(self.wake_delay).await;
        }
        Ok(self.upstream)
    }

    async fn sleep(
        &self,
        _service_key: &str,
        _container_id: &str,
        _grace_period_secs: u32,
    ) -> Result<(), ProxyError> {
        self.sleep_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

async fn spawn_echo_upstream(
    tag: &'static str,
    cancel: CancellationToken,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let bound = listener.local_addr()?;
    let h = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| async move {
                            let is_up = req.headers().contains_key(UPGRADE);
                            if is_up {
                                let on_up = hyper::upgrade::on(req);
                                tokio::spawn(async move {
                                    if let Ok(upgraded) = on_up.await {
                                        let mut io = TokioIo::new(upgraded);
                                        let mut buf = [0_u8; 64];
                                        while let Ok(n) = io.read(&mut buf).await {
                                            if n == 0 { break; }
                                            let _ = io.write_all(&buf[..n]).await;
                                        }
                                    }
                                });
                                let resp = Response::builder()
                                    .status(StatusCode::SWITCHING_PROTOCOLS)
                                    .header(CONNECTION, "Upgrade")
                                    .header(UPGRADE, "websocket")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                                return Ok::<_, Infallible>(resp);
                            }

                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            let msg = if body_bytes.is_empty() {
                                tag.to_string()
                            } else {
                                format!("{tag}:{}", String::from_utf8_lossy(&body_bytes))
                            };
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(msg))))
                        });
                        let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(io, svc)
                            .await;
                    });
                }
            }
        }
    });
    Ok((bound, h))
}

async fn send_http(
    proxy_addr: SocketAddr,
    host: &str,
    path: &str,
    body: Bytes,
) -> Result<(StatusCode, HashMap<String, String>, String), Box<dyn std::error::Error>> {
    let stream = TcpStream::connect(proxy_addr).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(if body.is_empty() { "GET" } else { "POST" })
        .uri(path)
        .header(HOST, host)
        .body(Full::new(body))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let mut hdrs = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            hdrs.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    let text = String::from_utf8_lossy(&resp.into_body().collect().await?.to_bytes()).to_string();
    Ok((status, hdrs, text))
}

fn sleeping_route(
    key: &str,
    default_host: &str,
    custom: Vec<String>,
    disable_default: bool,
) -> ServiceRoute {
    ServiceRoute {
        service_key: key.into(),
        container_id: "ctr-1".into(),
        container_port: 3000,
        health_path: "/health".into(),
        default_host: default_host.into(),
        disable_default_domain: disable_default,
        custom_domains: custom,
        state: RouteState::Sleeping,
        idle_timeout: Duration::from_secs(60),
        wake_timeout: Duration::from_secs(5),
        grace_period_secs: 5,
    }
}

#[tokio::test]
async fn concurrent_20_requests_trigger_single_cold_wake() -> Result<(), Box<dyn std::error::Error>>
{
    let cancel = CancellationToken::new();
    let (up_addr, up_h) = spawn_echo_upstream("v1", cancel.clone()).await?;

    let router = RouterState::new();
    router.upsert_route(sleeping_route("acme/api", "api.scale0.app", vec![], false));
    let tracker = Arc::new(ActivityTracker::new());
    let backend = Arc::new(MockWakeBackend::new(up_addr, Duration::from_millis(120)));
    let proxy = Arc::new(ReverseProxy::new(
        router,
        tracker,
        backend.clone(),
        AcmeChallengeStore::new(),
        ProxyConfig::default(),
    ));
    let (proxy_addr, proxy_h) =
        spawn_http_proxy("127.0.0.1:0".parse()?, proxy.clone(), cancel.clone()).await?;

    let mut tasks = Vec::new();
    for i in 0..20 {
        tasks.push(tokio::spawn(async move {
            send_http(
                proxy_addr,
                "api.scale0.app",
                &format!("/req/{i}"),
                Bytes::from(format!("p{i}")),
            )
            .await
            .map_err(|e| e.to_string())
        }));
    }

    for (i, t) in tasks.into_iter().enumerate() {
        let (status, _, body) = t.await??;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, format!("v1:p{i}"));
    }

    assert_eq!(backend.wake_calls.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.metrics_snapshot().cold_wakes_total, 1);
    assert_eq!(proxy.metrics_snapshot().requests_total, 20);

    cancel.cancel();
    let _ = proxy_h.await;
    let _ = up_h.await;
    Ok(())
}

#[tokio::test]
async fn oversized_body_during_sleep_returns_503_retry_after()
-> Result<(), Box<dyn std::error::Error>> {
    let cancel = CancellationToken::new();
    let (up_addr, up_h) = spawn_echo_upstream("v1", cancel.clone()).await?;

    let router = RouterState::new();
    router.upsert_route(sleeping_route("acme/api", "api.scale0.app", vec![], false));
    let backend = Arc::new(MockWakeBackend::new(up_addr, Duration::from_millis(10)));
    let proxy = Arc::new(ReverseProxy::new(
        router,
        Arc::new(ActivityTracker::new()),
        backend.clone(),
        AcmeChallengeStore::new(),
        ProxyConfig {
            max_buffered_body_bytes: 128,
        },
    ));
    let (proxy_addr, proxy_h) =
        spawn_http_proxy("127.0.0.1:0".parse()?, proxy, cancel.clone()).await?;

    let (status, hdrs, _) = send_http(
        proxy_addr,
        "api.scale0.app",
        "/upload",
        Bytes::from(vec![b'x'; 512]),
    )
    .await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        hdrs.get(RETRY_AFTER.as_str()).map(String::as_str),
        Some("2")
    );
    assert_eq!(backend.wake_calls.load(Ordering::SeqCst), 0);

    cancel.cancel();
    let _ = proxy_h.await;
    let _ = up_h.await;
    Ok(())
}

#[tokio::test]
async fn host_routing_supports_wildcards_and_disable_default_domain()
-> Result<(), Box<dyn std::error::Error>> {
    let cancel = CancellationToken::new();
    let (up_addr, up_h) = spawn_echo_upstream("custom", cancel.clone()).await?;

    let router = RouterState::new();
    let mut route = sleeping_route(
        "acme/web",
        "web--acme.scale0.app",
        vec!["api.acme.com".into(), "*.preview.acme.com".into()],
        true,
    );
    route.state = RouteState::Active { upstream: up_addr };
    router.upsert_route(route);

    let backend = Arc::new(MockWakeBackend::new(up_addr, Duration::ZERO));
    let proxy = Arc::new(ReverseProxy::new(
        router,
        Arc::new(ActivityTracker::new()),
        backend,
        AcmeChallengeStore::new(),
        ProxyConfig::default(),
    ));
    let (proxy_addr, proxy_h) =
        spawn_http_proxy("127.0.0.1:0".parse()?, proxy, cancel.clone()).await?;

    let (s_default, _, _) =
        send_http(proxy_addr, "web--acme.scale0.app", "/", Bytes::new()).await?;
    assert_eq!(s_default, StatusCode::NOT_FOUND);

    let (s_exact, _, b_exact) =
        send_http(proxy_addr, "api.acme.com:8080", "/", Bytes::new()).await?;
    assert_eq!(s_exact, StatusCode::OK);
    assert_eq!(b_exact, "custom");

    let (s_wild, _, b_wild) =
        send_http(proxy_addr, "pr-42.preview.acme.com", "/", Bytes::new()).await?;
    assert_eq!(s_wild, StatusCode::OK);
    assert_eq!(b_wild, "custom");

    cancel.cancel();
    let _ = proxy_h.await;
    let _ = up_h.await;
    Ok(())
}

#[tokio::test]
async fn sse_and_websocket_streams_prevent_idle_reaper_until_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let cancel = CancellationToken::new();

    // SSE upstream that holds response open until notified.
    let sse_close = Arc::new(Notify::new());
    let sse_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sse_addr = sse_listener.local_addr()?;
    let sse_notify = Arc::clone(&sse_close);
    let cancel_sse = cancel.clone();
    let sse_h = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = cancel_sse.cancelled() => break,
                accepted = sse_listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let n = Arc::clone(&sse_notify);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |_req: Request<Incoming>| {
                            let n2 = Arc::clone(&n);
                            async move {
                                let (tx, rx) = mpsc::channel::<Result<hyper::body::Frame<Bytes>, Infallible>>(4);
                                tokio::spawn(async move {
                                    let _ = tx.send(Ok(hyper::body::Frame::data(Bytes::from("data: hi\n\n")))).await;
                                    n2.notified().await;
                                    let _ = tx.send(Ok(hyper::body::Frame::data(Bytes::from("data: bye\n\n")))).await;
                                });
                                let body = http_body_util::StreamBody::new(
                                    tokio_stream::wrappers::ReceiverStream::new(rx)
                                );
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "text/event-stream")
                                        .body(body)
                                        .unwrap_or_else(|_| unreachable!())
                                )
                            }
                        });
                        let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    // WS echo upstream
    let (ws_addr, ws_h) = spawn_echo_upstream("ws", cancel.clone()).await?;

    let router = RouterState::new();
    let mut sse_route = sleeping_route("acme/sse", "sse.scale0.app", vec![], false);
    sse_route.state = RouteState::Active { upstream: sse_addr };
    sse_route.idle_timeout = Duration::from_millis(200);
    router.upsert_route(sse_route);

    let mut ws_route = sleeping_route("acme/ws", "ws.scale0.app", vec![], false);
    ws_route.state = RouteState::Active { upstream: ws_addr };
    ws_route.idle_timeout = Duration::from_secs(60);
    router.upsert_route(ws_route);

    let tracker = Arc::new(ActivityTracker::new());
    let backend = Arc::new(MockWakeBackend::new(sse_addr, Duration::ZERO));
    let reaper_h = spawn_idle_reaper(
        router.clone(),
        Arc::clone(&tracker),
        backend.clone(),
        Duration::from_millis(40),
        cancel.clone(),
    );
    let proxy = Arc::new(ReverseProxy::new(
        router.clone(),
        Arc::clone(&tracker),
        backend.clone(),
        AcmeChallengeStore::new(),
        ProxyConfig::default(),
    ));
    let (proxy_addr, proxy_h) =
        spawn_http_proxy("127.0.0.1:0".parse()?, proxy.clone(), cancel.clone()).await?;

    // Open WebSocket upgrade and verify echo while ActiveStreamGuard is held
    let ws_stream = TcpStream::connect(proxy_addr).await?;
    let (mut ws_sender, ws_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(ws_stream)).await?;
    tokio::spawn(async move {
        let _ = ws_conn.with_upgrades().await;
    });
    let ws_req = Request::builder()
        .uri("/ws")
        .header(HOST, "ws.scale0.app")
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .body(Empty::<Bytes>::new())?;
    let ws_resp = ws_sender.send_request(ws_req).await?;
    assert_eq!(ws_resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let mut ws_io = TokioIo::new(hyper::upgrade::on(ws_resp).await?);
    ws_io.write_all(b"ping").await?;
    let mut echo_buf = [0_u8; 4];
    ws_io.read_exact(&mut echo_buf).await?;
    assert_eq!(&echo_buf, b"ping");
    assert_eq!(tracker.active_streams_for("acme/ws"), 1);
    drop(ws_io);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(tracker.active_streams_for("acme/ws"), 0);

    // Open SSE stream longer than idle_timeout (200ms) -> must NOT sleep
    let sse_stream = TcpStream::connect(proxy_addr).await?;
    let (mut sse_sender, sse_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(sse_stream)).await?;
    tokio::spawn(async move {
        let _ = sse_conn.await;
    });
    let mut sse_resp = sse_sender
        .send_request(
            Request::builder()
                .uri("/events")
                .header(HOST, "sse.scale0.app")
                .body(Empty::<Bytes>::new())?,
        )
        .await?;
    let first = sse_resp.body_mut().frame().await;
    assert!(first.is_some());

    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(backend.sleep_calls.load(Ordering::SeqCst), 0);
    assert!(matches!(
        router.load().get("acme/sse").map(|r| &r.state),
        Some(RouteState::Active { .. })
    ));

    // Close SSE stream -> reaper sleeps service after idle_timeout
    sse_close.notify_waiters();
    let _ = sse_resp.into_body().collect().await?;
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(backend.sleep_calls.load(Ordering::SeqCst), 1);
    assert!(matches!(
        router.load().get("acme/sse").map(|r| &r.state),
        Some(RouteState::Sleeping)
    ));

    cancel.cancel();
    let _ = proxy_h.await;
    let _ = reaper_h.await;
    let _ = sse_h.await;
    let _ = ws_h.await;
    Ok(())
}

#[tokio::test]
async fn arc_swap_blue_green_drops_zero_requests_under_load()
-> Result<(), Box<dyn std::error::Error>> {
    let cancel = CancellationToken::new();
    let (v1_addr, v1_h) = spawn_echo_upstream("v1", cancel.clone()).await?;
    let (v2_addr, v2_h) = spawn_echo_upstream("v2", cancel.clone()).await?;

    let router = RouterState::new();
    let mut route = sleeping_route("acme/app", "app.scale0.app", vec![], false);
    route.state = RouteState::Active { upstream: v1_addr };
    router.upsert_route(route);

    let backend = Arc::new(MockWakeBackend::new(v1_addr, Duration::ZERO));
    let proxy = Arc::new(ReverseProxy::new(
        router.clone(),
        Arc::new(ActivityTracker::new()),
        backend,
        AcmeChallengeStore::new(),
        ProxyConfig::default(),
    ));
    let (proxy_addr, proxy_h) =
        spawn_http_proxy("127.0.0.1:0".parse()?, proxy, cancel.clone()).await?;

    let stop_load = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_load);
    let load_task = tokio::spawn(async move {
        let mut saw_v1 = 0_usize;
        let mut saw_v2 = 0_usize;
        while !stop_clone.load(Ordering::Relaxed) {
            let (status, _, body) = send_http(proxy_addr, "app.scale0.app", "/", Bytes::new())
                .await
                .map_err(|e| e.to_string())?;
            if status != StatusCode::OK {
                return Err(format!("non-200 status: {status}"));
            }
            match body.as_str() {
                "v1" => saw_v1 += 1,
                "v2" => saw_v2 += 1,
                other => return Err(format!("unexpected body: {other}")),
            }
        }
        Ok::<(usize, usize), String>((saw_v1, saw_v2))
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(router.swap_upstream("acme/app", v2_addr, Some("ctr-v2".into())));
    tokio::time::sleep(Duration::from_millis(80)).await;
    stop_load.store(true, Ordering::Relaxed);

    let (saw_v1, saw_v2) = load_task.await??;
    assert!(
        saw_v1 > 0 && saw_v2 > 0,
        "expected both v1 ({saw_v1}) and v2 ({saw_v2})"
    );

    cancel.cancel();
    let _ = proxy_h.await;
    let _ = v1_h.await;
    let _ = v2_h.await;
    Ok(())
}

#[tokio::test]
async fn acme_challenge_encrypted_cert_cache_and_tls_handshake()
-> Result<(), Box<dyn std::error::Error>> {
    let cancel = CancellationToken::new();
    let (up_addr, up_h) = spawn_echo_upstream("tls-ok", cancel.clone()).await?;

    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let cert_dir = std::env::temp_dir().join(format!("scale0-proxy-tls-{suffix}"));

    let sans = vec!["localhost".to_string()];
    let mat1 = TlsManager::load_or_generate_encrypted(&cert_dir, "localhost", &sans).await?;
    let mat2 = TlsManager::load_or_generate_encrypted(&cert_dir, "localhost", &sans).await?;
    assert_eq!(
        mat1, mat2,
        "second load should decrypt cached cert from SecretStore"
    );

    let acceptor = TlsManager::build_acceptor(&mat1)?;

    let router = RouterState::new();
    let mut route = sleeping_route("acme/tls", "localhost", vec![], false);
    route.state = RouteState::Active { upstream: up_addr };
    router.upsert_route(route);

    let acme = AcmeChallengeStore::new();
    acme.insert("tok-123", "tok-123.thumbprint");

    let proxy = Arc::new(ReverseProxy::new(
        router,
        Arc::new(ActivityTracker::new()),
        Arc::new(MockWakeBackend::new(up_addr, Duration::ZERO)),
        acme,
        ProxyConfig::default(),
    ));
    let (http_addr, http_h) =
        spawn_http_proxy("127.0.0.1:0".parse()?, proxy.clone(), cancel.clone()).await?;
    let (tls_addr, tls_h) =
        spawn_https_proxy("127.0.0.1:0".parse()?, acceptor, proxy, cancel.clone()).await?;

    // Verify ACME HTTP-01 challenge response
    let (status, _, body) = send_http(
        http_addr,
        "any.domain.com",
        "/.well-known/acme-challenge/tok-123",
        Bytes::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "tok-123.thumbprint");

    // Verify real TLS handshake & HTTPS request over TlsConnector trusting our generated cert
    let mut root_store = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(mat1.cert_pem.as_bytes()) {
        root_store.add(cert?)?;
    }
    let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(root_store)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(tls_addr).await?;
    let server_name = rustls::pki_types::ServerName::try_from("localhost")?;
    let tls_stream = connector.connect(server_name, tcp).await?;

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .uri("/")
                .header(HOST, "localhost")
                .body(Empty::<Bytes>::new())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let tls_body =
        String::from_utf8_lossy(&resp.into_body().collect().await?.to_bytes()).to_string();
    assert_eq!(tls_body, "tls-ok");

    cancel.cancel();
    let _ = http_h.await;
    let _ = tls_h.await;
    let _ = up_h.await;
    let _ = tokio::fs::remove_dir_all(&cert_dir).await;
    Ok(())
}
