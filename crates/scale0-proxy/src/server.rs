// SPDX-License-Identifier: BUSL-1.1
//! The proxy itself: host routing, buffered wake, forwarding, WebSocket tunnelling (RT-003..008).

use crate::body::{BoxError, Guarded, ProxyBody, empty, full};
use crate::routes::{RouteSet, Routes, StaleGeneration};
use crate::service::{Service, ServiceState};
use crate::tls::ChallengeStore;
use crate::waker::{WakeError, Waker};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body as _, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Proxy tuning.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// How long a client waits for a wake.
    pub wake_timeout: Duration,
    /// Largest request body held in memory while a service wakes.
    pub max_buffered_body: usize,
    /// Host-name suffixes under which an unknown host is served by the only routed service.
    /// For machines that have a public name but no configured domain. Empty by default.
    pub sole_service_suffixes: &'static [&'static str],
    /// Also list every routed host name in [`Proxy::named_hosts`], so that certificates are
    /// obtained for them. For hosts whose routes name their public addresses.
    pub certify_routed: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            wake_timeout: Duration::from_secs(15),
            max_buffered_body: 10 * 1024 * 1024,
            sole_service_suffixes: &[],
            certify_routed: false,
        }
    }
}

/// Status of one service for `GET /v1/services`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ServiceStatus {
    pub name: String,
    pub state: ServiceState,
    pub active_streams: usize,
    /// Requests received since the proxy started.
    pub requests: u64,
}

struct Inner {
    routes: Routes,
    config: ProxyConfig,
    client: Client<HttpConnector, ProxyBody>,
    challenges: ChallengeStore,
    elsewhere: std::sync::OnceLock<Arc<dyn crate::tls::ChallengeSource>>,
    db: crate::dbroute::DbRoutes,
    tunnels: crate::dbtunnel::Tunnels,
    /// Hosts served through a suffix rule, for certificate issuance.
    named: Mutex<BTreeSet<String>>,
    /// Names that belong to something that is not running and is not coming back by itself
    /// (a paused account): they answer with a page that says so, not with "unknown host".
    parked: arc_swap::ArcSwap<BTreeSet<String>>,
    /// Names of something that is being moved: they answer that they are back shortly.
    moving: arc_swap::ArcSwap<BTreeSet<String>>,
    /// Services behind a password, by service name.
    passwords: arc_swap::ArcSwap<BTreeMap<String, String>>,
    gate: crate::gate::Gate,
    /// Set where HTTPS is served: the sign-in page is not offered over plain HTTP.
    gate_requires_tls: std::sync::atomic::AtomicBool,
}

/// An upstream on the same host or the next one answers far sooner than this.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// A bound on what forged `Host` headers can make the proxy remember.
const MAX_NAMED_HOSTS: usize = 16;

/// The proxy: shared state behind every connection.
#[derive(Clone)]
pub struct Proxy {
    inner: Arc<Inner>,
}

impl Proxy {
    #[must_use]
    pub fn new(waker: Arc<dyn Waker>, config: ProxyConfig) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        // A copy on a host that has stopped is given up on, and another asked (FLT-042).
        connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let client = Client::builder(TokioExecutor::new()).build(connector);
        Self {
            inner: Arc::new(Inner {
                routes: Routes::new(waker),
                config,
                client,
                challenges: ChallengeStore::default(),
                elsewhere: std::sync::OnceLock::new(),
                db: crate::dbroute::DbRoutes::new(),
                tunnels: crate::dbtunnel::Tunnels::new(),
                named: Mutex::default(),
                parked: arc_swap::ArcSwap::from_pointee(BTreeSet::new()),
                moving: arc_swap::ArcSwap::from_pointee(BTreeSet::new()),
                passwords: arc_swap::ArcSwap::from_pointee(BTreeMap::new()),
                gate: crate::gate::Gate::default(),
                gate_requires_tls: std::sync::atomic::AtomicBool::new(false),
            }),
        }
    }

    /// Replace the routing table.
    ///
    /// # Errors
    /// [`StaleGeneration`] when the table is older than the live one.
    pub fn set_routes(&self, set: &RouteSet) -> Result<(), StaleGeneration> {
        self.inner.routes.swap(set)
    }

    /// The services behind a password, by service name, with their passwords. Replaces the
    /// previous set; set it before the routes, so that no route is open in between.
    pub fn set_passwords(&self, passwords: BTreeMap<String, String>) {
        self.inner.passwords.store(Arc::new(passwords));
    }

    /// From now on a visitor of a password-protected name on plain HTTP is sent to HTTPS first.
    pub fn require_tls_for_sign_in(&self) {
        self.inner
            .gate_requires_tls
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// The names that answer with the paused page. Replaces the previous set; a name that also
    /// has a route is served by the route.
    pub fn set_parked(&self, hosts: impl IntoIterator<Item = String>) {
        let set: BTreeSet<String> = hosts.into_iter().map(|h| h.to_ascii_lowercase()).collect();
        self.inner.parked.store(Arc::new(set));
    }

    /// The names that answer `503` with `Retry-After` because what serves them is being moved.
    /// Replaces the previous set; a name that also has a route is served by the route.
    pub fn set_moving(&self, hosts: impl IntoIterator<Item = String>) {
        let set: BTreeSet<String> = hosts.into_iter().map(|h| h.to_ascii_lowercase()).collect();
        self.inner.moving.store(Arc::new(set));
    }

    /// The live routing table.
    #[must_use]
    pub fn routes(&self) -> &Routes {
        &self.inner.routes
    }

    /// Databases that may be reached from outside, by server name (ADR-0033).
    #[must_use]
    pub fn databases(&self) -> &crate::dbroute::DbRoutes {
        &self.inner.db
    }

    /// Authorized tunnels to databases, opened with `GET /_scale0/db-tunnel` (ADR-0033).
    #[must_use]
    pub fn tunnels(&self) -> &crate::dbtunnel::Tunnels {
        &self.inner.tunnels
    }

    /// Asked for a challenge this proxy did not publish. Set once.
    pub fn set_challenge_source(&self, source: Arc<dyn crate::tls::ChallengeSource>) {
        let _ = self.inner.elsewhere.set(source);
    }

    /// HTTP-01 tokens answered on `/.well-known/acme-challenge/`.
    #[must_use]
    pub fn challenges(&self) -> &ChallengeStore {
        &self.inner.challenges
    }

    /// The names worth a certificate: those under a suffix rule that clients have used and, with
    /// [`ProxyConfig::certify_routed`], those routed by name. Sorted, each once.
    #[must_use]
    pub fn named_hosts(&self) -> Vec<String> {
        let mut names = self
            .inner
            .named
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if self.inner.config.certify_routed {
            names.extend(self.inner.routes.load().host_names().map(String::from));
            // A paused name still needs a certificate, or the page could not be read.
            names.extend(self.inner.parked.load().iter().cloned());
            names.extend(self.inner.moving.load().iter().cloned());
        }
        names.into_iter().collect()
    }

    fn note_name(&self, host: &str) {
        let named = self.inner.named.lock();
        let mut named = named.unwrap_or_else(PoisonError::into_inner);
        let plain = host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if plain && named.len() < MAX_NAMED_HOSTS && !named.contains(host) {
            named.insert(host.to_ascii_lowercase());
        }
    }

    /// State of every service.
    #[must_use]
    pub fn services(&self) -> Vec<ServiceStatus> {
        self.inner
            .routes
            .load()
            .services()
            .map(|s| ServiceStatus {
                name: s.name().to_string(),
                state: s.state(),
                active_streams: s.active_streams(),
                requests: s.requests(),
            })
            .collect()
    }

    /// One reaper pass; returns how many services were put to sleep.
    pub async fn reap_once(&self) -> usize {
        let services: Vec<Arc<Service>> = self.inner.routes.load().services().cloned().collect();
        let mut slept = 0;
        for s in services {
            if s.reap_if_idle().await {
                slept += 1;
            }
        }
        slept
    }

    /// Run the reaper until `cancel` fires.
    pub fn spawn_reaper(&self, interval: Duration, cancel: CancellationToken) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep(interval) => {
                        me.reap_once().await;
                    }
                }
            }
        });
    }

    /// A tower service for one connection.
    #[must_use]
    pub fn connection_service(&self, peer: Option<IpAddr>, tls: bool) -> ProxyService {
        ProxyService {
            proxy: self.clone(),
            peer,
            tls,
        }
    }

    /// Accept connections on `listener` until `cancel` fires.
    pub async fn serve(&self, listener: TcpListener, tls: bool, cancel: CancellationToken) {
        loop {
            let (stream, peer) = tokio::select! {
                () = cancel.cancelled() => return,
                r = listener.accept() => match r {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        continue;
                    }
                },
            };
            let svc = self.connection_service(Some(peer.ip()), tls);
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                let conn = builder.serve_connection_with_upgrades(
                    TokioIo::new(stream),
                    TowerToHyperService::new(svc),
                );
                tokio::select! {
                    () = cancel.cancelled() => {}
                    r = conn => {
                        if let Err(e) = r {
                            tracing::debug!(error = %e, "connection ended");
                        }
                    }
                }
            });
        }
    }

    /// Accept TLS connections on `listener`, choosing certificates by SNI, until `cancel` fires.
    ///
    /// # Errors
    /// When the TLS configuration cannot be built.
    pub async fn serve_tls(
        &self,
        listener: TcpListener,
        resolver: Arc<crate::tls::SniResolver>,
        cancel: CancellationToken,
    ) -> Result<(), crate::tls::TlsError> {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(resolver.server_config()?));
        loop {
            let (stream, peer) = tokio::select! {
                () = cancel.cancelled() => return Ok(()),
                r = listener.accept() => match r {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        continue;
                    }
                },
            };
            let proxy = self.clone();
            let svc = self.connection_service(Some(peer.ip()), true);
            let acceptor = acceptor.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let stream = match proxy.route_database(stream, peer.ip()).await {
                    Some(s) => s,
                    None => return,
                };
                let tls =
                    match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            tracing::debug!(error = %e, "tls handshake failed");
                            return;
                        }
                        Err(_) => return,
                    };
                let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                let conn = builder.serve_connection_with_upgrades(
                    TokioIo::new(tls),
                    TowerToHyperService::new(svc),
                );
                tokio::select! {
                    () = cancel.cancelled() => {}
                    r = conn => {
                        if let Err(e) = r {
                            tracing::debug!(error = %e, "connection ended");
                        }
                    }
                }
            });
        }
    }

    /// Hand a connection to a database route when its server name belongs to one. Returns the
    /// stream when it is an ordinary connection, `None` when it was handled or refused.
    async fn route_database(
        &self,
        mut stream: tokio::net::TcpStream,
        peer: IpAddr,
    ) -> Option<tokio::net::TcpStream> {
        use crate::dbroute::{Decision, RefusalEvent};
        let db = &self.inner.db;
        if db.is_empty() {
            return Some(stream);
        }
        let mut first = match crate::dbroute::peek_first(&stream, Duration::from_secs(5)).await {
            Ok(f) => f,
            Err(_) => return None,
        };
        // PostgreSQL clients ask for TLS with an SSLRequest (some try GSSENCRequest first). The
        // proxy answers, so that the TLS handshake that follows names the database.
        let mut after_ssl = false;
        for _ in 0..2 {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let head: [u8; 8] = match first.get(..8).and_then(|h| h.try_into().ok()) {
                Some(h) => h,
                None => break,
            };
            let answer = if head == crate::dbroute::SSL_REQUEST {
                b'S'
            } else if head == crate::dbroute::GSSENC_REQUEST {
                b'N'
            } else {
                break;
            };
            let mut taken = [0u8; 8];
            if stream.read_exact(&mut taken).await.is_err()
                || stream.write_all(&[answer]).await.is_err()
            {
                return None;
            }
            first = match crate::dbroute::peek_first(&stream, Duration::from_secs(5)).await {
                Ok(f) => f,
                Err(_) => return None,
            };
            if answer == b'S' {
                after_ssl = true;
                break;
            }
        }
        let decision = db.decide_with(&first, peer, std::time::Instant::now(), after_ssl);
        let decision = match decision {
            // We already said yes to TLS: nobody else can serve this connection.
            Decision::NotDatabase if after_ssl => Decision::Refuse {
                reason: crate::dbroute::Refusal::AccessOff,
                server_name: None,
            },
            other => other,
        };
        match decision {
            Decision::NotDatabase => Some(stream),
            Decision::Refuse {
                reason,
                server_name,
            } => {
                tracing::info!(reason = reason.code(), "database connection refused");
                let plain = server_name.is_none() && !after_ssl;
                db.record(RefusalEvent {
                    server_name,
                    source: peer,
                    reason,
                });
                if plain {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let _ = stream.write_all(&crate::dbroute::plaintext_refusal()).await;
                    // Read what the client sent before closing: closing a socket with unread data
                    // resets it, and a reset can discard the error the client has not read yet.
                    let _ = stream.shutdown().await;
                    let mut sink = [0u8; 1024];
                    let _ = tokio::time::timeout(Duration::from_millis(500), async {
                        while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {}
                    })
                    .await;
                }
                None
            }
            Decision::Forward {
                backend,
                server_name,
                slot,
            } => {
                if let Err(e) = db
                    .forward(stream, backend, &server_name, slot, after_ssl)
                    .await
                {
                    tracing::debug!(error = %e, "database connection ended");
                }
                None
            }
        }
    }

    /// `GET /_scale0/db-tunnel`: upgrade to a byte stream to one database, when the token allows.
    async fn db_tunnel(
        &self,
        mut req: Request<Incoming>,
        peer: Option<IpAddr>,
    ) -> Response<ProxyBody> {
        use crate::dbroute::{Refusal as Why, RefusalEvent};
        use crate::dbtunnel::{Refusal, TokenError};
        let wants = req
            .headers()
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case(crate::dbtunnel::UPGRADE_PROTOCOL));
        if req.method() != Method::GET || !wants {
            return text(
                StatusCode::BAD_REQUEST,
                "a database tunnel is an upgrade request",
            );
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let auth = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let admitted = match self.inner.tunnels.admit(auth.as_deref(), now) {
            Ok(a) => a,
            Err(refusal) => {
                tracing::info!(reason = refusal.code(), "database tunnel refused");
                if let Some(source) = peer {
                    self.inner.db.record(RefusalEvent {
                        server_name: None,
                        source,
                        reason: match refusal {
                            Refusal::Token(TokenError::Expired) => Why::TokenExpired,
                            Refusal::Token(_) => Why::TokenInvalid,
                            Refusal::AccessOff => Why::AccessOff,
                            Refusal::TooManyConnections => Why::TooManyConnections,
                        },
                    });
                }
                let status = match refusal {
                    Refusal::Token(_) => StatusCode::UNAUTHORIZED,
                    Refusal::AccessOff => StatusCode::FORBIDDEN,
                    Refusal::TooManyConnections => StatusCode::TOO_MANY_REQUESTS,
                };
                return text(status, refusal.code());
            }
        };
        // Reach the database before saying yes, so that an unreachable one is an error here.
        let upstream = match tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpStream::connect(admitted.backend),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => return text(StatusCode::BAD_GATEWAY, "the database is not reachable"),
        };
        let upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            let Ok(client) = upgrade.await else {
                return;
            };
            let mut client = TokioIo::new(client);
            let mut upstream = upstream;
            let counted = tokio::select! {
                r = tokio::io::copy_bidirectional(&mut client, &mut upstream) => r.ok(),
                () = admitted.cancel.cancelled() => None,
            };
            if let Some((up, down)) = counted {
                admitted.count(up, down);
            }
        });
        let mut out = Response::new(empty());
        *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        out.headers_mut().insert(
            header::UPGRADE,
            HeaderValue::from_static(crate::dbtunnel::UPGRADE_PROTOCOL),
        );
        out.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        out
    }

    async fn handle(
        &self,
        req: Request<Incoming>,
        peer: Option<IpAddr>,
        tls: bool,
    ) -> Response<ProxyBody> {
        let host = host_of(&req);
        if let Some(token) = req
            .uri()
            .path()
            .strip_prefix("/.well-known/acme-challenge/")
        {
            let mut found = self.inner.challenges.get(token);
            // A token is base64url; nothing else is passed on.
            if found.is_none()
                && token.len() <= 256
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                && let Some(source) = self.inner.elsewhere.get()
            {
                found = source.challenge(token).await;
            }
            return match found {
                Some(auth) => text(StatusCode::OK, auth),
                None => text(StatusCode::NOT_FOUND, "not found"),
            };
        }
        if req.uri().path() == crate::dbtunnel::PATH {
            return self.db_tunnel(req, peer).await;
        }
        let service = {
            let table = self.inner.routes.load();
            host.as_deref().and_then(|h| {
                if let Some(service) = table.lookup(h) {
                    // A configured public name (a custom domain) needs a certificate too.
                    if h.contains('.')
                        && !h.ends_with(".localhost")
                        && !h.ends_with(".amazonaws.com")
                        && h.parse::<IpAddr>().is_err()
                    {
                        self.note_name(h);
                    }
                    return Some(service.clone());
                }
                {
                    let suffixes = self.inner.config.sole_service_suffixes;
                    let service = suffixes
                        .iter()
                        .any(|s| h.ends_with(s))
                        .then(|| table.sole_routed().cloned())
                        .flatten();
                    if service.is_some() {
                        self.note_name(h);
                    }
                    service
                }
            })
        };
        let Some(service) = service else {
            if host
                .as_deref()
                .is_some_and(|h| self.inner.moving.load().contains(&h.to_ascii_lowercase()))
            {
                return moving_answer();
            }
            if host
                .as_deref()
                .is_some_and(|h| self.inner.parked.load().contains(&h.to_ascii_lowercase()))
            {
                return paused_page();
            }
            return text(StatusCode::NOT_FOUND, "unknown host");
        };
        let mut req = req;
        req.headers_mut().remove(crate::gate::USER_HEADER);
        let password = self.inner.passwords.load().get(service.name()).cloned();
        let req = match password {
            Some(password) => {
                let visit = crate::gate::Visit {
                    password: &password,
                    host: host.as_deref().unwrap_or_default(),
                    peer,
                    tls,
                    require_tls: self
                        .inner
                        .gate_requires_tls
                        .load(std::sync::atomic::Ordering::Relaxed),
                };
                match self.inner.gate.pass(visit, req).await {
                    Ok(mut req) => {
                        req.headers_mut()
                            .insert(crate::gate::USER_HEADER, HeaderValue::from_static("owner"));
                        req
                    }
                    Err(answer) => return answer,
                }
            }
            None => req,
        };
        service.touch();
        let guard = service.open_stream();
        let original_host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_string)
            .or(host)
            .unwrap_or_default();
        if is_upgrade(req.headers()) {
            return self
                .upgrade(req, &service, guard, peer, tls, &original_host)
                .await;
        }
        let (parts, body) = req.into_parts();
        let expect_continue = parts
            .headers
            .get(header::EXPECT)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"));
        let content_length = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        let max = self.inner.config.max_buffered_body;
        let awake = service.awake_upstream().is_some();

        // Body handling. Bodies that fit are held in memory so the request can be replayed after a
        // wake; large or unknown-length bodies stream straight through to an awake service.
        let replay: Option<Bytes>;
        let mut streaming: Option<Incoming> = None;
        if expect_continue {
            // Answer 100-continue only once the service is up: the body is not read before that.
            streaming = Some(body);
            replay = None;
        } else if body.is_end_stream() {
            replay = Some(Bytes::new());
        } else if awake && content_length.is_none_or(|n| n > max) {
            streaming = Some(body);
            replay = None;
        } else if content_length.is_some_and(|n| n > max) {
            return text(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        } else {
            match Limited::new(body, max).collect().await {
                Ok(c) => replay = Some(c.to_bytes()),
                Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
            }
        }

        let timeout = self.inner.config.wake_timeout;
        let mut attempts = 0;
        let mut streaming = streaming;
        loop {
            attempts += 1;
            let addr = match tokio::time::timeout(timeout, service.ensure_awake()).await {
                Ok(Ok(a)) => a,
                Ok(Err(WakeError::Failed(msg))) => {
                    tracing::warn!(service = service.name(), error = %msg, "wake failed");
                    return text(StatusCode::BAD_GATEWAY, "the service could not be started");
                }
                Err(_) => {
                    let mut r = text(StatusCode::GATEWAY_TIMEOUT, "the service is still starting");
                    r.headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
                    return r;
                }
            };
            let body: ProxyBody = match (&replay, streaming.take()) {
                (Some(b), _) => full(b.clone()),
                (None, Some(s)) => s.map_err(|e| -> BoxError { Box::new(e) }).boxed(),
                (None, None) => empty(),
            };
            let out = build_request(&parts, addr, body, peer, tls, &original_host);
            match self.inner.client.request(out).await {
                Ok(resp) => return finish(resp, guard),
                Err(e)
                    if replay.is_some()
                        && attempts < 2
                        && (e.is_connect() || parts.method.is_idempotent()) =>
                {
                    // The container died behind our back (or reset the connection before answering
                    // a request that is safe to repeat): forget it and wake it again.
                    service.mark_unreachable(addr);
                }
                Err(e) => {
                    service.mark_unreachable(addr);
                    tracing::warn!(service = service.name(), error = %e, "upstream request failed");
                    return text(StatusCode::BAD_GATEWAY, "the service is unavailable");
                }
            }
        }
    }

    async fn upgrade(
        &self,
        mut req: Request<Incoming>,
        service: &Arc<Service>,
        guard: crate::service::StreamGuard,
        peer: Option<IpAddr>,
        tls: bool,
        original_host: &str,
    ) -> Response<ProxyBody> {
        let timeout = self.inner.config.wake_timeout;
        let addr = match tokio::time::timeout(timeout, service.ensure_awake()).await {
            Ok(Ok(a)) => a,
            Ok(Err(_)) => return text(StatusCode::BAD_GATEWAY, "the service could not be started"),
            Err(_) => return text(StatusCode::GATEWAY_TIMEOUT, "the service is still starting"),
        };
        let client_upgrade = hyper::upgrade::on(&mut req);
        let (parts, _body) = req.into_parts();
        let out = build_request(&parts, addr, empty(), peer, tls, original_host);
        let mut resp = match self.inner.client.request(out).await {
            Ok(r) => r,
            Err(e) => {
                service.mark_unreachable(addr);
                tracing::warn!(service = service.name(), error = %e, "upgrade request failed");
                return text(StatusCode::BAD_GATEWAY, "the service is unavailable");
            }
        };
        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            return finish(resp, guard);
        }
        let upstream_upgrade = hyper::upgrade::on(&mut resp);
        let (rparts, _) = resp.into_parts();
        tokio::spawn(async move {
            // The guard keeps the service awake for as long as the tunnel is open.
            let _guard = guard;
            let (Ok(client), Ok(upstream)) = (client_upgrade.await, upstream_upgrade.await) else {
                return;
            };
            let mut client = TokioIo::new(client);
            let mut upstream = TokioIo::new(upstream);
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
        let mut out = Response::new(empty());
        *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        *out.headers_mut() = rparts.headers;
        out
    }
}

fn finish(resp: Response<Incoming>, guard: crate::service::StreamGuard) -> Response<ProxyBody> {
    let (mut parts, body) = resp.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    Response::from_parts(parts, Guarded::new(body, guard).boxed())
}

/// What a visitor of a paused app sees. Not cached; search engines are told to come back later.
/// Short, so that a client that obeys it is back soon after the move.
fn moving_answer() -> Response<ProxyBody> {
    let mut r = text(
        StatusCode::SERVICE_UNAVAILABLE,
        "this app is being moved; try again shortly",
    );
    let headers = r.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::RETRY_AFTER, HeaderValue::from_static("15"));
    r
}

fn paused_page() -> Response<ProxyBody> {
    const PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\"><title>This app is paused</title><style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222}h1{font-size:1.4rem}p{line-height:1.5;color:#555}</style></head><body><h1>This app is paused</h1><p>Its owner's account is paused, so the app is not running right now. If this is your app, open your dashboard to see why and how to bring it back.</p></body></html>";
    let mut r = Response::new(full(PAGE));
    *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    let headers = r.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::RETRY_AFTER, HeaderValue::from_static("3600"));
    r
}

fn text(status: StatusCode, body: impl Into<Bytes>) -> Response<ProxyBody> {
    let mut r = Response::new(full(body));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

fn host_of<B>(req: &Request<B>) -> Option<String> {
    let raw = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()))?;
    let host = match raw.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => raw,
    };
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

fn is_upgrade(h: &HeaderMap) -> bool {
    h.get(header::UPGRADE).is_some()
        && h.get(header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("upgrade"))
}

const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn strip_hop_by_hop(h: &mut HeaderMap) {
    let named: Vec<String> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    for name in HOP_BY_HOP {
        h.remove(name);
    }
    for name in named {
        if let Ok(n) = HeaderName::from_bytes(name.as_bytes()) {
            h.remove(n);
        }
    }
}

fn build_request(
    parts: &hyper::http::request::Parts,
    addr: SocketAddr,
    body: ProxyBody,
    peer: Option<IpAddr>,
    tls: bool,
    original_host: &str,
) -> Request<ProxyBody> {
    let upgrade = is_upgrade(&parts.headers);
    let mut headers = parts.headers.clone();
    let upgrade_value = headers.get(header::UPGRADE).cloned();
    strip_hop_by_hop(&mut headers);
    if upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        if let Some(v) = upgrade_value {
            headers.insert(header::UPGRADE, v);
        }
    }
    if let Some(ip) = peer {
        let mut chain = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .unwrap_or_default();
        if !chain.is_empty() {
            chain.push_str(", ");
        }
        chain.push_str(&ip.to_string());
        if let Ok(v) = HeaderValue::from_str(&chain) {
            headers.insert("x-forwarded-for", v);
        }
    }
    headers.insert(
        "x-forwarded-proto",
        HeaderValue::from_static(if tls { "https" } else { "http" }),
    );
    if let Ok(v) = HeaderValue::from_str(original_host) {
        headers.insert("x-forwarded-host", v.clone());
        headers.insert(header::HOST, v);
    }
    let pq = parts
        .uri
        .path_and_query()
        .map_or("/", hyper::http::uri::PathAndQuery::as_str);
    let uri: Uri = format!("http://{addr}{pq}")
        .parse()
        .unwrap_or_else(|_| Uri::from_static("http://127.0.0.1/"));
    let mut req = Request::new(body);
    *req.method_mut() = if parts.method == Method::CONNECT {
        Method::GET
    } else {
        parts.method.clone()
    };
    *req.uri_mut() = uri;
    *req.headers_mut() = headers;
    req
}

/// Tower service for one client connection.
#[derive(Clone)]
pub struct ProxyService {
    proxy: Proxy,
    peer: Option<IpAddr>,
    tls: bool,
}

impl tower::Service<Request<Incoming>> for ProxyService {
    type Response = Response<ProxyBody>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Incoming>) -> Self::Future {
        let proxy = self.proxy.clone();
        let (peer, tls) = (self.peer, self.tls);
        Box::pin(async move { Ok(proxy.handle(req, peer, tls).await) })
    }
}
