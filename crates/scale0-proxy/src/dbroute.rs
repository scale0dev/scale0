// SPDX-License-Identifier: BUSL-1.1
//! Routing of database connections by TLS server name.
//!
//! A database is reached on the proxy's HTTPS port under its own name. The proxy reads the TLS
//! `ClientHello` without consuming it, finds the server name and the `postgresql` ALPN protocol,
//! decides (allow-list, limits), and then copies bytes to the backend: it never terminates the
//! TLS session and never sees what the database and its client say. A refusal closes the
//! connection and carries a reason code that the host reports.

use arc_swap::ArcSwap;
use ipnet::IpNet;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

/// The PostgreSQL `SSLRequest` message, and the `GSSENCRequest` that some clients try first.
pub const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
pub const GSSENC_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30];

/// ALPN protocol name that PostgreSQL 17 and later clients send with `sslnegotiation=direct`.
pub const ALPN_POSTGRESQL: &[u8] = b"postgresql";

/// Why a connection was refused. The codes are stable: they appear in audit rows and dashboards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The client did not start TLS (or did not offer the `postgresql` protocol).
    TlsRequired,
    /// The source address is not in the allow-list.
    SourceNotAllowed,
    /// The database or the source address is at its connection limit.
    TooManyConnections,
    /// The source address made too many attempts in a minute.
    RateLimited,
    /// The name is known but access is switched off, or the name is unknown to this host.
    AccessOff,
    /// A tunnel token that is forged, malformed or too long-lived.
    TokenInvalid,
    /// A tunnel token past its expiry.
    TokenExpired,
}

impl Refusal {
    /// The stable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TlsRequired => "tls_required",
            Self::SourceNotAllowed => "source_not_allowed",
            Self::TooManyConnections => "too_many_connections",
            Self::RateLimited => "rate_limited",
            Self::AccessOff => "access_off",
            Self::TokenInvalid => "token_invalid",
            Self::TokenExpired => "token_expired",
        }
    }
}

/// One database that may be reached from outside.
#[derive(Debug, Clone)]
pub struct DbRoute {
    /// The name clients connect to.
    pub server_name: String,
    /// Where the database listens, on this host's private network.
    pub backend: SocketAddr,
    /// Networks that may connect. Empty means nobody.
    pub allow: Vec<IpNet>,
    /// Concurrent connections to this database.
    pub max_connections: usize,
    /// Concurrent connections from one source address.
    pub max_per_source: usize,
    /// New connections per minute from one source address.
    pub attempts_per_minute: usize,
}

/// What was counted for one database since the route was installed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub bytes_from_client: u64,
    pub bytes_from_database: u64,
    pub accepted: u64,
    pub refused: u64,
}

struct Entry {
    route: DbRoute,
    open: AtomicUsize,
    per_source: Mutex<HashMap<IpAddr, usize>>,
    attempts: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    from_client: AtomicU64,
    from_database: AtomicU64,
    accepted: AtomicU64,
    refused: AtomicU64,
    /// Ends every open connection of this route (access turned off or narrowed).
    cancel: CancellationToken,
    /// One life of a route: kept while it stays, new when it is replaced.
    life: u64,
}

static LIVES: AtomicU64 = AtomicU64::new(1);

/// Holds one open connection against the limits; released when dropped.
pub struct Slot {
    entry: Arc<Entry>,
    source: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.entry.open.fetch_sub(1, Ordering::SeqCst);
        let mut map = self
            .entry
            .per_source
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.source) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.source);
            }
        }
    }
}

/// The decision for one incoming connection.
pub enum Decision {
    /// Not a database connection: serve it as usual.
    NotDatabase,
    /// Copy bytes to the backend while holding the slot.
    Forward {
        backend: SocketAddr,
        server_name: String,
        slot: Slot,
    },
    /// Close the connection.
    Refuse {
        reason: Refusal,
        server_name: Option<String>,
    },
}

/// A refused connection, kept until the host reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalEvent {
    pub server_name: Option<String>,
    pub source: IpAddr,
    pub reason: Refusal,
}

const MAX_EVENTS: usize = 500;

/// The routes of one host, replaced as a whole.
pub struct DbRoutes {
    table: ArcSwap<HashMap<String, Arc<Entry>>>,
    events: Mutex<VecDeque<RefusalEvent>>,
}

impl Default for DbRoutes {
    fn default() -> Self {
        Self::new()
    }
}

impl DbRoutes {
    #[must_use]
    pub fn new() -> Self {
        Self {
            table: ArcSwap::from_pointee(HashMap::new()),
            events: Mutex::new(VecDeque::new()),
        }
    }

    /// Remember a refusal for the host to report (the newest 500 are kept).
    pub fn record(&self, event: RefusalEvent) {
        let mut q = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if q.len() >= MAX_EVENTS {
            q.pop_front();
        }
        q.push_back(event);
    }

    /// Take the refusals recorded since the last call.
    #[must_use]
    pub fn take_events(&self) -> Vec<RefusalEvent> {
        let mut q = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        q.drain(..).collect()
    }

    /// Replace every route. A route that stays keeps its counters and open connections.
    pub fn set(&self, routes: Vec<DbRoute>) {
        let old = self.table.load();
        let mut next = HashMap::new();
        for route in routes {
            let name = route.server_name.to_ascii_lowercase();
            let entry = match old.get(&name).filter(|e| e.route.allow == route.allow) {
                Some(e) => Arc::new(Entry {
                    route,
                    open: AtomicUsize::new(e.open.load(Ordering::SeqCst)),
                    per_source: Mutex::new(
                        e.per_source
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone(),
                    ),
                    attempts: Mutex::new(
                        e.attempts
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone(),
                    ),
                    from_client: AtomicU64::new(e.from_client.load(Ordering::SeqCst)),
                    from_database: AtomicU64::new(e.from_database.load(Ordering::SeqCst)),
                    accepted: AtomicU64::new(e.accepted.load(Ordering::SeqCst)),
                    refused: AtomicU64::new(e.refused.load(Ordering::SeqCst)),
                    cancel: e.cancel.clone(),
                    life: e.life,
                }),
                None => Arc::new(Entry {
                    route,
                    open: AtomicUsize::new(0),
                    per_source: Mutex::new(HashMap::new()),
                    attempts: Mutex::new(HashMap::new()),
                    from_client: AtomicU64::new(0),
                    from_database: AtomicU64::new(0),
                    accepted: AtomicU64::new(0),
                    refused: AtomicU64::new(0),
                    cancel: CancellationToken::new(),
                    life: LIVES.fetch_add(1, Ordering::SeqCst),
                }),
            };
            next.insert(name, entry);
        }
        // A route that went away, or whose allow-list changed, loses its open connections.
        for (name, e) in old.iter() {
            if next.get(name).is_none_or(|n| n.life != e.life) {
                e.cancel.cancel();
            }
        }
        self.table.store(Arc::new(next));
    }

    /// Whether any route exists (when none does, the proxy does not look at connections).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.table.load().is_empty()
    }

    /// Counters per server name.
    #[must_use]
    pub fn usage(&self) -> HashMap<String, Usage> {
        self.table
            .load()
            .iter()
            .map(|(name, e)| {
                (
                    name.clone(),
                    Usage {
                        bytes_from_client: e.from_client.load(Ordering::SeqCst),
                        bytes_from_database: e.from_database.load(Ordering::SeqCst),
                        accepted: e.accepted.load(Ordering::SeqCst),
                        refused: e.refused.load(Ordering::SeqCst),
                    },
                )
            })
            .collect()
    }

    /// Decide from the first bytes of a connection (everything the client has sent so far).
    #[must_use]
    pub fn decide(&self, first: &[u8], source: IpAddr, now: Instant) -> Decision {
        self.decide_with(first, source, now, false)
    }

    /// Like [`decide`](Self::decide). `after_ssl_request` is set when the client asked for TLS the
    /// PostgreSQL way (an `SSLRequest` first, answered by the proxy): the `postgresql` ALPN
    /// protocol is then not required, because only direct TLS clients send it.
    #[must_use]
    pub fn decide_with(
        &self,
        first: &[u8],
        source: IpAddr,
        now: Instant,
        after_ssl_request: bool,
    ) -> Decision {
        let table = self.table.load();
        if table.is_empty() {
            return Decision::NotDatabase;
        }
        let hello = match parse_client_hello(first) {
            Ok(h) => h,
            Err(Malformed::NotTls) => {
                // The PostgreSQL startup and SSL request messages: say no before any password.
                return if looks_like_postgres_plaintext(first) {
                    Decision::Refuse {
                        reason: Refusal::TlsRequired,
                        server_name: None,
                    }
                } else {
                    Decision::NotDatabase
                };
            }
            Err(Malformed::Short) => return Decision::NotDatabase,
        };
        let Some(name) = hello.server_name.as_deref().map(str::to_ascii_lowercase) else {
            return Decision::NotDatabase;
        };
        let Some(entry) = table.get(&name) else {
            return Decision::NotDatabase;
        };
        let refuse = |reason: Refusal| {
            entry.refused.fetch_add(1, Ordering::SeqCst);
            Decision::Refuse {
                reason,
                server_name: Some(name.clone()),
            }
        };
        if !after_ssl_request && !hello.alpn.iter().any(|p| p == ALPN_POSTGRESQL) {
            return refuse(Refusal::TlsRequired);
        }
        let route = &entry.route;
        if route.allow.is_empty() {
            return refuse(Refusal::AccessOff);
        }
        if !route.allow.iter().any(|net| net.contains(&source)) {
            return refuse(Refusal::SourceNotAllowed);
        }
        {
            let mut attempts = entry
                .attempts
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let window = attempts.entry(source).or_default();
            while window
                .front()
                .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60))
            {
                window.pop_front();
            }
            if window.len() >= route.attempts_per_minute {
                return refuse(Refusal::RateLimited);
            }
            window.push_back(now);
        }
        let mut per_source = entry
            .per_source
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mine = per_source.get(&source).copied().unwrap_or(0);
        if entry.open.load(Ordering::SeqCst) >= route.max_connections
            || mine >= route.max_per_source
        {
            return refuse(Refusal::TooManyConnections);
        }
        entry.open.fetch_add(1, Ordering::SeqCst);
        per_source.insert(source, mine + 1);
        entry.accepted.fetch_add(1, Ordering::SeqCst);
        Decision::Forward {
            backend: route.backend,
            server_name: name,
            slot: Slot {
                entry: Arc::clone(entry),
                source,
            },
        }
    }

    /// Copy bytes both ways between `client` and the backend, counting them. `first` is what was
    /// read from the client already.
    ///
    /// # Errors
    /// The backend cannot be reached or a copy fails.
    pub async fn forward(
        &self,
        mut client: TcpStream,
        backend: SocketAddr,
        server_name: &str,
        _slot: Slot,
        replay_ssl_request: bool,
    ) -> std::io::Result<()> {
        let mut upstream =
            tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(backend))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "backend"))??;
        if replay_ssl_request {
            // The client has its `S` from us already. Ask the database for its own, then relay the
            // client's handshake (still unread on the client socket) untouched.
            upstream.write_all(&SSL_REQUEST).await?;
            let mut answer = [0u8; 1];
            tokio::io::AsyncReadExt::read_exact(&mut upstream, &mut answer).await?;
            if answer[0] != b'S' {
                return Err(std::io::Error::other("the database does not offer TLS"));
            }
        }
        let counters = self.table.load().get(server_name).cloned();
        let cancel = counters
            .as_ref()
            .map_or_else(CancellationToken::new, |e| e.cancel.clone());
        let (mut cr, mut cw) = client.split();
        let (mut ur, mut uw) = upstream.split();
        let up = async {
            let n = tokio::io::copy(&mut cr, &mut uw).await;
            let _ = uw.shutdown().await;
            n
        };
        let down = async {
            let n = tokio::io::copy(&mut ur, &mut cw).await;
            let _ = cw.shutdown().await;
            n
        };
        let (a, b) = tokio::select! {
            both = async { tokio::join!(up, down) } => both,
            () = cancel.cancelled() => (
                Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "access was turned off")),
                Ok(0),
            ),
        };
        if let Some(e) = counters {
            e.from_client
                .fetch_add(a.as_ref().copied().unwrap_or(0), Ordering::SeqCst);
            e.from_database
                .fetch_add(b.as_ref().copied().unwrap_or(0), Ordering::SeqCst);
        }
        a.and(b).map(|_| ())
    }
}

/// Read what the client has sent, without consuming it, until a whole `ClientHello` record is
/// there (or the stream shows it is not TLS, or the time is up).
///
/// # Errors
/// The socket fails or nothing useful arrives within `limit`.
pub async fn peek_first(stream: &TcpStream, limit: Duration) -> std::io::Result<Vec<u8>> {
    let deadline = Instant::now() + limit;
    let mut buf = vec![0u8; 16 * 1024];
    let mut last = 0;
    loop {
        let n = stream.peek(&mut buf).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let data = &buf[..n];
        let complete = if data[0] == 0x16 && n >= 5 {
            n >= 5 + usize::from(u16::from_be_bytes([data[3], data[4]]))
        } else {
            // Not a TLS record: eight bytes are enough to see a PostgreSQL startup message.
            n >= 8 || data[0] != 0x00
        };
        if complete || n == buf.len() {
            return Ok(data.to_vec());
        }
        if Instant::now() >= deadline {
            return Ok(data.to_vec());
        }
        if n == last {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        last = n;
    }
}

/// The parts of a `ClientHello` that routing needs.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Hello {
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Malformed {
    NotTls,
    Short,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| usize::from(b[0]))
    }
    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|b| (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]))
    }
}

/// Parse the server name and the ALPN list out of a TLS `ClientHello` record.
///
/// # Errors
/// [`Malformed::NotTls`] when the bytes are not a TLS handshake record, [`Malformed::Short`]
/// when they are cut off or malformed.
pub fn parse_client_hello(data: &[u8]) -> Result<Hello, Malformed> {
    if data.first() != Some(&0x16) {
        return Err(Malformed::NotTls);
    }
    let mut r = Reader(data);
    r.take(1).ok_or(Malformed::Short)?;
    r.take(2).ok_or(Malformed::Short)?;
    let record_len = r.u16().ok_or(Malformed::Short)?;
    let body = r.take(record_len.min(r.0.len())).ok_or(Malformed::Short)?;
    let mut r = Reader(body);
    if r.u8() != Some(0x01) {
        return Err(Malformed::NotTls);
    }
    let _len = r.u24().ok_or(Malformed::Short)?;
    r.take(2).ok_or(Malformed::Short)?; // version
    r.take(32).ok_or(Malformed::Short)?; // random
    let sid = r.u8().ok_or(Malformed::Short)?;
    r.take(sid).ok_or(Malformed::Short)?;
    let suites = r.u16().ok_or(Malformed::Short)?;
    r.take(suites).ok_or(Malformed::Short)?;
    let comp = r.u8().ok_or(Malformed::Short)?;
    r.take(comp).ok_or(Malformed::Short)?;
    let ext_len = r.u16().ok_or(Malformed::Short)?;
    let mut ext = Reader(r.take(ext_len).ok_or(Malformed::Short)?);
    let mut hello = Hello::default();
    while !ext.0.is_empty() {
        let kind = ext.u16().ok_or(Malformed::Short)?;
        let len = ext.u16().ok_or(Malformed::Short)?;
        let mut body = Reader(ext.take(len).ok_or(Malformed::Short)?);
        match kind {
            0x0000 => {
                let _list = body.u16().ok_or(Malformed::Short)?;
                while !body.0.is_empty() {
                    let name_type = body.u8().ok_or(Malformed::Short)?;
                    let n = body.u16().ok_or(Malformed::Short)?;
                    let name = body.take(n).ok_or(Malformed::Short)?;
                    if name_type == 0 {
                        hello.server_name = std::str::from_utf8(name).ok().map(str::to_string);
                    }
                }
            }
            0x0010 => {
                let _list = body.u16().ok_or(Malformed::Short)?;
                while !body.0.is_empty() {
                    let n = body.u8().ok_or(Malformed::Short)?;
                    hello
                        .alpn
                        .push(body.take(n).ok_or(Malformed::Short)?.to_vec());
                }
            }
            _ => {}
        }
    }
    Ok(hello)
}

/// What a PostgreSQL client that did not use TLS is told: an `ErrorResponse` it can print.
#[must_use]
pub fn plaintext_refusal() -> Vec<u8> {
    let mut fields = Vec::new();
    for (tag, text) in [
        (b'S', "FATAL"),
        (b'C', "28000"),
        (
            b'M',
            "tls_required: this database accepts TLS connections only",
        ),
    ] {
        fields.push(tag);
        fields.extend_from_slice(text.as_bytes());
        fields.push(0);
    }
    fields.push(0);
    let mut out = vec![b'E'];
    out.extend_from_slice(&u32::try_from(fields.len() + 4).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&fields);
    out
}

/// `SSLRequest` (80877103), `GSSENCRequest` (80877104) and protocol 3.x startup messages.
#[must_use]
pub fn looks_like_postgres_plaintext(data: &[u8]) -> bool {
    let Some(code) = data.get(4..8) else {
        return false;
    };
    matches!(
        u32::from_be_bytes([code[0], code[1], code[2], code[3]]),
        80_877_103 | 80_877_104 | 0x0003_0000..=0x0003_00ff
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;

    /// A real `ClientHello` from rustls.
    fn hello(name: &str, alpn: &[&[u8]]) -> Vec<u8> {
        crate::tls::install_crypto_provider();
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let mut conn = rustls::ClientConnection::new(
            Arc::new(config),
            rustls_pki_types::ServerName::try_from(name.to_string()).unwrap(),
        )
        .unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }

    fn route(name: &str, allow: &[&str]) -> DbRoute {
        DbRoute {
            server_name: name.into(),
            backend: "127.0.0.1:5432".parse().unwrap(),
            allow: allow.iter().map(|c| c.parse().unwrap()).collect(),
            max_connections: 2,
            max_per_source: 1,
            attempts_per_minute: 5,
        }
    }

    fn routes(r: DbRoute) -> DbRoutes {
        let t = DbRoutes::new();
        t.set(vec![r]);
        t
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn reason(d: &Decision) -> Option<&'static str> {
        match d {
            Decision::Refuse { reason, .. } => Some(reason.code()),
            _ => None,
        }
    }

    #[test]
    fn the_hello_is_read() {
        let h = parse_client_hello(&hello("db-a.example.test", &[b"postgresql"])).unwrap();
        assert_eq!(h.server_name.as_deref(), Some("db-a.example.test"));
        assert_eq!(h.alpn, vec![b"postgresql".to_vec()]);
        assert_eq!(
            parse_client_hello(b"GET / HTTP/1.1"),
            Err(Malformed::NotTls)
        );
        assert_eq!(
            parse_client_hello(&[0x16, 3, 1, 0, 50, 1]),
            Err(Malformed::Short)
        );
    }

    #[test]
    fn dba006_an_allowed_source_is_forwarded() {
        let t = routes(route("db-a.example.test", &["203.0.113.0/24"]));
        let d = t.decide(
            &hello("db-a.example.test", &[b"postgresql"]),
            ip("203.0.113.9"),
            Instant::now(),
        );
        assert!(matches!(d, Decision::Forward { .. }));
        // Other names are not ours.
        let d = t.decide(
            &hello("www.example.test", &[b"h2"]),
            ip("203.0.113.9"),
            Instant::now(),
        );
        assert!(matches!(d, Decision::NotDatabase));
    }

    #[test]
    fn dba006_plain_text_is_refused_with_tls_required() {
        let t = routes(route("db-a.example.test", &["0.0.0.0/0"]));
        // SSLRequest, then a protocol 3.0 startup message.
        let ssl = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
        let startup = [0, 0, 0, 40, 0, 3, 0, 0, b'u', b's', b'e', b'r'];
        for first in [&ssl[..], &startup[..]] {
            let d = t.decide(first, ip("203.0.113.9"), Instant::now());
            assert_eq!(reason(&d), Some("tls_required"));
        }
        // TLS without the postgresql protocol is refused the same way.
        let d = t.decide(
            &hello("db-a.example.test", &[b"h2"]),
            ip("203.0.113.9"),
            Instant::now(),
        );
        assert_eq!(reason(&d), Some("tls_required"));
    }

    #[test]
    fn dba006_a_source_outside_the_list_is_refused() {
        let t = routes(route("db-a.example.test", &["203.0.113.0/24"]));
        let d = t.decide(
            &hello("db-a.example.test", &[b"postgresql"]),
            ip("198.51.100.1"),
            Instant::now(),
        );
        assert_eq!(reason(&d), Some("source_not_allowed"));
    }

    #[test]
    fn dba006_an_empty_list_means_nobody() {
        let t = routes(route("db-a.example.test", &[]));
        let d = t.decide(
            &hello("db-a.example.test", &[b"postgresql"]),
            ip("203.0.113.9"),
            Instant::now(),
        );
        assert_eq!(reason(&d), Some("access_off"));
    }

    #[test]
    fn dba006_limits_hold_and_are_released() {
        let t = routes(route("db-a.example.test", &["0.0.0.0/0"]));
        let h = hello("db-a.example.test", &[b"postgresql"]);
        let now = Instant::now();
        let first = t.decide(&h, ip("203.0.113.9"), now);
        assert!(matches!(first, Decision::Forward { .. }));
        // One connection per source: the second from the same address waits for the first.
        assert_eq!(
            reason(&t.decide(&h, ip("203.0.113.9"), now)),
            Some("too_many_connections")
        );
        // Another source uses the second place of the database; a third source is over its cap.
        let other = t.decide(&h, ip("203.0.113.10"), now);
        assert!(matches!(other, Decision::Forward { .. }));
        assert_eq!(
            reason(&t.decide(&h, ip("203.0.113.11"), now)),
            Some("too_many_connections")
        );
        drop(first);
        assert!(matches!(
            t.decide(&h, ip("203.0.113.9"), now),
            Decision::Forward { .. }
        ));
    }

    #[test]
    fn dba006_attempts_per_minute_are_limited_then_forgiven() {
        let mut r = route("db-a.example.test", &["0.0.0.0/0"]);
        r.max_connections = 100;
        r.max_per_source = 100;
        let t = routes(r);
        let h = hello("db-a.example.test", &[b"postgresql"]);
        let start = Instant::now();
        for _ in 0..5 {
            assert!(matches!(
                t.decide(&h, ip("203.0.113.9"), start),
                Decision::Forward { .. }
            ));
        }
        assert_eq!(
            reason(&t.decide(&h, ip("203.0.113.9"), start)),
            Some("rate_limited")
        );
        let later = start + Duration::from_secs(61);
        assert!(matches!(
            t.decide(&h, ip("203.0.113.9"), later),
            Decision::Forward { .. }
        ));
    }

    #[test]
    fn dba006_removing_a_route_stops_it_at_once() {
        let t = routes(route("db-a.example.test", &["0.0.0.0/0"]));
        t.set(Vec::new());
        let d = t.decide(
            &hello("db-a.example.test", &[b"postgresql"]),
            ip("203.0.113.9"),
            Instant::now(),
        );
        assert!(matches!(d, Decision::NotDatabase));
        assert!(t.is_empty());
    }

    #[tokio::test]
    async fn dba007_bytes_are_counted_per_database_and_pass_unchanged() {
        use tokio::net::TcpListener;
        // A backend that answers every byte it reads with the same byte plus one.
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = backend.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                let n = s.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                let mut reply = buf[..n].to_vec();
                for b in &mut reply {
                    *b = b.wrapping_add(1);
                }
                s.write_all(&reply).await.unwrap();
            }
        });
        let mut r = route("db-a.example.test", &["127.0.0.0/8"]);
        r.backend = backend_addr;
        let t = Arc::new(routes(r));
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let t2 = Arc::clone(&t);
        let proxy = tokio::spawn(async move {
            let (stream, peer) = front.accept().await.unwrap();
            let first = peek_first(&stream, Duration::from_secs(2)).await.unwrap();
            match t2.decide(&first, peer.ip(), Instant::now()) {
                Decision::Forward {
                    backend,
                    server_name,
                    slot,
                } => {
                    t2.forward(stream, backend, &server_name, slot, false)
                        .await
                        .unwrap();
                }
                _ => panic!("expected a forward"),
            }
        });
        let mut client = TcpStream::connect(front_addr).await.unwrap();
        let mut sent = hello("db-a.example.test", &[b"postgresql"]);
        let len = sent.len();
        client.write_all(&sent).await.unwrap();
        let mut got = vec![0u8; len];
        client.read_exact(&mut got).await.unwrap();
        for b in &mut sent {
            *b = b.wrapping_add(1);
        }
        assert_eq!(got, sent, "the backend saw the hello untouched");
        drop(client);
        proxy.await.unwrap();
        let u = t.usage()["db-a.example.test"];
        assert_eq!(u.bytes_from_client, len as u64);
        assert_eq!(u.bytes_from_database, len as u64);
        assert_eq!(u.accepted, 1);
    }
}
