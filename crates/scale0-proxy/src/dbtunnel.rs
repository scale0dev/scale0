// SPDX-License-Identifier: BUSL-1.1
//! Authorized tunnels to a database.
//!
//! A person who may reach a database asks the control plane for a short-lived token. The token is
//! an HMAC over the database it names and its lifetime, made with a key only the control plane
//! and this host know. The client then asks the host's proxy to upgrade one HTTPS connection to a
//! raw byte stream to that database (`GET /_scale0/db-tunnel`, `Upgrade: scale0-db-tunnel`,
//! `Authorization: Bearer <token>`). The proxy checks the token and its limits and copies bytes.
//! No port other than the proxy's own is opened.

use arc_swap::ArcSwap;
use base64::Engine as _;
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio_util::sync::CancellationToken;

/// The request path of a tunnel.
pub const PATH: &str = "/_scale0/db-tunnel";
/// The `Upgrade` protocol name.
pub const UPGRADE_PROTOCOL: &str = "scale0-db-tunnel";
/// The longest a token may live (seconds): `expires - issued`.
pub const MAX_LIFETIME_SECS: u64 = 600;

type B64 = base64::engine::GeneralPurpose;
const B64: B64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// What a token says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// The database it is for: an identifier the host knows from its desired state.
    pub database: String,
    /// Seconds since the epoch.
    pub issued: u64,
    pub expires: u64,
    /// Identifies the grant in audit rows.
    pub id: String,
}

/// Why a token is not accepted. The codes are stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    Malformed,
    Signature,
    Expired,
    Lifetime,
}

impl TokenError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Expired => "token_expired",
            Self::Malformed | Self::Signature | Self::Lifetime => "token_invalid",
        }
    }
}

fn mac(secret: &[u8]) -> Option<Hmac<Sha256>> {
    Hmac::<Sha256>::new_from_slice(secret).ok()
}

/// Make a token. `None` only when `secret` is unusable (empty).
#[must_use]
pub fn sign(secret: &[u8], claims: &Claims) -> Option<String> {
    if secret.is_empty() {
        return None;
    }
    let body = B64.encode(serde_json::to_vec(claims).ok()?);
    let mut m = mac(secret)?;
    m.update(body.as_bytes());
    Some(format!(
        "v1.{body}.{}",
        B64.encode(m.finalize().into_bytes())
    ))
}

/// Check a token and return what it says.
///
/// # Errors
/// [`TokenError`] naming the first thing wrong.
pub fn verify(secret: &[u8], token: &str, now: u64) -> Result<Claims, TokenError> {
    let mut parts = token.split('.');
    let (Some("v1"), Some(body), Some(tag), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenError::Malformed);
    };
    let tag = B64.decode(tag).map_err(|_| TokenError::Malformed)?;
    let mut m = mac(secret).ok_or(TokenError::Signature)?;
    m.update(body.as_bytes());
    // Constant time.
    m.verify_slice(&tag).map_err(|_| TokenError::Signature)?;
    let claims: Claims =
        serde_json::from_slice(&B64.decode(body).map_err(|_| TokenError::Malformed)?)
            .map_err(|_| TokenError::Malformed)?;
    if claims.expires <= claims.issued || claims.expires - claims.issued > MAX_LIFETIME_SECS {
        return Err(TokenError::Lifetime);
    }
    if now >= claims.expires {
        return Err(TokenError::Expired);
    }
    Ok(claims)
}

/// Why a tunnel was not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// 401: no token, a forged one, or one that has expired.
    Token(TokenError),
    /// 403: the database is not open to tunnels on this host (access is off, or it is elsewhere).
    AccessOff,
    /// 429: the database is at its tunnel limit.
    TooManyConnections,
}

impl Refusal {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Token(e) => e.code(),
            Self::AccessOff => "access_off",
            Self::TooManyConnections => "too_many_connections",
        }
    }
}

/// A database that tunnels may reach on this host.
#[derive(Debug, Clone)]
pub struct TunnelRoute {
    /// The identifier tokens name.
    pub database: String,
    /// Where the database listens on this host's private network.
    pub backend: SocketAddr,
    /// Concurrent tunnels.
    pub max_connections: usize,
}

struct Entry {
    route: TunnelRoute,
    open: AtomicUsize,
    accepted: AtomicU64,
    from_client: AtomicU64,
    from_database: AtomicU64,
    cancel: CancellationToken,
    /// Identifies one life of a route: a route that stays keeps it, a new one gets a new one.
    life: u64,
}

static LIVES: AtomicU64 = AtomicU64::new(1);

/// What was counted for the tunnels of one database.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub accepted: u64,
    pub bytes_from_client: u64,
    pub bytes_from_database: u64,
}

/// A tunnel that was let in. Dropping it frees the place.
pub struct Admitted {
    pub backend: SocketAddr,
    pub database: String,
    pub claims: Claims,
    /// Fires when the database stops being open to tunnels.
    pub cancel: CancellationToken,
    entry: Arc<Entry>,
}

impl Admitted {
    /// Count bytes copied.
    pub fn count(&self, from_client: u64, from_database: u64) {
        self.entry
            .from_client
            .fetch_add(from_client, Ordering::SeqCst);
        self.entry
            .from_database
            .fetch_add(from_database, Ordering::SeqCst);
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.entry.open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The tunnels of one host.
pub struct Tunnels {
    secret: Mutex<Vec<u8>>,
    table: ArcSwap<HashMap<String, Arc<Entry>>>,
}

impl Default for Tunnels {
    fn default() -> Self {
        Self::new()
    }
}

impl Tunnels {
    #[must_use]
    pub fn new() -> Self {
        Self {
            secret: Mutex::new(Vec::new()),
            table: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    /// The key tokens are checked with. Without one every token is refused.
    pub fn set_secret(&self, secret: Vec<u8>) {
        *self.secret.lock().unwrap_or_else(PoisonError::into_inner) = secret;
    }

    /// Replace every route. A database that is no longer routed loses its open tunnels at once.
    pub fn set(&self, routes: Vec<TunnelRoute>) {
        let old = self.table.load();
        let mut next = HashMap::new();
        for route in routes {
            let entry = match old.get(&route.database) {
                Some(e) if e.route.backend == route.backend => Arc::new(Entry {
                    route,
                    open: AtomicUsize::new(e.open.load(Ordering::SeqCst)),
                    accepted: AtomicU64::new(e.accepted.load(Ordering::SeqCst)),
                    from_client: AtomicU64::new(e.from_client.load(Ordering::SeqCst)),
                    from_database: AtomicU64::new(e.from_database.load(Ordering::SeqCst)),
                    cancel: e.cancel.clone(),
                    life: e.life,
                }),
                _ => Arc::new(Entry {
                    route,
                    open: AtomicUsize::new(0),
                    accepted: AtomicU64::new(0),
                    from_client: AtomicU64::new(0),
                    from_database: AtomicU64::new(0),
                    cancel: CancellationToken::new(),
                    life: LIVES.fetch_add(1, Ordering::SeqCst),
                }),
            };
            next.insert(entry.route.database.clone(), entry);
        }
        for (name, e) in old.iter() {
            let kept = next.get(name).is_some_and(|n| n.life == e.life);
            if !kept {
                e.cancel.cancel();
            }
        }
        self.table.store(Arc::new(next));
    }

    #[must_use]
    pub fn usage(&self) -> HashMap<String, Usage> {
        self.table
            .load()
            .iter()
            .map(|(name, e)| {
                (
                    name.clone(),
                    Usage {
                        accepted: e.accepted.load(Ordering::SeqCst),
                        bytes_from_client: e.from_client.load(Ordering::SeqCst),
                        bytes_from_database: e.from_database.load(Ordering::SeqCst),
                    },
                )
            })
            .collect()
    }

    /// Let a tunnel in, or say why not. `authorization` is the value of the `Authorization`
    /// header.
    ///
    /// # Errors
    /// [`Refusal`].
    pub fn admit(&self, authorization: Option<&str>, now: u64) -> Result<Admitted, Refusal> {
        let token = authorization
            .and_then(|h| h.strip_prefix("Bearer "))
            .map(str::trim)
            .ok_or(Refusal::Token(TokenError::Malformed))?;
        let secret = self
            .secret
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let claims = verify(&secret, token, now).map_err(Refusal::Token)?;
        let table = self.table.load();
        let entry = table.get(&claims.database).ok_or(Refusal::AccessOff)?;
        // Take a place without a window in which two callers both see room.
        let mut current = entry.open.load(Ordering::SeqCst);
        loop {
            if current >= entry.route.max_connections {
                return Err(Refusal::TooManyConnections);
            }
            match entry.open.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(seen) => current = seen,
            }
        }
        entry.accepted.fetch_add(1, Ordering::SeqCst);
        Ok(Admitted {
            backend: entry.route.backend,
            database: claims.database.clone(),
            claims,
            cancel: entry.cancel.clone(),
            entry: Arc::clone(entry),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"a key only the control plane and this host know";

    fn claims(database: &str, issued: u64, life: u64) -> Claims {
        Claims {
            database: database.into(),
            issued,
            expires: issued + life,
            id: "grant-1".into(),
        }
    }

    fn route(database: &str) -> TunnelRoute {
        TunnelRoute {
            database: database.into(),
            backend: "127.0.0.1:5432".parse().unwrap(),
            max_connections: 2,
        }
    }

    fn bearer(token: &str) -> String {
        format!("Bearer {token}")
    }

    #[test]
    fn dba002_a_token_round_trips_and_expires() {
        let t = sign(KEY, &claims("t1/db", 1_000, 300)).unwrap();
        assert_eq!(verify(KEY, &t, 1_100).unwrap().database, "t1/db");
        assert_eq!(verify(KEY, &t, 1_300), Err(TokenError::Expired));
        assert_eq!(TokenError::Expired.code(), "token_expired");
    }

    #[test]
    fn dba002_forged_changed_and_over_long_tokens_are_refused() {
        let t = sign(KEY, &claims("t1/db", 1_000, 300)).unwrap();
        // Another key.
        assert_eq!(
            verify(b"another key", &t, 1_100),
            Err(TokenError::Signature)
        );
        // Changed claims under the old tag.
        let other = sign(KEY, &claims("t2/db", 1_000, 300)).unwrap();
        let spliced = format!(
            "v1.{}.{}",
            other.split('.').nth(1).unwrap(),
            t.split('.').nth(2).unwrap()
        );
        assert_eq!(verify(KEY, &spliced, 1_100), Err(TokenError::Signature));
        // Lives longer than ten minutes, even though it is signed.
        let long = sign(KEY, &claims("t1/db", 1_000, MAX_LIFETIME_SECS + 1)).unwrap();
        assert_eq!(verify(KEY, &long, 1_100), Err(TokenError::Lifetime));
        for junk in ["", "v1", "v1.a.b.c", "v2.a.b", "v1.!!.??"] {
            assert!(verify(KEY, junk, 1_100).is_err(), "{junk}");
        }
        assert_eq!(sign(b"", &claims("x", 1, 2)), None);
    }

    #[test]
    fn dba002_a_token_opens_only_the_database_it_names() {
        let tunnels = Tunnels::new();
        tunnels.set_secret(KEY.to_vec());
        tunnels.set(vec![route("t1/db")]);
        let good = sign(KEY, &claims("t1/db", 1_000, 300)).unwrap();
        assert!(tunnels.admit(Some(&bearer(&good)), 1_100).is_ok());
        let elsewhere = sign(KEY, &claims("t2/db", 1_000, 300)).unwrap();
        assert_eq!(
            tunnels.admit(Some(&bearer(&elsewhere)), 1_100).err(),
            Some(Refusal::AccessOff)
        );
        assert_eq!(
            tunnels.admit(None, 1_100).err(),
            Some(Refusal::Token(TokenError::Malformed))
        );
        assert_eq!(
            tunnels.admit(Some(&bearer(&good)), 2_000).err(),
            Some(Refusal::Token(TokenError::Expired))
        );
        // No key set (a host that was never given one) refuses everything.
        let bare = Tunnels::new();
        bare.set(vec![route("t1/db")]);
        assert!(bare.admit(Some(&bearer(&good)), 1_100).is_err());
    }

    #[test]
    fn dba002_the_limit_holds_and_places_come_back() {
        let tunnels = Tunnels::new();
        tunnels.set_secret(KEY.to_vec());
        tunnels.set(vec![route("t1/db")]);
        let t = bearer(&sign(KEY, &claims("t1/db", 1_000, 300)).unwrap());
        let a = tunnels.admit(Some(&t), 1_100).unwrap();
        let _b = tunnels.admit(Some(&t), 1_100).unwrap();
        assert_eq!(
            tunnels.admit(Some(&t), 1_100).err(),
            Some(Refusal::TooManyConnections)
        );
        drop(a);
        assert!(tunnels.admit(Some(&t), 1_100).is_ok());
    }

    #[test]
    fn dba002_removing_a_route_cancels_its_open_tunnels() {
        let tunnels = Tunnels::new();
        tunnels.set_secret(KEY.to_vec());
        tunnels.set(vec![route("t1/db"), route("t2/db")]);
        let t = bearer(&sign(KEY, &claims("t1/db", 1_000, 300)).unwrap());
        let open = tunnels.admit(Some(&t), 1_100).unwrap();
        // The other database goes away: this one is untouched.
        tunnels.set(vec![route("t1/db")]);
        assert!(!open.cancel.is_cancelled());
        tunnels.set(Vec::new());
        assert!(open.cancel.is_cancelled());
        assert_eq!(
            tunnels.admit(Some(&t), 1_100).err(),
            Some(Refusal::AccessOff)
        );
    }
}
