// SPDX-License-Identifier: BUSL-1.1
//! A password in front of a public service: a sign-in page, and a signed cookie that keeps a
//! visitor in. A request without either never reaches the service, and does not wake it.

use crate::body::{ProxyBody, full};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::time::Instant;

/// Where the sign-in form is sent.
pub const SIGN_IN_PATH: &str = "/__scale0/sign-in";
const COOKIE: &str = "s0_gate";

/// Says who the proxy let through: `owner` behind a password. A visitor's own copy of it is
/// always removed, so an app may trust it (forward authentication).
pub const USER_HEADER: &str = "x-forwarded-user";
const LASTS: Duration = Duration::from_secs(30 * 24 * 3600);
const MAX_FORM: usize = 4096;
/// Wrong passwords one source may send in a window before it is told to wait.
const MAX_FAILURES: u32 = 10;
const WINDOW: Duration = Duration::from_secs(60);
/// A bound on what many sources can make the proxy remember.
const MAX_SOURCES: usize = 10_000;

/// What the gate knows between requests: who has been guessing.
#[derive(Default)]
pub(crate) struct Gate {
    failures: Mutex<HashMap<Option<IpAddr>, (u32, Instant)>>,
}

/// A request about to pass the gate.
pub(crate) struct Visit<'a> {
    pub password: &'a str,
    /// The name asked for, lower-case and without a port.
    pub host: &'a str,
    pub peer: Option<IpAddr>,
    pub tls: bool,
    /// Send a visitor on plain HTTP to HTTPS first, so that no password crosses in the clear.
    pub require_tls: bool,
}

fn key(password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"scale0 sign-in\0");
    h.update(password.as_bytes());
    h.finalize().into()
}

fn signature(password: &str, host: &str, expires: u64) -> Option<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&key(password)).ok()?;
    mac.update(format!("{host}\n{expires}").as_bytes());
    Some(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn cookie_holds(password: &str, host: &str, value: &str, at: u64) -> bool {
    let Some((expires, given)) = value.split_once('.') else {
        return false;
    };
    let Ok(expires) = expires.parse::<u64>() else {
        return false;
    };
    expires > at
        && signature(password, host, expires)
            .is_some_and(|want| want.as_bytes().ct_eq(given.as_bytes()).into())
}

/// Take the gate's cookie out of the request, so the service never sees it.
fn take_cookie(headers: &mut HeaderMap) -> Vec<String> {
    let mut ours = Vec::new();
    let mut rest = Vec::new();
    for value in headers.get_all(header::COOKIE) {
        let Ok(value) = value.to_str() else {
            rest.push(value.clone());
            continue;
        };
        let mut kept = Vec::new();
        for pair in value.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            match pair.split_once('=') {
                Some((name, v)) if name == COOKIE => ours.push(v.to_string()),
                _ => kept.push(pair),
            }
        }
        if !kept.is_empty()
            && let Ok(v) = HeaderValue::from_str(&kept.join("; "))
        {
            rest.push(v);
        }
    }
    headers.remove(header::COOKIE);
    for v in rest {
        headers.append(header::COOKIE, v);
    }
    ours
}

/// A path on this site, or `/`: a sign-in never sends a visitor elsewhere.
fn local_path(next: &str) -> &str {
    let ok = next.starts_with('/')
        && !next.starts_with("//")
        && !next.contains('\\')
        && next.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if ok { next } else { "/" }
}

fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(b) = hex {
                    out.push(b);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn field(form: &str, name: &str) -> Option<String> {
    form.split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| decode(v))
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn answer(status: StatusCode, body: String) -> Response<ProxyBody> {
    let mut r = Response::new(full(body));
    *r.status_mut() = status;
    let headers = r.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    r
}

fn page(status: StatusCode, next: &str, problem: &str) -> Response<ProxyBody> {
    let next = escape(local_path(next));
    let problem = if problem.is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"problem\" role=\"alert\">{}</p>",
            escape(problem)
        )
    };
    answer(
        status,
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\"><title>Sign in</title><style>body{{font-family:system-ui,sans-serif;max-width:22rem;margin:15vh auto;padding:0 1rem;color:#222}}h1{{font-size:1.4rem}}label{{display:block;margin-bottom:.4rem}}input,button{{font:inherit;width:100%;box-sizing:border-box;padding:.6rem;margin-bottom:.8rem}}.problem{{color:#b00020}}</style></head><body><h1>This app is private</h1>{problem}<form method=\"post\" action=\"{SIGN_IN_PATH}\"><input type=\"hidden\" name=\"next\" value=\"{next}\"><label for=\"password\">Password</label><input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required autofocus><button type=\"submit\">Sign in</button></form></body></html>"
        ),
    )
}

fn redirect(status: StatusCode, location: &str) -> Response<ProxyBody> {
    let mut r = answer(status, String::new());
    if let Ok(v) = HeaderValue::from_str(location) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

/// Whether the name is one the public can reach, so that HTTPS is expected of it.
fn public_name(host: &str) -> bool {
    host.contains('.') && !host.ends_with(".localhost") && host.parse::<IpAddr>().is_err()
}

impl Gate {
    /// The request, without the gate's cookie, when its visitor is signed in; otherwise what to
    /// answer instead.
    pub(crate) async fn pass(
        &self,
        visit: Visit<'_>,
        mut req: Request<Incoming>,
    ) -> Result<Request<Incoming>, Response<ProxyBody>> {
        let path = req
            .uri()
            .path_and_query()
            .map_or("/", hyper::http::uri::PathAndQuery::as_str)
            .to_string();
        if visit.require_tls && !visit.tls && public_name(visit.host) {
            return Err(redirect(
                StatusCode::PERMANENT_REDIRECT,
                &format!("https://{}{}", visit.host, local_path(&path)),
            ));
        }
        if req.uri().path() == SIGN_IN_PATH {
            return Err(self.sign_in(visit, req).await);
        }
        let at = now();
        let signed_in = take_cookie(req.headers_mut())
            .iter()
            .any(|v| cookie_holds(visit.password, visit.host, v, at));
        if signed_in {
            Ok(req)
        } else {
            Err(page(StatusCode::UNAUTHORIZED, &path, ""))
        }
    }

    async fn sign_in(&self, visit: Visit<'_>, req: Request<Incoming>) -> Response<ProxyBody> {
        if req.method() != Method::POST {
            return page(StatusCode::UNAUTHORIZED, "/", "");
        }
        if self.blocked(visit.peer) {
            let mut r = page(
                StatusCode::TOO_MANY_REQUESTS,
                "/",
                "Too many wrong passwords. Wait a minute and try again.",
            );
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            return r;
        }
        let Ok(body) = Limited::new(req.into_body(), MAX_FORM).collect().await else {
            return page(StatusCode::PAYLOAD_TOO_LARGE, "/", "");
        };
        let body = body.to_bytes();
        let form = String::from_utf8_lossy(&body);
        let next = field(&form, "next").unwrap_or_default();
        let given = field(&form, "password").unwrap_or_default();
        // Hashes are compared, so that the time taken says nothing about the length.
        if !bool::from(key(&given).ct_eq(&key(visit.password))) {
            self.failed(visit.peer);
            return page(
                StatusCode::UNAUTHORIZED,
                &next,
                "That password is not right.",
            );
        }
        let expires = now() + LASTS.as_secs();
        let Some(signature) = signature(visit.password, visit.host, expires) else {
            return page(StatusCode::INTERNAL_SERVER_ERROR, &next, "Try again.");
        };
        let secure = if visit.tls { "; Secure" } else { "" };
        let cookie = format!(
            "{COOKIE}={expires}.{signature}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}",
            LASTS.as_secs()
        );
        let mut r = redirect(StatusCode::SEE_OTHER, local_path(&next));
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            r.headers_mut().insert(header::SET_COOKIE, v);
        }
        r
    }

    fn blocked(&self, peer: Option<IpAddr>) -> bool {
        self.failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .is_some_and(|(n, since)| *n >= MAX_FAILURES && since.elapsed() < WINDOW)
    }

    fn failed(&self, peer: Option<IpAddr>) {
        let mut all = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() >= MAX_SOURCES {
            all.retain(|_, (_, since)| since.elapsed() < WINDOW);
            if all.len() >= MAX_SOURCES {
                all.clear();
            }
        }
        let entry = all.entry(peer).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= WINDOW {
            *entry = (0, Instant::now());
        }
        entry.0 += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cookie_holds_for_its_name_and_password_until_it_expires() {
        let value = format!("100.{}", signature("pw", "a.test", 100).unwrap_or_default());
        assert!(cookie_holds("pw", "a.test", &value, 99));
        assert!(!cookie_holds("pw", "a.test", &value, 100), "expired");
        assert!(!cookie_holds("other", "a.test", &value, 99));
        assert!(!cookie_holds("pw", "b.test", &value, 99));
        let later = value.replacen("100.", "900.", 1);
        assert!(!cookie_holds("pw", "a.test", &later, 99), "edited expiry");
        assert!(!cookie_holds("pw", "a.test", "nonsense", 99));
    }

    #[test]
    fn a_sign_in_only_returns_to_this_site() {
        assert_eq!(local_path("/a?b=1"), "/a?b=1");
        for bad in [
            "//evil.test",
            "https://evil.test",
            "/\\evil.test",
            "/a b",
            "",
        ] {
            assert_eq!(local_path(bad), "/", "{bad}");
        }
        assert_eq!(decode("a+b%21%zz"), "a b!%zz");
    }

    #[test]
    fn the_gate_s_cookie_is_not_passed_to_the_service() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; s0_gate=2.x; b=3"),
        );
        assert_eq!(take_cookie(&mut headers), ["2.x"]);
        assert_eq!(
            headers.get(header::COOKIE).and_then(|v| v.to_str().ok()),
            Some("a=1; b=3")
        );
    }
}
