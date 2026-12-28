// SPDX-License-Identifier: BUSL-1.1
//! RT-012: SNI certificate store, HTTP-01 answers, and an ACME client against Pebble (the Let's
//! Encrypt test CA) running in Docker with its relaxed validation settings.
//!
//! Needs `scripts/fetch-pebble.sh` (run by `scripts/check.sh`) and a Docker engine.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{FakeWaker, spawn_upstream};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use scale0_proxy::tls::{
    AcmeConfig, CertSource, CertStore, ChallengeStore, DirCertStore, SniResolver, StoredCert,
    ensure_certificate,
};
use scale0_proxy::{Proxy, ProxyConfig, Route, RouteSet, ServiceDef};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// The name Pebble (inside Docker) resolves to the host through `host-gateway`.
const DOMAIN: &str = "host.docker.internal";

fn pebble_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/pebble")
}

struct PebbleContainer(String);

impl PebbleContainer {
    fn start() -> Self {
        let dir = pebble_dir().canonicalize().expect(
            "target/pebble is missing: run scripts/fetch-pebble.sh (scripts/check.sh does)",
        );
        let dir = dir
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .replace('\\', "/");
        let name = format!("scale0-test-pebble-{}", std::process::id());
        let out = Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--name",
                &name,
                "--label",
                "scale0.test=pebble",
                "--add-host",
                "host.docker.internal:host-gateway",
                "-p",
                "14000:14000",
                "-p",
                "15000:15000",
                "-v",
                &format!("{dir}:/pebble:ro"),
                "-e",
                "PEBBLE_VA_NOSLEEP=1",
                "alpine:latest",
                "/pebble/pebble",
                "-config",
                "/pebble/config.json",
            ])
            .output()
            .expect("docker is required");
        assert!(
            out.status.success(),
            "cannot start pebble: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Self(name)
    }
}

impl Drop for PebbleContainer {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

fn client_config(roots_pem: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(roots_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// HTTPS/1.1 GET with `Connection: close`; returns the raw response text.
async fn https_get(
    addr: &str,
    sni: &str,
    host_header: &str,
    roots_pem: &[u8],
    path: &str,
) -> Result<String, String> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let connector = tokio_rustls::TlsConnector::from(client_config(roots_pem));
    let name = ServerName::try_from(sni.to_string()).map_err(|e| e.to_string())?;
    let mut tls = connector
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    tls.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: scale0-test\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn body_of(resp: &str) -> &str {
    resp.split("\r\n\r\n").nth(1).unwrap_or("")
}

async fn wait_port(addr: &str) {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{addr} never opened");
}

#[tokio::test]
async fn http01_tokens_are_answered_on_the_challenge_path() {
    let up = spawn_upstream().await;
    let proxy = Proxy::new(FakeWaker::new(up), ProxyConfig::default());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let (p, c) = (proxy.clone(), cancel.clone());
    tokio::spawn(async move { p.serve(l, false, c).await });
    proxy.challenges().set("tok123", "tok123.keyauth");
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /.well-known/acme-challenge/tok123 HTTP/1.1\r\nHost: anything\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert_eq!(body_of(&out), "tok123.keyauth");
    proxy.challenges().remove("tok123");
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /.well-known/acme-challenge/tok123 HTTP/1.1\r\nHost: anything\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 404"), "{out}");
    cancel.cancel();
}

struct Elsewhere;

#[async_trait::async_trait]
impl scale0_proxy::tls::ChallengeSource for Elsewhere {
    async fn challenge(&self, token: &str) -> Option<String> {
        (token == "far").then(|| "far.keyauth".to_string())
    }
}

#[tokio::test]
async fn flt042_a_token_published_elsewhere_is_asked_for_there() {
    let up = spawn_upstream().await;
    let proxy = Proxy::new(FakeWaker::new(up), ProxyConfig::default());
    proxy.set_challenge_source(std::sync::Arc::new(Elsewhere));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let (p, c) = (proxy.clone(), cancel.clone());
    tokio::spawn(async move { p.serve(l, false, c).await });
    let ask = async |token: &str| {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: anything\r\nConnection: close\r\n\r\n"
        );
        s.write_all(request.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    };
    assert_eq!(body_of(&ask("far").await), "far.keyauth");
    assert!(ask("unknown").await.starts_with("HTTP/1.1 404"));
    cancel.cancel();
}

#[tokio::test]
async fn acme_issues_via_pebble_the_proxy_serves_it_and_restart_reuses_the_cache() {
    let _pebble = PebbleContainer::start();
    let minica = pebble_dir().join("minica.pem");
    wait_port("127.0.0.1:14000").await;
    let minica_pem = std::fs::read(&minica).unwrap();
    let mut ready = false;
    for _ in 0..50 {
        if https_get(
            "127.0.0.1:14000",
            "localhost",
            "localhost:14000",
            &minica_pem,
            "/dir",
        )
        .await
        .is_ok_and(|r| r.starts_with("HTTP/1.1 200"))
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        ready,
        "pebble never answered: {:?}",
        https_get(
            "127.0.0.1:14000",
            "localhost",
            "localhost:14000",
            &minica_pem,
            "/dir"
        )
        .await
    );

    // The proxy: plain listener on :5002 (where Pebble validates HTTP-01) and a TLS listener.
    let up = spawn_upstream().await;
    let waker = FakeWaker::new(up);
    let proxy = Proxy::new(waker, ProxyConfig::default());
    proxy
        .set_routes(&RouteSet {
            generation: 1,
            routes: vec![Route {
                host: DOMAIN.into(),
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
    let cancel = CancellationToken::new();
    let http = TcpListener::bind("0.0.0.0:5002")
        .await
        .expect("port 5002 must be free");
    let (p, c) = (proxy.clone(), cancel.clone());
    tokio::spawn(async move { p.serve(http, false, c).await });
    let resolver = Arc::new(SniResolver::new());
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap().to_string();
    let (p, c, r) = (proxy.clone(), cancel.clone(), resolver.clone());
    tokio::spawn(async move { p.serve_tls(tls_listener, r, c).await });

    // Before any certificate exists, a handshake for the domain fails (no certificate for SNI).
    assert!(
        https_get(&tls_addr, DOMAIN, DOMAIN, b"", "/")
            .await
            .is_err()
    );

    let store_dir = tempfile::tempdir().unwrap();
    let store = DirCertStore::new(store_dir.path());
    let mut cfg = AcmeConfig::new("https://localhost:14000/dir");
    cfg.directory_root_pem = Some(minica.clone());
    cfg.poll = Duration::from_millis(300);
    let source = ensure_certificate(&cfg, DOMAIN, &store, proxy.challenges(), &resolver)
        .await
        .expect("issuance through pebble");
    assert_eq!(source, CertSource::Issued);
    assert_eq!(resolver.domains(), vec![DOMAIN.to_string()]);

    // The served chain verifies against Pebble's root.
    let root = https_get(
        "127.0.0.1:15000",
        "localhost",
        "localhost:15000",
        &std::fs::read(&minica).unwrap(),
        "/roots/0",
    )
    .await
    .expect("fetch pebble root");
    let root_pem = body_of(&root).to_string();
    assert!(root_pem.contains("BEGIN CERTIFICATE"), "{root}");
    let resp = https_get(&tls_addr, DOMAIN, DOMAIN, root_pem.as_bytes(), "/")
        .await
        .expect("TLS request through the proxy");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    // A name without a certificate is refused.
    assert!(
        https_get(
            &tls_addr,
            "other.example",
            "other.example",
            root_pem.as_bytes(),
            "/"
        )
        .await
        .is_err()
    );

    // The certificate and account are cached on disk.
    let cached: StoredCert = store.load(DOMAIN).await.unwrap().expect("cert persisted");
    assert!(cached.chain_pem.contains("BEGIN CERTIFICATE"));
    assert!(store.load_account().await.unwrap().is_some());
    assert!(
        !format!("{cached:?}").contains("PRIVATE"),
        "Debug never prints the key"
    );

    // "Restart": a new resolver and a CA that cannot be reached still get the cached cert.
    let fresh = SniResolver::new();
    let mut dead = AcmeConfig::new("https://127.0.0.1:1/dir");
    dead.directory_root_pem = Some(minica);
    let again = ensure_certificate(&dead, DOMAIN, &store, &ChallengeStore::default(), &fresh)
        .await
        .expect("cache hit needs no CA");
    assert_eq!(again, CertSource::Cache);
    assert_eq!(fresh.domains(), vec![DOMAIN.to_string()]);
    // An expired cache entry is renewed through the CA (the stored account carries its URL).
    dead.renew_after = Duration::ZERO;
    let renewed = ensure_certificate(
        &dead,
        DOMAIN,
        &store,
        proxy.challenges(),
        &SniResolver::new(),
    )
    .await
    .expect("renewal");
    assert_eq!(renewed, CertSource::Issued);
    assert!(store.load(DOMAIN).await.unwrap().unwrap().issued_at >= cached.issued_at);
    cancel.cancel();
}

#[tokio::test]
async fn store_rejects_path_tricks_and_garbage_certificates() {
    let dir = tempfile::tempdir().unwrap();
    let store = DirCertStore::new(dir.path());
    assert!(store.load("../etc/passwd").await.is_err());
    assert!(store.load("").await.is_err());
    let r = SniResolver::new();
    let junk = StoredCert {
        chain_pem: "nope".into(),
        key_pem: "nope".into(),
        issued_at: 0,
    };
    assert!(r.insert("a.example", &junk).is_err());
    assert!(r.domains().is_empty());
}
