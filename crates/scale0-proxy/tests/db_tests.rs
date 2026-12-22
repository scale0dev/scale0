// SPDX-License-Identifier: BUSL-1.1
//! Database routes on the proxy's TLS port, over real sockets: forwarding by server name, and a
//! reason for every refusal.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{FakeWaker, spawn_upstream};
use scale0_proxy::dbroute::{DbRoute, Refusal};
use scale0_proxy::tls::SniResolver;
use scale0_proxy::{Proxy, ProxyConfig};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const NAME: &str = "db-a.example.test";

fn client_hello(name: &str, alpn: &[&[u8]]) -> Vec<u8> {
    scale0_proxy::tls::install_crypto_provider();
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

struct Rig {
    proxy: Proxy,
    addr: std::net::SocketAddr,
    backend: TcpListener,
    cancel: CancellationToken,
}

async fn rig(allow: &[&str]) -> Rig {
    let up = spawn_upstream().await;
    let proxy = Proxy::new(FakeWaker::new(up), ProxyConfig::default());
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    proxy.databases().set(vec![DbRoute {
        server_name: NAME.into(),
        backend: backend.local_addr().unwrap(),
        allow: allow.iter().map(|c| c.parse().unwrap()).collect(),
        max_connections: 10,
        max_per_source: 10,
        attempts_per_minute: 100,
    }]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let (p, c) = (proxy.clone(), cancel.clone());
    tokio::spawn(async move { p.serve_tls(listener, Arc::new(SniResolver::new()), c).await });
    Rig {
        proxy,
        addr,
        backend,
        cancel,
    }
}

async fn closed_without_reply(addr: std::net::SocketAddr, first: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(first).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .expect("the proxy closes the connection")
        .ok();
    out
}

#[tokio::test]
async fn dba006_an_allowed_client_reaches_the_database_untouched() {
    let r = rig(&["127.0.0.0/8"]).await;
    let hello = client_hello(NAME, &[b"postgresql"]);
    let expect = hello.clone();
    let backend = r.backend;
    let seen = tokio::spawn(async move {
        let (mut s, _) = backend.accept().await.unwrap();
        let mut got = vec![0u8; expect.len()];
        s.read_exact(&mut got).await.unwrap();
        s.write_all(b"ok").await.unwrap();
        got == expect
    });
    let mut c = TcpStream::connect(r.addr).await.unwrap();
    c.write_all(&hello).await.unwrap();
    let mut reply = [0u8; 2];
    c.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    assert!(
        seen.await.unwrap(),
        "the database received the hello byte for byte"
    );
    r.cancel.cancel();
}

#[tokio::test]
async fn dba006_plain_text_gets_an_error_naming_the_reason_and_is_recorded() {
    let r = rig(&["127.0.0.0/8"]).await;
    let startup = [0, 0, 0, 40, 0, 3, 0, 0, b'u', b's', b'e', b'r'];
    let out = closed_without_reply(r.addr, &startup).await;
    assert_eq!(
        out.first(),
        Some(&b'E'),
        "an ErrorResponse a client can print"
    );
    assert!(String::from_utf8_lossy(&out).contains("tls_required"));
    let events = r.proxy.databases().take_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].reason, Refusal::TlsRequired);
    r.cancel.cancel();
}

#[tokio::test]
async fn dba006_a_source_outside_the_list_never_reaches_the_database() {
    let r = rig(&["10.0.0.0/8"]).await;
    let out = closed_without_reply(r.addr, &client_hello(NAME, &[b"postgresql"])).await;
    assert!(out.is_empty());
    let events = r.proxy.databases().take_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].reason, Refusal::SourceNotAllowed);
    assert_eq!(events[0].server_name.as_deref(), Some(NAME));
    // And the database was never dialled.
    let attempt = tokio::time::timeout(Duration::from_millis(300), r.backend.accept()).await;
    assert!(attempt.is_err(), "no connection reached the backend");
    r.cancel.cancel();
}

#[tokio::test]
async fn dba006_a_database_with_access_off_is_unreachable() {
    let r = rig(&["127.0.0.0/8"]).await;
    r.proxy.databases().set(Vec::new());
    // With no route the name is just an unknown HTTPS name: no byte reaches any backend.
    let _ = closed_without_reply(r.addr, &client_hello(NAME, &[b"postgresql"])).await;
    let attempt = tokio::time::timeout(Duration::from_millis(300), r.backend.accept()).await;
    assert!(attempt.is_err());
    r.cancel.cancel();
}

/// The usual way: `psql` asks `SSLRequest` first, the proxy says yes, the TLS hello names the
/// database, and the proxy asks the database for its own yes before relaying the hello.
#[tokio::test]
async fn dba006_an_ssl_request_client_is_routed_by_the_name_in_its_hello() {
    let r = rig(&["127.0.0.0/8"]).await;
    let hello = client_hello(NAME, &[]);
    let expect = hello.clone();
    let backend = r.backend;
    let seen = tokio::spawn(async move {
        let (mut s, _) = backend.accept().await.unwrap();
        let mut ask = [0u8; 8];
        s.read_exact(&mut ask).await.unwrap();
        assert_eq!(ask, scale0_proxy::dbroute::SSL_REQUEST);
        s.write_all(b"S").await.unwrap();
        let mut got = vec![0u8; expect.len()];
        s.read_exact(&mut got).await.unwrap();
        s.write_all(b"ok").await.unwrap();
        got == expect
    });
    let mut c = TcpStream::connect(r.addr).await.unwrap();
    c.write_all(&scale0_proxy::dbroute::SSL_REQUEST)
        .await
        .unwrap();
    let mut yes = [0u8; 1];
    c.read_exact(&mut yes).await.unwrap();
    assert_eq!(&yes, b"S");
    c.write_all(&hello).await.unwrap();
    let mut reply = [0u8; 2];
    c.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    assert!(seen.await.unwrap());
    r.cancel.cancel();
}

#[tokio::test]
async fn dba006_an_ssl_request_client_outside_the_list_is_closed_after_its_hello() {
    let r = rig(&["10.0.0.0/8"]).await;
    let mut c = TcpStream::connect(r.addr).await.unwrap();
    c.write_all(&scale0_proxy::dbroute::GSSENC_REQUEST)
        .await
        .unwrap();
    let mut no = [0u8; 1];
    c.read_exact(&mut no).await.unwrap();
    assert_eq!(&no, b"N", "no GSS encryption here");
    c.write_all(&scale0_proxy::dbroute::SSL_REQUEST)
        .await
        .unwrap();
    let mut yes = [0u8; 1];
    c.read_exact(&mut yes).await.unwrap();
    assert_eq!(&yes, b"S");
    c.write_all(&client_hello(NAME, &[])).await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut rest))
        .await
        .expect("closed")
        .ok();
    assert!(rest.is_empty());
    let events = r.proxy.databases().take_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].reason, Refusal::SourceNotAllowed);
    let attempt = tokio::time::timeout(Duration::from_millis(300), r.backend.accept()).await;
    assert!(attempt.is_err());
    r.cancel.cancel();
}
