// SPDX-License-Identifier: Apache-2.0
//! `scale0 db connect`: a local port that carries each connection to a managed database over an
//! authorized upgrade to the host's proxy. The CLI holds no database password and the host opens
//! no new port: every connection is one HTTPS request that turns into a byte stream.

use crate::output::{CliError, EXIT_UNAVAILABLE};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// The protocol name the host's proxy expects in `Upgrade`.
const PROTOCOL: &str = "scale0-db-tunnel";

/// Ask for a new token this long before the old one runs out.
const REFRESH_MARGIN: Duration = Duration::from_secs(20);

/// What the control plane granted: where to connect, and the token that opens it.
#[derive(Debug, Clone)]
pub struct Grant {
    pub url: String,
    pub token: String,
    /// False when the address is plain HTTP: the token would cross the network in the clear.
    pub secure: bool,
    /// How long the token is good for, counted from when it was received.
    pub lifetime: Duration,
}

/// Where grants come from.
pub type GrantSource =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<Grant, CliError>> + Send>> + Send + Sync>;

/// The settings of one `db connect`.
pub struct Options {
    pub grants: GrantSource,
    /// Refuse an address that is not HTTPS. Only a test turns this off.
    pub require_secure: bool,
}

struct Cached {
    grant: Grant,
    obtained: tokio::time::Instant,
}

impl Cached {
    fn expires(&self) -> tokio::time::Instant {
        self.obtained + self.grant.lifetime
    }
}

fn client() -> Result<reqwest::Client, CliError> {
    // No overall timeout: a tunnel lives as long as its token does.
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| CliError::internal(e.to_string()))
}

async fn current(
    opts: &Options,
    cache: &tokio::sync::Mutex<Option<Cached>>,
) -> Result<(Grant, tokio::time::Instant), CliError> {
    let mut slot = cache.lock().await;
    let fresh = slot
        .as_ref()
        .is_some_and(|c| c.expires() > tokio::time::Instant::now() + REFRESH_MARGIN);
    if !fresh {
        let grant = (opts.grants)().await?;
        if opts.require_secure && !grant.secure {
            return Err(CliError::new(
                "tunnel_not_secure",
                EXIT_UNAVAILABLE,
                "the host has no HTTPS name yet, so the tunnel token would travel in the clear",
            )
            .hint("deploy a service with a public address first, or try again in a minute"));
        }
        *slot = Some(Cached {
            grant,
            obtained: tokio::time::Instant::now(),
        });
    }
    let c = slot
        .as_ref()
        .ok_or_else(|| CliError::internal("no grant"))?;
    Ok((c.grant.clone(), c.expires()))
}

/// One local connection: open the upgrade, relay both ways, end when the token expires.
async fn relay(
    local: TcpStream,
    client: &reqwest::Client,
    grant: &Grant,
    until: tokio::time::Instant,
) -> Result<(), String> {
    let response = client
        .get(&grant.url)
        .header(reqwest::header::CONNECTION, "Upgrade")
        .header(reqwest::header::UPGRADE, PROTOCOL)
        .bearer_auth(&grant.token)
        .send()
        .await
        .map_err(|e| format!("reach the host: {e}"))?;
    if response.status() != reqwest::StatusCode::SWITCHING_PROTOCOLS {
        return Err(format!(
            "the host refused the tunnel ({})",
            response.status().as_u16()
        ));
    }
    let mut remote = response
        .upgrade()
        .await
        .map_err(|e| format!("upgrade: {e}"))?;
    let mut local = local;
    match tokio::time::timeout_at(
        until,
        tokio::io::copy_bidirectional(&mut local, &mut remote),
    )
    .await
    {
        Ok(Ok(_)) | Err(_) => Ok(()),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => Ok(()),
        Ok(Err(e)) => Err(format!("relay: {e}")),
    }
}

/// Accept local connections until cancelled.
///
/// # Errors
/// The first grant cannot be had (so the user hears of it before any client connects).
pub async fn serve(
    listener: TcpListener,
    opts: Options,
    stop: CancellationToken,
) -> Result<(), CliError> {
    let client = client()?;
    let opts = Arc::new(opts);
    let cache = Arc::new(tokio::sync::Mutex::new(None));
    current(&opts, &cache).await?;
    loop {
        let (local, _) = tokio::select! {
            () = stop.cancelled() => return Ok(()),
            accepted = listener.accept() => match accepted {
                Ok(a) => a,
                Err(e) => return Err(CliError::io("accept a local connection", &e)),
            },
        };
        let (client, opts, cache, stop) =
            (client.clone(), opts.clone(), cache.clone(), stop.clone());
        tokio::spawn(async move {
            let outcome = async {
                let (grant, until) = current(&opts, &cache).await.map_err(|e| e.message)?;
                relay(local, &client, &grant, until).await
            };
            tokio::select! {
                () = stop.cancelled() => {}
                r = outcome => if let Err(why) = r {
                    tracing::warn!(%why, "a tunnel connection ended");
                }
            }
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use http_body_util::Empty;
    use hyper::body::{Bytes, Incoming};
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// A host that upgrades the right request and then echoes every byte.
    async fn fake_host(token: &'static str) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let svc = service_fn(move |mut req: Request<Incoming>| async move {
                        let ok = req.uri().path() == "/_scale0/db-tunnel"
                            && req.headers().get("upgrade").is_some_and(|v| v == PROTOCOL)
                            && req
                                .headers()
                                .get("authorization")
                                .is_some_and(|v| v == format!("Bearer {token}").as_str());
                        if !ok {
                            let mut r = Response::new(Empty::<Bytes>::new());
                            *r.status_mut() = hyper::StatusCode::UNAUTHORIZED;
                            return Ok::<_, std::convert::Infallible>(r);
                        }
                        tokio::spawn(async move {
                            if let Ok(up) = hyper::upgrade::on(&mut req).await {
                                let (mut r, mut w) = tokio::io::split(TokioIo::new(up));
                                let _ = tokio::io::copy(&mut r, &mut w).await;
                            }
                        });
                        let mut r = Response::new(Empty::<Bytes>::new());
                        *r.status_mut() = hyper::StatusCode::SWITCHING_PROTOCOLS;
                        r.headers_mut().insert("upgrade", PROTOCOL.parse().unwrap());
                        r.headers_mut()
                            .insert("connection", "upgrade".parse().unwrap());
                        Ok(r)
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .with_upgrades()
                        .await;
                });
            }
        });
        addr
    }

    fn source(
        addr: std::net::SocketAddr,
        token: &'static str,
        secs: u64,
        secure: bool,
    ) -> GrantSource {
        Arc::new(move || {
            Box::pin(async move {
                Ok(Grant {
                    url: format!("http://{addr}/_scale0/db-tunnel"),
                    token: token.into(),
                    secure,
                    lifetime: Duration::from_secs(secs),
                })
            })
        })
    }

    async fn start(
        source: GrantSource,
        require_secure: bool,
    ) -> (std::net::SocketAddr, CancellationToken) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let s = stop.clone();
        tokio::spawn(async move {
            let _ = serve(
                listener,
                Options {
                    grants: source,
                    require_secure,
                },
                s,
            )
            .await;
        });
        (addr, stop)
    }

    #[tokio::test]
    async fn dba003_relays_bytes_and_closes_on_expiry() {
        let host = fake_host("tok").await;
        let (local, stop) = start(source(host, "tok", 3, true), false).await;
        let mut c = TcpStream::connect(local).await.unwrap();
        c.write_all(b"SELECT 1;").await.unwrap();
        let mut buf = [0u8; 9];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"SELECT 1;", "bytes come back unchanged");
        // The token runs out at three seconds: the connection ends by itself.
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(6), c.read_to_end(&mut rest)).await;
        assert!(ended.is_ok(), "the connection outlived its token");
        stop.cancel();
    }

    #[tokio::test]
    async fn dba003_a_wrong_token_gives_no_stream() {
        let host = fake_host("right").await;
        let (local, stop) = start(source(host, "wrong", 60, true), false).await;
        let mut c = TcpStream::connect(local).await.unwrap();
        c.write_all(b"hello").await.unwrap();
        let mut rest = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut rest))
            .await
            .expect("closed")
            .unwrap_or(0);
        assert_eq!(n, 0, "nothing is relayed without the host's consent");
        stop.cancel();
    }

    #[tokio::test]
    async fn dba003_a_plain_http_address_is_refused_before_anything_is_sent() {
        let host = fake_host("tok").await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err = serve(
            listener,
            Options {
                grants: source(host, "tok", 60, false),
                require_secure: true,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "tunnel_not_secure");
    }
}
