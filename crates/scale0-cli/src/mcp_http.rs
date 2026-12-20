// SPDX-License-Identifier: Apache-2.0
//! The MCP server over Streamable HTTP, for clients that cannot start a process (MCP-006).
//! It acts with the user's API key, so it answers only on loopback, only with a bearer token,
//! and never to a web page.

use crate::mcp::{ControlPlane, handle};
use bytes::Bytes;
use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HOST, HeaderMap, ORIGIN};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use tokio::net::TcpListener;

const MAX_BODY: usize = 1024 * 1024;

/// `host` or `host:port` naming this machine.
fn is_loopback(authority: &str) -> bool {
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn allowed(headers: &HeaderMap, token: &str) -> Result<(), StatusCode> {
    let text = |name| headers.get(name).and_then(|v| v.to_str().ok());
    // A page on another site reaching us through DNS rebinding carries its own Host or Origin.
    let local_host = text(HOST).is_some_and(is_loopback);
    let local_origin = headers.get(ORIGIN).is_none_or(|_| {
        text(ORIGIN)
            .and_then(|o| o.split_once("://"))
            .is_some_and(|(_, rest)| is_loopback(rest))
    });
    if !local_host || !local_origin {
        return Err(StatusCode::FORBIDDEN);
    }
    let given = text(AUTHORIZATION).and_then(|v| v.strip_prefix("Bearer "));
    let matches = given.is_some_and(|g| {
        // Every byte is compared, so timing does not reveal how much matched.
        g.len() == token.len()
            && g.bytes()
                .zip(token.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
    });
    if matches {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

fn reply(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut res = Response::new(Full::new(Bytes::from(body)));
    *res.status_mut() = status;
    if status == StatusCode::OK {
        res.headers_mut().insert(
            CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("application/json"),
        );
    }
    res
}

async fn respond<C: ControlPlane>(
    api: &C,
    token: &str,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    if let Err(status) = allowed(req.headers(), token) {
        return reply(status, String::new());
    }
    if req.uri().path() != "/mcp" {
        return reply(StatusCode::NOT_FOUND, String::new());
    }
    if req.method() != Method::POST {
        return reply(StatusCode::METHOD_NOT_ALLOWED, String::new());
    }
    let Ok(body) = Limited::new(req.into_body(), MAX_BODY).collect().await else {
        return reply(StatusCode::PAYLOAD_TOO_LARGE, String::new());
    };
    match handle(api, &String::from_utf8_lossy(&body.to_bytes())).await {
        Some(response) => reply(StatusCode::OK, response.to_string()),
        None => reply(StatusCode::ACCEPTED, String::new()),
    }
}

/// Serve until the listener fails. Connections share this task, so nothing needs to move
/// between threads.
///
/// # Errors
/// Accepting a connection failed.
pub async fn serve<C: ControlPlane>(
    listener: TcpListener,
    api: &C,
    token: &str,
) -> std::io::Result<()> {
    let mut connections = FuturesUnordered::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let service = service_fn(move |req| async move {
                    Ok::<_, Infallible>(respond(api, token, req).await)
                });
                connections.push(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
            }
            Some(_) = connections.next(), if !connections.is_empty() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::Failure;
    use serde_json::{Value, json};

    struct Fake;

    impl ControlPlane for Fake {
        async fn get(&self, _: &str) -> Result<Value, Failure> {
            Ok(json!([]))
        }

        async fn post(&self, _: &str, _: Value) -> Result<Value, Failure> {
            Ok(json!({}))
        }
    }

    #[tokio::test]
    async fn mcp006_only_a_local_holder_of_the_token_is_answered()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/mcp", listener.local_addr()?);
        let client = reqwest::Client::new();
        let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let calls = async {
            let send = |token: &str| client.post(&url).bearer_auth(token).body(ping);
            let ok = send("secret-token").send().await?;
            assert_eq!(ok.status(), 200);
            assert_eq!(
                ok.json::<Value>().await?,
                json!({"jsonrpc":"2.0","id":1,"result":{}})
            );
            assert_eq!(send("secret-tokex").send().await?.status(), 401);
            assert_eq!(client.post(&url).body(ping).send().await?.status(), 401);
            for (header, value) in [
                ("origin", "https://evil.example"),
                ("origin", "null"),
                ("host", "rebound.example"),
            ] {
                let res = send("secret-token").header(header, value).send().await?;
                assert_eq!(res.status(), 403, "{header}: {value}");
            }
            let local = send("secret-token").header("origin", "http://localhost:5173");
            assert_eq!(local.send().await?.status(), 200);
            let note = client
                .post(&url)
                .bearer_auth("secret-token")
                .body(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
            assert_eq!(note.send().await?.status(), 202);
            let get = client.get(&url).bearer_auth("secret-token");
            assert_eq!(get.send().await?.status(), 405);
            Ok::<_, reqwest::Error>(())
        };
        tokio::select! {
            served = serve(listener, &Fake, "secret-token") => served?,
            result = calls => result?,
        }
        Ok(())
    }
}
