// SPDX-License-Identifier: Apache-2.0
//! Connected mode: sign in with the device authorization flow (RFC 8628) and run `up`, `down` and
//! `ps` against a scale0 control plane. The CLI never holds cloud credentials; the control plane
//! does the provisioning.

use crate::cli::Global;
use crate::output::{CliError, EXIT_PARTIAL, EXIT_UNAVAILABLE, Success};
use crate::project::Project;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

const CLIENT_ID: &str = "scale0-cli";

#[derive(Debug, Serialize, Deserialize)]
struct Credentials {
    web_url: String,
    api_url: String,
    session_token: String,
}

fn credentials_path() -> Result<PathBuf, CliError> {
    let base = if let Some(d) = std::env::var_os("SCALE0_CONFIG_DIR") {
        PathBuf::from(d)
    } else {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .ok_or_else(|| CliError::internal("cannot find the home directory"))?;
        PathBuf::from(home).join(".config").join("scale0")
    };
    Ok(base.join("credentials.json"))
}

async fn save(c: &Credentials) -> Result<(), CliError> {
    let path = credentials_path()?;
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| CliError::io("create the config directory", &e))?;
    }
    let text = serde_json::to_vec_pretty(c).map_err(|e| CliError::internal(e.to_string()))?;
    write_private(&path, &text)
        .await
        .map_err(|e| CliError::io("write credentials", &e))
}

#[cfg(unix)]
async fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let (path, bytes) = (path.to_path_buf(), bytes.to_vec());
    tokio::task::spawn_blocking(move || {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(&bytes)
    })
    .await
    .map_err(std::io::Error::other)?
}

#[cfg(not(unix))]
async fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    // The user profile directory is private to the user on Windows.
    tokio::fs::write(path, bytes).await
}

async fn load() -> Result<Credentials, CliError> {
    let path = credentials_path()?;
    let text = tokio::fs::read_to_string(&path).await.map_err(|_| {
        CliError::new(
            "not_logged_in",
            crate::output::EXIT_USAGE,
            "you are not signed in",
        )
        .hint("run `scale0 login`")
    })?;
    serde_json::from_str(&text).map_err(|_| {
        CliError::new(
            "not_logged_in",
            crate::output::EXIT_USAGE,
            "the credentials file is unreadable",
        )
        .hint("run `scale0 login` again")
    })
}

fn http() -> Result<reqwest::Client, CliError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| CliError::internal(e.to_string()))
}

fn unreachable_err(what: &str, e: &reqwest::Error) -> CliError {
    CliError::new(
        "control_plane_unreachable",
        EXIT_UNAVAILABLE,
        format!("{what}: {e}"),
    )
    .hint("check the URL and your network")
}

#[derive(Deserialize)]
struct DeviceCode {
    device_code: String,
    user_code: String,
    verification_uri_complete: Option<String>,
    verification_uri: String,
    expires_in: u64,
    interval: u64,
}

#[derive(Deserialize)]
struct TokenOk {
    access_token: String,
}

#[derive(Deserialize)]
struct TokenErr {
    error: String,
}

/// `scale0 login`.
pub async fn login(web: &str, api: &str, quiet: bool) -> Result<Success, CliError> {
    let web = web.trim_end_matches('/');
    let client = http()?;
    let dc: DeviceCode = client
        .post(format!("{web}/api/auth/device/code"))
        .json(&json!({ "client_id": CLIENT_ID }))
        .send()
        .await
        .map_err(|e| unreachable_err("request a device code", &e))?
        .error_for_status()
        .map_err(|e| unreachable_err("request a device code", &e))?
        .json()
        .await
        .map_err(|e| CliError::internal(format!("unexpected device code response: {e}")))?;
    if !quiet {
        let uri = dc
            .verification_uri_complete
            .clone()
            .unwrap_or_else(|| format!("{web}{}?user_code={}", dc.verification_uri, dc.user_code));
        let uri = if uri.starts_with('/') {
            format!("{web}{uri}")
        } else {
            uri
        };
        eprintln!("Open {uri} and confirm the code {}", dc.user_code);
    }
    let mut interval = dc.interval.max(1);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(dc.expires_in);
    loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(CliError::new(
                "login_expired",
                crate::output::EXIT_CANCELLED,
                "the code expired",
            )
            .hint("run `scale0 login` again"));
        }
        let r = client
            .post(format!("{web}/api/auth/device/token"))
            .json(&json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "device_code": dc.device_code,
                "client_id": CLIENT_ID,
            }))
            .send()
            .await
            .map_err(|e| unreachable_err("poll for the token", &e))?;
        if r.status().is_success() {
            let ok: TokenOk = r
                .json()
                .await
                .map_err(|e| CliError::internal(format!("unexpected token response: {e}")))?;
            save(&Credentials {
                web_url: web.to_string(),
                api_url: api.trim_end_matches('/').to_string(),
                session_token: ok.access_token,
            })
            .await?;
            return Ok(Success::new(
                json!({ "web": web, "api": api }),
                "Signed in.",
            ));
        }
        let err: TokenErr = r
            .json()
            .await
            .map_err(|e| CliError::internal(format!("unexpected token error: {e}")))?;
        match err.error.as_str() {
            "authorization_pending" => {}
            "slow_down" => interval += 5,
            "access_denied" => {
                return Err(CliError::new(
                    "login_denied",
                    crate::output::EXIT_CANCELLED,
                    "sign-in was denied",
                ));
            }
            "expired_token" => {
                return Err(CliError::new(
                    "login_expired",
                    crate::output::EXIT_CANCELLED,
                    "the code expired",
                )
                .hint("run `scale0 login` again"));
            }
            other => return Err(CliError::internal(format!("sign-in failed: {other}"))),
        }
    }
}

/// `scale0 logout`.
pub async fn logout() -> Result<Success, CliError> {
    let path = credentials_path()?;
    match tokio::fs::remove_file(&path).await {
        Ok(()) => Ok(Success::new(json!({ "signed_in": false }), "Signed out.")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Success::new(
            json!({ "signed_in": false }),
            "Not signed in.",
        )),
        Err(e) => Err(CliError::io("remove credentials", &e)),
    }
}

/// An authenticated session with the control plane.
struct Session {
    client: reqwest::Client,
    api: String,
    jwt: String,
}

/// The API address and key to use when no person is signed in, as in CI: `SCALE0_API_KEY`, with
/// `SCALE0_API_URL` when the control plane is not the hosted one.
fn keyed(key: Option<String>, url: Option<String>) -> Option<(String, String)> {
    let key = key.filter(|k| k.starts_with("s0_"))?;
    let url = url
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "https://api.scale0.dev".to_string());
    Some((url.trim_end_matches('/').to_string(), key))
}

impl Session {
    async fn open() -> Result<Self, CliError> {
        // An API key is sent as it is: the control plane checks it on every request.
        if let Some((api, jwt)) = keyed(
            std::env::var("SCALE0_API_KEY").ok(),
            std::env::var("SCALE0_API_URL").ok(),
        ) {
            return Ok(Self {
                client: http()?,
                api,
                jwt,
            });
        }
        let c = load().await?;
        let client = http()?;
        let r = client
            .get(format!("{}/api/auth/token", c.web_url))
            .bearer_auth(&c.session_token)
            .send()
            .await
            .map_err(|e| unreachable_err("get an access token", &e))?;
        if !r.status().is_success() {
            return Err(CliError::new(
                "not_logged_in",
                crate::output::EXIT_USAGE,
                "your session is no longer valid",
            )
            .hint("run `scale0 login`"));
        }
        let v: Value = r
            .json()
            .await
            .map_err(|e| CliError::internal(e.to_string()))?;
        let jwt = v
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::internal("the token response had no token"))?
            .to_string();
        Ok(Self {
            client,
            api: c.api_url,
            jwt,
        })
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, CliError> {
        let mut r = self
            .client
            .request(method, format!("{}{path}", self.api))
            .bearer_auth(&self.jwt);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let resp = r
            .send()
            .await
            .map_err(|e| unreachable_err("call the control plane", &e))?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(v);
        }
        let code = v
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("api_error")
            .to_string();
        let detail = v
            .get("detail")
            .and_then(Value::as_str)
            .unwrap_or("request failed")
            .to_string();
        let exit = if status.as_u16() == 403 || status.as_u16() == 401 {
            crate::output::EXIT_USAGE
        } else if status.as_u16() == 409 {
            crate::output::EXIT_LOCKED
        } else {
            crate::output::EXIT_PLAN_REJECTED
        };
        Err(CliError::new(
            "api_error",
            exit,
            format!("{code}: {detail}"),
        ))
    }

    /// Stream an operation's events to stderr until it ends; returns its final record.
    async fn follow(&self, op: &str, quiet: bool) -> Result<Value, CliError> {
        let mut last = 0_i64;
        for _ in 0..30 {
            let resp = self
                .client
                .get(format!("{}/v1/operations/{op}/events", self.api))
                .bearer_auth(&self.jwt)
                .header("accept", "text/event-stream")
                .header("last-event-id", last.to_string())
                .timeout(Duration::from_secs(3600))
                .send()
                .await;
            if let Ok(resp) = resp {
                let mut stream = resp.bytes_stream();
                let mut buf = String::new();
                while let Some(chunk) = stream.next().await {
                    let Ok(chunk) = chunk else { break };
                    buf.push_str(&String::from_utf8_lossy(&chunk).replace("\r\n", "\n"));
                    while let Some(i) = buf.find("\n\n") {
                        let block: String = buf.drain(..i + 2).collect();
                        let (mut kind, mut id, mut data) =
                            (String::new(), String::new(), String::new());
                        for line in block.lines() {
                            if let Some(v) = line.strip_prefix("event:") {
                                kind = v.trim().to_string();
                            } else if let Some(v) = line.strip_prefix("id:") {
                                id = v.trim().to_string();
                            } else if let Some(v) = line.strip_prefix("data:") {
                                data.push_str(v.trim());
                            }
                        }
                        if kind == "end" {
                            return self
                                .call(reqwest::Method::GET, &format!("/v1/operations/{op}"), None)
                                .await;
                        }
                        if let Ok(n) = id.parse::<i64>() {
                            if n <= last {
                                continue;
                            }
                            last = n;
                        }
                        if !quiet {
                            eprintln!("{}", render_event(&kind, &data));
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Err(
            CliError::new("stream_lost", EXIT_UNAVAILABLE, "lost the event stream").hint(format!(
                "the operation continues; check it with `scale0 remote ps` ({op})"
            )),
        )
    }
}

fn render_event(kind: &str, data: &str) -> String {
    let v: Value = serde_json::from_str(data).unwrap_or(Value::Null);
    let key = v.get("key").and_then(Value::as_str).unwrap_or("");
    let msg = v.get("message").and_then(Value::as_str).unwrap_or("");
    format!("{kind} {key} {msg}").trim().to_string()
}

/// Resolve `<project>/<env>` or a stack id to `(stack_id, "project/env")`.
async fn resolve(s: &Session, reference: &str) -> Result<(String, String), CliError> {
    if let Some((project, env)) = reference.split_once('/') {
        let projects = s.call(reqwest::Method::GET, "/v1/projects", None).await?;
        let pid = projects
            .as_array()
            .and_then(|a| a.iter().find(|p| p["name"] == project))
            .and_then(|p| p["id"].as_str())
            .ok_or_else(|| CliError::usage(format!("no project named `{project}`")))?
            .to_string();
        let detail = s
            .call(reqwest::Method::GET, &format!("/v1/projects/{pid}"), None)
            .await?;
        let sid = detail["stacks"]
            .as_array()
            .and_then(|a| a.iter().find(|x| x["env_name"] == env))
            .and_then(|x| x["id"].as_str())
            .ok_or_else(|| CliError::usage(format!("`{project}` has no environment `{env}`")))?
            .to_string();
        Ok((sid, reference.to_string()))
    } else {
        let d = s
            .call(
                reqwest::Method::GET,
                &format!("/v1/stacks/{reference}"),
                None,
            )
            .await?;
        let name = format!(
            "{}/{}",
            d["project_name"].as_str().unwrap_or("?"),
            d["env_name"].as_str().unwrap_or("?")
        );
        Ok((reference.to_string(), name))
    }
}

fn finish(op: &Value, what: &str) -> Result<Success, CliError> {
    let status = op["status"].as_str().unwrap_or("unknown");
    let data = json!({ "operation": op["id"], "status": status });
    match status {
        "succeeded" => Ok(Success::new(data, format!("{what}: succeeded"))),
        "partial" => Err(CliError::new(
            "partial",
            EXIT_PARTIAL,
            format!("{what}: partially applied"),
        )
        .with_data(data)
        .hint("run it again to converge")),
        other => Err(CliError::new(
            "operation_failed",
            crate::output::EXIT_INTERNAL,
            format!(
                "{what}: {other}: {}",
                op["error"].as_str().unwrap_or("see the events")
            ),
        )
        .with_data(data)),
    }
}

/// `scale0 remote up <stack>`.
pub async fn up(reference: &str, quiet: bool) -> Result<Success, CliError> {
    use std::io::Write as _;
    let s = Session::open().await?;
    let (id, name) = resolve(&s, reference).await?;
    // Said before anything is bought. A server without prices does not stop the deploy.
    let price = s
        .call(
            reqwest::Method::GET,
            &format!("/v1/stacks/{id}/price"),
            None,
        )
        .await
        .ok()
        .filter(|p| p["billed"] == true);
    if let Some(p) = price.as_ref().filter(|_| !quiet) {
        let _ = writeln!(std::io::stderr(), "{}", price_summary(p));
    }
    let acc = s
        .call(reqwest::Method::POST, &format!("/v1/stacks/{id}/up"), None)
        .await?;
    let op = acc["operation_id"].as_str().unwrap_or_default().to_string();
    let done = s.follow(&op, quiet).await?;
    let mut success = finish(&done, &format!("up {name}"))?;
    if let Some(p) = price {
        success.data["price"] = p;
    }
    Ok(success)
}

/// `scale0 remote deploy <project>/<env>`: one request makes what is missing and deploys
/// (ENG-17). The control plane generates the secrets; the ones it shows are printed once.
pub async fn deploy(g: &Global, reference: &str, inputs: &[String]) -> Result<Success, CliError> {
    let (project, env) = reference
        .split_once('/')
        .ok_or_else(|| CliError::usage("name the stack as <project>/<env>"))?;
    let here = Project::locate(g.config.as_deref())?;
    let config = tokio::fs::read_to_string(&here.config_path)
        .await
        .map_err(|e| CliError::io("reading scale0.toml", &e))?;
    let manifest = match tokio::fs::read_to_string(here.root.join(scale0_template::MANIFEST)).await
    {
        Ok(text) => Some(
            serde_json::from_str::<Value>(&text)
                .map_err(|e| CliError::usage(format!("template.json: {e}")))?,
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(CliError::io("reading template.json", &e)),
    };
    let inputs = crate::template::inputs(inputs)?;
    let s = Session::open().await?;
    let made = s
        .call(
            reqwest::Method::POST,
            "/v1/templates/deploy",
            Some(json!({
                "project": project,
                "env": env,
                "config": config,
                "manifest": manifest,
                "inputs": inputs,
            })),
        )
        .await?;
    // Printed before the deploy is followed: a generated password is told this once.
    let shown = made["shown"].as_object().cloned().unwrap_or_default();
    if !shown.is_empty() {
        use std::io::Write as _;
        let mut out = std::io::stderr();
        let _ = writeln!(out, "Keep these; they are shown once:");
        for (name, value) in &shown {
            let _ = writeln!(out, "  {name} = {}", value.as_str().unwrap_or_default());
        }
    }
    let op = made["operation_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let done = s.follow(&op, g.quiet).await?;
    let mut success = finish(&done, &format!("deploy {reference}"))?;
    success.data["stack"] = made["stack_id"].clone();
    Ok(success)
}

/// Millionths of a dollar as `$12.34`, rounded up.
fn usd(v: &Value) -> String {
    let cents = v.as_u64().unwrap_or(0).div_ceil(10_000);
    format!("${}.{:02}", cents / 100, cents % 100)
}

fn price_summary(p: &Value) -> String {
    let mut out = format!(
        "Price a month: likely {}, at most {}",
        usd(&p["likely"]),
        usd(&p["maximum"])
    );
    if p["current_maximum"].is_u64() && p["current_maximum"] != p["maximum"] {
        let _ = write!(
            out,
            " (now: likely {}, at most {})",
            usd(&p["current_likely"]),
            usd(&p["current_maximum"])
        );
    }
    out.push_str(". Traffic and builds beyond the plan are extra.");
    out
}

/// `scale0 remote price <stack>`.
pub async fn price(reference: &str) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let (id, name) = resolve(&s, reference).await?;
    let p = s
        .call(
            reqwest::Method::GET,
            &format!("/v1/stacks/{id}/price"),
            None,
        )
        .await?;
    if p["billed"] != true {
        let human = format!("{name} runs in your own cloud account: scale0 does not bill it.");
        return Ok(Success::new(p, human));
    }
    let mut human = String::new();
    for l in p["lines"].as_array().map(Vec::as_slice).unwrap_or_default() {
        let note = match (l["solo"].as_str(), l["sleeps"] == true) {
            (Some(server), _) if l["kind"] != "solo" => format!("on {server}"),
            (_, true) => format!("awake {}% of the time", l["awake_percent"]),
            _ => String::new(),
        };
        let _ = writeln!(
            human,
            "{:<9} {:<20} {:<7} x{:<2} likely {:>9}  at most {:>9}  {note}",
            l["kind"].as_str().unwrap_or("?"),
            l["name"].as_str().unwrap_or("?"),
            l["size"].as_str().unwrap_or("?"),
            l["copies"],
            usd(&l["likely"]),
            usd(&l["maximum"]),
        );
    }
    human.push_str(&price_summary(&p));
    Ok(Success::new(p, human))
}

fn bill_text(bill: &Value) -> String {
    let st = &bill["statement"];
    if st.is_null() {
        return "Nothing is billed here.".into();
    }
    let mut out = format!(
        "Since {}: {} so far, about {} by the end of the month. Sleeping saved {}.\n",
        st["month"].as_str().unwrap_or("?"),
        usd(&st["bill"]),
        usd(&st["forecast"]),
        usd(&st["saved_by_sleeping"]),
    );
    for r in st["resources"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let _ = writeln!(
            out,
            "  {:<28} {:<20} {:<7} {:>7.1} h  {:>9}",
            format!(
                "{}/{}",
                r["project"].as_str().unwrap_or("?"),
                r["environment"].as_str().unwrap_or("?")
            ),
            r["resource"].as_str().unwrap_or("?"),
            r["size"].as_str().unwrap_or("?"),
            r["awake_secs"].as_f64().unwrap_or(0.0) / 3600.0,
            usd(&r["cost"]),
        );
    }
    for server in st["solo_servers"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let _ = writeln!(
            out,
            "  Solo server {:<37} {:>9}",
            server["name"].as_str().unwrap_or("?"),
            usd(&server["cost"])
        );
    }
    let cap = &st["cap"];
    if cap["enabled"] != true {
        out.push_str("Spend cap: off.");
    } else if cap["amount"].is_null() {
        out.push_str("Spend cap: none set.");
    } else {
        let _ = write!(
            out,
            "Spend cap: {}{}, {}% used.",
            usd(&cap["amount"]),
            if cap["is_default"] == true {
                " (default)"
            } else {
                ""
            },
            cap["percent"]
        );
        let stopped: Vec<&str> = cap["stopped"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if !stopped.is_empty() {
            let _ = write!(out, " Apps stopped in: {}.", stopped.join(", "));
        }
    }
    out
}

/// `scale0 remote usage`.
pub async fn usage() -> Result<Success, CliError> {
    let s = Session::open().await?;
    let v = s.call(reqwest::Method::GET, "/v1/usage/bill", None).await?;
    let human = bill_text(&v);
    Ok(Success::new(v, human))
}

/// What `scale0 remote cap` was asked.
pub struct CapArgs {
    pub amount: Option<u32>,
    pub default: bool,
    pub off: bool,
    pub on: bool,
    pub order: Vec<String>,
}

/// `scale0 remote cap`.
pub async fn cap(args: CapArgs) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let mut body = serde_json::Map::new();
    if let Some(dollars) = args.amount {
        body.insert("amount_cents".into(), json!(u64::from(dollars) * 100));
    }
    if args.default {
        body.insert("default".into(), json!(true));
    }
    if args.off || args.on {
        body.insert("enabled".into(), json!(args.on));
    }
    if !args.order.is_empty() {
        body.insert("order".into(), json!(args.order));
    }
    let v = if body.is_empty() {
        s.call(reqwest::Method::GET, "/v1/usage/bill", None).await?
    } else {
        s.call(
            reqwest::Method::PUT,
            "/v1/spend-cap",
            Some(Value::Object(body)),
        )
        .await?
    };
    let human = bill_text(&v);
    Ok(Success::new(v, human))
}

/// `scale0 remote down <stack> --confirm <project/env>`.
pub async fn down(
    reference: &str,
    confirm: Option<&str>,
    quiet: bool,
) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let (id, name) = resolve(&s, reference).await?;
    if confirm != Some(name.as_str()) {
        return Err(CliError::new(
            "confirmation_required",
            crate::output::EXIT_CONFIRMATION,
            format!("destroying {name} needs confirmation"),
        )
        .hint(format!("re-run with --confirm {name}")));
    }
    let acc = s
        .call(
            reqwest::Method::POST,
            &format!("/v1/stacks/{id}/down"),
            Some(json!({ "confirm": name })),
        )
        .await?;
    let op = acc["operation_id"].as_str().unwrap_or_default().to_string();
    let done = s.follow(&op, quiet).await?;
    finish(&done, &format!("down {name}"))
}

/// `scale0 remote backup <stack>`.
pub async fn backup(reference: &str, store: Option<&str>) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let (id, name) = resolve(&s, reference).await?;
    let v = s
        .call(
            reqwest::Method::POST,
            &format!("/v1/stacks/{id}/backups"),
            Some(json!({ "store": store })),
        )
        .await?;
    let stores: Vec<&str> = v["stores"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect();
    let human = format!(
        "Backing up {} of {name}. `scale0 remote backups {name}` shows when it is done.",
        stores.join(", ")
    );
    Ok(Success::new(v, human))
}

/// `scale0 remote backups <stack>`.
pub async fn backups(reference: &str) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let (id, name) = resolve(&s, reference).await?;
    let points = s
        .call(
            reqwest::Method::GET,
            &format!("/v1/stacks/{id}/backups"),
            None,
        )
        .await?;
    let mut human = String::new();
    for p in points.as_array().map(Vec::as_slice).unwrap_or_default() {
        let _ = writeln!(
            human,
            "{:<12} {}  {}{}",
            p["store"].as_str().unwrap_or("?"),
            p["id"].as_str().unwrap_or("?"),
            p["taken_at"].as_str().unwrap_or(""),
            if p["complete"] == true {
                ""
            } else {
                " (in progress)"
            }
        );
    }
    if human.is_empty() {
        human = format!(
            "No restore points for {name} yet. `scale0 remote backup {name}` takes one where the platform runs the data."
        );
    }
    Ok(Success::new(
        json!({ "stack": name, "restore_points": points }),
        human.trim_end().to_string(),
    ))
}

/// `scale0 remote restore <stack> <point> --confirm <project/env>`.
pub async fn restore(
    reference: &str,
    store: &str,
    point: &str,
    confirm: Option<&str>,
    quiet: bool,
) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let (id, name) = resolve(&s, reference).await?;
    if confirm != Some(name.as_str()) {
        return Err(CliError::new(
            "confirmation_required",
            crate::output::EXIT_CONFIRMATION,
            format!("restoring {store} of {name} overwrites its data"),
        )
        .hint(format!("re-run with --confirm {name}")));
    }
    let acc = s
        .call(
            reqwest::Method::POST,
            &format!("/v1/stacks/{id}/restore"),
            Some(json!({ "store": store, "point": point, "confirm": name })),
        )
        .await?;
    let op = acc["operation_id"].as_str().unwrap_or_default().to_string();
    let done = s.follow(&op, quiet).await?;
    finish(&done, &format!("restore {store} of {name}"))
}

/// `scale0 remote ps`.
pub async fn ps() -> Result<Success, CliError> {
    let s = Session::open().await?;
    let projects = s.call(reqwest::Method::GET, "/v1/projects", None).await?;
    let mut human = String::new();
    let mut rows = Vec::new();
    for p in projects.as_array().map(Vec::as_slice).unwrap_or_default() {
        let Some(pid) = p["id"].as_str() else {
            continue;
        };
        let d = s
            .call(reqwest::Method::GET, &format!("/v1/projects/{pid}"), None)
            .await?;
        for st in d["stacks"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let name = format!(
                "{}/{}",
                p["name"].as_str().unwrap_or("?"),
                st["env_name"].as_str().unwrap_or("?")
            );
            let _ = writeln!(
                human,
                "{:<28} {:<13} {}",
                name,
                st["status"].as_str().unwrap_or("?"),
                st["live_url"].as_str().unwrap_or("-")
            );
            rows.push(json!({
                "stack": name, "id": st["id"], "status": st["status"], "url": st["live_url"],
            }));
        }
    }
    if rows.is_empty() {
        human.push_str("No stacks.");
    }
    Ok(Success::new(
        json!({ "stacks": rows }),
        human.trim_end().to_string(),
    ))
}

/// Open a local port that reaches a hosted database through the host's proxy.
pub async fn db_connect(reference: &str, store: &str, port: u16) -> Result<Success, CliError> {
    let session = std::sync::Arc::new(Session::open().await?);
    let (id, name) = resolve(&session, reference).await?;
    let path = format!("/v1/stacks/{id}/databases/{store}/tunnel");
    let grants: crate::db_connect::GrantSource = {
        let session = session.clone();
        std::sync::Arc::new(move || {
            let (session, path) = (session.clone(), path.clone());
            Box::pin(async move {
                let v = session.call(reqwest::Method::POST, &path, None).await?;
                let text = |k: &str| {
                    v.get(k)
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .ok_or_else(|| CliError::internal(format!("the grant has no {k}")))
                };
                Ok(crate::db_connect::Grant {
                    url: text("url")?,
                    token: text("token")?,
                    secure: v.get("secure").and_then(Value::as_bool).unwrap_or(false),
                    lifetime: Duration::from_secs(
                        v.get("expires_in").and_then(Value::as_u64).unwrap_or(60),
                    ),
                })
            })
        })
    };
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| CliError::io("open the local port", &e))?;
    let local = listener
        .local_addr()
        .map_err(|e| CliError::io("read the local port", &e))?;
    let stop = tokio_util::sync::CancellationToken::new();
    let on_signal = stop.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        on_signal.cancel();
    });
    eprintln!(
        "Tunnel to {store} of {name} is open on 127.0.0.1:{}.\nConnect with: psql \"host=127.0.0.1 port={} dbname=app user=app\"\nPress Ctrl-C to close it.",
        local.port(),
        local.port()
    );
    crate::db_connect::serve(
        listener,
        crate::db_connect::Options {
            grants,
            require_secure: true,
        },
        stop,
    )
    .await?;
    Ok(Success::new(
        json!({ "closed": true, "port": local.port() }),
        "Tunnel closed.",
    ))
}

/// The last lines of one service of a hosted stack.
/// What each running service and database of a hosted stack uses now.
///
/// # Errors
/// The session, the stack reference or the request failed.
pub async fn metrics(reference: &str) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let (id, name) = resolve(&s, reference).await?;
    let v = s
        .call(
            reqwest::Method::GET,
            &format!("/v1/stacks/{id}/metrics"),
            None,
        )
        .await?;
    let mut human = String::new();
    for m in v.as_array().map(Vec::as_slice).unwrap_or_default() {
        let n = |k: &str| m[k].as_i64().unwrap_or(0);
        let _ = write!(
            human,
            "{:<16} {:<9} cpu {:>4}m  memory {}/{} MiB  restarts {}",
            m["name"].as_str().unwrap_or("?"),
            m["kind"].as_str().unwrap_or("?"),
            n("cpu_millis"),
            n("memory_mib"),
            n("memory_limit_mib"),
            n("restarts"),
        );
        match (m["connections"].as_i64(), m["max_connections"].as_i64()) {
            (Some(c), Some(max)) => {
                let _ = write!(human, "  connections {c}/{max}");
            }
            _ => {
                let _ = write!(human, "  requests {}", n("requests"));
            }
        }
        human.push('\n');
    }
    if human.is_empty() {
        human =
            format!("{name}: nothing is running to measure (sleeping services have no reading).");
    }
    Ok(Success::new(v, human.trim_end().to_string()))
}

/// Which host runs each copy of a hosted stack, and how its standby databases are doing.
///
/// # Errors
/// The session, the stack reference or the request failed.
pub async fn whereabouts(reference: &str) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let (id, name) = resolve(&s, reference).await?;
    let v = s
        .call(
            reqwest::Method::GET,
            &format!("/v1/stacks/{id}/placements"),
            None,
        )
        .await?;
    let mut human = String::new();
    for p in v.as_array().map(Vec::as_slice).unwrap_or_default() {
        let text = |k: &str| p[k].as_str().unwrap_or("?").to_string();
        let _ = write!(
            human,
            "{:<16} {:<9} {:<8} {} ({}){}",
            text("name"),
            text("kind"),
            text("role"),
            text("host"),
            text("zone"),
            if p["healthy"].as_bool() == Some(false) {
                "  not answering"
            } else {
                ""
            },
        );
        if let Some(state) = p["standby_state"].as_str() {
            let _ = write!(human, "  {}", state.replace('_', " "));
        }
        if let Some(lag) = p["lag_seconds"].as_i64() {
            let _ = write!(human, ", {lag} s behind");
        }
        human.push('\n');
    }
    if human.is_empty() {
        human = format!("{name}: nothing is placed on a host.");
    }
    Ok(Success::new(v, human.trim_end().to_string()))
}

/// The builds of a hosted stack's repository: the directory, how each ended, and the last lines
/// of what a failed one wrote.
///
/// # Errors
/// The session, the stack reference or the request failed.
pub async fn builds(reference: &str) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let (id, name) = resolve(&s, reference).await?;
    let v = s
        .call(
            reqwest::Method::GET,
            &format!("/v1/stacks/{id}/builds"),
            None,
        )
        .await?;
    let mut human = String::new();
    for b in v.as_array().map(Vec::as_slice).unwrap_or_default() {
        let dir = b["directory"]
            .as_str()
            .filter(|d| !d.is_empty())
            .unwrap_or(".");
        let _ = write!(
            human,
            "{:<24} {:<10}",
            dir,
            b["state"].as_str().unwrap_or("?")
        );
        if let Some(seconds) = b["seconds"].as_i64() {
            let _ = write!(human, " {seconds} s");
        }
        human.push('\n');
        if b["state"] == "failed" {
            let lines = b["log"].as_array().map(Vec::as_slice).unwrap_or_default();
            for l in &lines[lines.len().saturating_sub(10)..] {
                let _ = writeln!(human, "    {}", l.as_str().unwrap_or(""));
            }
        }
    }
    if human.is_empty() {
        human = format!("{name} has not built anything.");
    }
    Ok(Success::new(v, human.trim_end().to_string()))
}

pub async fn logs(reference: &str, service: Option<&str>, lines: u32) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let (id, name) = resolve(&s, reference).await?;
    let mut path = format!("/v1/stacks/{id}/logs?lines={lines}");
    if let Some(service) = service {
        let _ = write!(path, "&service={service}");
    }
    let v = s.call(reqwest::Method::GET, &path, None).await?;
    let mut human = String::new();
    for l in v["lines"].as_array().map(Vec::as_slice).unwrap_or_default() {
        let _ = writeln!(human, "{}", l["text"].as_str().unwrap_or(""));
    }
    if human.is_empty() {
        human = format!("{name} has written nothing yet.");
    }
    Ok(Success::new(v, human.trim_end().to_string()))
}

/// The organization's Solo servers.
pub async fn solo_list() -> Result<Success, CliError> {
    let s = Session::open().await?;
    let v = s
        .call(reqwest::Method::GET, "/v1/solo-servers", None)
        .await?;
    let mut human = String::new();
    for server in v.as_array().map(Vec::as_slice).unwrap_or_default() {
        let number = |k: &str| server[k].as_u64().unwrap_or(0);
        let _ = writeln!(
            human,
            "{:<20} {:>2} GiB  ${}/month  {}  {} MiB free",
            server["name"].as_str().unwrap_or("?"),
            number("gib"),
            number("monthly_cents") / 100,
            if server["ready"] == true {
                "ready"
            } else {
                "starting"
            },
            number("free_mib"),
        );
    }
    if human.is_empty() {
        human = "You have no Solo servers.".into();
    }
    Ok(Success::new(v, human.trim_end().to_string()))
}

/// Buys a Solo server.
pub async fn solo_create(name: &str, gib: u32) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let v = s
        .call(
            reqwest::Method::POST,
            "/v1/solo-servers",
            Some(json!({ "name": name, "gib": gib })),
        )
        .await?;
    let human = format!(
        "Server `{name}` ({gib} GiB) ordered at ${}/month. It takes a few minutes to start. \
         Put a service on it with `scale0 remote place <stack> <service> {name}`.",
        v["monthly_cents"].as_u64().unwrap_or(0) / 100
    );
    Ok(Success::new(v, human))
}

/// Returns a Solo server by name.
pub async fn solo_remove(name: &str) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let v = s
        .call(reqwest::Method::GET, "/v1/solo-servers", None)
        .await?;
    let id = v
        .as_array()
        .into_iter()
        .flatten()
        .find(|server| server["name"] == name)
        .and_then(|server| server["id"].as_str())
        .ok_or_else(|| {
            CliError::new(
                "not_found",
                crate::output::EXIT_USAGE,
                format!("you have no server called `{name}`"),
            )
        })?;
    s.call(
        reqwest::Method::DELETE,
        &format!("/v1/solo-servers/{id}"),
        None,
    )
    .await?;
    Ok(Success::new(
        json!({ "removed": name }),
        format!("Server `{name}` returned. Billing for it has stopped."),
    ))
}

/// The id of the organization's server of this name.
async fn server_id(s: &Session, name: &str) -> Result<String, CliError> {
    let v = s
        .call(reqwest::Method::GET, "/v1/solo-servers", None)
        .await?;
    v.as_array()
        .into_iter()
        .flatten()
        .find(|server| server["name"] == name)
        .and_then(|server| server["id"].as_str())
        .map(str::to_string)
        .ok_or_else(|| {
            CliError::new(
                "not_found",
                crate::output::EXIT_USAGE,
                format!("you have no server called `{name}`"),
            )
        })
}

/// `scale0 remote solo backup <name>`.
pub async fn solo_backup(name: &str) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let id = server_id(&s, name).await?;
    let v = s
        .call(
            reqwest::Method::POST,
            &format!("/v1/solo-servers/{id}/backups"),
            None,
        )
        .await?;
    let human = format!(
        "Backing up everything on `{name}` as {}. `scale0 remote solo backups {name}` shows when it is done.",
        v["id"].as_str().unwrap_or("?")
    );
    Ok(Success::new(v, human))
}

/// `scale0 remote solo backups <name>`.
pub async fn solo_backups(name: &str) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let id = server_id(&s, name).await?;
    let v = s
        .call(
            reqwest::Method::GET,
            &format!("/v1/solo-servers/{id}/backups"),
            None,
        )
        .await?;
    let mut human = String::from("On this server:\n");
    for item in v["items"].as_array().into_iter().flatten() {
        let _ = writeln!(
            human,
            "  {:<40} {}",
            item["name"].as_str().unwrap_or("?"),
            item["backed_up_at"]
                .as_str()
                .unwrap_or("no good backup yet"),
        );
    }
    human.push_str("Server backups:\n");
    for b in v["backups"].as_array().into_iter().flatten() {
        let n = |k: &str| b[k].as_u64().unwrap_or(0);
        let _ = writeln!(
            human,
            "  {}  {}  {} of {} done, {} failed",
            b["id"].as_str().unwrap_or("?"),
            b["created_at"].as_str().unwrap_or(""),
            n("done"),
            n("items"),
            n("failed"),
        );
    }
    if let Some(stage) = v["restore"]["stage"].as_str() {
        let _ = writeln!(
            human,
            "Last restore: {stage} {}",
            v["restore"]["detail"].as_str().unwrap_or("")
        );
    }
    Ok(Success::new(v, human.trim_end().to_string()))
}

/// `scale0 remote solo restore <name> --confirm <name>`.
pub async fn solo_restore(
    name: &str,
    backup: Option<&str>,
    accept_missing: bool,
    confirm: Option<&str>,
) -> Result<Success, CliError> {
    if confirm != Some(name) {
        return Err(CliError::new(
            "confirmation_required",
            crate::output::EXIT_CONFIRMATION,
            format!(
                "restoring `{name}` replaces its host: everything on it is overwritten, and what was written after the backup is lost"
            ),
        )
        .hint(format!("re-run with --confirm {name}")));
    }
    let s = Session::open().await?;
    let id = server_id(&s, name).await?;
    s.call(
        reqwest::Method::POST,
        &format!("/v1/solo-servers/{id}/restore"),
        Some(json!({ "backup": backup, "confirm": name, "accept_missing": accept_missing })),
    )
    .await?;
    Ok(Success::new(
        json!({ "restoring": name }),
        format!(
            "Restoring `{name}` onto a new host. Its apps are stopped until the data is back. \
             `scale0 remote solo backups {name}` shows how far it is."
        ),
    ))
}

/// Writes where a service runs into the stack's config; the next deploy moves it.
pub async fn place(reference: &str, service: &str, server: &str) -> Result<Success, CliError> {
    let s = Session::open().await?;
    let (id, name) = resolve(&s, reference).await?;
    let server = (server != "shared").then_some(server);
    s.call(
        reqwest::Method::PUT,
        &format!("/v1/stacks/{id}/placement"),
        Some(json!({ "service": service, "server": server })),
    )
    .await?;
    let target = server.unwrap_or("the shared fleet");
    Ok(Success::new(
        json!({ "stack": id, "service": service, "server": server }),
        format!(
            "`{service}` is set to run on {target}. Apply it with `scale0 remote up {name}`; a \
             database is then moved, with the environment's services stopped meanwhile."
        ),
    ))
}

/// Requests the fleet had no room for, with the reason and how each ended.
pub async fn waitlist() -> Result<Success, CliError> {
    let s = Session::open().await?;
    let v = s.call(reqwest::Method::GET, "/v1/waitlist", None).await?;
    let mut human = String::new();
    for w in v.as_array().map(Vec::as_slice).unwrap_or_default() {
        let _ = writeln!(
            human,
            "{}/{}  {}  {}",
            w["project"].as_str().unwrap_or("?"),
            w["environment"].as_str().unwrap_or("?"),
            w["state"].as_str().unwrap_or("?"),
            w["reason"].as_str().unwrap_or("")
        );
    }
    if human.is_empty() {
        human = "Nothing has waited for room.".into();
    }
    Ok(Success::new(v, human.trim_end().to_string()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn dba004_an_api_key_signs_in_without_a_person() {
        let key = Some("s0_abc".to_string());
        assert_eq!(
            super::keyed(key.clone(), Some("http://localhost:8180/".to_string())),
            Some(("http://localhost:8180".to_string(), "s0_abc".to_string()))
        );
        assert_eq!(
            super::keyed(key, None).map(|(url, _)| url),
            Some("https://api.scale0.dev".to_string())
        );
        assert_eq!(super::keyed(Some("something-else".to_string()), None), None);
        assert_eq!(super::keyed(None, None), None);
    }
}
