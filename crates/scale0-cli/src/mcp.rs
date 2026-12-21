// SPDX-License-Identifier: Apache-2.0
//! `scale0 mcp`: a Model Context Protocol server over stdio for AI coding agents.
//!
//! It holds no cloud credentials and provisions nothing: every tool is a call to the control
//! plane, which decides what an agent may do. It accepts only an API key, never the signed-in
//! user's session, so it can never approve its own requests.

use crate::output::{CliError, EXIT_USAGE};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const PROTOCOL_VERSION: &str = "2025-06-18";

/// An error answer of the control plane.
#[derive(Debug)]
pub struct Failure {
    pub code: String,
    pub detail: String,
}

impl Failure {
    fn new(code: &str, detail: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            detail: detail.into(),
        }
    }
}

/// The part of the control plane the tools use.
pub trait ControlPlane {
    async fn get(&self, path: &str) -> Result<Value, Failure>;
    async fn post(&self, path: &str, body: Value) -> Result<Value, Failure>;
}

struct Http {
    client: reqwest::Client,
    api: String,
    key: String,
}

impl Http {
    async fn send(&self, request: reqwest::RequestBuilder) -> Result<Value, Failure> {
        let response = request
            .bearer_auth(&self.key)
            .header("x-scale0-client", "mcp")
            .send()
            .await
            .map_err(|e| Failure::new("control_plane_unreachable", e.to_string()))?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(body);
        }
        Err(Failure::new(
            body["code"].as_str().unwrap_or("api_error"),
            body["detail"].as_str().unwrap_or("request failed"),
        ))
    }
}

impl ControlPlane for Http {
    async fn get(&self, path: &str) -> Result<Value, Failure> {
        self.send(self.client.get(format!("{}{path}", self.api)))
            .await
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value, Failure> {
        self.send(self.client.post(format!("{}{path}", self.api)).json(&body))
            .await
    }
}

fn tool(name: &str, description: &str, argument: Option<(&str, &str)>) -> Value {
    let (properties, required) = match argument {
        Some((arg, what)) => (
            json!({ arg: { "type": "string", "description": what } }),
            json!([arg]),
        ),
        None => (json!({}), json!([])),
    };
    json!({
        "name": name,
        "description": description,
        "inputSchema": { "type": "object", "properties": properties, "required": required },
    })
}

fn tools() -> Value {
    let env = Some(("environment", "`project/env`, e.g. `shop/preview`"));
    json!([
        tool(
            "list_environments",
            "Every environment with its status and URL.",
            None
        ),
        tool(
            "environment_status",
            "Services, databases, estimated hourly cost and recent deploys of one environment.",
            env
        ),
        tool(
            "deploy",
            "Deploy an environment. Production needs a person's approval.",
            env
        ),
        tool(
            "destroy",
            "Destroy an environment and its data. Always needs a person's approval.",
            env
        ),
        tool(
            "operation_status",
            "Status and error of a deploy or destroy.",
            Some(("operation_id", "the id returned by deploy or destroy"))
        ),
        json!({
            "name": "logs",
            "description": "The last lines a service wrote (oldest first, at most 500). Read only.",
            "inputSchema": { "type": "object", "required": ["environment"], "properties": {
                "environment": { "type": "string", "description": "`project/env`, e.g. `shop/preview`" },
                "service": { "type": "string", "description": "the service's name; optional when there is one" },
                "lines": { "type": "integer", "description": "how many lines, default 100" },
            } },
        }),
        tool(
            "diagnose",
            "Why an environment is not working: the failed deploy, services that are down with their last lines, and what to do. Read only.",
            env
        ),
    ])
}

async fn environments<C: ControlPlane>(api: &C) -> Result<Vec<(String, Value)>, Failure> {
    let projects = api.get("/v1/projects").await?;
    let mut out = Vec::new();
    for p in projects.as_array().map(Vec::as_slice).unwrap_or_default() {
        let (Some(id), Some(name)) = (p["id"].as_str(), p["name"].as_str()) else {
            continue;
        };
        let detail = api.get(&format!("/v1/projects/{id}")).await?;
        for s in detail["stacks"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let reference = format!("{name}/{}", s["env_name"].as_str().unwrap_or("?"));
            out.push((reference, s.clone()));
        }
    }
    Ok(out)
}

fn argument<'a>(arguments: &'a Value, name: &str) -> Result<&'a str, Failure> {
    arguments[name]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| Failure::new("invalid_argument", format!("`{name}` is required")))
}

async fn stack_id<C: ControlPlane>(api: &C, reference: &str) -> Result<String, Failure> {
    environments(api)
        .await?
        .into_iter()
        .find(|(r, _)| r == reference)
        .and_then(|(_, s)| s["id"].as_str().map(str::to_string))
        .ok_or_else(|| Failure::new("not_found", format!("no environment `{reference}`")))
}

async fn call_tool<C: ControlPlane>(
    api: &C,
    name: &str,
    arguments: &Value,
) -> Result<Value, Failure> {
    match name {
        "list_environments" => Ok(Value::Array(
            environments(api)
                .await?
                .into_iter()
                .map(|(r, s)| {
                    json!({ "environment": r, "status": s["status"], "mode": s["mode"], "url": s["live_url"] })
                })
                .collect(),
        )),
        "environment_status" => {
            let id = stack_id(api, argument(arguments, "environment")?).await?;
            api.get(&format!("/v1/stacks/{id}/services")).await
        }
        "deploy" => {
            let id = stack_id(api, argument(arguments, "environment")?).await?;
            api.post(&format!("/v1/stacks/{id}/up"), Value::Null).await
        }
        "destroy" => {
            let reference = argument(arguments, "environment")?;
            let id = stack_id(api, reference).await?;
            // The typed confirmation names the target; the person's approval is the real gate.
            api.post(
                &format!("/v1/stacks/{id}/down"),
                json!({ "confirm": reference }),
            )
            .await
        }
        "logs" => {
            let id = stack_id(api, argument(arguments, "environment")?).await?;
            let mut query = Vec::new();
            if let Some(service) = arguments["service"].as_str().filter(|s| !s.is_empty()) {
                if !service
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(Failure::new("invalid_argument", "not a service name"));
                }
                query.push(format!("service={service}"));
            }
            if let Some(lines) = arguments["lines"].as_u64() {
                query.push(format!("lines={}", lines.min(500)));
            }
            let query = if query.is_empty() {
                String::new()
            } else {
                format!("?{}", query.join("&"))
            };
            api.get(&format!("/v1/stacks/{id}/logs{query}")).await
        }
        "diagnose" => {
            let id = stack_id(api, argument(arguments, "environment")?).await?;
            api.get(&format!("/v1/stacks/{id}/diagnosis")).await
        }
        "operation_status" => {
            let id = argument(arguments, "operation_id")?;
            if !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
                return Err(Failure::new("invalid_argument", "not an operation id"));
            }
            api.get(&format!("/v1/operations/{id}")).await
        }
        other => Err(Failure::new("unknown_tool", format!("no tool `{other}`"))),
    }
}

/// Answer one JSON-RPC message; notifications get no answer.
pub async fn handle<C: ControlPlane>(api: &C, line: &str) -> Option<Value> {
    let error = |id: &Value, code: i64, message: &str| {
        Some(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }))
    };
    let Ok(message) = serde_json::from_str::<Value>(line) else {
        return error(&Value::Null, -32700, "parse error");
    };
    let id = message.get("id")?;
    let params = &message["params"];
    let result = match message["method"].as_str() {
        Some("initialize") => json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "scale0", "version": env!("CARGO_PKG_VERSION") },
        }),
        Some("ping") => json!({}),
        Some("tools/list") => json!({ "tools": tools() }),
        Some("tools/call") => {
            let name = params["name"].as_str().unwrap_or_default();
            let (text, failed) = match call_tool(api, name, &params["arguments"]).await {
                Ok(v) => (v.to_string(), false),
                Err(f) => (format!("{}: {}", f.code, f.detail), true),
            };
            json!({ "content": [{ "type": "text", "text": text }], "isError": failed })
        }
        _ => return error(id, -32601, "method not found"),
    };
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

/// `scale0 mcp`: serve on stdio until it closes, or over HTTP on a loopback address (`http`).
pub async fn serve(api_url: &str, http: Option<std::net::SocketAddr>) -> Result<(), CliError> {
    if http.is_some_and(|a| !a.ip().is_loopback()) {
        return Err(CliError::new(
            "loopback_only",
            EXIT_USAGE,
            "--http takes a loopback address such as 127.0.0.1:7373",
        ));
    }
    let key = std::env::var("SCALE0_API_KEY")
        .ok()
        .filter(|k| k.starts_with("s0_"))
        .ok_or_else(|| {
            CliError::new(
                "api_key_required",
                EXIT_USAGE,
                "SCALE0_API_KEY must hold an API key",
            )
            .hint("create a key for an AI agent in the dashboard under Settings, API keys")
        })?;
    let api = Http {
        client: reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| CliError::internal(e.to_string()))?,
        api: api_url.trim_end_matches('/').to_string(),
        key,
    };
    if let Some(address) = http {
        return serve_http(&api, address).await;
    }
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|e| CliError::io("read the request", &e))?
    {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = handle(&api, &line).await {
            let mut out = response.to_string();
            out.push('\n');
            stdout
                .write_all(out.as_bytes())
                .await
                .map_err(|e| CliError::io("write the response", &e))?;
            stdout
                .flush()
                .await
                .map_err(|e| CliError::io("write the response", &e))?;
        }
    }
    Ok(())
}

async fn serve_http(api: &Http, address: std::net::SocketAddr) -> Result<(), CliError> {
    let token = match std::env::var("SCALE0_MCP_TOKEN") {
        Ok(t) if t.len() >= 16 => t,
        Ok(_) => {
            return Err(CliError::new(
                "weak_token",
                EXIT_USAGE,
                "SCALE0_MCP_TOKEN needs at least 16 characters",
            ));
        }
        Err(_) => {
            let mut random = [0u8; 24];
            getrandom::fill(&mut random).map_err(|e| CliError::internal(e.to_string()))?;
            let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
            eprintln!("MCP bearer token for this run: {token}");
            token
        }
    };
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|e| CliError::io("listen", &e))?;
    eprintln!("serving MCP at http://{address}/mcp");
    crate::mcp_http::serve(listener, api, &token)
        .await
        .map_err(|e| CliError::io("serve", &e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake {
        posts: Mutex<Vec<(String, Value)>>,
        refuse: bool,
    }

    impl ControlPlane for Fake {
        async fn get(&self, path: &str) -> Result<Value, Failure> {
            Ok(match path {
                "/v1/projects" => json!([{ "id": "p1", "name": "shop" }]),
                "/v1/projects/p1" => {
                    json!({ "stacks": [{ "id": "s1", "env_name": "dev", "status": "running" }] })
                }
                other => json!({ "path": other }),
            })
        }

        async fn post(&self, path: &str, body: Value) -> Result<Value, Failure> {
            if self.refuse {
                return Err(Failure::new("approval_required", "a person must approve"));
            }
            if let Ok(mut p) = self.posts.lock() {
                p.push((path.to_string(), body));
            }
            Ok(json!({ "operation_id": "o1" }))
        }
    }

    async fn rpc(api: &Fake, method: &str, params: Value) -> Value {
        let line = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        handle(api, &line.to_string()).await.unwrap_or_default()
    }

    fn text(response: &Value) -> &str {
        response["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn protocol_basics() {
        let api = Fake::default();
        let init = rpc(&api, "initialize", json!({})).await;
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL_VERSION);
        let list = rpc(&api, "tools/list", json!({})).await;
        assert_eq!(list["result"]["tools"].as_array().map(Vec::len), Some(7));
        let note = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(handle(&api, note).await.is_none());
        let bad = handle(&api, "{").await.unwrap_or_default();
        assert_eq!(bad["error"]["code"], -32700);
        assert_eq!(rpc(&api, "nope", json!({})).await["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn tools_call_the_control_plane() {
        let api = Fake::default();
        let listed = rpc(&api, "tools/call", json!({ "name": "list_environments" })).await;
        assert!(text(&listed).contains("shop/dev"));
        let args = json!({ "name": "destroy", "arguments": { "environment": "shop/dev" } });
        let done = rpc(&api, "tools/call", args).await;
        assert_eq!(done["result"]["isError"], false);
        let posts = api.posts.lock().map(|p| p.clone()).unwrap_or_default();
        assert_eq!(
            posts,
            [(
                "/v1/stacks/s1/down".to_string(),
                json!({ "confirm": "shop/dev" })
            )]
        );
    }

    #[tokio::test]
    async fn mcp007_logs_and_diagnosis_only_read() {
        let api = Fake::default();
        let ask = |name: &str, arguments: Value| json!({ "name": name, "arguments": arguments });
        let one = rpc(
            &api,
            "tools/call",
            ask(
                "logs",
                json!({ "environment": "shop/dev", "service": "web", "lines": 100000 }),
            ),
        )
        .await;
        assert!(
            text(&one).contains("/v1/stacks/s1/logs?service=web&lines=500"),
            "{one}"
        );
        let plain = rpc(
            &api,
            "tools/call",
            ask("logs", json!({ "environment": "shop/dev" })),
        )
        .await;
        assert!(text(&plain).contains("/v1/stacks/s1/logs\""), "{plain}");
        let why = rpc(
            &api,
            "tools/call",
            ask("diagnose", json!({ "environment": "shop/dev" })),
        )
        .await;
        assert!(text(&why).contains("/v1/stacks/s1/diagnosis"), "{why}");
        for bad in [
            ask(
                "logs",
                json!({ "environment": "shop/dev", "service": "../x?y=1" }),
            ),
            ask("logs", json!({ "environment": "shop/none" })),
            ask("diagnose", json!({})),
        ] {
            assert_eq!(
                rpc(&api, "tools/call", bad).await["result"]["isError"],
                true
            );
        }
        assert!(api.posts.lock().map(|p| p.is_empty()).unwrap_or(false));
    }

    #[tokio::test]
    async fn refusals_and_bad_input_are_tool_errors() {
        let api = Fake {
            refuse: true,
            ..Fake::default()
        };
        let args = json!({ "name": "deploy", "arguments": { "environment": "shop/dev" } });
        let refused = rpc(&api, "tools/call", args).await;
        assert_eq!(refused["result"]["isError"], true);
        assert!(text(&refused).starts_with("approval_required"));
        for params in [
            json!({ "name": "deploy", "arguments": { "environment": "shop/none" } }),
            json!({ "name": "operation_status", "arguments": { "operation_id": "../connections" } }),
            json!({ "name": "unknown" }),
        ] {
            assert_eq!(
                rpc(&api, "tools/call", params).await["result"]["isError"],
                true
            );
        }
    }
}
