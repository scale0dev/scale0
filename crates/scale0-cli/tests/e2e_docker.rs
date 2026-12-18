use bollard::Docker;
use bollard::query_parameters::{
    ListContainersOptionsBuilder, ListNetworksOptionsBuilder, ListVolumesOptionsBuilder,
};
use reqwest::Client;
use scale0_agent::{AgentEngine, spawn_agent_server};
use scale0_cli::{Commands, EnvCommands, execute_command, start_port_forward};
use scale0_mcp::{McpContext, handle_rpc_line};
use scale0_proxy::{
    AcmeChallengeStore, ActivityTracker, AgentGrpcBackend, ProxyConfig, ReverseProxy, RouteState,
    RouterState, spawn_http_proxy, spawn_idle_reaper,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

fn app_toml(stack_name: &str, version_tag: &str) -> String {
    // Node.js app verifying injected DATABASE_URL + REDIS_URL, logging a secret (redacted in logs),
    // exposing /health, /deps, and streaming /events SSE, with clean SIGTERM shutdown.
    let script = format!(
        "const http=require('http'),net=require('net');\
console.log('BOOT version={version_tag} secret='+process.env.API_SECRET_TOKEN);\
function pingTcp(host,port,payload,expect){{\
return new Promise((res,rej)=>{{\
const s=net.connect(port,host,()=>{{if(payload)s.write(payload);else{{s.destroy();res('TCP_OK');}}}});\
s.setTimeout(1500,()=>{{s.destroy();rej('timeout');}});\
s.on('data',d=>{{const t=d.toString();s.destroy();res(t.includes(expect)?expect:t);}});\
s.on('error',e=>rej(String(e)));\
}});\
}}\
const NL=String.fromCharCode(10),CRLF=String.fromCharCode(13,10);\
const srv=http.createServer(async(req,res)=>{{\
if(req.url==='/health'){{res.writeHead(200);res.end('ok');return;}}\
if(req.url==='/events'){{res.writeHead(200,{{'content-type':'text/event-stream','cache-control':'no-cache'}});res.write('data: hello'+NL+NL);const iv=setInterval(()=>res.write('data: tick'+NL+NL),300);req.on('close',()=>clearInterval(iv));return;}}\
if(req.url==='/deps'){{try{{const pg=await pingTcp('postgres.internal',5432,null,'TCP_OK');const rd=await pingTcp('redis.internal',6379,'PING'+CRLF,'+PONG');res.writeHead(200,{{'content-type':'application/json'}});res.end(JSON.stringify({{version:'{version_tag}',postgres:pg,redis:rd,has_db_url:Boolean(process.env.DATABASE_URL),has_redis_url:Boolean(process.env.REDIS_URL)}}));}}catch(e){{res.writeHead(500);res.end(String(e));}}return;}}\
res.writeHead(200);res.end('{version_tag}');\
}});\
srv.listen(3000,'0.0.0.0',()=>console.log('LISTENING 3000'));\
process.on('SIGTERM',()=>{{srv.closeAllConnections?.();srv.close(()=>process.exit(0));}});"
    );
    let quoted_script = serde_json::to_string(&script).unwrap_or_else(|_| "\"\"".into());

    format!(
        r#"name = "{stack_name}"
provider = "local"
mode = "eco"

[environments.staging]
mode = "eco"

[environments.prod]
mode = "prod"

[services.postgres]
version = "18"

[services.redis]
enabled = true

[services.web]
port = 3000
size = "small"
healthcheck = "/health"
grace_period = "3s"
command = ["node", "-e", {quoted_script}]

[services.web.scaling]
min = 0
max = 3
idle_timeout = "700ms"
"#
    )
}

async fn wait_for_sleeping(
    router: &RouterState,
    route_key: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if matches!(
            router.load().get(route_key).map(|r| &r.state),
            Some(RouteState::Sleeping)
        ) {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for route '{route_key}' to sleep").into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn full_local_docker_e2e_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stack_name = format!("e2e-{suffix}");
    let dir = std::env::temp_dir().join(format!("scale0-{stack_name}"));
    tokio::fs::create_dir_all(&dir).await?;

    // 1. scale0 init + write v1 stack config (App + PG 18 + Redis)
    let init_res = execute_command(
        &dir,
        Commands::Init {
            name: Some(stack_name.clone()),
            provider: "local".into(),
            template: None,
            templates_dir: None,
        },
        None,
    )
    .await?;
    assert_eq!(init_res["initialized"], true);
    tokio::fs::write(dir.join("scale0.toml"), app_toml(&stack_name, "v1")).await?;

    // 2. scale0 env set (AES-256-GCM)
    let secret_val = "super-secret-e2e-999";
    execute_command(
        &dir,
        Commands::Env {
            action: EnvCommands::Set {
                env: "staging".into(),
                pairs: vec![format!("API_SECRET_TOKEN={secret_val}")],
            },
        },
        None,
    )
    .await?;

    // 3. Spin up scale0-agent gRPC server + scale0-proxy HTTP + stream-aware idle reaper
    let cancel = CancellationToken::new();
    let agent_engine = AgentEngine::new()?;
    let (agent_addr, agent_h) =
        spawn_agent_server("127.0.0.1:0".parse()?, agent_engine, cancel.clone()).await?;

    let router = RouterState::new();
    let tracker = Arc::new(ActivityTracker::new());
    let backend = Arc::new(AgentGrpcBackend::new(format!("http://{agent_addr}")));
    let reaper_h = spawn_idle_reaper(
        router.clone(),
        Arc::clone(&tracker),
        backend.clone(),
        Duration::from_millis(100),
        cancel.clone(),
    );
    let proxy = Arc::new(ReverseProxy::new(
        router.clone(),
        Arc::clone(&tracker),
        backend,
        AcmeChallengeStore::new(),
        ProxyConfig::default(),
    ));
    let (proxy_addr, proxy_h) =
        spawn_http_proxy("127.0.0.1:0".parse()?, proxy.clone(), cancel.clone()).await?;

    // 4. scale0 up (v1) with Proxy RouterState wired
    let up_v1 = execute_command(
        &dir,
        Commands::Up {
            env: "staging".into(),
            provider: Some("local".into()),
            force: false,
        },
        Some(&router),
    )
    .await?;
    assert_eq!(up_v1["release"], 1);

    let host_header = format!("web--{stack_name}--staging.scale0.app");
    let http = Client::builder().timeout(Duration::from_secs(10)).build()?;
    let proxy_base = format!("http://{proxy_addr}");

    // Verify live HTTP routing through scale0-proxy + PG18 + Redis connectivity
    let deps_resp = http
        .get(format!("{proxy_base}/deps"))
        .header("host", &host_header)
        .send()
        .await?;
    assert_eq!(deps_resp.status(), reqwest::StatusCode::OK);
    let deps_json: Value = deps_resp.json().await?;
    assert_eq!(deps_json["version"], "v1");
    assert_eq!(deps_json["postgres"], "TCP_OK");
    assert_eq!(deps_json["redis"], "+PONG");
    assert_eq!(deps_json["has_db_url"], true);
    assert_eq!(deps_json["has_redis_url"], true);

    // Verify logs redact secret value
    let logs_out = execute_command(
        &dir,
        Commands::Logs {
            service: Some("web".into()),
            env: "staging".into(),
            lines: 50,
            grep: Some("BOOT".into()),
        },
        None,
    )
    .await?;
    let log_str = serde_json::to_string(&logs_out)?;
    assert!(log_str.contains("[REDACTED]") && !log_str.contains(secret_val));

    // Verify port-forward to internal Redis from Windows host
    let pf = start_port_forward(&dir, "staging", "redis", "0:6379").await?;
    let mut pf_sock = TcpStream::connect(pf.local_addr).await?;
    pf_sock.write_all(b"PING\r\n").await?;
    let mut pf_buf = [0_u8; 32];
    let n = pf_sock.read(&mut pf_buf).await?;
    assert!(String::from_utf8_lossy(&pf_buf[..n]).contains("+PONG"));
    drop(pf_sock);
    pf.stop().await;

    // 5. Idle sleep -> $0.00/hr compute
    let route_key = format!("{stack_name}/web");
    wait_for_sleeping(&router, &route_key, Duration::from_secs(6)).await?;
    let cost_sleep = execute_command(
        &dir,
        Commands::Cost {
            env: "staging".into(),
        },
        None,
    )
    .await?;
    assert_eq!(cost_sleep["compute_hourly_usd"], 0.0);

    // 6. 20-request concurrent cold-wake burst -> 0 errors, exactly 1 cold wake
    let mut burst = Vec::new();
    for _ in 0..20 {
        let c = http.clone();
        let u = proxy_base.clone();
        let h = host_header.clone();
        burst.push(tokio::spawn(async move {
            let r = c.get(u).header("host", h).send().await?;
            let status = r.status();
            let text = r.text().await?;
            Ok::<_, reqwest::Error>((status, text))
        }));
    }
    for task in burst {
        let (st, txt) = task.await??;
        assert_eq!(st, reqwest::StatusCode::OK);
        assert_eq!(txt, "v1");
    }
    assert_eq!(proxy.metrics_snapshot().cold_wakes_total, 1);

    // 7. Active SSE stream prevents premature sleep past idle_timeout (700ms)
    let sse_resp = http
        .get(format!("{proxy_base}/events"))
        .header("host", &host_header)
        .send()
        .await?;
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    assert!(
        matches!(
            router.load().get(&route_key).map(|r| &r.state),
            Some(RouteState::Active { .. })
        ),
        "active SSE stream must prevent idle sleep"
    );
    drop(sse_resp);
    // Once SSE closes, idle reaper puts container to sleep after idle_timeout
    wait_for_sleeping(&router, &route_key, Duration::from_secs(6)).await?;

    // Wake once cleanly before blue/green load test
    let wake_one = http
        .get(format!("{proxy_base}/"))
        .header("host", &host_header)
        .send()
        .await?;
    assert_eq!(wake_one.status(), reqwest::StatusCode::OK);

    // 8. Zero-downtime v1 -> v2 blue/green deploy under continuous concurrent HTTP load
    tokio::fs::write(dir.join("scale0.toml"), app_toml(&stack_name, "v2")).await?;
    let stop_load = Arc::new(AtomicBool::new(false));
    let failed_reqs = Arc::new(AtomicUsize::new(0));
    let saw_v2 = Arc::new(AtomicBool::new(false));

    let sl = Arc::clone(&stop_load);
    let fl = Arc::clone(&failed_reqs);
    let sv2 = Arc::clone(&saw_v2);
    let lc = http.clone();
    let lu = proxy_base.clone();
    let lh = host_header.clone();
    let load_task = tokio::spawn(async move {
        while !sl.load(Ordering::Relaxed) {
            match lc.get(&lu).header("host", &lh).send().await {
                Ok(resp) if resp.status() == reqwest::StatusCode::OK => {
                    if let Ok(txt) = resp.text().await
                        && txt == "v2"
                    {
                        sv2.store(true, Ordering::Relaxed);
                    }
                }
                _ => {
                    fl.fetch_add(1, Ordering::Relaxed);
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    });

    let up_v2 = execute_command(
        &dir,
        Commands::Up {
            env: "staging".into(),
            provider: Some("local".into()),
            force: false,
        },
        Some(&router),
    )
    .await?;
    assert_eq!(up_v2["release"], 2);
    tokio::time::sleep(Duration::from_millis(200)).await;
    stop_load.store(true, Ordering::Relaxed);
    load_task.await?;
    assert_eq!(
        failed_reqs.load(Ordering::SeqCst),
        0,
        "zero dropped requests during v1->v2 deploy"
    );
    assert!(saw_v2.load(Ordering::SeqCst), "traffic transitioned to v2");

    // 9. Instant rollback v1
    let rb = execute_command(
        &dir,
        Commands::Rollback {
            version: "v1".into(),
            env: "staging".into(),
        },
        Some(&router),
    )
    .await?;
    assert_eq!(rb["rolled_back_to"], 1);
    let post_rb = http
        .get(format!("{proxy_base}/"))
        .header("host", &host_header)
        .send()
        .await?
        .text()
        .await?;
    assert_eq!(post_rb, "v1");

    // 10. MCP JSON-RPC tool invocations + prod lock verification
    let mcp_ctx = McpContext::from_dir(&dir, "staging");
    let mcp_status: Value = serde_json::from_str(
        &handle_rpc_line(
            &mcp_ctx,
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scale0_status","arguments":{"env":"staging"}}})
                .to_string(),
        )
        .await
        .ok_or("mcp_status missing")?,
    )?;
    assert_eq!(mcp_status["result"]["structuredContent"]["deployed"], true);

    let mcp_logs = handle_rpc_line(
        &mcp_ctx,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scale0_logs","arguments":{"service":"web","env":"staging"}}})
            .to_string(),
    )
    .await
    .ok_or("mcp_logs missing")?;
    assert!(mcp_logs.contains("[REDACTED]") && !mcp_logs.contains(secret_val));

    let mcp_sb: Value = serde_json::from_str(
        &handle_rpc_line(
            &mcp_ctx,
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scale0_sandbox_run","arguments":{"image":"alpine:latest","cmd":["echo","sb-ok"],"egress":"none"}}})
                .to_string(),
        )
        .await
        .ok_or("mcp_sandbox missing")?,
    )?;
    assert!(
        mcp_sb["result"]["structuredContent"]["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("sb-ok")
    );

    let mcp_prod_block: Value = serde_json::from_str(
        &handle_rpc_line(
            &mcp_ctx,
            &json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"scale0_destroy","arguments":{"env":"prod","force":false}}})
                .to_string(),
        )
        .await
        .ok_or("mcp_prod_block missing")?,
    )?;
    assert_eq!(mcp_prod_block["error"]["data"]["code"], "PROD_LOCKED");

    // 11. Stop proxy/agent/reaper cleanly, then scale0 down -> zero leftover containers/networks/volumes
    cancel.cancel();
    let _ = proxy_h.await;
    let _ = reaper_h.await;
    let _ = agent_h.await;

    let down_res = execute_command(
        &dir,
        Commands::Down {
            env: "staging".into(),
            force: false,
        },
        None,
    )
    .await?;
    assert_eq!(down_res["destroyed"], true);

    let docker = Docker::connect_with_local_defaults()?;
    let label_filter = HashMap::from([(
        "label".to_string(),
        vec![format!("scale0.stack_name={stack_name}")],
    )]);
    let remaining_ctrs = docker
        .list_containers(Some(
            ListContainersOptionsBuilder::default()
                .all(true)
                .filters(&label_filter)
                .build(),
        ))
        .await?;
    let remaining_nets = docker
        .list_networks(Some(
            ListNetworksOptionsBuilder::default()
                .filters(&label_filter)
                .build(),
        ))
        .await?;
    let remaining_vols = docker
        .list_volumes(Some(
            ListVolumesOptionsBuilder::default()
                .filters(&label_filter)
                .build(),
        ))
        .await?;

    assert!(
        remaining_ctrs.is_empty(),
        "leftover containers: {remaining_ctrs:?}"
    );
    assert!(
        remaining_nets.is_empty(),
        "leftover networks: {remaining_nets:?}"
    );
    assert!(
        remaining_vols.volumes.unwrap_or_default().is_empty(),
        "leftover volumes"
    );

    let _ = tokio::fs::remove_dir_all(&dir).await;
    Ok(())
}
