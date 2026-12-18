use scale0_core::AuditLogger;
use scale0_mcp::{McpContext, handle_rpc_line};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_project(name: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("scale0-mcp-{name}-{nanos}"))
}

#[tokio::test]
async fn mcp_protocol_and_prod_safety_lock_work_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_project("lock");
    tokio::fs::create_dir_all(&dir).await?;
    tokio::fs::write(
        dir.join("scale0.toml"),
        r#"
name = "mcp-test-app"
provider = "local"
mode = "eco"

[ai]
mcp = true
autonomous_mode = true

[environments.prod]
mode = "prod"

[services.api]
port = 3000
size = "small"
"#,
    )
    .await?;

    let ctx = McpContext::from_dir(&dir, "preview");

    // 1. initialize
    let init_line = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string();
    let init_raw = handle_rpc_line(&ctx, &init_line)
        .await
        .ok_or("missing init response")?;
    let init_resp: Value = serde_json::from_str(&init_raw)?;
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "scale0-mcp");

    // 2. notification returns None
    let notif = json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string();
    assert!(handle_rpc_line(&ctx, &notif).await.is_none());

    // 3. tools/list lists required tools
    let list_line = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string();
    let list_resp: Value = serde_json::from_str(
        &handle_rpc_line(&ctx, &list_line)
            .await
            .ok_or("missing list response")?,
    )?;
    let tool_names: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .ok_or("tools array missing")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "scale0_status",
        "scale0_deploy_preview",
        "scale0_logs",
        "scale0_diagnose_crash",
        "scale0_sandbox_run",
        "scale0_deploy",
        "scale0_destroy",
    ] {
        assert!(tool_names.contains(&expected), "missing tool {expected}");
    }

    // 4. dry-run scale0_deploy_preview succeeds
    let preview_req = json!({
        "jsonrpc":"2.0",
        "id":3,
        "method":"tools/call",
        "params": {
            "name": "scale0_deploy_preview",
            "arguments": { "env": "preview", "apply": false }
        }
    })
    .to_string();
    let preview_resp: Value = serde_json::from_str(
        &handle_rpc_line(&ctx, &preview_req)
            .await
            .ok_or("missing preview response")?,
    )?;
    assert_eq!(
        preview_resp["result"]["structuredContent"]["applied"],
        false
    );

    // 5. Mutating prod WITHOUT autonomous_mode=true + force=true MUST return PROD_LOCKED
    let prod_req = json!({
        "jsonrpc":"2.0",
        "id":4,
        "method":"tools/call",
        "params": {
            "name": "scale0_destroy",
            "arguments": { "env": "prod", "force": false }
        }
    })
    .to_string();
    let prod_resp: Value = serde_json::from_str(
        &handle_rpc_line(&ctx, &prod_req)
            .await
            .ok_or("missing prod response")?,
    )?;
    assert_eq!(prod_resp["error"]["data"]["code"], "PROD_LOCKED");

    // Even with force=true, prod lock still blocks because environments.prod.ai.autonomous_mode defaults to false
    let prod_force_req = json!({
        "jsonrpc":"2.0",
        "id":5,
        "method":"tools/call",
        "params": {
            "name": "scale0_destroy",
            "arguments": { "env": "prod", "force": true }
        }
    })
    .to_string();
    let prod_force_resp: Value = serde_json::from_str(
        &handle_rpc_line(&ctx, &prod_force_req)
            .await
            .ok_or("missing prod force response")?,
    )?;
    assert_eq!(prod_force_resp["error"]["data"]["code"], "PROD_LOCKED");

    // Verify audit.jsonl recorded every MCP invocation including blocked prod attempts
    let audit = AuditLogger::new(&ctx.state_dir).read_all().await?;
    assert_eq!(audit.len(), 3);
    assert!(
        audit
            .iter()
            .any(|e| e.action == "mcp:blocked_prod_mutation")
    );

    let _ = tokio::fs::remove_dir_all(&dir).await;
    Ok(())
}
