use scale0_cli::{Commands, EnvCommands, TemplateCommands, execute_command};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("scale0-cli-test-{tag}-{nanos}"))
}

#[tokio::test]
async fn login_device_flow_polls_pending_then_saves_credentials()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let polls = Arc::new(AtomicUsize::new(0));
    let polls_srv = Arc::clone(&polls);

    let srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let p = Arc::clone(&polls_srv);
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST /api/auth/device/code") {
                    json!({
                        "device_code": "dev-code-123",
                        "user_code": "SCAL-E001",
                        "verification_uri": "https://app.scale0.sh/device",
                        "interval": 0,
                        "expires_in": 30
                    })
                    .to_string()
                } else {
                    let count = p.fetch_add(1, Ordering::SeqCst);
                    if count == 0 {
                        json!({ "error": "authorization_pending" }).to_string()
                    } else {
                        json!({ "access_token": "tok_e2e_999", "token_type": "Bearer" }).to_string()
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = temp_dir("login");
    tokio::fs::create_dir_all(&dir).await?;
    let creds_path = dir.join("credentials.json");

    let out = execute_command(
        &dir,
        Commands::Login {
            api_url: format!("http://{addr}"),
            token: None,
            credentials_path: Some(creds_path.clone()),
        },
        None,
    )
    .await?;
    assert_eq!(out["authenticated"], true);
    assert!(polls.load(Ordering::SeqCst) >= 2);

    let saved: Value = serde_json::from_str(&tokio::fs::read_to_string(&creds_path).await?)?;
    assert_eq!(saved["access_token"], "tok_e2e_999");

    srv.abort();
    let _ = tokio::fs::remove_dir_all(&dir).await;
    Ok(())
}

#[tokio::test]
async fn init_scanner_templates_env_secrets_and_connect_aws()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("init-env");
    tokio::fs::create_dir_all(&dir).await?;

    // Repo scanner (Rust Cargo.toml detection)
    tokio::fs::write(dir.join("Cargo.toml"), "[package]\nname=\"demo\"\n").await?;
    let init_res = execute_command(
        &dir,
        Commands::Init {
            name: Some("rust-demo".into()),
            provider: "local".into(),
            template: None,
            templates_dir: None,
        },
        None,
    )
    .await?;
    assert_eq!(init_res["initialized"], true);
    assert_eq!(init_res["stack"], "rust-demo");

    // Template list + init --template from workspace repos/scale0-templates
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let templates_dir = manifest_dir
        .join("..")
        .join("..")
        .join("..")
        .join("scale0-templates");
    let tpl_list = execute_command(
        &dir,
        Commands::Template {
            action: TemplateCommands::List {
                templates_dir: Some(templates_dir.clone()),
            },
        },
        None,
    )
    .await?;
    let tpls = tpl_list["templates"]
        .as_array()
        .ok_or("templates array missing")?;
    assert!(
        tpls.iter().any(|t| t["slug"] == "nextjs-postgres-redis"),
        "expected nextjs-postgres-redis in {tpls:?}"
    );

    let tpl_init = execute_command(
        &dir,
        Commands::Init {
            name: Some("my-tpl-app".into()),
            provider: "local".into(),
            template: Some("nextjs-postgres-redis".into()),
            templates_dir: Some(templates_dir),
        },
        None,
    )
    .await?;
    assert_eq!(tpl_init["stack"], "my-tpl-app");
    assert_eq!(tpl_init["provider"], "local");

    // Encrypted env set / ls / pull
    let secret_val = "sk_live_cli_secret_value";
    let set_out = execute_command(
        &dir,
        Commands::Env {
            action: EnvCommands::Set {
                env: "staging".into(),
                pairs: vec![format!("STRIPE_SECRET={secret_val}")],
            },
        },
        None,
    )
    .await?;
    assert_eq!(set_out["set_keys"][0], "STRIPE_SECRET");

    let enc_file = dir
        .join(".scale0")
        .join("secrets")
        .join("my-tpl-app-staging.enc.json");
    let raw_enc = tokio::fs::read_to_string(&enc_file).await?;
    assert!(
        !raw_enc.contains(secret_val),
        "ciphertext file must never contain plaintext secret"
    );

    let ls_out = execute_command(
        &dir,
        Commands::Env {
            action: EnvCommands::Ls {
                env: "staging".into(),
            },
        },
        None,
    )
    .await?;
    assert_eq!(ls_out["secrets"]["STRIPE_SECRET"], "****");

    let env_local = dir.join(".env.local");
    execute_command(
        &dir,
        Commands::Env {
            action: EnvCommands::Pull {
                env: "staging".into(),
                output: Some(env_local.clone()),
            },
        },
        None,
    )
    .await?;
    assert!(
        tokio::fs::read_to_string(&env_local)
            .await?
            .contains(secret_val)
    );

    // connect aws quick-create profile
    let conn = execute_command(
        &dir,
        Commands::Connect {
            provider: "aws".into(),
            role_arn: Some("arn:aws:iam::123456789012:role/scale0-byok".into()),
            external_id: Some("ext-org-1".into()),
            region: "us-east-1".into(),
            verify: false,
        },
        None,
    )
    .await?;
    assert!(
        conn["cfn_quick_create_url"]
            .as_str()
            .unwrap_or("")
            .contains("ext-org-1")
    );

    // doctor
    let doc = execute_command(&dir, Commands::Doctor, None).await?;
    assert_eq!(doc["config"]["valid"], true);
    assert_eq!(doc["docker"]["connected"], true);

    let _ = tokio::fs::remove_dir_all(&dir).await;
    Ok(())
}
