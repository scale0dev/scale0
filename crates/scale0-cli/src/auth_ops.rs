use anyhow::{Context, Result, bail};
use reqwest::Client;
use scale0_core::{Provider, ProviderContext, StackConfig, StackMode};
use scale0_provider_aws::AwsProvider;
use scale0_provider_docker::DockerProvider;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialsFile {
    pub api_url: String,
    pub access_token: String,
    pub token_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsConnectionProfile {
    pub provider: String,
    pub role_arn: Option<String>,
    pub external_id: Option<String>,
    pub region: String,
    pub cfn_quick_create_url: String,
    pub verified: bool,
    pub account_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DeviceCodeResp {
    device_code: String,
    user_code: String,
    verification_uri: String,
    #[serde(default = "default_interval")]
    interval: u64,
    #[serde(default = "default_expires")]
    expires_in: u64,
}

fn default_interval() -> u64 {
    1
}

fn default_expires() -> u64 {
    300
}

#[derive(Debug, Deserialize)]
struct DeviceTokenResp {
    access_token: Option<String>,
    token_type: Option<String>,
    error: Option<String>,
}

#[must_use]
pub fn default_credentials_path() -> PathBuf {
    let base = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    base.join(".config").join("scale0").join("credentials.json")
}

pub async fn run_login(
    api_url: &str,
    token_override: Option<&str>,
    credentials_path: Option<&Path>,
) -> Result<Value> {
    let creds_path = credentials_path.map_or_else(default_credentials_path, Path::to_path_buf);

    let (access_token, token_type) = if let Some(tok) = token_override {
        (tok.to_string(), "Bearer".to_string())
    } else {
        let client = Client::builder().timeout(Duration::from_secs(10)).build()?;
        let base = api_url.trim_end_matches('/');
        let start_url = format!("{base}/api/auth/device/code");
        let resp = client
            .post(&start_url)
            .json(&json!({ "client_id": "scale0-cli", "scope": "openid profile deploy" }))
            .send()
            .await
            .with_context(|| format!("device flow request to {start_url} failed"))?;

        if !resp.status().is_success() {
            bail!(
                "device authorization initiation failed with status {}",
                resp.status()
            );
        }
        let dc: DeviceCodeResp = resp.json().await?;
        tracing::info!(
            user_code = %dc.user_code,
            verification_uri = %dc.verification_uri,
            "authorize CLI in browser"
        );

        let token_url = format!("{base}/api/auth/device/token");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(dc.expires_in.max(5));
        let mut interval_ms = (dc.interval.max(1)).saturating_mul(1000).min(2000);
        // If API suggests 1s or sub-second, poll briskly while respecting interval bounds.
        if dc.interval == 0 {
            interval_ms = 50;
        }

        loop {
            if tokio::time::Instant::now() >= deadline {
                bail!("device authorization timed out before user approved");
            }
            let poll_resp = client
                .post(&token_url)
                .json(&json!({
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "device_code": dc.device_code,
                    "client_id": "scale0-cli",
                }))
                .send()
                .await?;
            let body: DeviceTokenResp = poll_resp.json().await?;
            if let Some(tok) = body.access_token {
                break (tok, body.token_type.unwrap_or_else(|| "Bearer".into()));
            }
            match body.error.as_deref() {
                Some("authorization_pending") | None => {
                    tokio::time::sleep(Duration::from_millis(interval_ms)).await;
                }
                Some("slow_down") => {
                    interval_ms = (interval_ms + 500).min(5_000);
                    tokio::time::sleep(Duration::from_millis(interval_ms)).await;
                }
                Some(err) => bail!("device authorization rejected: {err}"),
            }
        }
    };

    if let Some(parent) = creds_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let creds = CredentialsFile {
        api_url: api_url.to_string(),
        access_token,
        token_type,
    };
    tokio::fs::write(&creds_path, serde_json::to_string_pretty(&creds)?).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ =
            tokio::fs::set_permissions(&creds_path, std::fs::Permissions::from_mode(0o600)).await;
    }

    Ok(json!({
        "authenticated": true,
        "api_url": api_url,
        "credentials_path": creds_path,
    }))
}

pub async fn run_connect(
    project_dir: &Path,
    provider: &str,
    role_arn: Option<&str>,
    external_id: Option<&str>,
    region: &str,
    verify: bool,
) -> Result<Value> {
    let ext_id = external_id
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("scale0-org-{}", chrono::Utc::now().timestamp()));
    let cfn_url = format!(
        "https://{region}.console.aws.amazon.com/cloudformation/home?region={region}#/stacks/quickcreate?stackName=scale0-byok&param_ExternalId={ext_id}"
    );

    let mut verified = false;
    let mut account_id = None;
    if provider == "aws" && verify {
        let aws = match (role_arn, external_id) {
            (Some(arn), Some(ext)) => AwsProvider::with_assume_role(arn.into(), ext.into()),
            _ => AwsProvider::new(),
        };
        let ctx = ProviderContext {
            org_id: "local".into(),
            stack_id: "connect-check".into(),
            stack_name: "connect-check".into(),
            env_name: "prod".into(),
            region: region.into(),
            mode: StackMode::Eco,
            cancel: CancellationToken::new(),
        };
        let info = aws.validate_credentials(&ctx).await?;
        verified = true;
        account_id = Some(info.account_id);
    }

    let profile = AwsConnectionProfile {
        provider: provider.into(),
        role_arn: role_arn.map(ToString::to_string),
        external_id: Some(ext_id),
        region: region.into(),
        cfn_quick_create_url: cfn_url,
        verified,
        account_id,
    };

    let conn_path = project_dir.join(".scale0").join("connections.json");
    if let Some(parent) = conn_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let mut map: BTreeMap<String, AwsConnectionProfile> =
        match tokio::fs::read_to_string(&conn_path).await {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
            Err(_) => BTreeMap::new(),
        };
    map.insert(provider.into(), profile.clone());
    tokio::fs::write(&conn_path, serde_json::to_string_pretty(&map)?).await?;

    Ok(serde_json::to_value(profile)?)
}

pub async fn run_doctor(project_dir: &Path) -> Result<Value> {
    let config_path = project_dir.join("scale0.toml");
    let config_status = match tokio::fs::read_to_string(&config_path).await {
        Ok(raw) => match StackConfig::from_toml(&raw) {
            Ok(cfg) => json!({ "present": true, "valid": true, "stack": cfg.name }),
            Err(e) => json!({ "present": true, "valid": false, "error": e.to_string() }),
        },
        Err(_) => json!({ "present": false, "valid": false }),
    };

    let docker_status = match DockerProvider::new() {
        Ok(dp) => {
            let ctx = ProviderContext {
                org_id: "doctor".into(),
                stack_id: "doctor".into(),
                stack_name: "doctor".into(),
                env_name: "dev".into(),
                region: "local".into(),
                mode: StackMode::Eco,
                cancel: CancellationToken::new(),
            };
            let ping_ok = dp.validate_credentials(&ctx).await.is_ok();
            let mut cached = BTreeMap::new();
            for img in [
                "postgres:18-alpine",
                "redis:7-alpine",
                "node:22-alpine",
                "alpine:latest",
            ] {
                let present = dp
                    .docker()
                    .inspect_image(img, None::<bollard::query_parameters::InspectImageOptions>)
                    .await
                    .is_ok();
                cached.insert(img, present);
            }
            json!({ "connected": ping_ok, "cached_images": cached })
        }
        Err(e) => json!({ "connected": false, "error": e.to_string() }),
    };

    Ok(json!({
        "config": config_status,
        "docker": docker_status,
        "credentials_present": default_credentials_path().exists(),
    }))
}
