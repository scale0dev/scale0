use anyhow::{Context, Result, bail};
use scale0_core::{SecretStore, StackConfig};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn sanitize_stack_name(raw: &str) -> String {
    let mut s: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    s = s.trim_matches('-').to_string();
    if s.len() < 2 {
        "scale0-app".to_string()
    } else {
        s.chars().take(40).collect()
    }
}

#[must_use]
pub fn resolve_templates_dir(explicit: Option<&Path>, project_dir: &Path) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return p.exists().then(|| p.to_path_buf());
    }
    let candidates = [
        project_dir.join("repos").join("scale0-templates"),
        project_dir.join("..").join("scale0-templates"),
        project_dir.join("..").join("..").join("scale0-templates"),
        PathBuf::from("repos").join("scale0-templates"),
    ];
    candidates
        .into_iter()
        .find(|p| p.join("README.md").exists() || p.exists())
}

pub async fn run_template_list(explicit_dir: Option<&Path>, project_dir: &Path) -> Result<Value> {
    let Some(dir) = resolve_templates_dir(explicit_dir, project_dir) else {
        return Ok(json!({ "templates": [] }));
    };
    let mut templates = Vec::new();
    let mut entries = tokio::fs::read_dir(&dir).await?;
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let slug = entry.file_name().to_string_lossy().to_string();
        if slug.starts_with('.') {
            continue;
        }
        let toml_path = path.join("scale0.toml");
        if !toml_path.exists() {
            continue;
        }
        let raw = tokio::fs::read_to_string(&toml_path).await?;
        let cfg = StackConfig::from_toml(&raw)?;
        let meta_path = path.join(".scale0").join("template.json");
        let meta: Option<Value> = tokio::fs::read_to_string(&meta_path)
            .await
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        templates.push(json!({
            "slug": slug,
            "provider": cfg.provider,
            "services": cfg.services.keys().collect::<Vec<_>>(),
            "metadata": meta,
        }));
    }
    Ok(json!({ "templates": templates }))
}

pub async fn run_init(
    project_dir: &Path,
    name_override: Option<&str>,
    provider: &str,
    template: Option<&str>,
    templates_dir: Option<&Path>,
) -> Result<Value> {
    let dir_name = project_dir
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "scale0-app".into());
    let stack_name = sanitize_stack_name(name_override.unwrap_or(&dir_name));

    let toml_content = if let Some(slug) = template {
        let base_dir = resolve_templates_dir(templates_dir, project_dir)
            .context("could not locate scale0-templates directory; pass --templates-dir")?;
        let template_file = base_dir.join(slug).join("scale0.toml");
        if !template_file.exists() {
            bail!("template '{slug}' not found at {}", template_file.display());
        }
        let raw = tokio::fs::read_to_string(&template_file).await?;
        let mut cfg = StackConfig::from_toml(&raw)?;
        if name_override.is_some() {
            cfg.name = stack_name.clone();
        }
        if provider != "aws" {
            cfg.provider = provider.to_string();
        }
        toml::to_string_pretty(&cfg)?
    } else {
        let (detected_runtime, port, start_cmd) = if project_dir.join("package.json").exists() {
            let pkg = tokio::fs::read_to_string(project_dir.join("package.json"))
                .await
                .unwrap_or_default();
            if pkg.contains("next") {
                ("nextjs", 3000, vec!["npm", "run", "start"])
            } else {
                ("nodejs", 3000, vec!["node", "index.js"])
            }
        } else if project_dir.join("Cargo.toml").exists() {
            ("rust", 8080, vec!["./target/release/app"])
        } else if project_dir.join("pyproject.toml").exists()
            || project_dir.join("requirements.txt").exists()
        {
            (
                "python",
                8000,
                vec!["uvicorn", "main:app", "--host", "0.0.0.0"],
            )
        } else if project_dir.join("go.mod").exists() {
            ("go", 8080, vec!["./server"])
        } else if project_dir.join("Dockerfile").exists() {
            ("dockerfile", 8080, vec![])
        } else {
            ("nodejs", 3000, vec!["node", "index.js"])
        };

        let cmd_line = if start_cmd.is_empty() {
            String::new()
        } else {
            let quoted: Vec<String> = start_cmd.iter().map(|s| format!("\"{s}\"")).collect();
            format!("command = [{}]\n", quoted.join(", "))
        };
        tracing::debug!(runtime = detected_runtime, "detected repo runtime");
        format!(
            r#"name = "{stack_name}"
provider = "{provider}"
mode = "eco"

[services.web]
port = {port}
size = "small"
{cmd_line}[services.web.scaling]
min = 0
max = 5
idle_timeout = "10m"
"#
        )
    };

    let parsed = StackConfig::from_toml(&toml_content)?;
    let out_path = project_dir.join("scale0.toml");
    tokio::fs::write(&out_path, &toml_content).await?;

    Ok(json!({
        "initialized": true,
        "path": out_path,
        "stack": parsed.name,
        "provider": parsed.provider,
        "services": parsed.services.keys().collect::<Vec<_>>(),
    }))
}

pub async fn run_env_set(project_dir: &Path, env_name: &str, pairs: &[String]) -> Result<Value> {
    let raw = tokio::fs::read_to_string(project_dir.join("scale0.toml"))
        .await
        .context("read scale0.toml failed")?;
    let cfg = StackConfig::from_toml(&raw)?;
    let store = SecretStore::new(project_dir.join(".scale0"));

    let mut keys = Vec::new();
    for pair in pairs {
        let Some((k, v)) = pair.split_once('=') else {
            bail!("expected KEY=VALUE argument, got '{pair}'");
        };
        let key = k.trim();
        if key.is_empty() {
            bail!("empty secret key in '{pair}'");
        }
        store.set(&cfg.name, env_name, key, v).await?;
        keys.push(key.to_string());
    }
    Ok(json!({
        "stack": cfg.name,
        "env": env_name,
        "set_keys": keys,
    }))
}

pub async fn run_env_ls(project_dir: &Path, env_name: &str) -> Result<Value> {
    let raw = tokio::fs::read_to_string(project_dir.join("scale0.toml"))
        .await
        .context("read scale0.toml failed")?;
    let cfg = StackConfig::from_toml(&raw)?;
    let store = SecretStore::new(project_dir.join(".scale0"));
    let keys = store.list_keys(&cfg.name, env_name).await?;
    let mut masked = BTreeMap::new();
    for k in keys {
        masked.insert(k, "****");
    }
    Ok(json!({
        "stack": cfg.name,
        "env": env_name,
        "secrets": masked,
    }))
}

pub async fn run_env_pull(
    project_dir: &Path,
    env_name: &str,
    output: Option<&Path>,
) -> Result<Value> {
    let raw = tokio::fs::read_to_string(project_dir.join("scale0.toml"))
        .await
        .context("read scale0.toml failed")?;
    let cfg = StackConfig::from_toml(&raw)?;
    let store = SecretStore::new(project_dir.join(".scale0"));
    let map = store.get_all_decrypted(&cfg.name, env_name).await?;

    let mut lines = String::new();
    for (k, v) in &map {
        lines.push_str(&format!("{k}={v}\n"));
    }
    let out_path = output.map_or_else(|| project_dir.join(".env.local"), Path::to_path_buf);
    tokio::fs::write(&out_path, lines).await?;

    Ok(json!({
        "stack": cfg.name,
        "env": env_name,
        "output": out_path,
        "count": map.len(),
    }))
}
