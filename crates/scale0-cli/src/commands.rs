// SPDX-License-Identifier: Apache-2.0
//! The commands. Every command returns a [`Success`] or a [`CliError`]; rendering lives in
//! `output`.

use crate::cli::Global;
use crate::output::{CliError, EXIT_CANCELLED, EXIT_CONFIRMATION, EXIT_PARTIAL, Success};
use crate::project::{CONFIG_FILE, LOCAL_ORG, Project};
use crate::runtime::{self, RuntimeInfo};
use crate::wiring::{self, Wiring, map_engine_error};
use futures_util::StreamExt;
use scale0_agent::{Agent, AgentConfig, NetProbe, Scope};
use scale0_engine::{NodeStatus, RunOptions, RunReport, destroy_token};
use scale0_provider_docker::backend::{ContainerBackend, Health, ObjKind, RunState};
use scale0_provider_docker::names;
use scale0_spec::StackMode;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::IsTerminal;
use std::path::Path;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

fn status_str(s: &NodeStatus) -> &'static str {
    match s {
        NodeStatus::Created => "created",
        NodeStatus::Updated => "updated",
        NodeStatus::Replaced => "replaced",
        NodeStatus::Unchanged => "unchanged",
        NodeStatus::Deleted => "deleted",
        NodeStatus::Failed(_) => "failed",
        NodeStatus::Skipped => "skipped",
    }
}

fn nodes_json(report: &RunReport) -> Value {
    Value::Array(
        report
            .nodes
            .iter()
            .map(|(k, s)| {
                let mut v = json!({"key": k.to_string(), "status": status_str(s)});
                if let NodeStatus::Failed(m) = s {
                    v["error"] = Value::String(m.clone());
                }
                v
            })
            .collect(),
    )
}

/// Cancels on Ctrl-C so engine runs stop at a safe point (exit 130).
fn ctrl_c_token() -> CancellationToken {
    let token = CancellationToken::new();
    let t = token.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            t.cancel();
        }
    });
    token
}

// ---------------------------------------------------------------- init

/// What `init` found in the project.
struct Detected {
    kind: &'static str,
    toml: String,
    dockerfile: Option<&'static str>,
}

fn sanitize_name(raw: &str) -> String {
    let mut out: String = raw
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "app".to_string()
    } else {
        trimmed.chars().take(40).collect()
    }
}

fn detect(root: &Path, name: &str) -> Detected {
    let header = format!("name = \"{name}\"\nprovider = \"docker\"\nregion = \"local\"\n\n");
    let scaling = "[services.web.scaling]\nmin = 0\nmax = 1\nidle_timeout = \"5m\"\n";
    if root.join("Dockerfile").is_file() {
        return Detected {
            kind: "dockerfile",
            toml: format!(
                "{header}[services.web]\nbuild = \".\"\nport = 8080\npublic = true\n{scaling}"
            ),
            dockerfile: None,
        };
    }
    if root.join("package.json").is_file() {
        return Detected {
            kind: "node",
            toml: format!(
                "{header}[services.web]\nbuild = \".\"\nport = 3000\npublic = true\n{scaling}"
            ),
            dockerfile: Some(
                "FROM node:lts-alpine\nWORKDIR /app\nCOPY package*.json ./\nRUN npm install --omit=dev\nCOPY . .\nENV PORT=3000\nEXPOSE 3000\nCMD [\"npm\", \"start\"]\n",
            ),
        };
    }
    if root.join("pyproject.toml").is_file() {
        return Detected {
            kind: "python",
            toml: format!(
                "{header}[services.web]\nbuild = \".\"\nport = 8000\npublic = true\n{scaling}"
            ),
            dockerfile: None,
        };
    }
    Detected {
        kind: "none",
        toml: format!(
            "{header}[services.web]\nimage = \"nginx:alpine\"\nport = 80\npublic = true\n{scaling}"
        ),
        dockerfile: None,
    }
}

/// The name a project made in this directory takes.
pub fn directory_name(g: &Global) -> Result<String, CliError> {
    let project = Project::locate(g.config.as_deref())?;
    let dir = project
        .root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("app");
    Ok(sanitize_name(dir))
}

/// `scale0 init [FOLDER]`: in the current folder, or in FOLDER, which is created (TPL-014).
pub async fn init_in(
    g: &Global,
    dir: Option<&Path>,
    force: bool,
    source: &str,
    inputs: &[String],
    name: Option<&str>,
) -> Result<Success, CliError> {
    let mut g = g.clone();
    let mut created = None;
    if let Some(dir) = dir {
        if g.config.is_some() {
            return Err(CliError::usage("give a folder or --config, not both"));
        }
        if tokio::fs::metadata(dir).await.is_err() {
            tokio::fs::create_dir_all(dir)
                .await
                .map_err(|e| CliError::io("creating the folder", &e))?;
            created = Some(dir);
        }
        g.config = Some(dir.join(CONFIG_FILE));
    }
    let made = if source == "auto" {
        init(&g, force).await
    } else {
        match name.map_or_else(|| directory_name(&g), |n| Ok(n.to_string())) {
            Ok(name) => crate::template::init(&g, force, source, inputs, &name).await,
            Err(e) => Err(e),
        }
    };
    match (made, dir) {
        (Ok(mut done), Some(dir)) => {
            done.human
                .push_str(&format!("\nThe project is in {}.", dir.display()));
            Ok(done)
        }
        (Err(e), _) => {
            if let Some(dir) = created {
                // Only an empty folder goes: whatever was written stays to be looked at.
                let _ = tokio::fs::remove_dir(dir).await;
            }
            Err(e)
        }
        (done, None) => done,
    }
}

/// `scale0 init` with no template: a config for what is here.
pub async fn init(g: &Global, force: bool) -> Result<Success, CliError> {
    let project = Project::locate(g.config.as_deref())?;
    if project.config_path.exists() && !force {
        return Err(
            CliError::usage(format!("{} already exists", project.config_path.display()))
                .hint("pass --force to overwrite it"),
        );
    }
    let found = detect(&project.root, &directory_name(g)?);
    // Never ship a config scale0 itself would reject.
    scale0_spec::parse_config(&found.toml)
        .map_err(|e| CliError::internal(format!("generated config is invalid: {e}")))?;
    tokio::fs::write(&project.config_path, &found.toml)
        .await
        .map_err(|e| CliError::io("writing scale0.toml", &e))?;
    let mut warnings = Vec::new();
    let mut wrote_dockerfile = false;
    if let Some(df) = found.dockerfile {
        let path = project.root.join("Dockerfile");
        if !path.exists() {
            tokio::fs::write(&path, df)
                .await
                .map_err(|e| CliError::io("writing Dockerfile", &e))?;
            wrote_dockerfile = true;
        }
    }
    if found.kind == "python" {
        warnings.push(
            "no Dockerfile found for this Python project; add one before `scale0 up`".to_string(),
        );
    }
    ignore_state_dir(&project.root).await?;
    let mut human = format!(
        "Wrote {} (detected: {}).",
        project.config_path.display(),
        found.kind
    );
    if wrote_dockerfile {
        human.push_str("\nWrote Dockerfile.");
    }
    human.push_str("\nNext: scale0 up");
    let mut s = Success::new(
        json!({
            "config": project.config_path.display().to_string(),
            "detected": found.kind,
            "dockerfile_written": wrote_dockerfile,
        }),
        human,
    );
    s.warnings = warnings;
    Ok(s)
}

async fn ignore_state_dir(root: &Path) -> Result<(), CliError> {
    let path = root.join(".gitignore");
    let existing = tokio::fs::read_to_string(&path).await.unwrap_or_default();
    if existing
        .lines()
        .any(|l| l.trim() == ".scale0/" || l.trim() == ".scale0")
    {
        return Ok(());
    }
    let mut text = existing;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(".scale0/\n");
    tokio::fs::write(&path, text)
        .await
        .map_err(|e| CliError::io("updating .gitignore", &e))
}

// ---------------------------------------------------------------- plan

pub async fn plan(g: &Global) -> Result<Success, CliError> {
    let project = Project::locate(g.config.as_deref())?;
    let (_cfg, stack) = project.load(&g.env).await?;
    wiring::check_provider(&stack)?;
    let stack_id = project.stack_id().await?;
    let w = wiring::build(&project, &stack_id, &g.env, true).await?;
    let plan = w
        .engine
        .plan(&w.target, &stack)
        .await
        .map_err(|e| map_engine_error(&e))?;
    let mut human = String::new();
    let mut steps = Vec::new();
    for s in &plan.steps {
        let action = serde_json::to_value(s.action)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        if action != "noop" {
            let sym = match action.as_str() {
                "create" => "+",
                "delete" => "-",
                "replace" => "-/+",
                _ => "~",
            };
            let _ = writeln!(
                human,
                "{sym} {} {}{}",
                action,
                s.key,
                if s.destructive { "  (destructive)" } else { "" }
            );
        }
        steps.push(json!({
            "key": s.key.to_string(),
            "action": action,
            "destructive": s.destructive,
            "changed_fields": s.changed_fields,
        }));
    }
    if plan.is_noop() {
        human.push_str("No changes. The environment matches scale0.toml.");
    } else {
        let _ = write!(human, "digest: {}", plan.digest);
    }
    Ok(Success::new(
        json!({
            "environment": g.env,
            "no_changes": plan.is_noop(),
            "digest": plan.digest,
            "steps": steps,
        }),
        human,
    ))
}

// ---------------------------------------------------------------- up

/// `(service, url)` pairs for every public route of the environment.
async fn urls(w: &Wiring, stack_id: &str, env: &str, info: &RuntimeInfo) -> Vec<(String, String)> {
    let backend: Arc<dyn ContainerBackend> = w.backend.clone();
    let agent = Agent::new(
        backend,
        Arc::new(NetProbe),
        AgentConfig {
            scope: Scope {
                org: Some(LOCAL_ORG.into()),
                stack: Some(stack_id.into()),
                env: Some(env.into()),
            },
            ..AgentConfig::default()
        },
    );
    let port = info.proxy.rsplit(':').next().unwrap_or("80");
    agent
        .route_set()
        .await
        .map(|set| {
            set.routes
                .into_iter()
                .map(|r| (r.service, format!("http://{}:{port}", r.host)))
                .collect()
        })
        .unwrap_or_default()
}

/// Shared by `up` and `dev`.
async fn up_inner(
    g: &Global,
    confirm: Option<String>,
) -> Result<(Success, Wiring, String), CliError> {
    let project = Project::locate(g.config.as_deref())?;
    let (_cfg, stack) = project.load(&g.env).await?;
    wiring::check_provider(&stack)?;
    let stack_id = project.stack_id().await?;
    let w = wiring::build(&project, &stack_id, &g.env, g.quiet).await?;
    let opts = RunOptions {
        cancel: ctrl_c_token(),
        confirmation: confirm,
        protected: stack.mode == StackMode::Prod,
    };
    let report = w
        .engine
        .up(&w.target, &stack, &opts)
        .await
        .map_err(|e| map_engine_error(&e))?;
    let nodes = nodes_json(&report);
    if !report.ok() {
        let failures: Vec<String> = report
            .failures()
            .into_iter()
            .map(|(k, m)| format!("{k}: {m}"))
            .collect();
        return Err(CliError::new(
            "partial_failure",
            EXIT_PARTIAL,
            format!(
                "{} resource(s) failed: {}",
                failures.len(),
                failures.join("; ")
            ),
        )
        .hint("fix the cause and re-run `scale0 up`; it converges")
        .with_data(json!({"nodes": nodes})));
    }
    let info = runtime::ensure(&project, &g.env).await?;
    let urls = urls(&w, &stack_id, &g.env, &info).await;
    let mut human = format!("Environment `{}` is up.", g.env);
    for (svc, url) in &urls {
        let _ = write!(human, "\n  {svc}: {url}");
    }
    let data = json!({
        "environment": g.env,
        "stack_id": stack_id,
        "nodes": nodes,
        "urls": urls.iter().map(|(s, u)| json!({"service": s, "url": u})).collect::<Vec<_>>(),
        "runtime": {"pid": info.pid, "proxy": info.proxy},
    });
    Ok((Success::new(data, human), w, stack_id))
}

pub async fn up(g: &Global, confirm: Option<String>) -> Result<Success, CliError> {
    up_inner(g, confirm).await.map(|(s, _, _)| s)
}

// ---------------------------------------------------------------- down

fn ask(question: &str) -> bool {
    use std::io::{BufRead, Write};
    let mut err = std::io::stderr();
    let _ = write!(err, "{question} [y/N] ");
    let _ = err.flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
}

pub async fn down(g: &Global, yes: bool, confirm: Option<String>) -> Result<Success, CliError> {
    let project = Project::locate(g.config.as_deref())?;
    let Some(stack_id) = project.existing_stack_id().await? else {
        return Ok(Success::new(
            json!({"environment": g.env, "destroyed": false, "nodes": []}),
            "Nothing to destroy: this project has never been deployed.",
        ));
    };
    // The config only tells us whether the environment is protected. A project whose config
    // vanished can still be torn down.
    let prod = match project.load(&g.env).await {
        Ok((_, stack)) => stack.mode == StackMode::Prod,
        Err(e) if e.code == "unknown_environment" => return Err(e),
        Err(_) => false,
    };
    let target = wiring::target(&stack_id, &g.env);
    let token = destroy_token(&target);
    if prod {
        if confirm.as_deref() != Some(token.as_str()) {
            return Err(CliError::new(
                "confirmation_required",
                EXIT_CONFIRMATION,
                format!("`{}` is a prod environment; --yes is not enough", g.env),
            )
            .hint(format!("re-run with --confirm {token}")));
        }
    } else if !yes {
        if !std::io::stdin().is_terminal() {
            return Err(CliError::new(
                "confirmation_required",
                EXIT_CONFIRMATION,
                "refusing to destroy without confirmation in a non-interactive session",
            )
            .hint("pass --yes"));
        }
        let ok = tokio::task::spawn_blocking(|| ask("Destroy this environment and all its data?"))
            .await
            .unwrap_or(false);
        if !ok {
            return Err(CliError::new(
                "cancelled",
                EXIT_CANCELLED,
                "destroy declined; nothing was changed",
            ));
        }
    }
    let w = wiring::build(&project, &stack_id, &g.env, g.quiet).await?;
    let stopped = runtime::stop(&project).await?;
    let opts = RunOptions {
        cancel: ctrl_c_token(),
        confirmation: Some(token),
        protected: prod,
    };
    let report = w
        .engine
        .destroy(&w.target, &opts)
        .await
        .map_err(|e| map_engine_error(&e))?;
    let nodes = nodes_json(&report);
    if !report.ok() {
        return Err(CliError::new(
            "partial_failure",
            EXIT_PARTIAL,
            "some resources could not be deleted",
        )
        .hint("re-run `scale0 down`")
        .with_data(json!({"nodes": nodes})));
    }
    Ok(Success::new(
        json!({
            "environment": g.env,
            "destroyed": true,
            "runtime_stopped": stopped,
            "nodes": nodes,
        }),
        format!("Environment `{}` destroyed.", g.env),
    ))
}

// ---------------------------------------------------------------- ps / logs

struct ServiceRow {
    name: String,
    container: String,
    state: &'static str,
    health: &'static str,
}

async fn service_rows(
    backend: &dyn ContainerBackend,
    stack_id: &str,
    env: &str,
) -> Result<Vec<ServiceRow>, CliError> {
    let filter = [
        (names::L_MANAGED_BY, "scale0"),
        (names::L_ORG, LOCAL_ORG),
        (names::L_STACK, stack_id),
        (names::L_ENV, env),
        (names::L_KIND, "workload"),
        (names::L_ROLE, names::ROLE_PRIMARY),
    ];
    let mut rows: Vec<ServiceRow> = backend
        .list(ObjKind::Container, &filter)
        .await
        .map_err(|e| CliError::unavailable(e.to_string()))?
        .into_iter()
        .filter_map(|c| {
            let name = c.labels.get(names::L_ALIAS)?.clone();
            let state = match c.state {
                RunState::Running => "awake",
                // Stopping a container on purpose ends in 0, 137 (SIGKILL) or 143 (SIGTERM).
                RunState::Exited if !matches!(c.exit_code, None | Some(0 | 137 | 143)) => "failed",
                RunState::Created | RunState::Exited => "sleeping",
            };
            let health = match c.health {
                Health::None => "none",
                Health::Starting => "starting",
                Health::Healthy => "healthy",
                Health::Unhealthy => "unhealthy",
            };
            Some(ServiceRow {
                name,
                container: c.name,
                state,
                health,
            })
        })
        .collect();
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(rows)
}

pub async fn ps(g: &Global) -> Result<Success, CliError> {
    let project = Project::locate(g.config.as_deref())?;
    let backend = wiring::connect_backend().await?;
    let Some(stack_id) = project.existing_stack_id().await? else {
        return Ok(Success::new(
            json!({"environment": g.env, "services": []}),
            "No services.",
        ));
    };
    let rows = service_rows(backend.as_ref(), &stack_id, &g.env).await?;
    let info = match runtime::read_info(&project).await {
        Some(i) if runtime::is_alive(&i).await => Some(i),
        _ => None,
    };
    let mut url_of: BTreeMap<String, String> = BTreeMap::new();
    if let Some(i) = &info {
        let w = Wiring {
            engine: wiring::build(&project, &stack_id, &g.env, true)
                .await?
                .engine,
            target: wiring::target(&stack_id, &g.env),
            backend: backend.clone(),
        };
        url_of = urls(&w, &stack_id, &g.env, i).await.into_iter().collect();
    }
    let mut human = String::new();
    let mut services = Vec::new();
    for r in &rows {
        let url = url_of.get(&r.name).cloned();
        let _ = writeln!(
            human,
            "{:<16} {:<9} {:<10} {}",
            r.name,
            r.state,
            r.health,
            url.as_deref().unwrap_or("-")
        );
        services.push(json!({
            "name": r.name, "state": r.state, "health": r.health, "url": url,
        }));
    }
    if rows.is_empty() {
        human.push_str("No services.");
    }
    Ok(Success::new(
        json!({"environment": g.env, "runtime_running": info.is_some(), "services": services}),
        human.trim_end().to_string(),
    ))
}

pub async fn logs(
    g: &Global,
    service: Option<String>,
    follow: bool,
    tail: usize,
) -> Result<Success, CliError> {
    if follow && g.json {
        return Err(CliError::usage("--follow cannot be combined with --json"));
    }
    let project = Project::locate(g.config.as_deref())?;
    let backend = wiring::connect_backend().await?;
    let Some(stack_id) = project.existing_stack_id().await? else {
        return Err(CliError::usage("this project has no deployed services"));
    };
    let mut rows = service_rows(backend.as_ref(), &stack_id, &g.env).await?;
    if let Some(s) = &service {
        rows.retain(|r| &r.name == s);
        if rows.is_empty() {
            return Err(CliError::usage(format!("no service named `{s}`")));
        }
    }
    let multi = rows.len() > 1;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, String)>(256);
    for r in &rows {
        let mut stream = backend
            .logs(&r.container, tail, follow)
            .await
            .map_err(|e| CliError::unavailable(e.to_string()))?;
        let tx = tx.clone();
        let name = r.name.clone();
        tokio::spawn(async move {
            while let Some(Ok(line)) = stream.next().await {
                if tx.send((name.clone(), line)).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    let mut lines: Vec<Value> = Vec::new();
    let mut human = String::new();
    while let Some((name, line)) = rx.recv().await {
        let line = line.trim_end_matches(['\r', '\n']).to_string();
        if follow {
            if multi {
                println!("{name} | {line}");
            } else {
                println!("{line}");
            }
        } else {
            if multi {
                let _ = writeln!(human, "{name} | {line}");
            } else {
                let _ = writeln!(human, "{line}");
            }
            lines.push(json!({"service": name, "line": line}));
        }
    }
    Ok(Success::new(
        json!({"environment": g.env, "lines": lines}),
        human.trim_end().to_string(),
    ))
}

// ---------------------------------------------------------------- dev

pub async fn dev(g: &Global) -> Result<Success, CliError> {
    if g.json {
        return Err(CliError::usage(
            "`dev` streams logs and does not support --json",
        ));
    }
    let (ok, w, stack_id) = up_inner(g, None).await?;
    println!("{}", ok.human);
    println!("Streaming logs; press Ctrl-C to stop (containers stay; `scale0 down` removes them).");
    let rows = service_rows(w.backend.as_ref(), &stack_id, &g.env).await?;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, String)>(256);
    for r in &rows {
        let mut stream = w
            .backend
            .logs(&r.container, 20, true)
            .await
            .map_err(|e| CliError::unavailable(e.to_string()))?;
        let tx = tx.clone();
        let name = r.name.clone();
        tokio::spawn(async move {
            while let Some(Ok(line)) = stream.next().await {
                if tx.send((name.clone(), line)).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            m = rx.recv() => match m {
                Some((name, line)) => println!("{name} | {}", line.trim_end_matches(['\r', '\n'])),
                None => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
            },
        }
    }
    Ok(Success::new(
        json!({"environment": g.env}),
        "Stopped streaming.",
    ))
}
