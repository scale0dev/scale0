// SPDX-License-Identifier: Apache-2.0
//! The local runtime: one detached process running agent + proxy + admin + reaper + route sync
//! for a project (ENG-05 §1, ENG-04). It is started by `up` and stopped by `down`.

use crate::output::CliError;
use crate::project::{LOCAL_ORG, Project, write_atomic};
use crate::wiring::connect_backend;
use scale0_agent::sync::{RouteSink, run_sync, sync_once};
use scale0_agent::{Agent, AgentConfig, NetProbe, Scope};
use scale0_provider_docker::backend::ContainerBackend;
use scale0_proxy::{Proxy, ProxyConfig, Waker, admin};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// How the runtime of a project can be reached. Written once both listeners are bound and the
/// first route table is live.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeInfo {
    pub pid: u32,
    /// `host:port` of the public (proxy) listener.
    pub proxy: String,
    /// `host:port` of the loopback admin API.
    pub admin: String,
    pub env: String,
}

fn info_path(project: &Project) -> std::path::PathBuf {
    project.runtime_dir().join("runtime.json")
}

fn stop_path(project: &Project) -> std::path::PathBuf {
    project.runtime_dir().join("stop")
}

fn log_path(project: &Project) -> std::path::PathBuf {
    project.runtime_dir().join("runtime.log")
}

/// The recorded runtime, if a file exists (it may be stale; see [`is_alive`]).
pub async fn read_info(project: &Project) -> Option<RuntimeInfo> {
    let bytes = tokio::fs::read(info_path(project)).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn client() -> Result<reqwest::Client, CliError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .no_proxy()
        .build()
        .map_err(|e| CliError::internal(e.to_string()))
}

/// Whether the runtime answers on its admin API.
pub async fn is_alive(info: &RuntimeInfo) -> bool {
    let Ok(c) = client() else { return false };
    c.get(format!("http://{}/v1/services", info.admin))
        .header("x-scale0-proto", "1.0")
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
}

/// Make sure a runtime for this project is running; start a detached one otherwise.
///
/// # Errors
/// Exit 1 when it cannot be started or never answers.
pub async fn ensure(project: &Project, env: &str) -> Result<RuntimeInfo, CliError> {
    if let Some(info) = read_info(project).await {
        if is_alive(&info).await {
            return Ok(info);
        }
        let _ = tokio::fs::remove_file(info_path(project)).await;
    }
    let _ = tokio::fs::remove_file(stop_path(project)).await;
    tokio::fs::create_dir_all(project.runtime_dir())
        .await
        .map_err(|e| CliError::io("creating .scale0/runtime", &e))?;
    spawn_detached(project, env)?;
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Some(info) = read_info(project).await
            && is_alive(&info).await
        {
            return Ok(info);
        }
    }
    Err(
        CliError::internal("the local runtime did not start in time")
            .hint(format!("see {}", log_path(project).display())),
    )
}

fn spawn_detached(project: &Project, env: &str) -> Result<(), CliError> {
    let exe = std::env::current_exe().map_err(|e| CliError::io("locating scale0", &e))?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path(project))
        .map_err(|e| CliError::io("opening runtime log", &e))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("runtime")
        .arg("--project")
        .arg(&project.root)
        .arg("--env")
        .arg(env)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(log);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        cmd.creation_flags(0x0000_0008 | 0x0000_0200 | 0x0800_0000);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    scale0_detach::spawn_detached(&mut cmd)
        .map(drop)
        .map_err(|e| CliError::io("starting the local runtime", &e))
}

/// Stop the runtime of this project. Returns whether one was running.
///
/// # Errors
/// I/O failures.
pub async fn stop(project: &Project) -> Result<bool, CliError> {
    let Some(info) = read_info(project).await else {
        return Ok(false);
    };
    tokio::fs::create_dir_all(project.runtime_dir())
        .await
        .map_err(|e| CliError::io("creating .scale0/runtime", &e))?;
    tokio::fs::write(stop_path(project), b"stop")
        .await
        .map_err(|e| CliError::io("writing stop file", &e))?;
    for _ in 0..50 {
        if !is_alive(&info).await && !process_alive(info.pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if process_alive(info.pid) {
        kill_process(info.pid);
        for _ in 0..30 {
            if !process_alive(info.pid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let _ = tokio::fs::remove_file(info_path(project)).await;
    let _ = tokio::fs::remove_file(stop_path(project)).await;
    Ok(true)
}

/// Whether the process with `pid` exists (the pid was written by our own runtime).
#[must_use]
pub fn process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(&format!("\"{pid}\"")))
            .unwrap_or(false)
    }
    #[cfg(unix)]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
            .is_ok_and(|o| o.status.success())
    }
}

fn kill_process(pid: u32) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .output();
    }
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .output();
    }
}

/// A stable preferred proxy port per project, so URLs survive restarts.
fn preferred_port(stack_id: &str) -> u16 {
    let mut h: u32 = 0x811c_9dc5;
    for b in stack_id.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    20_000 + u16::try_from(h % 10_000).unwrap_or(0)
}

async fn bind_proxy(stack_id: &str) -> Result<TcpListener, CliError> {
    let preferred = SocketAddr::from(([127, 0, 0, 1], preferred_port(stack_id)));
    match TcpListener::bind(preferred).await {
        Ok(l) => Ok(l),
        Err(_) => TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .map_err(|e| CliError::io("binding the proxy port", &e)),
    }
}

/// The runtime process body (hidden `scale0 runtime`).
///
/// # Errors
/// Startup failures; steady state never returns an error.
pub async fn run(project: &Project, env: &str) -> Result<(), CliError> {
    let stack_id = project
        .existing_stack_id()
        .await?
        .ok_or_else(|| CliError::usage("no stack identity; run `scale0 up` first"))?;
    let backend = connect_backend().await?;
    let dyn_backend: Arc<dyn ContainerBackend> = backend;
    let agent = Arc::new(Agent::new(
        dyn_backend,
        Arc::new(NetProbe),
        AgentConfig {
            scope: Scope {
                org: Some(LOCAL_ORG.into()),
                stack: Some(stack_id.clone()),
                env: Some(env.to_string()),
            },
            grace_secs: 10,
            ..AgentConfig::default()
        },
    ));
    let waker: Arc<dyn Waker> = agent.clone();
    let proxy = Proxy::new(waker, ProxyConfig::default());
    let proxy_listener = bind_proxy(&stack_id).await?;
    let admin_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .map_err(|e| CliError::io("binding the admin port", &e))?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|e| CliError::io("proxy address", &e))?;
    let admin_addr = admin_listener
        .local_addr()
        .map_err(|e| CliError::io("admin address", &e))?;

    let cancel = CancellationToken::new();
    // The first table is live before anyone is told where to connect.
    let mut last = None;
    let sink: &dyn RouteSink = &proxy;
    sync_once(&agent, sink, &mut last)
        .await
        .map_err(|e| CliError::internal(format!("initial route sync failed: {e}")))?;

    let p = proxy.clone();
    let c = cancel.clone();
    let serve = tokio::spawn(async move { p.serve(proxy_listener, false, c).await });
    let p = proxy.clone();
    let c = cancel.clone();
    let adm = tokio::spawn(async move { admin::serve(p, admin_listener, c).await });
    proxy.spawn_reaper(Duration::from_secs(1), cancel.clone());
    let a = agent.clone();
    let p = proxy.clone();
    let c = cancel.clone();
    let sync = tokio::spawn(async move {
        run_sync(&a, &p, Duration::from_secs(1), c).await;
    });

    let info = RuntimeInfo {
        pid: std::process::id(),
        proxy: proxy_addr.to_string(),
        admin: admin_addr.to_string(),
        env: env.to_string(),
    };
    let body = serde_json::to_vec_pretty(&info).map_err(|e| CliError::internal(e.to_string()))?;
    write_atomic(&info_path(project), &body).await?;
    tracing::info!(proxy = %info.proxy, admin = %info.admin, "runtime ready");

    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(250)) => {
                if tokio::fs::try_exists(stop_path(project)).await.unwrap_or(false) {
                    break;
                }
            }
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        let _ = serve.await;
        let _ = adm.await;
        let _ = sync.await;
    })
    .await;
    let _ = tokio::fs::remove_file(info_path(project)).await;
    let _ = tokio::fs::remove_file(stop_path(project)).await;
    Ok(())
}
