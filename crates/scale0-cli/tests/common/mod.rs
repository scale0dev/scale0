// SPDX-License-Identifier: Apache-2.0
#![allow(dead_code, clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

/// One invocation of the built `scale0` binary.
pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    /// stdout parsed as the single JSON envelope.
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}): {}", self.stdout))
    }
}

pub fn scale0(dir: &Path, args: &[&str]) -> Run {
    scale0_env(dir, args, &[])
}

pub fn scale0_env(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scale0"));
    cmd.args(args)
        .current_dir(dir)
        .stdin(std::process::Stdio::null());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn scale0");
    run_of(&out)
}

fn run_of(out: &Output) -> Run {
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

pub fn write(dir: &Path, name: &str, text: &str) {
    let p = dir.join(name);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(p, text).unwrap();
}

/// Fixed identity so tests know which objects belong to them.
pub fn set_identity(dir: &Path, stack_id: &str) {
    write(
        dir,
        ".scale0/identity.json",
        &format!("{{\"stack_id\":\"{stack_id}\"}}"),
    );
}

pub fn stack_id(dir: &Path) -> String {
    let v: Value =
        serde_json::from_slice(&std::fs::read(dir.join(".scale0/identity.json")).unwrap()).unwrap();
    v["stack_id"].as_str().unwrap().to_string()
}

pub fn unique(prefix: &str) -> String {
    format!(
        "{prefix}-{}",
        &uuid::Uuid::now_v7().simple().to_string()[20..]
    )
}

// ------------------------------------------------------------ docker (CLI) helpers

fn docker(args: &[&str]) -> Option<String> {
    let out = Command::new("docker").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn docker_available() -> bool {
    docker(&["version", "--format", "{{.Server.Version}}"]).is_some()
}

/// Everything labelled with this stack id: `kind:id`.
pub fn residue(stack: &str) -> Vec<String> {
    let label = format!("label=scale0.stack_id={stack}");
    let mut out = Vec::new();
    for (kind, args) in [
        ("container", vec!["ps", "-a", "-q", "--filter", &label]),
        ("network", vec!["network", "ls", "-q", "--filter", &label]),
        ("volume", vec!["volume", "ls", "-q", "--filter", &label]),
        ("image", vec!["images", "-a", "-q", "--filter", &label]),
    ] {
        for line in docker(&args).unwrap_or_default().lines() {
            if !line.trim().is_empty() {
                out.push(format!("{kind}:{}", line.trim()));
            }
        }
    }
    out
}

/// The environment of the first container of `stack` whose name contains `needle`.
pub fn container_env(stack: &str, needle: &str) -> Vec<String> {
    let label = format!("label=scale0.stack_id={stack}");
    let ids = docker(&[
        "ps",
        "-a",
        "-q",
        "--filter",
        &label,
        "--filter",
        &format!("name={needle}"),
    ])
    .unwrap_or_default();
    let Some(id) = ids.lines().next() else {
        return Vec::new();
    };
    docker(&[
        "inspect",
        "-f",
        "{{range .Config.Env}}{{println .}}{{end}}",
        id.trim(),
    ])
    .unwrap_or_default()
    .lines()
    .map(str::to_string)
    .collect()
}

pub fn container_status(stack: &str, needle: &str) -> String {
    let label = format!("label=scale0.stack_id={stack}");
    docker(&[
        "ps",
        "-a",
        "--filter",
        &label,
        "--filter",
        &format!("name={needle}"),
        "--format",
        "{{.Status}}",
    ])
    .unwrap_or_default()
    .trim()
    .to_string()
}

// ------------------------------------------------------------ runtime helpers

pub fn runtime_json(dir: &Path) -> Option<Value> {
    let bytes = std::fs::read(dir.join(".scale0/runtime/runtime.json")).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn proxy_addr(dir: &Path) -> String {
    runtime_json(dir).unwrap()["proxy"]
        .as_str()
        .unwrap()
        .to_string()
}

pub fn process_alive(pid: u64) -> bool {
    #[cfg(windows)]
    {
        Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(&format!("\"{pid}\"")))
            .unwrap_or(false)
    }
    #[cfg(unix)]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
            .is_ok_and(|o| o.status.success())
    }
}

/// A plain HTTP/1.1 GET through the proxy; returns `(status, body)`.
pub fn http_get(addr: &str, host: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    write!(
        s,
        "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

pub fn temp_project() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().to_path_buf();
    (t, p)
}

/// A one-service project served by a persistent busybox `nc` (needs only the local `alpine`).
pub fn web_project(dir: &Path, idle: &str, extra: &str) {
    write(
        dir,
        "Dockerfile",
        "FROM alpine:latest\nCOPY serve.sh reply.sh /\nCMD [\"sh\", \"/serve.sh\"]\n",
    );
    write(
        dir,
        "serve.sh",
        "trap 'exit 0' TERM\necho serving\nnc -lk -p 8080 -e sh /reply.sh &\nwait $!\n",
    );
    write(
        dir,
        "reply.sh",
        "printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 6\\r\\nConnection: close\\r\\n\\r\\nhello\\n'\n",
    );
    write(
        dir,
        "scale0.toml",
        &format!(
            "name = \"e2e\"\nprovider = \"docker\"\nregion = \"local\"\n\n[services.web]\nbuild = \".\"\nport = 8080\npublic = true\nhealthcheck = \"/\"\n[services.web.scaling]\nmin = 0\nmax = 1\nidle_timeout = \"{idle}\"\n{extra}"
        ),
    );
}

/// Poll `f` until it returns true or `secs` pass.
pub fn wait_until(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = std::time::Instant::now() + Duration::from_secs(secs);
    while std::time::Instant::now() < end {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

/// Removes the environment when a test ends, passing or not, so nothing leaks into Docker.
pub struct Cleanup(pub PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = scale0(&self.0, &["down", "--yes", "--quiet"]);
    }
}

/// Every environment variable of every container of `stack`.
pub fn all_env(stack: &str) -> Vec<String> {
    let label = format!("label=scale0.stack_id={stack}");
    let mut out = Vec::new();
    for id in docker(&["ps", "-a", "-q", "--filter", &label])
        .unwrap_or_default()
        .lines()
    {
        let env = docker(&[
            "inspect",
            "-f",
            "{{range .Config.Env}}{{println .}}{{end}}",
            id.trim(),
        ])
        .unwrap_or_default();
        out.extend(env.lines().map(str::to_string));
    }
    out
}

/// Text of every file below `dir`.
pub fn read_tree(dir: &Path) -> String {
    let mut out = String::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.push_str(&read_tree(&p));
        } else if let Ok(b) = std::fs::read(&p) {
            out.push_str(&String::from_utf8_lossy(&b));
        }
    }
    out
}
