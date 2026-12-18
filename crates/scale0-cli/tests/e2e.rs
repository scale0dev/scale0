// SPDX-License-Identifier: Apache-2.0
//! End-to-end CLI tests on real Docker: CLI-005, CLI-006, CLI-007, CLI-009, CLI-010.
//! They create and remove only objects labelled with their own unique stack id.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use std::process::{Command, Stdio};
use std::time::Duration;

fn require_docker() {
    assert!(docker_available(), "no Docker engine is reachable");
}

fn service_state(dir: &std::path::Path, name: &str) -> String {
    let r = scale0(dir, &["ps", "--json"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    r.json()["data"]["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == name)
        .map(|s| s["state"].as_str().unwrap().to_string())
        .unwrap_or_default()
}

#[test]
fn cli_005_plan_is_read_only_and_its_digest_is_stable() {
    require_docker();
    let (_t, dir) = temp_project();
    web_project(&dir, "5s", "");
    set_identity(&dir, &unique("stk-plan"));
    let id = stack_id(&dir);
    let _c = Cleanup(dir.clone());
    let a = scale0(&dir, &["plan", "--json"]);
    assert_eq!(a.code, 0, "{}", a.stderr);
    let b = scale0(&dir, &["plan", "--json"]);
    assert_eq!(a.json()["data"]["digest"], b.json()["data"]["digest"]);
    assert_eq!(a.json()["data"]["no_changes"], false);
    assert!(
        residue(&id).is_empty(),
        "plan must not create anything: {:?}",
        residue(&id)
    );
    assert!(
        runtime_json(&dir).is_none(),
        "plan must not start the runtime"
    );

    assert_eq!(scale0(&dir, &["up", "--quiet"]).code, 0);
    let before = residue(&id);
    let after_plan = scale0(&dir, &["plan", "--json"]);
    assert_eq!(after_plan.json()["data"]["no_changes"], true);
    assert_eq!(residue(&id), before, "plan changed objects");
}

#[test]
fn cli_006_009_up_wake_sleep_logs_down_zero_residue() {
    require_docker();
    let (_t, dir) = temp_project();
    web_project(&dir, "2s", "");
    let _c = Cleanup(dir.clone());

    let up = scale0(&dir, &["up", "--json"]);
    assert_eq!(up.code, 0, "{}{}", up.stdout, up.stderr);
    let v = up.json();
    assert_eq!(v["ok"], true);
    let url = v["data"]["urls"][0]["url"].as_str().unwrap().to_string();
    assert!(url.starts_with("http://web.localhost:"), "{url}");
    let id = stack_id(&dir);
    assert!(!residue(&id).is_empty());
    let info = runtime_json(&dir).expect("runtime.json");
    let pid = info["pid"].as_u64().unwrap();
    assert!(process_alive(pid));
    let addr = proxy_addr(&dir);

    // CLI-009: a scale-to-zero service starts asleep.
    assert_eq!(service_state(&dir, "web"), "sleeping");
    // A request wakes it (buffered wake) and succeeds.
    let (status, body) = http_get(&addr, "web.localhost");
    assert_eq!((status, body.trim()), (200, "hello"));
    assert_eq!(service_state(&dir, "web"), "awake");
    // Idle: it goes back to sleep on its own.
    assert!(
        wait_until(30, || service_state(&dir, "web") == "sleeping"),
        "service never went to sleep; status: {}",
        container_status(&id, "wl-web")
    );
    assert!(container_status(&id, "wl-web").starts_with("Exited"));
    // CLI-009: logs of a sleeping service.
    let logs = scale0(&dir, &["logs", "web", "--json"]);
    assert_eq!(logs.code, 0, "{}", logs.stderr);
    let lines = logs.json()["data"]["lines"].as_array().unwrap().clone();
    assert!(
        lines
            .iter()
            .any(|l| l["line"].as_str().unwrap().contains("serving")),
        "{lines:?}"
    );
    // A second request after sleeping works again.
    let (status, _) = http_get(&addr, "web.localhost");
    assert_eq!(status, 200);
    // Unknown hosts do not reach any service.
    assert_eq!(http_get(&addr, "nope.localhost").0, 404);

    // down: everything is gone.
    let down = scale0(&dir, &["down", "--yes", "--json"]);
    assert_eq!(down.code, 0, "{}{}", down.stdout, down.stderr);
    assert_eq!(down.json()["data"]["destroyed"], true);
    assert_eq!(residue(&id), Vec::<String>::new(), "residue after down");
    assert!(
        wait_until(10, || !process_alive(pid)),
        "the runtime process {pid} is still running"
    );
    assert!(runtime_json(&dir).is_none());
    assert_eq!(
        scale0(&dir, &["ps", "--json"]).json()["data"]["services"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    // down is idempotent
    assert_eq!(scale0(&dir, &["down", "--yes", "--quiet"]).code, 0);
}

#[test]
fn cli_007_kill_9_mid_up_then_rerun_converges_and_down_leaves_nothing() {
    require_docker();
    let (_t, dir) = temp_project();
    web_project(&dir, "5s", "");
    // A slow build keeps `up` busy long enough to kill it with objects already created.
    write(
        &dir,
        "Dockerfile",
        "FROM alpine:latest\nRUN sleep 8\nCOPY serve.sh reply.sh /\nCMD [\"sh\", \"/serve.sh\"]\n",
    );
    set_identity(&dir, &unique("stk-kill"));
    let id = stack_id(&dir);
    let _c = Cleanup(dir.clone());

    let mut child = Command::new(env!("CARGO_BIN_EXE_scale0"))
        .args(["up", "--quiet"])
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(
        wait_until(60, || residue(&id)
            .iter()
            .any(|r| r.starts_with("network:"))),
        "up never created its network"
    );
    child.kill().unwrap(); // TerminateProcess / SIGKILL: no cleanup code runs
    let _ = child.wait();
    assert!(
        !residue(&id).is_empty(),
        "the kill should have left a partial environment"
    );

    // Re-running converges.
    let again = scale0(&dir, &["up", "--json"]);
    assert_eq!(again.code, 0, "{}{}", again.stdout, again.stderr);
    let (status, body) = http_get(&proxy_addr(&dir), "web.localhost");
    assert_eq!((status, body.trim()), (200, "hello"));
    // And again: nothing left to do.
    let plan = scale0(&dir, &["plan", "--json"]);
    assert_eq!(plan.json()["data"]["no_changes"], true);

    let down = scale0(&dir, &["down", "--yes", "--json"]);
    assert_eq!(down.code, 0, "{}{}", down.stdout, down.stderr);
    assert_eq!(residue(&id), Vec::<String>::new());
}

#[test]
fn cli_007_kill_9_then_down_directly_leaves_nothing() {
    require_docker();
    let (_t, dir) = temp_project();
    web_project(&dir, "5s", "");
    write(
        &dir,
        "Dockerfile",
        "FROM alpine:latest\nRUN sleep 8\nCOPY serve.sh reply.sh /\nCMD [\"sh\", \"/serve.sh\"]\n",
    );
    set_identity(&dir, &unique("stk-killdown"));
    let id = stack_id(&dir);
    let _c = Cleanup(dir.clone());
    let mut child = Command::new(env!("CARGO_BIN_EXE_scale0"))
        .args(["up", "--quiet"])
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(wait_until(60, || residue(&id)
        .iter()
        .any(|r| r.starts_with("network:"))));
    std::thread::sleep(Duration::from_millis(300));
    child.kill().unwrap();
    let _ = child.wait();
    let down = scale0(&dir, &["down", "--yes", "--json"]);
    assert_eq!(down.code, 0, "{}{}", down.stdout, down.stderr);
    assert_eq!(residue(&id), Vec::<String>::new());
}

#[test]
fn cli_010_generated_passwords_never_appear_in_output_or_local_files() {
    require_docker();
    let (_t, dir) = temp_project();
    web_project(
        &dir,
        "5s",
        "\n[services.postgres]\nversion = \"18\"\nstorage = \"1GB\"\n",
    );
    let _c = Cleanup(dir.clone());
    let mut seen = String::new();
    let mut run = |args: &[&str]| {
        let r = scale0(&dir, args);
        seen.push_str(&r.stdout);
        seen.push_str(&r.stderr);
        r
    };
    assert_eq!(run(&["plan"]).code, 0);
    assert_eq!(run(&["plan", "--json"]).code, 0);
    let up = run(&["up", "--json"]);
    assert_eq!(up.code, 0, "{}{}", up.stdout, up.stderr);
    assert_eq!(run(&["up"]).code, 0);
    let id = stack_id(&dir);
    let secrets: Vec<String> = all_env(&id)
        .into_iter()
        .filter_map(|l| l.strip_prefix("POSTGRES_PASSWORD=").map(str::to_string))
        .collect();
    assert!(!secrets.is_empty(), "the store has a generated password");
    assert!(secrets.iter().all(|s| s.len() >= 12));
    assert_eq!(run(&["ps"]).code, 0);
    assert_eq!(run(&["ps", "--json"]).code, 0);
    assert_eq!(run(&["logs", "web", "--json"]).code, 0);
    assert_eq!(run(&["logs"]).code, 0);
    assert_eq!(run(&["down", "--yes", "--json"]).code, 0);
    let files = read_tree(&dir.join(".scale0"));
    for s in &secrets {
        assert!(
            !seen.contains(s.as_str()),
            "a password leaked into command output"
        );
        assert!(
            !files.contains(s.as_str()),
            "a password leaked into .scale0/"
        );
    }
    assert!(!seen.is_empty() && !files.is_empty());
}

/// RT-011: the runtime keeps no state; killing it mid-run and starting a new one rebuilds
/// routes and service states from container labels, with no manual step.
#[test]
fn rt_011_killed_runtime_is_rebuilt_from_labels() {
    require_docker();
    let (_t, dir) = temp_project();
    web_project(&dir, "60s", "");
    let _c = Cleanup(dir.clone());
    assert_eq!(scale0(&dir, &["up", "--quiet"]).code, 0);
    let addr = proxy_addr(&dir);
    assert_eq!(http_get(&addr, "web.localhost").0, 200);
    assert_eq!(service_state(&dir, "web"), "awake");
    let pid = runtime_json(&dir).unwrap()["pid"].as_u64().unwrap();

    // Kill the runtime without any cleanup (the pid is the one our own `up` recorded).
    #[cfg(windows)]
    let killed = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/F"])
        .output()
        .unwrap();
    #[cfg(unix)]
    let killed = Command::new("kill")
        .args(["-9", &pid.to_string()])
        .output()
        .unwrap();
    assert!(killed.status.success());
    assert!(wait_until(10, || !process_alive(pid)));
    // The container is still running: nothing was lost with the process.
    assert_eq!(service_state(&dir, "web"), "awake");
    assert!(TcpStreamProbe::refused(&addr));

    // `up` is idempotent and brings a new runtime that knows the running service.
    assert_eq!(scale0(&dir, &["up", "--quiet"]).code, 0);
    let new_pid = runtime_json(&dir).unwrap()["pid"].as_u64().unwrap();
    assert_ne!(new_pid, pid);
    let (status, body) = http_get(&proxy_addr(&dir), "web.localhost");
    assert_eq!((status, body.trim()), (200, "hello"));
    assert_eq!(service_state(&dir, "web"), "awake");
    assert_eq!(scale0(&dir, &["down", "--yes", "--quiet"]).code, 0);
}

struct TcpStreamProbe;

impl TcpStreamProbe {
    fn refused(addr: &str) -> bool {
        std::net::TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(1))
            .is_err()
    }
}
