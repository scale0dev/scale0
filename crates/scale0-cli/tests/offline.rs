// SPDX-License-Identifier: Apache-2.0
//! CLI tests that need no Docker: CLI-001, CLI-002, CLI-003 (partly), CLI-004, CLI-008.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{scale0, scale0_env, set_identity, temp_project, write};

const OK_TOML: &str = "name = \"demo\"\nprovider = \"docker\"\nregion = \"local\"\n\n[services.web]\nimage = \"alpine:latest\"\nport = 8080\n";

fn assert_envelope(v: &serde_json::Value, command: &str, ok: bool) {
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["command"], command);
    assert_eq!(v["ok"], ok);
    assert!(v.get("data").is_some());
    assert!(v["warnings"].is_array());
    if ok {
        assert!(v["error"].is_null());
    } else {
        for k in ["code", "message", "exit_code"] {
            assert!(v["error"].get(k).is_some(), "error lacks {k}");
        }
    }
}

#[test]
fn cli_001_invalid_config_lists_every_issue_with_exit_2() {
    let (_t, dir) = temp_project();
    write(
        &dir,
        "scale0.toml",
        "name = \"Bad Name\"\nprovider = \"docker\"\n\n[services.web]\nport = 0\n",
    );
    let human = scale0(&dir, &["plan"]);
    assert_eq!(human.code, 2, "{}", human.stderr);
    assert!(human.stderr.contains("invalid_config"), "{}", human.stderr);
    let json = scale0(&dir, &["plan", "--json"]);
    assert_eq!(json.code, 2);
    let v = json.json();
    assert_envelope(&v, "plan", false);
    assert_eq!(v["error"]["code"], "invalid_config");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.matches("\n  - ").count() >= 2,
        "expected every issue listed: {msg}"
    );
}

#[test]
fn cli_001_unknown_provider_exits_3_and_missing_config_exits_2() {
    let (_t, dir) = temp_project();
    let missing = scale0(&dir, &["up", "--json"]);
    assert_eq!(missing.code, 2);
    assert_eq!(missing.json()["error"]["code"], "usage");

    write(&dir, "scale0.toml", &OK_TOML.replace("docker", "aws"));
    let r = scale0(&dir, &["plan", "--json"]);
    assert_eq!(r.code, 3, "{}{}", r.stdout, r.stderr);
    assert_eq!(r.json()["error"]["code"], "unsupported_provider");
    assert!(
        !dir.join(".scale0/state").exists(),
        "nothing may be written"
    );
}

#[test]
fn cli_001_unknown_environment_exits_2() {
    let (_t, dir) = temp_project();
    write(&dir, "scale0.toml", OK_TOML);
    let r = scale0(&dir, &["plan", "--env", "nope", "--json"]);
    assert_eq!(r.code, 2);
    assert_eq!(r.json()["error"]["code"], "unknown_environment");
}

#[test]
fn cli_002_json_stdout_is_one_document_and_logs_stay_on_stderr() {
    let (_t, dir) = temp_project();
    let r = scale0(&dir, &["init", "--json"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_envelope(&r.json(), "init", true);
    // a usage error from clap is still an envelope
    let bad = scale0(&dir, &["frobnicate", "--json"]);
    assert_eq!(bad.code, 2);
    assert_envelope(&bad.json(), "usage", false);
    // debug logging must not leak into stdout
    let noisy = scale0_env(
        &dir,
        &["init", "--force", "--json"],
        &[("RUST_LOG", "trace")],
    );
    assert_eq!(noisy.code, 0);
    assert_envelope(&noisy.json(), "init", true);
}

#[test]
fn cli_003_exit_codes_for_usage_and_provider_unavailable() {
    let (_t, dir) = temp_project();
    assert_eq!(scale0(&dir, &["--help"]).code, 0);
    assert_eq!(scale0(&dir, &["bogus"]).code, 2);
    write(&dir, "scale0.toml", OK_TOML);
    // Nothing listens on this address: Docker is "not running".
    let r = scale0_env(
        &dir,
        &["plan", "--json"],
        &[("DOCKER_HOST", "tcp://127.0.0.1:1")],
    );
    assert_eq!(r.code, 8, "{}{}", r.stdout, r.stderr);
    assert_eq!(r.json()["error"]["code"], "provider_unavailable");
}

#[test]
fn cli_004_init_generates_a_valid_config_and_refuses_to_overwrite() {
    let (_t, dir) = temp_project();
    let r = scale0(&dir, &["init"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let text = std::fs::read_to_string(dir.join("scale0.toml")).unwrap();
    scale0_spec::parse_config(&text).expect("generated config must validate");
    assert!(
        std::fs::read_to_string(dir.join(".gitignore"))
            .unwrap()
            .contains(".scale0/")
    );

    let again = scale0(&dir, &["init", "--json"]);
    assert_eq!(again.code, 2);
    assert_eq!(
        std::fs::read_to_string(dir.join("scale0.toml")).unwrap(),
        text
    );
    assert_eq!(scale0(&dir, &["init", "--force"]).code, 0);
    // idempotent .gitignore
    let gi = std::fs::read_to_string(dir.join(".gitignore")).unwrap();
    assert_eq!(gi.matches(".scale0/").count(), 1);
}

#[test]
fn cli_004_init_detects_dockerfile_and_package_json() {
    let (_t, docker) = temp_project();
    write(&docker, "Dockerfile", "FROM scratch\n");
    let r = scale0(&docker, &["init", "--json"]);
    assert_eq!(r.code, 0);
    assert_eq!(r.json()["data"]["detected"], "dockerfile");
    let cfg = std::fs::read_to_string(docker.join("scale0.toml")).unwrap();
    assert!(cfg.contains("build = \".\""));
    scale0_spec::parse_config(&cfg).unwrap();

    let (_t2, node) = temp_project();
    write(&node, "package.json", "{\"name\":\"x\"}");
    let r = scale0(&node, &["init", "--json"]);
    assert_eq!(r.code, 0);
    assert_eq!(r.json()["data"]["detected"], "node");
    assert!(
        node.join("Dockerfile").exists(),
        "a Dockerfile is generated for node"
    );
    scale0_spec::parse_config(&std::fs::read_to_string(node.join("scale0.toml")).unwrap()).unwrap();

    let (_t3, py) = temp_project();
    write(&py, "pyproject.toml", "[project]\nname='x'\n");
    let r = scale0(&py, &["init", "--json"]);
    assert_eq!(r.json()["data"]["detected"], "python");
    assert!(!r.json()["warnings"].as_array().unwrap().is_empty());
}

#[test]
fn cli_008_non_interactive_down_without_yes_exits_5_and_changes_nothing() {
    let (_t, dir) = temp_project();
    write(&dir, "scale0.toml", OK_TOML);
    set_identity(&dir, "stk-gating0000");
    write(
        &dir,
        ".scale0/runtime/runtime.json",
        "{\"pid\":1,\"proxy\":\"127.0.0.1:1\",\"admin\":\"127.0.0.1:1\",\"env\":\"default\"}",
    );
    let r = scale0(&dir, &["down", "--json"]);
    assert_eq!(r.code, 5, "{}{}", r.stdout, r.stderr);
    assert_eq!(r.json()["error"]["code"], "confirmation_required");
    assert!(
        dir.join(".scale0/runtime/runtime.json").exists(),
        "a refused down must not touch the runtime"
    );
}

#[test]
fn cli_008_prod_needs_the_exact_token_and_yes_is_not_enough() {
    let (_t, dir) = temp_project();
    write(&dir, "scale0.toml", &format!("mode = \"prod\"\n{OK_TOML}"));
    set_identity(&dir, "stk-prod00000");
    write(
        &dir,
        ".scale0/runtime/runtime.json",
        "{\"pid\":1,\"proxy\":\"127.0.0.1:1\",\"admin\":\"127.0.0.1:1\",\"env\":\"default\"}",
    );
    for args in [
        vec!["down", "--yes", "--json"],
        vec![
            "down",
            "--yes",
            "--confirm",
            "destroy:wrong:default",
            "--json",
        ],
    ] {
        let r = scale0(&dir, &args);
        assert_eq!(r.code, 5, "{}{}", r.stdout, r.stderr);
        let v = r.json();
        assert_eq!(v["error"]["code"], "confirmation_required");
        assert!(
            v["error"]["hint"]
                .as_str()
                .unwrap()
                .contains("destroy:stk-prod00000:default"),
            "the hint names the token"
        );
        assert!(dir.join(".scale0/runtime/runtime.json").exists());
    }
}

#[test]
fn down_on_a_never_deployed_project_is_a_no_op() {
    let (_t, dir) = temp_project();
    write(&dir, "scale0.toml", OK_TOML);
    let r = scale0(&dir, &["down", "--json"]);
    assert_eq!(r.code, 0);
    assert_eq!(r.json()["data"]["destroyed"], false);
}
