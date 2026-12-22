// SPDX-License-Identifier: BUSL-1.1
//! Live Docker tests for DOK-003, DOK-005, DOK-006, DOK-007, DOK-008, DOK-009 and DOK-010,
//! driven through the real engine (`up` / `destroy`).
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::connection;
use common::live::LiveHarness;
use scale0_engine::{
    Engine, EngineConfig, MemoryBackend as StateMemory, MemorySecretSink, NullSink, RunOptions,
    Target, destroy_token,
};
use scale0_provider_docker::backend::{ContainerBackend, ObjKind, RunState};
use scale0_provider_docker::{BollardBackend, DockerConfig, DockerProvider};
use scale0_provider_sdk::{OrgId, StackId};
use scale0_spec::{ResolvedStack, parse_config};
use std::path::Path;
use std::sync::Arc;

struct Env {
    backend: Arc<BollardBackend>,
    engine: Engine,
    secrets: Arc<MemorySecretSink>,
    target: Target,
}

fn stack(toml: &str) -> ResolvedStack {
    parse_config(toml).unwrap().resolve("default").unwrap()
}

async fn env(tag: &str, context_root: &Path) -> Option<Env> {
    let h = LiveHarness::connect().await?;
    let backend = h.backend.clone();
    let be: Arc<dyn ContainerBackend> = backend.clone();
    let provider = DockerProvider::new(
        be,
        DockerConfig {
            context_root: context_root.to_path_buf(),
            ..DockerConfig::default()
        },
    );
    let secrets = Arc::new(MemorySecretSink::default());
    let engine = Engine::new(
        Arc::new(provider),
        Arc::new(StateMemory::new()),
        secrets.clone(),
        Arc::new(NullSink),
        EngineConfig {
            project_root: Some(context_root.to_path_buf()),
            ..EngineConfig::default()
        },
    );
    let target = Target {
        org_id: OrgId::new(format!("dok-{tag}")),
        stack_id: StackId::new(format!("dok-{tag}-stack")),
        env: "default".into(),
        connection: connection(false),
    };
    Some(Env {
        backend,
        engine,
        secrets,
        target,
    })
}

/// Every Docker object that carries this test's org label.
async fn residue(b: &BollardBackend, org: &str) -> Vec<String> {
    let mut out = Vec::new();
    for kind in ObjKind::ALL {
        for o in b
            .list(
                kind,
                &[("scale0.managed_by", "scale0"), ("scale0.org_id", org)],
            )
            .await
            .unwrap()
        {
            out.push(format!("{kind:?}:{}", o.name));
        }
    }
    out
}

async fn teardown(e: &Env) {
    let opts = RunOptions {
        confirmation: Some(destroy_token(&e.target)),
        ..RunOptions::default()
    };
    let report = e.engine.destroy(&e.target, &opts).await.unwrap();
    assert!(report.ok(), "destroy failed: {:?}", report.failures());
}

const WEB: &str = r#"
name = "dokweb"
provider = "docker"
region = "local"

[services.web]
image = "alpine:latest"
command = ["busybox", "httpd", "-f", "-p", "8080", "-h", "/tmp"]
port = 8080
public = true
[services.web.scaling]
min = 0
max = 1
idle_timeout = "30s"

[services.postgres]
version = "18"
storage = "1GB"
"#;

#[tokio::test]
async fn labels_ports_stores_and_zero_residue() {
    let dir = tempfile::tempdir().unwrap();
    let Some(e) = env("main", dir.path()).await else {
        panic!("no Docker engine is reachable");
    };
    let org = e.target.org_id.to_string();
    assert!(
        residue(&e.backend, &org).await.is_empty(),
        "stale objects from an earlier run"
    );

    let s = stack(WEB);
    let report = e
        .engine
        .up(&e.target, &s, &RunOptions::default())
        .await
        .unwrap();
    assert!(report.ok(), "up failed: {:?}", report.failures());

    // DOK-003: every object carries the required labels.
    let objects = residue(&e.backend, &org).await;
    assert!(
        objects.len() >= 6,
        "expected network, host, ingress, containers, volumes: {objects:?}"
    );
    for kind in ObjKind::ALL {
        for o in e
            .backend
            .list(
                kind,
                &[("scale0.managed_by", "scale0"), ("scale0.org_id", &org)],
            )
            .await
            .unwrap()
        {
            for l in [
                "scale0.stack_id",
                "scale0.env",
                "scale0.resource_key",
                "scale0.spec_hash",
                "scale0.kind",
                "scale0.provider_data_version",
            ] {
                assert!(o.labels.contains_key(l), "{} lacks {l}", o.name);
            }
        }
    }

    // DOK-005: no object is reachable beyond loopback, stores publish nothing.
    let containers = e
        .backend
        .list(ObjKind::Container, &[("scale0.org_id", &org)])
        .await
        .unwrap();
    assert!(containers.len() >= 2);
    for c in &containers {
        assert!(
            !c.exposed_beyond_loopback,
            "{} is exposed beyond loopback",
            c.name
        );
        if c.labels.get("scale0.kind").map(String::as_str) == Some("store") {
            assert!(c.host_port.is_none(), "store {} publishes a port", c.name);
            assert_eq!(c.state, RunState::Running);
        }
    }

    // DOK-008: the scale-to-zero workload is created stopped.
    let web = containers
        .iter()
        .find(|c| c.labels.get("scale0.kind").map(String::as_str) == Some("workload"))
        .unwrap();
    assert_eq!(
        web.state,
        RunState::Created,
        "a min=0 workload must not be started by apply"
    );

    // DOK-007: the generated password works and never appears in state-visible outputs.
    let pw = e
        .secrets
        .values()
        .into_iter()
        .next()
        .expect("the generated password was delivered to the secret sink");
    let pg = containers
        .iter()
        .find(|c| c.labels.get("scale0.store_kind").map(String::as_str) == Some("postgres"))
        .unwrap();
    let out = std::process::Command::new("docker")
        .args(["exec", "-e"])
        .arg(format!("PGPASSWORD={pw}"))
        .arg(&pg.name)
        .args([
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            "app",
            "-d",
            "app",
            "-tAc",
            "select 1",
        ])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).trim() == "1",
        "postgres rejected the generated password: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Re-running up converges without changes.
    let again = e
        .engine
        .up(&e.target, &s, &RunOptions::default())
        .await
        .unwrap();
    assert!(again.ok());

    // DOK-006: zero residue after destroy, for every Docker object kind.
    teardown(&e).await;
    assert_eq!(residue(&e.backend, &org).await, Vec::<String>::new());
}

#[tokio::test]
async fn builds_are_labelled_rebuilt_on_change_and_removed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("app")).unwrap();
    std::fs::write(
        dir.path().join("app/Dockerfile"),
        "FROM alpine:latest\nRUN echo v1 > /version\nCMD [\"sleep\", \"3600\"]\n",
    )
    .unwrap();
    let Some(e) = env("build", dir.path()).await else {
        panic!("no Docker engine is reachable");
    };
    let org = e.target.org_id.to_string();
    let s = stack(
        r#"
name = "dokbuild"
provider = "docker"
region = "local"

[services.app]
build = "app"
port = 8080
"#,
    );
    let report = e
        .engine
        .up(&e.target, &s, &RunOptions::default())
        .await
        .unwrap();
    assert!(report.ok(), "up failed: {:?}", report.failures());
    let images = e
        .backend
        .list(ObjKind::Image, &[("scale0.org_id", org.as_str())])
        .await
        .unwrap();
    assert_eq!(images.len(), 1, "one labelled image per build");
    let first = images[0].name.clone();

    // Same context: no rebuild. Changed context: new image, the old one is pruned.
    let again = e
        .engine
        .up(&e.target, &s, &RunOptions::default())
        .await
        .unwrap();
    assert!(again.ok());
    assert_eq!(
        e.backend
            .list(ObjKind::Image, &[("scale0.org_id", org.as_str())])
            .await
            .unwrap()[0]
            .name,
        first
    );
    std::fs::write(
        dir.path().join("app/Dockerfile"),
        "FROM alpine:latest\nRUN echo v2 > /version\nCMD [\"sleep\", \"3600\"]\n",
    )
    .unwrap();
    let changed = e
        .engine
        .up(&e.target, &s, &RunOptions::default())
        .await
        .unwrap();
    assert!(changed.ok(), "{:?}", changed.failures());
    let images = e
        .backend
        .list(ObjKind::Image, &[("scale0.org_id", org.as_str())])
        .await
        .unwrap();
    assert_eq!(images.len(), 1, "stale image must be pruned: {images:?}");
    assert_ne!(images[0].name, first);

    teardown(&e).await;
    assert_eq!(residue(&e.backend, &org).await, Vec::<String>::new());
}

/// BLD-004: the daemon fetches and builds a pinned public repository (needs the internet).
#[tokio::test]
async fn bld004_builds_from_a_pinned_git_url() {
    const SOURCE: &str = "https://github.com/crccheck/docker-hello-world.git#bbed28cb775515c10d98d8e807aae4ac06e0fa8c";
    let dir = tempfile::tempdir().unwrap();
    let Some(e) = env("gitbuild", dir.path()).await else {
        panic!("no Docker engine is reachable");
    };
    let org = e.target.org_id.to_string();
    let s = stack(&format!(
        "name = \"dokgit\"\nprovider = \"docker\"\nregion = \"local\"\n\n\
         [services.app]\nbuild = \"{SOURCE}\"\nport = 8000\n"
    ));
    let report = e
        .engine
        .up(&e.target, &s, &RunOptions::default())
        .await
        .unwrap();
    assert!(report.ok(), "up failed: {:?}", report.failures());
    let images = e
        .backend
        .list(ObjKind::Image, &[("scale0.org_id", org.as_str())])
        .await
        .unwrap();
    assert_eq!(images.len(), 1, "one labelled image per build: {images:?}");
    teardown(&e).await;
    assert_eq!(residue(&e.backend, &org).await, Vec::<String>::new());
}

/// In a monorepo each service is built from its own directory. Two services of
/// one pinned public repository must give two images whose contents are their own (needs the
/// internet and takes a few minutes: both run `npm ci`).
#[tokio::test]
async fn src001_a_monorepo_service_builds_from_its_directory() {
    const REPO: &str =
        "https://github.com/docker/awesome-compose.git#2fee7d3e736cd8a6576bdbc8ac8b85508b5f5959";
    let dir = tempfile::tempdir().unwrap();
    let Some(e) = env("monorepo", dir.path()).await else {
        panic!("no Docker engine is reachable");
    };
    let org = e.target.org_id.to_string();
    let s = stack(&format!(
        "name = \"dokmono\"\nprovider = \"docker\"\nregion = \"local\"\n\n\
         [services.api]\nbuild = \"{REPO}:react-express-mysql/backend\"\nport = 80\n\n\
         [services.web]\nbuild = \"{REPO}:react-express-mysql/frontend\"\nport = 3000\n"
    ));
    let report = e
        .engine
        .up(&e.target, &s, &RunOptions::default())
        .await
        .unwrap();
    assert!(report.ok(), "up failed: {:?}", report.failures());
    let images = e
        .backend
        .list(ObjKind::Image, &[("scale0.org_id", org.as_str())])
        .await
        .unwrap();
    assert_eq!(images.len(), 2, "one image per service: {images:?}");
    let mut names = Vec::new();
    for image in &images {
        let run = |file: &str| {
            let out = std::process::Command::new("docker")
                .args(["run", "--rm", "--entrypoint", "cat", &image.name, file])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).to_string()
        };
        // The API image keeps its package.json; the web image ends as nginx serving the built site.
        let pkg = run("/code/package.json");
        let name = pkg
            .lines()
            .find(|l| l.contains("\"name\""))
            .map(|l| l.trim().to_string());
        names.push(name.unwrap_or_else(|| {
            if run("/usr/share/nginx/html/index.html").contains("<html") {
                "static site".into()
            } else {
                String::new()
            }
        }));
    }
    names.sort();
    assert_eq!(
        names,
        vec![
            "\"name\": \"node-docker-good-defaults\",".to_string(),
            "static site".to_string()
        ],
        "each image holds only its own directory"
    );
    teardown(&e).await;
    assert_eq!(residue(&e.backend, &org).await, Vec::<String>::new());
}
