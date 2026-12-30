// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! Requirement coverage for ENG-S-001 (config parsing & validation) and schema export.

use scale0_spec::{
    DEFAULT_ENV, IssueCode, MachineSize, SpecError, StackMode, StoreKind, WorkloadKind,
    json_schema, parse_config,
};

const REFERENCE: &str = r#"
name = "acme-api"
provider = "docker"
region = "local"
mode = "eco"

[network]
name = "acme-mesh"

[services.api]
build = "."
port = 8000
public = true
domains = ["api.acme.com"]
healthcheck = "/health"
size = "small"
spot = true

[services.api.scaling]
min = 0
max = 10
idle_timeout = "10m"

[services.api.env]
LOG_LEVEL = "info"
STRIPE_KEY = { secret_ref = "vault://prod/stripe-key" }

[services.gpu_worker]
kind = "worker"
build = "./worker"
gpu = "a10g"
gpu_count = 1
spot = true

[services.gpu_worker.scaling]
min = 0
max = 4
idle_timeout = "5m"

[services.nightly_sync]
kind = "cron"
image = "acme/sync:1"
schedule = "0 2 * * *"
command = ["python", "sync.py"]

[services.postgres]
version = "18"
storage = "20GB"
branching = true
shared = true

[services.redis]

[services.queue]
provider = "native"

[services.storage]
bucket = "acme-uploads"

[env]
APP_NAME = "acme"

[ai]
mcp = true
sandbox = true
autonomous_mode = false

[environments.prod]
branch = "main"
mode = "prod"
trigger = "manual"

[environments.staging]
branch = "stage"
mode = "eco"
trigger = "auto"
ai = { mcp = true, autonomous_mode = true }

[environments.preview]
mode = "eco"
base_env = "staging"
auto_destroy = true
"#;

fn minimal(extra: &str) -> String {
    format!("name = \"demo\"\nprovider = \"docker\"\n{extra}")
}

fn issues(src: &str) -> Vec<(String, IssueCode)> {
    match parse_config(src) {
        Err(SpecError::Invalid(v)) => v.into_iter().map(|i| (i.path, i.code)).collect(),
        Err(e) => panic!("expected validation issues, got {e}"),
        Ok(_) => panic!("expected validation failure"),
    }
}

fn assert_issue(src: &str, path: &str, code: IssueCode) {
    let got = issues(src);
    assert!(
        got.iter().any(|(p, c)| p == path && *c == code),
        "expected ({path}, {code:?}) in {got:?}\nsource:\n{src}"
    );
}

#[test]
fn reference_example_parses_and_resolves_every_section() {
    let cfg = parse_config(REFERENCE).expect("reference config must be valid");
    assert_eq!(cfg.name, "acme-api");
    assert_eq!(cfg.services.len(), 7);

    let eco = cfg.resolve("staging").expect("staging resolves");
    assert_eq!(eco.mode, StackMode::Eco);
    assert_eq!(eco.network.name, "acme-mesh");
    assert!(eco.network.shared);
    assert_eq!(eco.workloads.len(), 3);
    assert_eq!(eco.stores.len(), 4);
    assert_eq!(eco.stores["postgres"].kind, StoreKind::Postgres);
    assert_eq!(eco.stores["postgres"].storage_mb, Some(20 * 1024));
    assert!(eco.stores["postgres"].branching && eco.stores["postgres"].shared);

    let api = &eco.workloads["api"];
    assert_eq!(api.kind, WorkloadKind::Container);
    assert!(api.public && api.spot);
    assert_eq!(api.size, MachineSize::Small);
    assert_eq!((api.min_replicas, api.max_replicas), (0, 10));
    assert_eq!(api.idle_timeout_secs, Some(600));

    let gpu = &eco.workloads["gpu_worker"];
    assert_eq!(gpu.gpu_count, 1);
    assert_eq!(gpu.idle_timeout_secs, Some(300));

    let cron = &eco.workloads["nightly_sync"];
    assert_eq!(cron.kind, WorkloadKind::Cron);
    assert_eq!(cron.idle_timeout_secs, None);

    let prod = cfg.resolve("prod").expect("prod resolves");
    assert_eq!(prod.mode, StackMode::Prod);
}

#[test]
fn eco_and_prod_defaults() {
    let src = minimal(
        "[services.web]\nimage = \"nginx\"\nport = 80\npublic = true\n\
         [environments.prod]\nmode = \"prod\"\n[environments.dev]\nmode = \"eco\"\n",
    );
    let cfg = parse_config(&src).expect("valid");
    let dev = cfg.resolve("dev").expect("dev");
    let w = &dev.workloads["web"];
    assert_eq!((w.min_replicas, w.max_replicas), (0, 1));
    assert_eq!(
        w.idle_timeout_secs,
        Some(600),
        "eco scale-to-zero defaults idle_timeout to 10m"
    );

    let prod = cfg.resolve("prod").expect("prod");
    let w = &prod.workloads["web"];
    assert_eq!((w.min_replicas, w.max_replicas), (1, 2));
    assert_eq!(w.idle_timeout_secs, None);
}

#[test]
fn default_env_resolves_without_environments_table() {
    let cfg = parse_config(&minimal("")).expect("valid");
    assert!(cfg.resolve(DEFAULT_ENV).is_ok());
    assert!(matches!(
        cfg.resolve("nope"),
        Err(SpecError::UnknownEnvironment(_))
    ));
}

#[test]
fn unknown_fields_are_rejected_at_every_level() {
    for src in [
        minimal("bogus = 1\n"),
        minimal("[services.api]\nimage = \"x\"\nbogus = 1\n"),
        minimal("[services.api]\nimage = \"x\"\n[services.api.scaling]\nmaxx = 1\n"),
        minimal("[network]\nvpc_id = \"vpc-1\"\n"),
        minimal("[ai]\nmcpp = true\n"),
        minimal("[environments.prod]\nmod = \"prod\"\n"),
        minimal("[env]\nA = { secret_ref = \"v://x\", extra = 1 }\n"),
    ] {
        match parse_config(&src) {
            Err(SpecError::Parse(msg)) => assert!(
                msg.contains("unknown field") || msg.contains("did not match"),
                "unexpected message {msg}"
            ),
            other => panic!("expected parse error for:\n{src}\ngot {other:?}"),
        }
    }
}

#[test]
fn malformed_toml_is_a_parse_error() {
    assert!(matches!(parse_config("name = "), Err(SpecError::Parse(_))));
    assert!(matches!(
        parse_config("provider = \"docker\"\n"),
        Err(SpecError::Parse(_))
    ));
}

#[test]
fn plaintext_secrets_are_rejected() {
    for (key, value) in [
        ("STRIPE_SECRET", "sk_live_123"),
        ("DB_PASSWORD", "hunter2"),
        ("GITHUB_TOKEN", "ghp_abc"),
        ("SERVICE_API_KEY", "abc"),
        ("SIGNING_KEY", "abc"),
        ("PRIVATE_KEY", "abc"),
        ("DATABASE_URL", "postgres://user:pw@db:5432/app"),
        ("CERT", "-----BEGIN PRIVATE KEY-----abc"),
    ] {
        let svc = minimal(&format!(
            "[services.api]\nimage = \"x\"\n[services.api.env]\n{key} = \"{value}\"\n"
        ));
        assert_issue(
            &svc,
            &format!("services.api.env.{key}"),
            IssueCode::PlaintextSecret,
        );
        let top = minimal(&format!("[env]\n{key} = \"{value}\"\n"));
        assert_issue(&top, &format!("env.{key}"), IssueCode::PlaintextSecret);
    }
    // Non-secrets and references are fine.
    let ok = minimal(
        "[env]\nLOG_LEVEL = \"debug\"\nKEYBOARD = \"us\"\nDB_PASSWORD = { secret_ref = \"vault://a/b\" }\n\
         URL = \"https://example.com/path\"\nDB_URL = \"postgres://db:5432/app\"\n",
    );
    assert!(parse_config(&ok).is_ok(), "{:?}", parse_config(&ok));
}

#[test]
fn validation_rules_table() {
    let cases: Vec<(&str, String, &str, IssueCode)> = vec![
        (
            "name too short",
            "name = \"a\"\nprovider = \"docker\"\n".into(),
            "name",
            IssueCode::InvalidFormat,
        ),
        (
            "name uppercase",
            "name = \"Demo\"\nprovider = \"docker\"\n".into(),
            "name",
            IssueCode::InvalidFormat,
        ),
        (
            "name leading hyphen",
            "name = \"-demo\"\nprovider = \"docker\"\n".into(),
            "name",
            IssueCode::InvalidFormat,
        ),
        (
            "bad provider",
            "name = \"demo\"\nprovider = \"Docker!\"\n".into(),
            "provider",
            IssueCode::InvalidFormat,
        ),
        (
            "neither build nor image",
            minimal("[services.api]\nport = 1\n"),
            "services.api",
            IssueCode::Missing,
        ),
        (
            "both build and image",
            minimal("[services.api]\nbuild = \".\"\nimage = \"x\"\n"),
            "services.api",
            IssueCode::Conflict,
        ),
        (
            "vm with build",
            minimal("[services.api]\nkind = \"vm\"\nbuild = \".\"\n"),
            "services.api.build",
            IssueCode::Conflict,
        ),
        (
            "public without port",
            minimal("[services.api]\nimage = \"x\"\npublic = true\n"),
            "services.api.port",
            IssueCode::Missing,
        ),
        (
            "port zero",
            minimal("[services.api]\nimage = \"x\"\nport = 0\n"),
            "services.api.port",
            IssueCode::OutOfRange,
        ),
        (
            "public worker",
            minimal("[services.w]\nkind = \"worker\"\nimage = \"x\"\npublic = true\n"),
            "services.w.public",
            IssueCode::Conflict,
        ),
        (
            "domains without public",
            minimal("[services.api]\nimage = \"x\"\nport = 1\ndomains = [\"a.example.com\"]\n"),
            "services.api.domains",
            IssueCode::Conflict,
        ),
        (
            "bad domain",
            minimal(
                "[services.api]\nimage = \"x\"\nport = 1\npublic = true\ndomains = [\"https://x\"]\n",
            ),
            "services.api.domains[0]",
            IssueCode::InvalidFormat,
        ),
        (
            "healthcheck no slash",
            minimal("[services.api]\nimage = \"x\"\nhealthcheck = \"health\"\n"),
            "services.api.healthcheck",
            IssueCode::InvalidFormat,
        ),
        (
            "min > max",
            minimal("[services.api]\nimage = \"x\"\n[services.api.scaling]\nmin = 5\nmax = 2\n"),
            "services.api.scaling.min",
            IssueCode::OutOfRange,
        ),
        (
            "max zero",
            minimal("[services.api]\nimage = \"x\"\n[services.api.scaling]\nmax = 0\n"),
            "services.api.scaling.max",
            IssueCode::OutOfRange,
        ),
        (
            "bad idle timeout",
            minimal(
                "[services.api]\nimage = \"x\"\n[services.api.scaling]\nidle_timeout = \"soon\"\n",
            ),
            "services.api.scaling.idle_timeout",
            IssueCode::InvalidFormat,
        ),
        (
            "gpu_count without gpu",
            minimal("[services.api]\nimage = \"x\"\ngpu_count = 2\n"),
            "services.api.gpu_count",
            IssueCode::Conflict,
        ),
        (
            "gpu_count too big",
            minimal("[services.api]\nimage = \"x\"\ngpu = \"t4\"\ngpu_count = 9\n"),
            "services.api.gpu_count",
            IssueCode::OutOfRange,
        ),
        (
            "cron needs schedule",
            minimal("[services.c]\nkind = \"cron\"\nimage = \"x\"\ncommand = [\"a\"]\n"),
            "services.c.schedule",
            IssueCode::Missing,
        ),
        (
            "cron bad schedule",
            minimal(
                "[services.c]\nkind = \"cron\"\nimage = \"x\"\ncommand = [\"a\"]\nschedule = \"daily\"\n",
            ),
            "services.c.schedule",
            IssueCode::InvalidFormat,
        ),
        (
            "cron needs command",
            minimal("[services.c]\nkind = \"cron\"\nimage = \"x\"\nschedule = \"0 2 * * *\"\n"),
            "services.c.command",
            IssueCode::Missing,
        ),
        (
            "standby on redis",
            minimal("[services.redis]\nstandby = true\n"),
            "services.redis.standby",
            IssueCode::Conflict,
        ),
        (
            "standby where no provider would run one",
            minimal("[services.postgres]\nstandby = true\n"),
            "services.postgres.standby",
            IssueCode::Conflict,
        ),
        (
            "read replica without a standby",
            minimal("[services.postgres]\nread_replica = true\n"),
            "services.postgres.read_replica",
            IssueCode::Conflict,
        ),
        (
            "schedule on container",
            minimal("[services.api]\nimage = \"x\"\nschedule = \"0 2 * * *\"\n"),
            "services.api.schedule",
            IssueCode::Conflict,
        ),
        (
            "bad volume size",
            minimal(
                "[services.api]\nimage = \"x\"\nvolumes = [{ name = \"data\", mount = \"/d\", size = \"big\" }]\n",
            ),
            "services.api.volumes[0].size",
            IssueCode::InvalidFormat,
        ),
        (
            "relative mount",
            minimal(
                "[services.api]\nimage = \"x\"\nvolumes = [{ name = \"data\", mount = \"d\", size = \"1GB\" }]\n",
            ),
            "services.api.volumes[0].mount",
            IssueCode::InvalidFormat,
        ),
        (
            "duplicate volume",
            minimal(
                "[services.api]\nimage = \"x\"\nvolumes = [{ name = \"data\", mount = \"/a\", size = \"1GB\" }, { name = \"data\", mount = \"/b\", size = \"1GB\" }]\n",
            ),
            "services.api.volumes[1].name",
            IssueCode::Conflict,
        ),
        (
            "public store",
            minimal("[services.postgres]\npublic = true\n"),
            "services.postgres.public",
            IssueCode::Conflict,
        ),
        (
            "store with build",
            minimal("[services.postgres]\nbuild = \".\"\n"),
            "services.postgres.build",
            IssueCode::Conflict,
        ),
        (
            "branching on redis",
            minimal("[services.redis]\nbranching = true\n"),
            "services.redis.branching",
            IssueCode::Conflict,
        ),
        (
            "bad storage",
            minimal("[services.postgres]\nstorage = \"lots\"\n"),
            "services.postgres.storage",
            IssueCode::InvalidFormat,
        ),
        (
            "bad version",
            minimal("[services.postgres]\nversion = \"latest\"\n"),
            "services.postgres.version",
            IssueCode::InvalidFormat,
        ),
        (
            "bucket on postgres",
            minimal("[services.postgres]\nbucket = \"abc\"\n"),
            "services.postgres.bucket",
            IssueCode::Conflict,
        ),
        (
            "bad bucket",
            minimal("[services.storage]\nbucket = \"X\"\n"),
            "services.storage.bucket",
            IssueCode::InvalidFormat,
        ),
        (
            "queue provider on redis",
            minimal("[services.redis]\nprovider = \"nats\"\n"),
            "services.redis.provider",
            IssueCode::Conflict,
        ),
        (
            "shared needs network name",
            minimal("[services.postgres]\nshared = true\n"),
            "services.postgres.shared",
            IssueCode::Missing,
        ),
        (
            "workload field build on workload with version",
            minimal("[services.api]\nimage = \"x\"\nversion = \"1\"\n"),
            "services.api.version",
            IssueCode::Conflict,
        ),
        (
            "bad secret_ref",
            minimal("[env]\nA = { secret_ref = \"nope\" }\n"),
            "env.A.secret_ref",
            IssueCode::InvalidFormat,
        ),
        (
            "bad env key",
            minimal("[env]\n\"1BAD\" = \"x\"\n"),
            "env.1BAD",
            IssueCode::InvalidFormat,
        ),
        (
            "base_env prod",
            minimal(
                "[environments.prod]\nmode = \"prod\"\n[environments.preview]\nbase_env = \"prod\"\n",
            ),
            "environments.preview.base_env",
            IssueCode::Conflict,
        ),
        (
            "base_env unknown",
            minimal("[environments.preview]\nbase_env = \"ghost\"\n"),
            "environments.preview.base_env",
            IssueCode::UnknownReference,
        ),
        (
            "bad network name",
            minimal("[network]\nname = \"X\"\n"),
            "network.name",
            IssueCode::InvalidFormat,
        ),
        (
            "empty existing network",
            minimal("[network]\nexisting = \" \"\n"),
            "network.existing",
            IssueCode::InvalidFormat,
        ),
    ];
    for (label, src, path, code) in cases {
        let got = issues(&src);
        assert!(
            got.iter().any(|(p, c)| p == path && *c == code),
            "case `{label}`: expected ({path}, {code:?}) in {got:?}"
        );
    }
}

#[test]
fn all_issues_are_reported_together() {
    let src = "name = \"A\"\nprovider = \"docker\"\n[services.api]\nport = 0\n";
    let got = issues(src);
    assert!(got.len() >= 3, "{got:?}");
}

#[test]
fn disabled_stores_are_not_resolved() {
    let cfg = parse_config(&minimal("[services.redis]\nenabled = false\n")).expect("valid");
    assert!(cfg.resolve(DEFAULT_ENV).expect("resolve").stores.is_empty());
}

#[test]
fn json_schema_matches_committed_snapshot() {
    let generated = serde_json::to_string_pretty(&json_schema()).expect("serialize");
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/scale0.schema.json"
    );
    let committed = std::fs::read_to_string(path).expect("schemas/scale0.schema.json must exist");
    assert_eq!(
        committed.trim_end().replace("\r\n", "\n"),
        generated.trim_end(),
        "schema drifted: run `cargo run -q -p scale0-spec --example export_schema > schemas/scale0.schema.json`"
    );
    let s = &json_schema();
    assert!(
        s.get("properties")
            .is_some_and(|p| p.get("services").is_some())
    );
}

#[test]
fn flt023_unknown_extension_is_refused() {
    assert_issue(
        &minimal("[services.postgres]\nextensions = [\"pg_trgm\", \"evil_ext\"]\n"),
        "services.postgres.extensions[1]",
        IssueCode::InvalidFormat,
    );
    assert_issue(
        &minimal("[services.redis]\nextensions = [\"pg_trgm\"]\n"),
        "services.redis.extensions",
        IssueCode::Conflict,
    );
    assert_issue(
        &minimal("[services.postgres]\nversion = \"9\"\n"),
        "services.postgres.version",
        IssueCode::OutOfRange,
    );
    // The reason names the vetted set.
    match parse_config(&minimal("[services.postgres]\nextensions = [\"x\"]\n")) {
        Err(SpecError::Invalid(v)) => assert!(v[0].message.contains("pg_trgm")),
        other => panic!("expected refusal, got {other:?}"),
    }
}

#[test]
fn flt023_vetted_extensions_resolve_sorted_and_unique() {
    let cfg = parse_config(&minimal(
        "[services.postgres]\nversion = \"17\"\nextensions = [\"unaccent\", \"citext\", \"citext\"]\n",
    ))
    .unwrap();
    let r = cfg.resolve(DEFAULT_ENV).unwrap();
    let pg = &r.stores["postgres"];
    assert_eq!(pg.extensions, ["citext", "unaccent"]);
    assert_eq!(pg.version.as_deref(), Some("17"));
}

#[test]
fn flt037_worker_without_a_port_is_valid() {
    let cfg = parse_config(&minimal(
        "[services.queue-worker]\nkind = \"worker\"\nimage = \"x\"\n\n[services.nightly]\nkind = \"cron\"\nimage = \"x\"\ncommand = [\"run\"]\nschedule = \"*/5 * * * mon-fri\"\n",
    ))
    .unwrap();
    let r = cfg.resolve(DEFAULT_ENV).unwrap();
    assert_eq!(r.workloads["queue-worker"].port, None);
    assert_eq!(
        r.workloads["nightly"].schedule.as_deref(),
        Some("*/5 * * * mon-fri")
    );
    // A schedule the host could not run is refused up front.
    assert_issue(
        &minimal(
            "[services.c]\nkind = \"cron\"\nimage = \"x\"\ncommand = [\"a\"]\nschedule = \"61 * * * *\"\n",
        ),
        "services.c.schedule",
        IssueCode::InvalidFormat,
    );
}

#[test]
fn flt039_a_release_command_is_a_non_empty_command_for_a_service() {
    let cfg = parse_config(&minimal(
        "[services.api]\nimage = \"x\"\nrelease = [\"python\", \"manage.py\", \"migrate\"]\n",
    ))
    .unwrap();
    let r = cfg.resolve(DEFAULT_ENV).unwrap();
    assert_eq!(
        r.workloads["api"].release.as_deref(),
        Some(&["python".to_string(), "manage.py".into(), "migrate".into()][..])
    );
    assert_issue(
        &minimal("[services.api]\nimage = \"x\"\nrelease = []\n"),
        "services.api.release",
        IssueCode::InvalidFormat,
    );
    assert_issue(
        &minimal(
            "[services.c]\nkind = \"cron\"\nimage = \"x\"\ncommand = [\"a\"]\nschedule = \"* * * * *\"\nrelease = [\"a\"]\n",
        ),
        "services.c.release",
        IssueCode::Conflict,
    );
    // A database has no release command.
    assert_issue(
        &minimal("[services.postgres]\nrelease = [\"a\"]\n"),
        "services.postgres.release",
        IssueCode::Conflict,
    );
}

#[test]
fn flt024_redis_versions_are_the_ones_offered() {
    assert!(parse_config(&minimal("[services.redis]\nversion = \"8\"\n")).is_ok());
    assert_issue(
        &minimal("[services.redis]\nversion = \"5\"\n"),
        "services.redis.version",
        IssueCode::OutOfRange,
    );
}

#[test]
fn sol001_a_service_and_a_database_each_name_their_own_server() {
    let text = r#"
name = "shop"
provider = "scale0"

[services.web]
image = "nginx"
port = 80
solo = "apps-1"

[services.postgres]
solo = "data-1"

[services.redis]
"#;
    let stack = scale0_spec::parse_config(text)
        .and_then(|c| c.resolve(scale0_spec::DEFAULT_ENV))
        .expect("valid");
    assert_eq!(stack.workloads["web"].solo.as_deref(), Some("apps-1"));
    assert_eq!(stack.stores["postgres"].solo.as_deref(), Some("data-1"));
    assert_eq!(stack.stores["redis"].solo, None);

    for (from, to) in [
        ("provider = \"scale0\"", "provider = \"aws\""),
        ("solo = \"data-1\"", "solo = \"Data 1\""),
        ("solo = \"data-1\"", "solo = \"data-1\"\nstandby = true"),
    ] {
        assert!(
            scale0_spec::parse_config(&text.replace(from, to)).is_err(),
            "{to}"
        );
    }
}
