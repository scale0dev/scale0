// SPDX-License-Identifier: Apache-2.0
//! Structural and semantic validation of a parsed [`StackConfig`].

use crate::config::{EnvEntry, ServiceConfig, StackConfig};
use crate::error::{Issue, IssueCode};
use crate::parse::{is_hostname, is_slug, parse_duration_secs, parse_size_mb};
use crate::vocab::{ServiceKind, StoreKind};
use std::collections::{BTreeMap, BTreeSet};

const MAX_SERVICES: usize = 50;
const SECRET_KEY_HINTS: [&str; 8] = [
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "TOKEN",
    "PRIVATE_KEY",
    "API_KEY",
    "ACCESS_KEY",
    "CREDENTIAL",
];

/// The effective kind of a service entry.
#[must_use]
pub fn effective_kind(name: &str, svc: &ServiceConfig) -> ServiceKind {
    svc.kind
        .unwrap_or_else(|| ServiceKind::infer_from_name(name))
}

struct Collector(Vec<Issue>);

impl Collector {
    fn add(&mut self, path: impl Into<String>, code: IssueCode, message: impl Into<String>) {
        self.0.push(Issue {
            path: path.into(),
            code,
            message: message.into(),
        });
    }
}

/// Validate a configuration, returning every problem found.
#[must_use]
pub fn validate(cfg: &StackConfig) -> Vec<Issue> {
    let mut c = Collector(Vec::new());

    if !is_slug(&cfg.name, 2, 40) {
        c.add(
            "name",
            IssueCode::InvalidFormat,
            "must be 2-40 lowercase alphanumerics or hyphens, not starting or ending with a hyphen",
        );
    }
    if !is_provider_id(&cfg.provider) {
        c.add(
            "provider",
            IssueCode::InvalidFormat,
            "must be a lowercase provider id such as `docker`",
        );
    }
    if let Some(region) = &cfg.region
        && (region.is_empty()
            || !region
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_'))
    {
        c.add(
            "region",
            IssueCode::InvalidFormat,
            "invalid region/location",
        );
    }

    validate_network(cfg, &mut c);
    validate_env("env", &cfg.env, &mut c);

    if cfg.services.len() > MAX_SERVICES {
        c.add(
            "services",
            IssueCode::OutOfRange,
            format!("at most {MAX_SERVICES} services are allowed"),
        );
    }
    for (name, svc) in &cfg.services {
        validate_service(cfg, name, svc, &mut c);
    }
    validate_environments(cfg, &mut c);

    c.0
}

fn is_provider_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.starts_with(|ch: char| ch.is_ascii_lowercase())
        && s.chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
}

fn validate_network(cfg: &StackConfig, c: &mut Collector) {
    let Some(net) = &cfg.network else { return };
    if let Some(name) = &net.name
        && !is_slug(name, 2, 40)
    {
        c.add(
            "network.name",
            IssueCode::InvalidFormat,
            "must be a 2-40 character slug",
        );
    }
    if let Some(existing) = &net.existing
        && existing.trim().is_empty()
    {
        c.add(
            "network.existing",
            IssueCode::InvalidFormat,
            "must not be empty",
        );
    }
}

fn validate_environments(cfg: &StackConfig, c: &mut Collector) {
    for (name, env) in &cfg.environments {
        let path = format!("environments.{name}");
        if !is_slug(name, 2, 40) {
            c.add(
                &path,
                IssueCode::InvalidFormat,
                "environment name must be a 2-40 character slug",
            );
        }
        if let Some(branch) = &env.branch
            && branch.trim().is_empty()
        {
            c.add(
                format!("{path}.branch"),
                IssueCode::InvalidFormat,
                "must not be empty",
            );
        }
        if let Some(base) = &env.base_env {
            if base == "prod" {
                c.add(
                    format!("{path}.base_env"),
                    IssueCode::Conflict,
                    "databases must never be branched from `prod`",
                );
            } else if !cfg.environments.contains_key(base) {
                c.add(
                    format!("{path}.base_env"),
                    IssueCode::UnknownReference,
                    format!("environment `{base}` is not defined"),
                );
            }
        }
    }
}

fn validate_env(path: &str, env: &BTreeMap<String, EnvEntry>, c: &mut Collector) {
    for (key, entry) in env {
        let p = format!("{path}.{key}");
        if !is_env_key(key) {
            c.add(
                &p,
                IssueCode::InvalidFormat,
                "must match [A-Za-z_][A-Za-z0-9_]*",
            );
        }
        // The platform carries a service's sign-in password under this name and keeps it from
        // the app.
        if key == "SCALE0_PASSWORD" {
            c.add(
                &p,
                IssueCode::InvalidFormat,
                "is reserved; set `password = { secret_ref = \"scale0://NAME\" }` on the service",
            );
        }
        match entry {
            EnvEntry::Secret(s) => {
                if !is_secret_ref(&s.secret_ref) {
                    c.add(
                        format!("{p}.secret_ref"),
                        IssueCode::InvalidFormat,
                        "must look like `scheme://path`",
                    );
                }
            }
            EnvEntry::From(f) => {
                if !is_env_key(&f.from) || f.from == *key {
                    c.add(
                        format!("{p}.from"),
                        IssueCode::InvalidFormat,
                        "must name another variable of the service",
                    );
                }
            }
            EnvEntry::Plain(value) => {
                if let Some(reason) = plaintext_secret_reason(key, value) {
                    c.add(
                        &p,
                        IssueCode::PlaintextSecret,
                        format!("{reason}; use `{{ secret_ref = \"scheme://path\" }}` or `scale0 env set`"),
                    );
                }
            }
        }
    }
}

fn is_env_key(k: &str) -> bool {
    let mut chars = k.chars();
    matches!(chars.next(), Some(ch) if ch.is_ascii_alphabetic() || ch == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn is_secret_ref(s: &str) -> bool {
    match s.split_once("://") {
        Some((scheme, rest)) => {
            !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
                && !rest.is_empty()
        }
        None => false,
    }
}

/// Why `key = value` looks like a plaintext secret, if it does.
fn plaintext_secret_reason(key: &str, value: &str) -> Option<&'static str> {
    if value.is_empty() {
        return None;
    }
    if value.contains("-----BEGIN") {
        return Some("value contains a private key");
    }
    if has_url_credentials(value) {
        return Some("value contains credentials embedded in a URL");
    }
    let upper = key.to_ascii_uppercase();
    if SECRET_KEY_HINTS.iter().any(|hint| upper.contains(hint)) || upper.ends_with("_KEY") {
        return Some("key name indicates a secret");
    }
    None
}

fn has_url_credentials(value: &str) -> bool {
    let Some((_, rest)) = value.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    match authority.rsplit_once('@') {
        Some((userinfo, _)) => userinfo.contains(':'),
        None => false,
    }
}

const WORKLOAD_ONLY: [&str; 13] = [
    "build",
    "image",
    "command",
    "release",
    "port",
    "domains",
    "healthcheck",
    "instance",
    "spot",
    "gpu",
    "scaling",
    "volumes",
    "schedule",
];

fn workload_only_fields(svc: &ServiceConfig) -> Vec<&'static str> {
    let present = [
        svc.build.is_some(),
        svc.image.is_some(),
        svc.command.is_some(),
        svc.release.is_some(),
        svc.port.is_some(),
        !svc.domains.is_empty(),
        svc.healthcheck.is_some(),
        svc.instance.is_some(),
        svc.spot.is_some(),
        svc.gpu.is_some(),
        svc.scaling.is_some(),
        !svc.volumes.is_empty(),
        svc.schedule.is_some(),
    ];
    WORKLOAD_ONLY
        .iter()
        .zip(present)
        .filter_map(|(name, p)| p.then_some(*name))
        .collect()
}

fn validate_service(cfg: &StackConfig, name: &str, svc: &ServiceConfig, c: &mut Collector) {
    validate_solo(cfg, &format!("services.{name}"), svc, c);
    let path = format!("services.{name}");
    if !is_service_name(name) {
        c.add(
            &path,
            IssueCode::InvalidFormat,
            "service name must match [a-z][a-z0-9_-]{1,39}",
        );
    }
    let kind = effective_kind(name, svc);
    validate_env(&format!("{path}.env"), &svc.env, c);
    match kind.store_kind() {
        Some(store) => validate_store(cfg, &path, svc, store, c),
        None => validate_workload(&path, svc, kind, c),
    }
}

fn is_service_name(s: &str) -> bool {
    s.len() >= 2
        && s.len() <= 40
        && s.starts_with(|ch: char| ch.is_ascii_lowercase())
        && s.chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '_')
}

/// Where a dedicated server is named: only the hosted platform has them.
fn validate_solo(cfg: &StackConfig, path: &str, svc: &ServiceConfig, c: &mut Collector) {
    let Some(server) = &svc.solo else { return };
    if cfg.provider != "scale0" {
        c.add(
            format!("{path}.solo"),
            IssueCode::Conflict,
            "only `provider = \"scale0\"` has dedicated servers; on others it would be ignored",
        );
    }
    if !is_server_name(server) {
        c.add(
            format!("{path}.solo"),
            IssueCode::InvalidFormat,
            "a server name is 1 to 32 lowercase letters, digits and hyphens, starting with a letter",
        );
    }
}

/// Whether `name` can be the name of a dedicated server.
#[must_use]
pub fn is_server_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn validate_store(
    cfg: &StackConfig,
    path: &str,
    svc: &ServiceConfig,
    store: StoreKind,
    c: &mut Collector,
) {
    for field in workload_only_fields(svc) {
        c.add(
            format!("{path}.{field}"),
            IssueCode::Conflict,
            "only valid for workloads, not backing stores",
        );
    }
    if svc.gpu_count.is_some() {
        c.add(
            format!("{path}.gpu_count"),
            IssueCode::Conflict,
            "only valid for workloads",
        );
    }
    if svc.public == Some(true) {
        c.add(
            format!("{path}.public"),
            IssueCode::Conflict,
            "backing stores are never public (private by default)",
        );
    }
    if !svc.env.is_empty() {
        c.add(
            format!("{path}.env"),
            IssueCode::Conflict,
            "only valid for workloads",
        );
    }
    if let Some(storage) = &svc.storage
        && parse_size_mb(storage).is_none()
    {
        c.add(
            format!("{path}.storage"),
            IssueCode::InvalidFormat,
            "expected a size like `20GB`",
        );
    }
    if svc.standby && store != StoreKind::Postgres {
        c.add(
            format!("{path}.standby"),
            IssueCode::Conflict,
            "only valid for postgres",
        );
    } else if svc.standby && cfg.provider != "scale0" {
        c.add(
            format!("{path}.standby"),
            IssueCode::Conflict,
            "only `provider = \"scale0\"` runs a standby; on others it would be ignored",
        );
    }
    if svc.solo.is_some() {
        if !matches!(store, StoreKind::Postgres | StoreKind::Redis) {
            c.add(
                format!("{path}.solo"),
                IssueCode::Conflict,
                "only a service, a postgres or a redis can be placed on a server of your own",
            );
        }
        if svc.standby {
            c.add(
                format!("{path}.solo"),
                IssueCode::Conflict,
                "a database with a standby cannot yet be placed on a server of your own",
            );
        }
    }
    if svc.read_replica && !svc.standby {
        c.add(
            format!("{path}.read_replica"),
            IssueCode::Conflict,
            "needs `standby = true`",
        );
    }
    if svc.persistence.is_some() && store != StoreKind::Redis {
        c.add(
            format!("{path}.persistence"),
            IssueCode::Conflict,
            "only valid for redis",
        );
    }
    if !svc.extensions.is_empty() && store != StoreKind::Postgres {
        c.add(
            format!("{path}.extensions"),
            IssueCode::Conflict,
            "only valid for postgres",
        );
    }
    for (i, ext) in svc.extensions.iter().enumerate() {
        if !crate::vocab::POSTGRES_EXTENSIONS.contains(&ext.as_str()) {
            c.add(
                format!("{path}.extensions[{i}]"),
                IssueCode::InvalidFormat,
                format!(
                    "`{ext}` is not in the vetted set ({})",
                    crate::vocab::POSTGRES_EXTENSIONS.join(", ")
                ),
            );
        }
    }
    if store == StoreKind::Postgres
        && let Some(v) = &svc.version
        && !crate::vocab::POSTGRES_MAJORS.contains(&v.as_str())
    {
        c.add(
            format!("{path}.version"),
            IssueCode::OutOfRange,
            format!(
                "postgres major versions offered: {}",
                crate::vocab::POSTGRES_MAJORS.join(", ")
            ),
        );
    }
    if store == StoreKind::Redis
        && let Some(v) = &svc.version
        && !crate::vocab::REDIS_MAJORS.contains(&v.as_str())
    {
        c.add(
            format!("{path}.version"),
            IssueCode::OutOfRange,
            format!(
                "redis major versions offered: {}",
                crate::vocab::REDIS_MAJORS.join(", ")
            ),
        );
    }
    if svc.branching && store != StoreKind::Postgres {
        c.add(
            format!("{path}.branching"),
            IssueCode::Conflict,
            "only valid for postgres",
        );
    }
    if svc.version.is_some() && !matches!(store, StoreKind::Postgres | StoreKind::Redis) {
        c.add(
            format!("{path}.version"),
            IssueCode::Conflict,
            "only valid for postgres or redis",
        );
    }
    if svc.storage.is_some() && !matches!(store, StoreKind::Postgres | StoreKind::Redis) {
        c.add(
            format!("{path}.storage"),
            IssueCode::Conflict,
            "only valid for postgres or redis",
        );
    }
    if svc.provider.is_some() && store != StoreKind::Queue {
        c.add(
            format!("{path}.provider"),
            IssueCode::Conflict,
            "only valid for queue",
        );
    }
    if let Some(bucket) = &svc.bucket {
        if store != StoreKind::Storage {
            c.add(
                format!("{path}.bucket"),
                IssueCode::Conflict,
                "only valid for storage",
            );
        } else if !is_bucket_name(bucket) {
            c.add(
                format!("{path}.bucket"),
                IssueCode::InvalidFormat,
                "must be 3-63 characters of [a-z0-9.-]",
            );
        }
    }
    if let Some(version) = &svc.version
        && (version.is_empty() || !version.chars().all(|ch| ch.is_ascii_digit() || ch == '.'))
    {
        c.add(
            format!("{path}.version"),
            IssueCode::InvalidFormat,
            "expected a numeric version like `18`",
        );
    }
    if svc.shared && cfg.network.as_ref().and_then(|n| n.name.as_ref()).is_none() {
        c.add(
            format!("{path}.shared"),
            IssueCode::Missing,
            "shared stores require an explicit `[network] name`",
        );
    }
}

fn is_bucket_name(s: &str) -> bool {
    (3..=63).contains(&s.len())
        && s.chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '.' || ch == '-')
}

#[allow(clippy::too_many_lines)]
fn validate_workload(path: &str, svc: &ServiceConfig, kind: ServiceKind, c: &mut Collector) {
    // Store-only fields.
    for (field, present) in [
        ("version", svc.version.is_some()),
        ("storage", svc.storage.is_some()),
        ("branching", svc.branching),
        ("extensions", !svc.extensions.is_empty()),
        ("persistence", svc.persistence.is_some()),
        ("standby", svc.standby),
        ("read_replica", svc.read_replica),
        ("shared", svc.shared),
        ("enabled", svc.enabled.is_some()),
        ("provider", svc.provider.is_some()),
        ("bucket", svc.bucket.is_some()),
    ] {
        if present {
            c.add(
                format!("{path}.{field}"),
                IssueCode::Conflict,
                "only valid for backing stores",
            );
        }
    }

    // Image source.
    match (&svc.build, &svc.image) {
        (None, None) => c.add(
            path,
            IssueCode::Missing,
            "one of `build` or `image` is required",
        ),
        (Some(_), Some(_)) => c.add(
            path,
            IssueCode::Conflict,
            "`build` and `image` are mutually exclusive",
        ),
        (Some(_), None) if kind == ServiceKind::Vm => {
            c.add(
                format!("{path}.build"),
                IssueCode::Conflict,
                "`vm` services take an `image`, not `build`",
            );
        }
        _ => {}
    }

    // Exposure and ports.
    let http_capable = matches!(kind, ServiceKind::Container | ServiceKind::Vm);
    if svc.port == Some(0) {
        c.add(
            format!("{path}.port"),
            IssueCode::OutOfRange,
            "must be 1-65535",
        );
    }
    if svc.public == Some(true) {
        if !http_capable {
            c.add(
                format!("{path}.public"),
                IssueCode::Conflict,
                "workers and cron jobs never get public URLs",
            );
        } else if svc.port.is_none() {
            c.add(
                format!("{path}.port"),
                IssueCode::Missing,
                "public services require a `port`",
            );
        }
    }
    if !http_capable {
        for (field, present) in [
            ("port", svc.port.is_some()),
            ("healthcheck", svc.healthcheck.is_some()),
            ("domains", !svc.domains.is_empty()),
        ] {
            if present {
                c.add(
                    format!("{path}.{field}"),
                    IssueCode::Conflict,
                    "only valid for container/vm services",
                );
            }
        }
    }
    if (!svc.domains.is_empty() || svc.disable_default_domain) && svc.public != Some(true) {
        c.add(
            format!("{path}.domains"),
            IssueCode::Conflict,
            "domains require `public = true`",
        );
    }
    for (i, d) in svc.domains.iter().enumerate() {
        if !is_hostname(d) {
            c.add(
                format!("{path}.domains[{i}]"),
                IssueCode::InvalidFormat,
                "expected a lowercase hostname like `api.example.com`",
            );
        }
    }
    if let Some(hc) = &svc.healthcheck
        && !hc.starts_with('/')
    {
        c.add(
            format!("{path}.healthcheck"),
            IssueCode::InvalidFormat,
            "must start with `/`",
        );
    }

    // Scaling.
    if kind == ServiceKind::Cron && svc.scaling.is_some() {
        c.add(
            format!("{path}.scaling"),
            IssueCode::Conflict,
            "cron jobs do not scale",
        );
    }
    if let Some(s) = &svc.scaling {
        if let Some(max) = s.max
            && max == 0
        {
            c.add(
                format!("{path}.scaling.max"),
                IssueCode::OutOfRange,
                "must be at least 1",
            );
        }
        if let (Some(min), Some(max)) = (s.min, s.max)
            && min > max
        {
            c.add(
                format!("{path}.scaling.min"),
                IssueCode::OutOfRange,
                "must not exceed `max`",
            );
        }
        if let Some(t) = &s.idle_timeout
            && parse_duration_secs(t).is_none()
        {
            c.add(
                format!("{path}.scaling.idle_timeout"),
                IssueCode::InvalidFormat,
                "expected a duration like `10m`",
            );
        }
    }

    // GPU.
    if svc.gpu_count.is_some() && svc.gpu.is_none() {
        c.add(
            format!("{path}.gpu_count"),
            IssueCode::Conflict,
            "requires `gpu`",
        );
    }
    if let Some(n) = svc.gpu_count
        && !(1..=8).contains(&n)
    {
        c.add(
            format!("{path}.gpu_count"),
            IssueCode::OutOfRange,
            "must be 1-8",
        );
    }
    if svc.gpu.is_some() && kind == ServiceKind::Cron {
        c.add(
            format!("{path}.gpu"),
            IssueCode::Conflict,
            "cron jobs cannot request GPUs",
        );
    }

    // Cron.
    if kind == ServiceKind::Cron {
        match &svc.schedule {
            None => c.add(
                format!("{path}.schedule"),
                IssueCode::Missing,
                "cron jobs require a `schedule`",
            ),
            Some(s) if crate::cron::Schedule::parse(s).is_err() => {
                c.add(
                    format!("{path}.schedule"),
                    IssueCode::InvalidFormat,
                    "expected a 5-field cron expression",
                );
            }
            Some(_) => {}
        }
        if svc.command.is_none() {
            c.add(
                format!("{path}.command"),
                IssueCode::Missing,
                "cron jobs require a `command`",
            );
        }
    } else if svc.schedule.is_some() {
        c.add(
            format!("{path}.schedule"),
            IssueCode::Conflict,
            "only valid for `kind = \"cron\"`",
        );
    }

    // Release command.
    if let Some(release) = &svc.release {
        if kind == ServiceKind::Cron {
            c.add(
                format!("{path}.release"),
                IssueCode::Conflict,
                "a cron job has no versions to replace",
            );
        } else if release.is_empty() || release.iter().any(String::is_empty) {
            c.add(
                format!("{path}.release"),
                IssueCode::InvalidFormat,
                "expected a command such as [\"python\", \"manage.py\", \"migrate\"]",
            );
        }
    }

    // Volumes.
    let mut seen = BTreeSet::new();
    for (i, v) in svc.volumes.iter().enumerate() {
        let vp = format!("{path}.volumes[{i}]");
        if !is_slug(&v.name, 2, 40) {
            c.add(
                format!("{vp}.name"),
                IssueCode::InvalidFormat,
                "must be a slug",
            );
        }
        if !seen.insert(v.name.clone()) {
            c.add(
                format!("{vp}.name"),
                IssueCode::Conflict,
                "duplicate volume name",
            );
        }
        if !v.mount.starts_with('/') {
            c.add(
                format!("{vp}.mount"),
                IssueCode::InvalidFormat,
                "must be an absolute path",
            );
        }
        if parse_size_mb(&v.size).is_none() {
            c.add(
                format!("{vp}.size"),
                IssueCode::InvalidFormat,
                "expected a size like `20GB`",
            );
        }
    }
}
