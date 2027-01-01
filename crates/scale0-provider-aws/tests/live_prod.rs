// SPDX-License-Identifier: BUSL-1.1
//! Live: production mode end to end (PROD-004..009). Costs a few cents and takes about half an
//! hour, most of it the Multi-AZ database.
#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout
)]

mod common;

use scale0_provider_aws::{AwsOptions, AwsProvider};
use scale0_provider_sdk::{
    ApplyRequest, DiscoveryScope, Exposure, ImageSource, IngressSpec, NetworkSpec, Observed,
    OpContext, Provider, ResourceKey, ResourceKind, ResourceRef, ResourceSpec, Session, Status,
    StorePlacement, StoreSpec, WorkloadSpec,
};
use scale0_spec::{ComputeModel, MachineSize, StoreKind, WorkloadKind};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const WEB_IMAGE: &str = "public.ecr.aws/nginx/nginx:stable-alpine";
const DB_IMAGE: &str = "public.ecr.aws/docker/library/postgres:18-alpine";

fn key(kind: ResourceKind, name: &str) -> ResourceKey {
    ResourceKey::new(kind, name)
}

fn workload(name: &str, image: &str, port: Option<u16>) -> WorkloadSpec {
    WorkloadSpec {
        solo: None,
        name: name.into(),
        kind: if port.is_some() {
            WorkloadKind::Container
        } else {
            WorkloadKind::Worker
        },
        compute_model: ComputeModel::ManagedContainer,
        image: ImageSource::Image {
            reference: image.into(),
        },
        command: None,
        release_command: None,
        port,
        exposure: Exposure::Private,
        healthcheck: port.map(|_| "/".to_string()),
        size: MachineSize::Nano,
        instance: None,
        spot: false,
        gpu: None,
        gpu_count: 0,
        min_replicas: 1,
        max_replicas: 1,
        idle_timeout_secs: None,
        schedule: None,
        env: BTreeMap::new(),
        secret_refs: BTreeMap::new(),
        env_from: BTreeMap::new(),
        volumes: Vec::new(),
        network: key(ResourceKind::Network, "net"),
        host: None,
        registry: None,
        consumes: Vec::new(),
    }
}

/// Apply and wait for `Ready`, as the engine does.
async fn converge(
    session: &dyn Session,
    k: &ResourceKey,
    spec: ResourceSpec,
    hash: &str,
    done: &BTreeMap<ResourceKey, Observed>,
) -> Result<Observed, String> {
    let started = Instant::now();
    let mut op = common::op();
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(1800);
    let dependencies = spec
        .dependencies()
        .into_iter()
        .filter_map(|d| done.get(&d).map(|o| (d, o.clone())))
        .collect();
    let req = ApplyRequest {
        key: k.clone(),
        spec,
        spec_hash: hash.into(),
        marker: op.marker.for_resource(k, false),
        prior: None,
        dependencies,
        runtime_secrets: Default::default(),
    };
    let mut observed = session
        .apply(&req, &op)
        .await
        .map_err(|e| format!("apply {k}: {e}"))?
        .observed;
    while observed.status != Status::Ready {
        if let Status::Failed { reason } = &observed.status {
            return Err(format!("{k} failed: {reason}"));
        }
        if started.elapsed() > Duration::from_secs(1500) {
            return Err(format!("{k} never became ready: {:?}", observed.status));
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
        op.deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        observed = session
            .observe(&ResourceRef::from_key(k.clone()), &op)
            .await
            .map_err(|e| format!("observe {k}: {e}"))?
            .ok_or_else(|| format!("{k} vanished"))?;
    }
    println!("ready {k} after {}s", started.elapsed().as_secs());
    Ok(observed)
}

/// `GET /` over plain HTTP; the status line.
async fn get(url: &str) -> Result<String, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let host = url.trim_start_matches("http://");
    let request = async {
        let mut s = tokio::net::TcpStream::connect((host, 80))
            .await
            .map_err(|e| e.to_string())?;
        s.write_all(
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        s.read_to_end(&mut body).await.map_err(|e| e.to_string())?;
        Ok::<_, String>(
            String::from_utf8_lossy(&body)
                .lines()
                .next()
                .unwrap_or_default()
                .to_string(),
        )
    };
    tokio::time::timeout(Duration::from_secs(10), request)
        .await
        .map_err(|_| "timed out".to_string())?
}

async fn wait_ok(url: &str) -> Result<(), String> {
    let mut last = String::new();
    for _ in 0..60 {
        match get(url).await {
            Ok(l) if l.contains(" 200 ") => return Ok(()),
            Ok(l) => last = l,
            Err(e) => last = e,
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    Err(format!("{url} never answered 200: {last}"))
}

/// Run `statements` against the database, retrying until it answers, then stay up.
fn sql(statements: &str) -> Option<Vec<String>> {
    Some(vec![
        "sh".into(),
        "-c".into(),
        format!(
            "export PGCONNECT_TIMEOUT=10; until psql \"$MAIN_URL\" -v ON_ERROR_STOP=1 -qtAc \"{statements}\"; \
             do sleep 5; done; sleep 3600"
        ),
    ])
}

/// SNAP-003: a restore brings back what the restore point held, and nothing written since.
async fn restored(
    live: &common::Live,
    session: &dyn Session,
    done: &BTreeMap<ResourceKey, Observed>,
    db: &ResourceKey,
    worker: &ResourceKey,
    groups: &str,
) -> Result<(), String> {
    let r = ResourceRef::from_key(db.clone());
    let started = Instant::now();
    let mut op = common::op();
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(1800);
    let point = session.back_up(&r, &op).await.map_err(|e| e.to_string())?;
    loop {
        let all = session.backups(&r, &op).await.map_err(|e| e.to_string())?;
        if all.iter().any(|b| b.id == point.id && b.complete) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
    println!("restore point after {}s", started.elapsed().as_secs());

    let worker_with = |statements: &str| {
        let mut w = workload("worker", DB_IMAGE, None);
        w.consumes = vec![db.clone()];
        w.command = sql(statements);
        ResourceSpec::Workload(w)
    };
    converge(
        session,
        worker,
        worker_with("insert into notes values ('after'); select 'wrote'"),
        "worker-2",
        done,
    )
    .await?;
    logged(live, groups, "wrote").await?;

    let started = Instant::now();
    loop {
        op.deadline = tokio::time::Instant::now() + Duration::from_secs(600);
        if session
            .restore(&r, &point.id, &op)
            .await
            .map_err(|e| e.to_string())?
        {
            break;
        }
        if started.elapsed() > Duration::from_secs(2400) {
            return Err("the restore never finished".into());
        }
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
    println!("restored after {}s", started.elapsed().as_secs());

    converge(
        session,
        worker,
        worker_with("select 'rows=' || string_agg(v, ',') from notes"),
        "worker-3",
        done,
    )
    .await?;
    logged(live, groups, "rows=before").await?;
    println!("the row written after the restore point is gone; the one before is there");
    Ok(())
}

/// Requests once a second until stopped.
struct Probe {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    task: tokio::task::JoinHandle<(u32, Vec<String>)>,
}

impl Probe {
    fn start(url: &str) -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (stopped, url) = (stop.clone(), url.to_string());
        let task = tokio::spawn(async move {
            let (mut ok, mut bad) = (0u32, Vec::new());
            let started = Instant::now();
            while !stopped.load(std::sync::atomic::Ordering::SeqCst) {
                match get(&url).await {
                    Ok(l) if l.contains(" 200 ") => ok += 1,
                    Ok(l) => bad.push(format!("{}s: {l}", started.elapsed().as_secs())),
                    Err(e) => bad.push(format!("{}s: {e}", started.elapsed().as_secs())),
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            (ok, bad)
        });
        Self { stop, task }
    }

    /// Every request made meanwhile must have been answered.
    async fn stop(self, during: &str) -> Result<(), String> {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let (ok, bad) = self.task.await.map_err(|e| e.to_string())?;
        println!("during {during}: {ok} ok, {} failed", bad.len());
        if bad.is_empty() && ok > 0 {
            Ok(())
        } else {
            Err(format!("requests failed during {during}: {bad:?}"))
        }
    }
}

/// Whether the worker's log holds the answer to its query.
async fn logged(live: &common::Live, group_prefix: &str, wanted: &str) -> Result<(), String> {
    let logs = &live.clients.logs;
    for _ in 0..30 {
        let groups = logs
            .describe_log_groups()
            .log_group_name_prefix(group_prefix)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        for g in groups.log_groups() {
            let name = g.log_group_name().unwrap_or_default();
            if !name.ends_with("-worker") {
                continue;
            }
            // A page can be empty and still have a next one.
            let mut pages = logs
                .filter_log_events()
                .log_group_name(name)
                .into_paginator()
                .send();
            let mut lines = Vec::new();
            while let Some(page) = pages.next().await {
                let page = page.map_err(|e| e.to_string())?;
                lines.extend(
                    page.events()
                        .iter()
                        .filter_map(|e| e.message().map(str::to_string)),
                );
            }
            if lines.iter().any(|l| l.trim() == wanted) {
                return Ok(());
            }
            if !lines.is_empty() {
                println!("worker log: {lines:?}");
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    // Say what there was, before the teardown removes it.
    let groups = logs
        .describe_log_groups()
        .log_group_name_prefix(group_prefix)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    for g in groups.log_groups() {
        println!(
            "log group {:?}, {:?} bytes",
            g.log_group_name(),
            g.stored_bytes()
        );
    }
    Err(format!("the worker never logged `{wanted}`"))
}

/// What a service's task definition gives away: its deployment, whether tasks get public
/// addresses, and the names of plain environment values and of secret references.
struct Facts {
    deployment: String,
    public_ip: bool,
    plain: Vec<String>,
    secrets: Vec<String>,
}

async fn service_facts(live: &common::Live, service: &str) -> Result<Facts, String> {
    let ecs = &live.clients.ecs;
    let hash = scale0_provider_aws::tags::env_hash(&common::op().marker);
    let cluster = format!("s0-{hash}-ecs-stack");
    let name = format!("s0-{hash}-svc-{service}");
    let found = ecs
        .describe_services()
        .cluster(&cluster)
        .services(&name)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let service = found
        .services()
        .first()
        .ok_or_else(|| format!("no {service} service"))?;
    let deployment = service
        .deployments()
        .first()
        .and_then(|d| d.id())
        .unwrap_or_default()
        .to_string();
    let public_ip = service
        .network_configuration()
        .and_then(|n| n.awsvpc_configuration())
        .and_then(|c| c.assign_public_ip())
        .map(|a| a.as_str())
        != Some("DISABLED");
    let definition = ecs
        .describe_task_definition()
        .task_definition(service.task_definition().unwrap_or_default())
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let containers = definition
        .task_definition()
        .map(|d| d.container_definitions())
        .unwrap_or_default();
    let plain = containers
        .iter()
        .flat_map(|c| {
            c.environment()
                .iter()
                .filter_map(|e| e.name().map(str::to_string))
        })
        .collect();
    let secrets = containers
        .iter()
        .flat_map(|c| c.secrets().iter().map(|s| s.name().to_string()))
        .collect();
    Ok(Facts {
        deployment,
        public_ip,
        plain,
        secrets,
    })
}

/// PROD-005: what the provider contract asks of a managed container, on the real thing.
async fn contract(
    live: &common::Live,
    session: &dyn Session,
    fresh: &dyn Session,
    done: &BTreeMap<ResourceKey, Observed>,
    web: &ResourceKey,
) -> Result<(), String> {
    let before = service_facts(live, "web").await?;
    if before.public_ip {
        return Err("a task of the web service gets a public address".into());
    }
    // A connection string is a secret reference, never a plain value (PROD-005).
    if done.contains_key(&key(ResourceKind::Store, "main")) {
        let w = service_facts(live, "worker").await?;
        let leaks: Vec<&String> = w
            .plain
            .iter()
            .filter(|n| n.ends_with("_URL") || n.contains("PASSWORD"))
            .collect();
        if w.public_ip || !leaks.is_empty() || !w.secrets.iter().any(|n| n == "MAIN_URL") {
            return Err(format!(
                "worker: public ip {}, plain {:?}, secrets {:?}",
                w.public_ip, w.plain, w.secrets
            ));
        }
    }
    let mut v2 = workload("web", WEB_IMAGE, Some(80));
    v2.env.insert("RELEASE".into(), "2".into());
    converge(session, web, ResourceSpec::Workload(v2), "web-2", done).await?;
    if service_facts(live, "web").await?.deployment != before.deployment {
        return Err("applying the same spec again started a new deployment".into());
    }
    let mut op = common::op();
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let seen = fresh
        .observe(&ResourceRef::from_key(web.clone()), &op)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("a new session does not see the service")?;
    if seen.spec_hash != "web-2" || seen.status != Status::Ready {
        return Err(format!(
            "a new session sees {} {:?}",
            seen.spec_hash, seen.status
        ));
    }
    let scope = DiscoveryScope {
        org_id: op.marker.org_id.clone(),
        stack_id: Some(op.marker.stack_id.clone()),
        env: Some(op.marker.env.clone()),
    };
    let found = fresh
        .discover(&scope, &op)
        .await
        .map_err(|e| e.to_string())?;
    let found = format!("{found:?}");
    for key in done.keys() {
        if !found.contains(&format!("{:?}", key)) {
            return Err(format!("discover does not list {key}: {found}"));
        }
    }
    println!("contract: idempotent, adopted, discovered, private, no plain values");
    Ok(())
}

async fn scenario(
    live: &common::Live,
    session: &dyn Session,
    fresh: &dyn Session,
) -> Result<(), String> {
    let mut done = BTreeMap::new();
    let mut query = Ok(());
    let net = key(ResourceKind::Network, "net");
    let db = key(ResourceKind::Store, "main");
    let web = key(ResourceKind::Workload, "web");
    let worker = key(ResourceKind::Workload, "worker");
    let ingress = key(ResourceKind::Ingress, "web");

    let o = converge(
        session,
        &net,
        ResourceSpec::Network(NetworkSpec {
            name: "net".into(),
            cidr: None,
            shared: false,
            adopt: None,
            multi_zone: true,
        }),
        "net-1",
        &done,
    )
    .await?;
    done.insert(net.clone(), o);
    // Iterating on the load balancer need not wait a quarter hour for the database each time.
    let with_db = std::env::var("SCALE0_PROD_SKIP_DB").is_err();
    if with_db {
        let o = converge(
            session,
            &db,
            ResourceSpec::Store(StoreSpec {
                solo: None,
                persistent: true,
                standby: false,
                read_replica: false,
                name: "main".into(),
                kind: StoreKind::Postgres,
                version: None,
                storage_mb: None,
                size: MachineSize::Small,
                extensions: Vec::new(),
                branching: false,
                shared: false,
                queue_backend: None,
                bucket: None,
                seed_from: None,
                placement: StorePlacement::Managed,
                network: net.clone(),
            }),
            "db-1",
            &done,
        )
        .await?;
        done.insert(db.clone(), o);
    }

    let o = converge(
        session,
        &web,
        ResourceSpec::Workload(workload("web", WEB_IMAGE, Some(80))),
        "web-1",
        &done,
    )
    .await?;
    done.insert(web.clone(), o);

    if with_db {
        let mut w = workload("worker", DB_IMAGE, None);
        w.consumes = vec![db.clone()];
        w.command = sql(
            "create table notes (v text); insert into notes values ('before'); \
             select 'answer=42 ssl=' || ssl from pg_stat_ssl where pid = pg_backend_pid()",
        );
        let o = converge(
            session,
            &worker,
            ResourceSpec::Workload(w),
            "worker-1",
            &done,
        )
        .await?;
        done.insert(worker.clone(), o);
        let groups = format!(
            "/scale0/s0-{}-svc-",
            scale0_provider_aws::tags::env_hash(&common::op().marker)
        );
        // Reported at the end, so that one run also exercises the load balancer.
        query = logged(live, &groups, "answer=42 ssl=true").await;
        match &query {
            Ok(()) => println!("the worker queried the database over TLS"),
            Err(e) => println!("FAILED, carrying on: {e}"),
        }
        if query.is_ok() {
            query = restored(live, session, &done, &db, &worker, &groups).await;
            if let Err(e) = &query {
                println!("FAILED, carrying on: {e}");
            }
        }
    }

    let spec = IngressSpec {
        name: "web".into(),
        target: web.clone(),
        port: 80,
        domains: Vec::new(),
        default_domain: true,
        tls: true,
    };
    let o = converge(
        session,
        &ingress,
        ResourceSpec::Ingress(spec),
        "ing-1",
        &done,
    )
    .await?;
    let url = o.outputs.endpoints["public"].clone();
    done.insert(ingress.clone(), o);
    wait_ok(&url).await?;
    println!("serving");

    // PROD-008: a second release while requests keep coming.
    let probe = Probe::start(&url);
    let mut v2 = workload("web", WEB_IMAGE, Some(80));
    v2.env.insert("RELEASE".into(), "2".into());
    let released = converge(session, &web, ResourceSpec::Workload(v2), "web-2", &done).await;
    let served = probe.stop("the release").await;
    released?;
    served?;
    contract(live, session, fresh, &done, &web).await?;

    // PROD-008: a release that never passes its health check leaves the old version serving.
    let probe = Probe::start(&url);
    let mut v3 = workload("web", WEB_IMAGE, Some(80));
    v3.command = Some(vec!["sleep".into(), "3600".into()]);
    let released = converge(session, &web, ResourceSpec::Workload(v3), "web-3", &done).await;
    let served = probe.stop("the failed release").await;
    match released {
        Ok(_) => return Err("a release that listens on nothing became ready".into()),
        Err(e) if e.contains(" failed: ") => println!("the bad release was rejected: {e}"),
        Err(e) => return Err(e),
    }
    served?;
    query
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live AWS sandbox: run with --ignored and SCALE0_SANDBOX_BUCKET; about 30 minutes"]
async fn prod_mode_serves_queries_releases_and_leaves_nothing() {
    let live = common::live().await;
    let boundary = format!(
        "arn:aws:iam::{}:policy/scale0-sandbox-boundary",
        live.bound.identity.account
    );
    let provider = AwsProvider::new(AwsOptions {
        permissions_boundary: Some(boundary),
        channel_bucket: Some(live.bucket.clone()),
        channel_prefix: "live-prod".into(),
        ..AwsOptions::default()
    });
    let mut op: OpContext = common::op();
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(1800);
    let session = provider.connect(&common::connection(), &op).await.unwrap();
    let scope = DiscoveryScope {
        org_id: op.marker.org_id.clone(),
        stack_id: Some(op.marker.stack_id.clone()),
        env: Some(op.marker.env.clone()),
    };

    let fresh = provider.connect(&common::connection(), &op).await.unwrap();
    let result = scenario(&live, session.as_ref(), fresh.as_ref()).await;
    if let Err(e) = &result {
        println!("FAILED, tearing down: {e}");
    }

    let order = [
        key(ResourceKind::Ingress, "web"),
        key(ResourceKind::Workload, "worker"),
        key(ResourceKind::Workload, "web"),
        key(ResourceKind::Store, "main"),
        key(ResourceKind::Network, "net"),
    ];
    let mut failures = Vec::new();
    for k in &order {
        let started = Instant::now();
        op.deadline = tokio::time::Instant::now() + Duration::from_secs(1800);
        match session.delete(&ResourceRef::from_key(k.clone()), &op).await {
            Ok(()) => println!("deleted {k} after {}s", started.elapsed().as_secs()),
            Err(e) => failures.push(format!("delete {k}: {e}")),
        }
        // Deleting what is gone is a success.
        if let Err(e) = session.delete(&ResourceRef::from_key(k.clone()), &op).await {
            failures.push(format!("delete {k} again: {e}"));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let left = session.discover(&scope, &op).await.unwrap();
    assert!(left.is_empty(), "left behind: {left:?}");
    result.unwrap();
}

/// What the worker of [`branching`] runs against its two databases: write a row to the main one,
/// then say what the branch holds and whether it has a password of its own.
fn branch_probe() -> Option<Vec<String>> {
    Some(vec![
        "sh".into(),
        "-c".into(),
        "export PGCONNECT_TIMEOUT=10; \
         until psql \"$MAIN_URL\" -v ON_ERROR_STOP=1 -qtAc \"create table if not exists notes (v text); \
         insert into notes values ('after')\"; do sleep 5; done; \
         main_pw=$(echo \"$MAIN_URL\" | cut -d: -f3 | cut -d@ -f1); \
         branch_pw=$(echo \"$BRANCH_URL\" | cut -d: -f3 | cut -d@ -f1); \
         if [ \"$main_pw\" != \"$branch_pw\" ]; then echo distinct=yes; else echo distinct=no; fi; \
         until psql \"$BRANCH_URL\" -v ON_ERROR_STOP=1 -qtAc \"select 'branch=' || coalesce(string_agg(v, ','), '') from notes\"; \
         do sleep 5; done; sleep 3600"
            .into(),
    ])
}

fn store(name: &str, seed: Option<String>, net: &ResourceKey) -> ResourceSpec {
    ResourceSpec::Store(StoreSpec {
        solo: None,
        persistent: true,
        standby: false,
        read_replica: false,
        name: name.into(),
        kind: StoreKind::Postgres,
        version: None,
        storage_mb: None,
        size: MachineSize::Small,
        extensions: Vec::new(),
        branching: seed.is_some(),
        shared: false,
        queue_backend: None,
        bucket: None,
        seed_from: seed,
        placement: StorePlacement::Managed,
        network: net.clone(),
    })
}

/// BRN-003 and LOG-002: a database seeded from a restore point holds what the original held
/// then, takes no part in later writes, has a password of its own, and leaves nothing behind.
async fn branching(
    live: &common::Live,
    session: &dyn Session,
    done: &mut BTreeMap<ResourceKey, Observed>,
) -> Result<(), String> {
    let net = key(ResourceKind::Network, "net");
    let main = key(ResourceKind::Store, "main");
    let branch = key(ResourceKind::Store, "branch");
    let worker = key(ResourceKind::Workload, "worker");
    let groups = format!(
        "/scale0/s0-{}-svc-",
        scale0_provider_aws::tags::env_hash(&common::op().marker)
    );

    let o = converge(
        session,
        &net,
        ResourceSpec::Network(NetworkSpec {
            name: "net".into(),
            cidr: None,
            shared: false,
            adopt: None,
            multi_zone: true,
        }),
        "net-1",
        done,
    )
    .await?;
    done.insert(net.clone(), o);
    let o = converge(session, &main, store("main", None, &net), "db-1", done).await?;
    done.insert(main.clone(), o);
    let mut w = workload("worker", DB_IMAGE, None);
    w.consumes = vec![main.clone()];
    w.command = sql(
        "create table notes (v text); insert into notes values ('before'); select 'seeded=yes'",
    );
    let o = converge(
        session,
        &worker,
        ResourceSpec::Workload(w),
        "worker-1",
        done,
    )
    .await?;
    done.insert(worker.clone(), o);
    logged(live, &groups, "seeded=yes").await?;

    let r = ResourceRef::from_key(main.clone());
    let mut op = common::op();
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(1800);
    let point = session.back_up(&r, &op).await.map_err(|e| e.to_string())?;
    loop {
        let all = session.backups(&r, &op).await.map_err(|e| e.to_string())?;
        if all.iter().any(|b| b.id == point.id && b.complete) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }

    // The branch starts from the restore point; the original gets another row afterwards.
    let o = converge(
        session,
        &branch,
        store("branch", Some(point.id.clone()), &net),
        "db-2",
        done,
    )
    .await?;
    done.insert(branch.clone(), o);
    let mut w = workload("worker", DB_IMAGE, None);
    w.consumes = vec![main.clone(), branch.clone()];
    w.command = branch_probe();
    let o = converge(
        session,
        &worker,
        ResourceSpec::Workload(w),
        "worker-2",
        done,
    )
    .await?;
    done.insert(worker.clone(), o);
    logged(live, &groups, "branch=before").await?;
    logged(live, &groups, "distinct=yes").await?;
    println!("the branch holds the row from before the restore point and not the one after");

    // LOG-002: the provider reads the same lines back through the contract.
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let lines = session
        .logs(&ResourceRef::from_key(worker.clone()), 50, &op)
        .await
        .map_err(|e| format!("logs: {e}"))?;
    if !lines.iter().any(|l| l.text.trim() == "branch=before") {
        return Err(format!(
            "the provider returned {lines:?}, not the worker's output"
        ));
    }
    println!("the provider returned {} log lines", lines.len());
    let none = session
        .logs(
            &ResourceRef::from_key(key(ResourceKind::Workload, "ghost")),
            5,
            &op,
        )
        .await
        .map_err(|e| format!("logs of a service that never ran: {e}"))?;
    if !none.is_empty() {
        return Err("a service that never ran has log lines".into());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live AWS sandbox: run with --ignored and SCALE0_SANDBOX_BUCKET; about 45 minutes"]
async fn brn003_a_copy_of_a_database_starts_from_a_restore_point() {
    let live = common::live().await;
    let boundary = format!(
        "arn:aws:iam::{}:policy/scale0-sandbox-boundary",
        live.bound.identity.account
    );
    let provider = AwsProvider::new(AwsOptions {
        permissions_boundary: Some(boundary),
        channel_bucket: Some(live.bucket.clone()),
        channel_prefix: "live-prod".into(),
        ..AwsOptions::default()
    });
    let mut op: OpContext = common::op();
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(1800);
    let session = provider.connect(&common::connection(), &op).await.unwrap();
    let scope = DiscoveryScope {
        org_id: op.marker.org_id.clone(),
        stack_id: Some(op.marker.stack_id.clone()),
        env: Some(op.marker.env.clone()),
    };
    let mut done = BTreeMap::new();
    let result = branching(&live, session.as_ref(), &mut done).await;
    if let Err(e) = &result {
        println!("FAILED, tearing down: {e}");
    }
    let order = [
        key(ResourceKind::Workload, "worker"),
        key(ResourceKind::Store, "branch"),
        key(ResourceKind::Store, "main"),
        key(ResourceKind::Network, "net"),
    ];
    let mut failures = Vec::new();
    for k in &order {
        let started = Instant::now();
        op.deadline = tokio::time::Instant::now() + Duration::from_secs(1800);
        match session.delete(&ResourceRef::from_key(k.clone()), &op).await {
            Ok(()) => println!("deleted {k} after {}s", started.elapsed().as_secs()),
            Err(e) => failures.push(format!("delete {k}: {e}")),
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let left = session.discover(&scope, &op).await.unwrap();
    assert!(left.is_empty(), "left behind: {left:?}");
    result.unwrap();
}
