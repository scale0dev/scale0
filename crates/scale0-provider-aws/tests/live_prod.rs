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

/// Whether the worker's log holds the answer to its query.
async fn queried(live: &common::Live, group_prefix: &str) -> Result<(), String> {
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
            if lines.iter().any(|l| l.trim() == "answer=42 ssl=true") {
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
    Err("the worker never logged the answer of its query".into())
}

async fn scenario(live: &common::Live, session: &dyn Session) -> Result<(), String> {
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
                name: "main".into(),
                kind: StoreKind::Postgres,
                version: None,
                storage_mb: None,
                size: MachineSize::Small,
                branching: false,
                shared: false,
                queue_backend: None,
                bucket: None,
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
        w.command = Some(vec![
            "sh".into(),
            "-c".into(),
            "export PGCONNECT_TIMEOUT=10; until psql \"$MAIN_URL\" -tAc \"select 'answer=42 ssl=' || ssl from pg_stat_ssl where pid = pg_backend_pid()\"; do sleep 5; done; sleep 3600".into(),
        ]);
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
        query = queried(live, &groups).await;
        match &query {
            Ok(()) => println!("the worker queried the database over TLS"),
            Err(e) => println!("FAILED, carrying on: {e}"),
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
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let probe = {
        let (stop, url) = (stop.clone(), url.clone());
        tokio::spawn(async move {
            let (mut ok, mut bad) = (0u32, Vec::new());
            let started = Instant::now();
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                match get(&url).await {
                    Ok(l) if l.contains(" 200 ") => ok += 1,
                    Ok(l) => bad.push(format!("{}s: {l}", started.elapsed().as_secs())),
                    Err(e) => bad.push(format!("{}s: {e}", started.elapsed().as_secs())),
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            (ok, bad)
        })
    };
    let mut v2 = workload("web", WEB_IMAGE, Some(80));
    v2.env.insert("RELEASE".into(), "2".into());
    let released = converge(session, &web, ResourceSpec::Workload(v2), "web-2", &done).await;
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let (ok, bad) = probe.await.map_err(|e| e.to_string())?;
    released?;
    println!("during the release: {ok} ok, {} failed", bad.len());
    if !bad.is_empty() || ok == 0 {
        return Err(format!("requests failed during the release: {bad:?}"));
    }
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

    let result = scenario(&live, session.as_ref()).await;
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
    }
    assert!(failures.is_empty(), "{failures:?}");
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let left = session.discover(&scope, &op).await.unwrap();
    assert!(left.is_empty(), "left behind: {left:?}");
    result.unwrap();
}
