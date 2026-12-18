use bollard::Docker;
use bollard::models::{ContainerCreateBody, HostConfig, PortBinding};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, InspectContainerOptions, RemoveContainerOptionsBuilder,
    StartContainerOptions,
};
use futures_util::StreamExt as _;
use scale0_agent::pb::scale0_agent_client::Scale0AgentClient;
use scale0_agent::pb::{
    DeployBlueGreenRequest, DiagnoseCrashRequest, GetMetricsRequest, RunSandboxRequest,
    SleepRequest, StopRequest, StreamLogsRequest, WakeRequest,
};
use scale0_agent::{AgentEngine, spawn_agent_server};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

async fn start_grpc_client() -> Result<
    (
        Scale0AgentClient<tonic::transport::Channel>,
        AgentEngine,
        CancellationToken,
        tokio::task::JoinHandle<()>,
    ),
    Box<dyn std::error::Error>,
> {
    let engine = AgentEngine::new()?;
    let cancel = CancellationToken::new();
    let addr: SocketAddr = "127.0.0.1:0".parse()?;
    let (bound, handle) = spawn_agent_server(addr, engine.clone(), cancel.clone()).await?;
    let endpoint = format!("http://{bound}");
    let client = Scale0AgentClient::connect(endpoint).await?;
    Ok((client, engine, cancel, handle))
}

async fn cleanup_container(docker: &Docker, id: &str) {
    let _ = docker
        .remove_container(
            id,
            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
        )
        .await;
}

#[tokio::test]
async fn wake_metrics_secret_redaction_and_graceful_sleep() -> Result<(), Box<dyn std::error::Error>>
{
    let (mut client, engine, cancel, handle) = start_grpc_client().await?;
    let secret = "sk_live_scale0_secret_987654";
    engine.register_secrets([secret.to_string()]);

    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let name = format!("scale0-agent-test-wake-{suffix}");

    // Container traps SIGTERM and exits cleanly (exit 0) without needing SIGKILL.
    let cfg = ContainerCreateBody {
        image: Some("alpine:latest".into()),
        cmd: Some(vec![
            "sh".into(),
            "-c".into(),
            format!("echo 'boot token={secret}'; trap 'exit 0' TERM; while true; do sleep 1; done"),
        ]),
        ..Default::default()
    };
    let created = engine
        .docker()
        .create_container(
            Some(CreateContainerOptionsBuilder::default().name(&name).build()),
            cfg,
        )
        .await?;

    // Test Wake on created (stopped) container
    let wake_res = client
        .wake(WakeRequest {
            service_id: "api".into(),
            container_id: created.id.clone(),
            container_port: 0,
            health_path: String::new(),
            timeout_ms: 5_000,
        })
        .await?
        .into_inner();
    assert!(!wake_res.was_already_running);

    tokio::time::sleep(Duration::from_millis(300)).await;

    // Test GetMetrics
    let metrics = client
        .get_metrics(GetMetricsRequest {
            container_id: created.id.clone(),
            container_port: 0,
        })
        .await?
        .into_inner();
    assert_eq!(metrics.state, "running");

    // Test StreamLogs secret redaction
    let mut stream = client
        .stream_logs(StreamLogsRequest {
            container_id: created.id.clone(),
            follow: false,
            tail: 20,
            grep: "boot".into(),
        })
        .await?
        .into_inner();

    let mut collected = Vec::new();
    while let Some(line) = stream.next().await {
        collected.push(line?.message);
    }
    assert!(
        collected
            .iter()
            .any(|l| l.contains("[REDACTED]") && !l.contains(secret)),
        "expected secret to be redacted in logs: {collected:?}"
    );

    // Test graceful SIGTERM Sleep
    let sleep_res = client
        .sleep(SleepRequest {
            service_id: "api".into(),
            container_id: created.id.clone(),
            grace_period_secs: 5,
        })
        .await?
        .into_inner();
    assert!(sleep_res.slept);
    assert!(!sleep_res.forced_kill, "expected clean SIGTERM exit");

    cleanup_container(engine.docker(), &created.id).await;
    cancel.cancel();
    let _ = handle.await;
    Ok(())
}

#[tokio::test]
async fn deploy_blue_green_swaps_and_drains_old_container() -> Result<(), Box<dyn std::error::Error>>
{
    let (mut client, engine, cancel, handle) = start_grpc_client().await?;
    let http = reqwest::Client::new();

    let script_v1 = "const http = require('http'); http.createServer((req, res) => { res.end(req.url === '/health' ? 'ok' : 'v1'); }).listen(3000, '0.0.0.0');";
    let script_v2 = "const http = require('http'); http.createServer((req, res) => { res.end(req.url === '/health' ? 'ok' : 'v2'); }).listen(3000, '0.0.0.0');";

    let v1 = client
        .deploy_blue_green(DeployBlueGreenRequest {
            service_id: "web".into(),
            image: "node:22-alpine".into(),
            cmd: vec!["node".into(), "-e".into(), script_v1.into()],
            env: HashMap::new(),
            container_port: 3000,
            network_name: String::new(),
            health_path: "/health".into(),
            health_timeout_ms: 15_000,
            old_container_id: String::new(),
            drain_delay_ms: 0,
            labels: HashMap::new(),
            memory_bytes: 0,
            nano_cpus: 0,
            binds: Vec::new(),
        })
        .await?
        .into_inner();
    assert!(!v1.old_drained);
    let body_v1 = http
        .get(format!("http://{}/", v1.new_upstream_addr))
        .send()
        .await?
        .text()
        .await?;
    assert_eq!(body_v1, "v1");

    let v2 = client
        .deploy_blue_green(DeployBlueGreenRequest {
            service_id: "web".into(),
            image: "node:22-alpine".into(),
            cmd: vec!["node".into(), "-e".into(), script_v2.into()],
            env: HashMap::new(),
            container_port: 3000,
            network_name: String::new(),
            health_path: "/health".into(),
            health_timeout_ms: 15_000,
            old_container_id: v1.new_container_id.clone(),
            drain_delay_ms: 100,
            labels: HashMap::new(),
            memory_bytes: 0,
            nano_cpus: 0,
            binds: Vec::new(),
        })
        .await?
        .into_inner();
    assert!(v2.old_drained);

    let body_v2 = http
        .get(format!("http://{}/", v2.new_upstream_addr))
        .send()
        .await?
        .text()
        .await?;
    assert_eq!(body_v2, "v2");

    // Verify v1 container was removed
    let v1_inspect = engine
        .docker()
        .inspect_container(&v1.new_container_id, None::<InspectContainerOptions>)
        .await;
    assert!(v1_inspect.is_err(), "old blue container should be removed");

    let stop_res = client
        .stop(StopRequest {
            container_id: v2.new_container_id.clone(),
            remove: true,
            grace_period_secs: 2,
        })
        .await?
        .into_inner();
    assert!(stop_res.stopped && stop_res.removed);

    cancel.cancel();
    let _ = handle.await;
    Ok(())
}

#[tokio::test]
async fn sandbox_ttl_reaper_and_egress_isolation() -> Result<(), Box<dyn std::error::Error>> {
    let (mut client, engine, cancel, handle) = start_grpc_client().await?;

    // 1. Timeout + cleanup test
    let res = client
        .run_sandbox(RunSandboxRequest {
            image: "alpine:latest".into(),
            cmd: vec!["sh".into(), "-c".into(), "sleep 30".into()],
            env: HashMap::new(),
            ttl_seconds: 2,
            memory_mb: 128,
            nano_cpus: 500_000_000,
            egress: "none".into(),
            network_name: String::new(),
        })
        .await?
        .into_inner();
    assert!(res.timed_out);
    assert!(
        engine
            .docker()
            .inspect_container(&res.container_id, None::<InspectContainerOptions>)
            .await
            .is_err(),
        "timed out sandbox container should be removed"
    );

    // 2. Secret redaction + egress = "none" check
    let mut env = HashMap::new();
    env.insert("SANDBOX_SECRET".into(), "sandbox-secret-42".into());
    let iso = client
        .run_sandbox(RunSandboxRequest {
            image: "alpine:latest".into(),
            cmd: vec![
                "sh".into(),
                "-c".into(),
                "echo val=$SANDBOX_SECRET; nc -z -w 1 1.1.1.1 53 && echo REACHABLE || echo BLOCKED"
                    .into(),
            ],
            env,
            ttl_seconds: 10,
            memory_mb: 128,
            nano_cpus: 500_000_000,
            egress: "none".into(),
            network_name: String::new(),
        })
        .await?
        .into_inner();
    assert!(!iso.timed_out);
    assert!(
        iso.stdout.contains("BLOCKED"),
        "egress=none failed: {}",
        iso.stdout
    );
    assert!(
        iso.stdout.contains("val=[REDACTED]"),
        "secret leaked: {}",
        iso.stdout
    );

    // 3. Orphan expired sandbox container swept by 1s background reaper
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut labels = HashMap::new();
    labels.insert("scale0.sandbox".into(), "true".into());
    labels.insert("scale0.expires_at_unix_ms".into(), "1".into());
    let orphan = engine
        .docker()
        .create_container(
            Some(
                CreateContainerOptionsBuilder::default()
                    .name(&format!("scale0-orphan-sb-{suffix}"))
                    .build(),
            ),
            ContainerCreateBody {
                image: Some("alpine:latest".into()),
                cmd: Some(vec!["sleep".into(), "20".into()]),
                labels: Some(labels),
                ..Default::default()
            },
        )
        .await?;
    engine
        .docker()
        .start_container(&orphan.id, None::<StartContainerOptions>)
        .await?;

    tokio::time::sleep(Duration::from_millis(1_600)).await;
    assert!(
        engine
            .docker()
            .inspect_container(&orphan.id, None::<InspectContainerOptions>)
            .await
            .is_err(),
        "background 1s reaper should have removed expired sandbox container"
    );

    cancel.cancel();
    let _ = handle.await;
    Ok(())
}

#[tokio::test]
async fn diagnose_crash_detects_all_four_signatures() -> Result<(), Box<dyn std::error::Error>> {
    let (mut client, engine, cancel, handle) = start_grpc_client().await?;
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);

    // Case 1: OOM_KILLED (exit 137)
    let oom_ctr = engine
        .docker()
        .create_container(
            Some(
                CreateContainerOptionsBuilder::default()
                    .name(&format!("scale0-diag-oom-{suffix}"))
                    .build(),
            ),
            ContainerCreateBody {
                image: Some("alpine:latest".into()),
                cmd: Some(vec!["sh".into(), "-c".into(), "exit 137".into()]),
                ..Default::default()
            },
        )
        .await?;
    engine
        .docker()
        .start_container(&oom_ctr.id, None::<StartContainerOptions>)
        .await?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let d1 = client
        .diagnose_crash(DiagnoseCrashRequest {
            container_id: oom_ctr.id.clone(),
            expected_port: 3000,
            health_path: String::new(),
        })
        .await?
        .into_inner();
    assert_eq!(d1.code, "OOM_KILLED");
    assert_eq!(d1.exit_code, 137);
    cleanup_container(engine.docker(), &oom_ctr.id).await;

    // Case 2: MISSING_ENV
    let env_ctr = engine
        .docker()
        .create_container(
            Some(
                CreateContainerOptionsBuilder::default()
                    .name(&format!("scale0-diag-env-{suffix}"))
                    .build(),
            ),
            ContainerCreateBody {
                image: Some("alpine:latest".into()),
                cmd: Some(vec![
                    "sh".into(),
                    "-c".into(),
                    "echo 'Error: environment variable DATABASE_URL is not set' >&2; exit 1".into(),
                ]),
                ..Default::default()
            },
        )
        .await?;
    engine
        .docker()
        .start_container(&env_ctr.id, None::<StartContainerOptions>)
        .await?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let d2 = client
        .diagnose_crash(DiagnoseCrashRequest {
            container_id: env_ctr.id.clone(),
            expected_port: 3000,
            health_path: String::new(),
        })
        .await?
        .into_inner();
    assert_eq!(d2.code, "MISSING_ENV");
    cleanup_container(engine.docker(), &env_ctr.id).await;

    // Case 3: PORT_MISMATCH
    let port_ctr = engine
        .docker()
        .create_container(
            Some(
                CreateContainerOptionsBuilder::default()
                    .name(&format!("scale0-diag-port-{suffix}"))
                    .build(),
            ),
            ContainerCreateBody {
                image: Some("alpine:latest".into()),
                cmd: Some(vec![
                    "sh".into(),
                    "-c".into(),
                    "echo 'Server listening on port 4000'; exit 1".into(),
                ]),
                ..Default::default()
            },
        )
        .await?;
    engine
        .docker()
        .start_container(&port_ctr.id, None::<StartContainerOptions>)
        .await?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let d3 = client
        .diagnose_crash(DiagnoseCrashRequest {
            container_id: port_ctr.id.clone(),
            expected_port: 3000,
            health_path: String::new(),
        })
        .await?
        .into_inner();
    assert_eq!(d3.code, "PORT_MISMATCH");
    cleanup_container(engine.docker(), &port_ctr.id).await;

    // Case 4: HEALTHCHECK_TIMEOUT (HTTP 500 on /health)
    let mut port_bindings: HashMap<String, Option<Vec<PortBinding>>> = HashMap::new();
    port_bindings.insert(
        "3000/tcp".into(),
        Some(vec![PortBinding {
            host_ip: Some("127.0.0.1".into()),
            host_port: Some("0".into()),
        }]),
    );
    let hc_ctr = engine
        .docker()
        .create_container(
            Some(
                CreateContainerOptionsBuilder::default()
                    .name(&format!("scale0-diag-hc-{suffix}"))
                    .build(),
            ),
            ContainerCreateBody {
                image: Some("node:22-alpine".into()),
                cmd: Some(vec![
                    "node".into(),
                    "-e".into(),
                    "require('http').createServer((req,res)=>{res.statusCode=500;res.end('bad');}).listen(3000,'0.0.0.0');".into(),
                ]),
                exposed_ports: Some(vec!["3000/tcp".into()]),
                host_config: Some(HostConfig {
                    port_bindings: Some(port_bindings),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await?;
    engine
        .docker()
        .start_container(&hc_ctr.id, None::<StartContainerOptions>)
        .await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let d4 = client
        .diagnose_crash(DiagnoseCrashRequest {
            container_id: hc_ctr.id.clone(),
            expected_port: 3000,
            health_path: "/health".into(),
        })
        .await?
        .into_inner();
    assert_eq!(d4.code, "HEALTHCHECK_TIMEOUT");
    cleanup_container(engine.docker(), &hc_ctr.id).await;

    cancel.cancel();
    let _ = handle.await;
    Ok(())
}
