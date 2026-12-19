// SPDX-License-Identifier: Apache-2.0
//! Assembling the engine for the local Docker provider and mapping engine errors to exit codes.

use crate::output::{
    CliError, EXIT_CANCELLED, EXIT_CONFIRMATION, EXIT_LEAK, EXIT_LOCKED, EXIT_PLAN_REJECTED,
    EXIT_UNAVAILABLE,
};
use crate::project::{LOCAL_ORG, Project};
use scale0_engine::{
    Engine, EngineConfig, EngineError, EngineEvent, EventSink, LocalFileBackend, SecretSink,
    StateError, Target,
};
use scale0_provider_docker::backend::{ContainerBackend, ObjKind};
use scale0_provider_docker::{BollardBackend, DOCKER_PROVIDER_ID, DockerConfig, DockerProvider};
use scale0_provider_sdk::{
    AuthSpec, Connection, ErrorKind, GeneratedSecret, OrgId, ProviderId, ResourceKey, StackId,
};
use scale0_spec::ResolvedStack;
use std::sync::Arc;
use std::time::Duration;

/// Everything a command needs to talk to the engine.
pub struct Wiring {
    pub engine: Engine,
    pub target: Target,
    pub backend: Arc<BollardBackend>,
}

/// Generated secrets live in the containers' environment (and consumers' connection URLs); the
/// CLI keeps no copy anywhere (CLI-010).
struct DiscardSecrets;

impl SecretSink for DiscardSecrets {
    fn store(&self, _: &StackId, _: &ResourceKey, _: &[GeneratedSecret]) -> Result<(), String> {
        Ok(())
    }
}

/// Progress on stderr; never prints values.
struct Progress {
    quiet: bool,
}

impl EventSink for Progress {
    fn emit(&self, event: EngineEvent) {
        if self.quiet {
            return;
        }
        match event {
            EngineEvent::NodeStarted { key, action } => eprintln!("  {action} {key}"),
            EngineEvent::NodeReady { key } => eprintln!("  ready  {key}"),
            EngineEvent::NodeDeleted { key } => eprintln!("  gone   {key}"),
            EngineEvent::NodeFailed { key, message } => eprintln!("  FAILED {key}: {message}"),
            EngineEvent::NodeRetry { key, attempt, .. } => {
                eprintln!("  retry  {key} (attempt {attempt})");
            }
            _ => {}
        }
    }
}

/// Connect to Docker and prove the daemon answers.
///
/// # Errors
/// Exit 8 when Docker is not reachable.
pub async fn connect_backend() -> Result<Arc<BollardBackend>, CliError> {
    let backend = BollardBackend::connect().map_err(|e| CliError::unavailable(e.to_string()))?;
    backend
        .list(ObjKind::Container, &[("scale0.managed_by", "scale0")])
        .await
        .map_err(|e| CliError::unavailable(e.to_string()))?;
    Ok(Arc::new(backend))
}

/// Reject configs this local provider cannot serve.
///
/// # Errors
/// Exit 3 for another provider or a non-local region.
pub fn check_provider(stack: &ResolvedStack) -> Result<(), CliError> {
    if stack.provider != DOCKER_PROVIDER_ID {
        return Err(CliError::new(
            "unsupported_provider",
            EXIT_PLAN_REJECTED,
            format!(
                "provider `{}` is not available in the local CLI; use `provider = \"docker\"`",
                stack.provider
            ),
        ));
    }
    if stack.region.as_deref().is_some_and(|r| r != "local") {
        return Err(CliError::new(
            "unsupported_region",
            EXIT_PLAN_REJECTED,
            "the docker provider only offers the region `local`",
        ));
    }
    Ok(())
}

/// The target of this project's environment.
#[must_use]
pub fn target(stack_id: &str, env: &str) -> Target {
    Target {
        org_id: OrgId::new(LOCAL_ORG),
        stack_id: StackId::new(stack_id),
        env: env.to_string(),
        connection: Connection {
            provider: ProviderId::new(DOCKER_PROVIDER_ID),
            region: "local".into(),
            auth: AuthSpec::Ambient,
            hosted: false,
        },
    }
}

/// Build the engine over the local state backend and Docker.
///
/// # Errors
/// Exit 8 when Docker is unavailable.
pub async fn build(
    project: &Project,
    stack_id: &str,
    env: &str,
    quiet: bool,
) -> Result<Wiring, CliError> {
    let backend = connect_backend().await?;
    let dyn_backend: Arc<dyn ContainerBackend> = backend.clone();
    let provider = DockerProvider::new(
        dyn_backend,
        DockerConfig {
            context_root: project.root.clone(),
            ..DockerConfig::default()
        },
    );
    let engine = Engine::new(
        Arc::new(provider),
        Arc::new(LocalFileBackend::new(project.state_dir())),
        Arc::new(DiscardSecrets),
        Arc::new(Progress { quiet }),
        EngineConfig {
            poll_interval: Duration::from_millis(500),
            project_root: Some(project.root.clone()),
            ..EngineConfig::default()
        },
    );
    Ok(Wiring {
        engine,
        target: target(stack_id, env),
        backend,
    })
}

/// Map an engine failure to a stable code and exit status.
#[must_use]
pub fn map_engine_error(e: &EngineError) -> CliError {
    let msg = e.to_string();
    match e {
        EngineError::Spec(_) => CliError::new("invalid_config", crate::output::EXIT_USAGE, msg),
        EngineError::SecretResolve(_) => {
            CliError::new("secret_unresolved", EXIT_PLAN_REJECTED, msg)
                .hint("the CLI cannot resolve secret_ref values locally; use the hosted control plane (scale0 remote up) or plain env values")
        }
        EngineError::Plan(_) => CliError::new("plan_rejected", EXIT_PLAN_REJECTED, msg),
        EngineError::PreflightFailed(_) => {
            CliError::new("preflight_failed", EXIT_PLAN_REJECTED, msg)
        }
        EngineError::ProviderMismatch { .. } => {
            CliError::new("provider_mismatch", EXIT_PLAN_REJECTED, msg)
        }
        EngineError::State(StateError::Locked(_) | StateError::Conflict { .. }) => {
            CliError::new("state_locked", EXIT_LOCKED, msg)
                .hint("another scale0 command is running for this project; wait or retry")
        }
        EngineError::State(_) => CliError::internal(msg),
        EngineError::ConfirmationRequired { digest, .. } => {
            CliError::new("confirmation_required", EXIT_CONFIRMATION, msg)
                .hint(format!("re-run with --confirm {digest}"))
        }
        EngineError::Leak(_) => CliError::new("leak_detected", EXIT_LEAK, msg)
            .hint("objects remain; this is a bug, re-run `scale0 down`"),
        EngineError::BuildContext(_) => {
            CliError::new("invalid_build_context", crate::output::EXIT_USAGE, msg)
        }
        EngineError::Cancelled => CliError::new("cancelled", EXIT_CANCELLED, msg),
        EngineError::Provider(p) => match p.kind {
            ErrorKind::Transient | ErrorKind::Timeout => {
                CliError::new("provider_unavailable", EXIT_UNAVAILABLE, msg)
            }
            ErrorKind::Cancelled => CliError::new("cancelled", EXIT_CANCELLED, msg),
            ErrorKind::Unsupported | ErrorKind::InvalidSpec => {
                CliError::new("plan_rejected", EXIT_PLAN_REJECTED, msg)
            }
            _ => CliError::internal(msg),
        },
        EngineError::Secret(_) => CliError::internal(msg),
    }
}
