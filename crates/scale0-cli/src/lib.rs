pub mod auth_ops;
pub mod deploy_ops;
pub mod init_ops;
pub mod runtime_ops;

use anyhow::Result;
use clap::{Parser, Subcommand};
use scale0_proxy::RouterState;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub use runtime_ops::{PortForwardHandle, start_port_forward};

#[derive(Parser)]
#[command(
    name = "scale0",
    version,
    about = "Full-stack cloud that scales to zero. Your cloud or ours."
)]
pub struct Cli {
    /// Emit machine-readable JSON output for CI & AI agents
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Authenticate CLI via BetterAuth RFC 8628 Device Flow (or --token)
    Login {
        #[arg(long, default_value = "https://app.scale0.sh")]
        api_url: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        credentials_path: Option<PathBuf>,
    },
    /// Connect a cloud provider (aws, hetzner, managed)
    Connect {
        provider: String,
        #[arg(long)]
        role_arn: Option<String>,
        #[arg(long)]
        external_id: Option<String>,
        #[arg(long, default_value = "us-east-1")]
        region: String,
        #[arg(long)]
        verify: bool,
    },
    /// Validate local toolchain, Docker runtime, and configuration health
    Doctor,
    /// Initialize scale0.toml in the current directory
    Init {
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "aws")]
        provider: String,
        #[arg(long)]
        template: Option<String>,
        #[arg(long)]
        templates_dir: Option<PathBuf>,
    },
    /// Browse starter templates
    Template {
        #[command(subcommand)]
        action: TemplateCommands,
    },
    /// Manage encrypted environment secrets (AES-256-GCM)
    Env {
        #[command(subcommand)]
        action: EnvCommands,
    },
    /// Build and deploy stack from scale0.toml
    Up {
        #[arg(long, default_value = "prod")]
        env: String,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Destroy stack resources cleanly
    Down {
        #[arg(long, default_value = "prod")]
        env: String,
        #[arg(long)]
        force: bool,
    },
    /// Start local dev containers (or --remote VPC tunnel)
    Dev {
        #[arg(long, default_value = "dev")]
        env: String,
        #[arg(long)]
        remote: bool,
        #[arg(long)]
        once: bool,
    },
    /// Show running services, stores, and telemetry metrics
    Ps {
        #[arg(long, default_value = "prod")]
        env: String,
    },
    /// Tail container logs with automatic secret scrubbing
    Logs {
        service: Option<String>,
        #[arg(long, default_value = "prod")]
        env: String,
        #[arg(long, default_value_t = 100)]
        lines: u32,
        #[arg(long)]
        grep: Option<String>,
    },
    /// Execute a one-off command inside a running service container
    Exec {
        service: String,
        #[arg(long, default_value = "prod")]
        env: String,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Open shell or command session inside a running service
    Ssh {
        service: String,
        #[arg(long, default_value = "prod")]
        env: String,
        #[arg(long)]
        cmd: Option<String>,
    },
    /// Run a one-off task container attached to the stack network with injected env
    Run {
        #[arg(long, default_value = "prod")]
        env: String,
        #[arg(long)]
        image: Option<String>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Forward a local host TCP port into a private stack service or store
    PortForward {
        target: String,
        ports: String,
        #[arg(long, default_value = "prod")]
        env: String,
    },
    /// List immutable release snapshots
    Releases {
        #[arg(long, default_value = "prod")]
        env: String,
    },
    /// Instantly roll back to a previous release snapshot (e.g. v1)
    Rollback {
        version: String,
        #[arg(long, default_value = "prod")]
        env: String,
    },
    /// Inspect tracked resources and detect live infrastructure drift
    Inspect {
        #[arg(long, default_value = "prod")]
        env: String,
        #[arg(long)]
        drift: bool,
    },
    /// Estimate hourly and projected monthly cost (reflects scale-to-zero $0/hr compute)
    Cost {
        #[arg(long, default_value = "prod")]
        env: String,
    },
    /// Run ephemeral TTL-enforced isolated sandboxes
    Sandbox {
        #[command(subcommand)]
        action: SandboxCommands,
    },
    /// Start local stdio MCP server for AI coding agents
    Mcp {
        #[arg(long, default_value = "dev")]
        env: String,
    },
}

#[derive(Subcommand)]
pub enum TemplateCommands {
    /// List available starter templates from scale0-templates
    List {
        #[arg(long)]
        templates_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum EnvCommands {
    /// Encrypt and store KEY=VALUE pairs for an environment
    Set {
        #[arg(long, default_value = "prod")]
        env: String,
        #[arg(required = true)]
        pairs: Vec<String>,
    },
    /// List encrypted secret keys (values masked)
    Ls {
        #[arg(long, default_value = "prod")]
        env: String,
    },
    /// Export decrypted secrets to .env.local
    Pull {
        #[arg(long, default_value = "prod")]
        env: String,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum SandboxCommands {
    /// Execute a command inside a TTL-bounded isolated sandbox container
    Run {
        #[arg(long, default_value = "alpine:latest")]
        image: String,
        #[arg(long, default_value_t = 30)]
        ttl: u64,
        #[arg(long, default_value_t = 256)]
        memory_mb: u64,
        #[arg(long, default_value = "none")]
        egress: String,
        #[arg(long)]
        network: Option<String>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
}

/// Executes any parsed CLI command against `project_dir` and returns structured JSON output.
pub async fn execute_command(
    project_dir: &Path,
    command: Commands,
    router: Option<&RouterState>,
) -> Result<Value> {
    match command {
        Commands::Login {
            api_url,
            token,
            credentials_path,
        } => auth_ops::run_login(&api_url, token.as_deref(), credentials_path.as_deref()).await,
        Commands::Connect {
            provider,
            role_arn,
            external_id,
            region,
            verify,
        } => {
            auth_ops::run_connect(
                project_dir,
                &provider,
                role_arn.as_deref(),
                external_id.as_deref(),
                &region,
                verify,
            )
            .await
        }
        Commands::Doctor => auth_ops::run_doctor(project_dir).await,
        Commands::Init {
            name,
            provider,
            template,
            templates_dir,
        } => {
            init_ops::run_init(
                project_dir,
                name.as_deref(),
                &provider,
                template.as_deref(),
                templates_dir.as_deref(),
            )
            .await
        }
        Commands::Template { action } => match action {
            TemplateCommands::List { templates_dir } => {
                init_ops::run_template_list(templates_dir.as_deref(), project_dir).await
            }
        },
        Commands::Env { action } => match action {
            EnvCommands::Set { env, pairs } => {
                init_ops::run_env_set(project_dir, &env, &pairs).await
            }
            EnvCommands::Ls { env } => init_ops::run_env_ls(project_dir, &env).await,
            EnvCommands::Pull { env, output } => {
                init_ops::run_env_pull(project_dir, &env, output.as_deref()).await
            }
        },
        Commands::Up {
            env,
            provider,
            force,
        } => deploy_ops::run_up(project_dir, &env, provider.as_deref(), force, router).await,
        Commands::Down { env, force } => {
            deploy_ops::run_down(project_dir, &env, force, router).await
        }
        Commands::Dev { env, remote, once } => {
            deploy_ops::run_dev(project_dir, &env, remote, once).await
        }
        Commands::Ps { env } => runtime_ops::run_ps(project_dir, &env).await,
        Commands::Logs {
            service,
            env,
            lines,
            grep,
        } => {
            runtime_ops::run_logs(
                project_dir,
                &env,
                service.as_deref(),
                lines,
                grep.as_deref(),
            )
            .await
        }
        Commands::Exec { service, env, cmd } => {
            runtime_ops::run_exec(project_dir, &env, &service, cmd).await
        }
        Commands::Ssh { service, env, cmd } => {
            runtime_ops::run_ssh(project_dir, &env, &service, cmd.as_deref()).await
        }
        Commands::Run { env, image, cmd } => {
            runtime_ops::run_oneshot(project_dir, &env, image.as_deref(), cmd).await
        }
        Commands::PortForward { target, ports, env } => {
            let handle =
                runtime_ops::start_port_forward(project_dir, &env, &target, &ports).await?;
            let addr = handle.local_addr;
            tracing::info!(addr = %addr, "port-forward active; press Ctrl+C to stop");
            let _ = tokio::signal::ctrl_c().await;
            handle.stop().await;
            Ok(serde_json::json!({ "forwarded": addr, "stopped": true }))
        }
        Commands::Releases { env } => deploy_ops::run_releases(project_dir, &env).await,
        Commands::Rollback { version, env } => {
            deploy_ops::run_rollback(project_dir, &version, &env, router).await
        }
        Commands::Inspect { env, drift } => deploy_ops::run_inspect(project_dir, &env, drift).await,
        Commands::Cost { env } => deploy_ops::run_cost(project_dir, &env).await,
        Commands::Sandbox { action } => match action {
            SandboxCommands::Run {
                image,
                ttl,
                memory_mb,
                egress,
                network,
                cmd,
            } => {
                runtime_ops::run_sandbox_cmd(
                    &image,
                    ttl,
                    memory_mb,
                    &egress,
                    network.as_deref(),
                    cmd,
                )
                .await
            }
        },
        Commands::Mcp { env } => runtime_ops::run_mcp(project_dir, &env).await,
    }
}
