use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "scale0",
    version,
    about = "Full-stack cloud that scales to zero. Your cloud or ours."
)]
struct Cli {
    /// Emit machine-readable JSON output for CI & AI agents
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Authenticate CLI via BetterAuth Device Flow
    Login,
    /// Connect a cloud provider (aws, hetzner, managed)
    Connect { provider: String },
    /// Initialize scale0.toml in the current directory
    Init {
        #[arg(long)]
        template: Option<String>,
    },
    /// Build and deploy stack from scale0.toml
    Up {
        #[arg(long, default_value = "prod")]
        env: String,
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
        #[arg(long)]
        remote: bool,
    },
    /// Stream container logs
    Logs { service: Option<String> },
    /// Open interactive shell into a running service
    Ssh { service: String },
    /// Start local stdio MCP server for AI coding agents
    Mcp,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();

    match cli.command {
        Commands::Login => println!("Open https://app.scale0.sh/device to authorize CLI."),
        Commands::Connect { provider } => println!("Connecting provider: {provider}"),
        Commands::Init { template } => {
            println!("Initializing scale0.toml (template: {:?})", template)
        }
        Commands::Up { env, force } => println!("Deploying env={env} force={force}"),
        Commands::Down { env, force } => println!("Destroying env={env} force={force}"),
        Commands::Dev { remote } => println!("Starting scale0 dev (remote={remote})"),
        Commands::Logs { service } => println!("Tailing logs for {:?}", service),
        Commands::Ssh { service } => println!("Opening interactive shell for {service}"),
        Commands::Mcp => println!("Starting scale0 stdio MCP server..."),
    }
    Ok(())
}
