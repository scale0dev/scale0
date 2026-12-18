use clap::Parser as _;
use scale0_cli::{Cli, Commands, execute_command};
use std::path::PathBuf;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    // Keep stdout clean for MCP stdio protocol and `--json` mode.
    if !matches!(cli.command, Commands::Mcp { .. }) {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .init();
    }

    let project_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let output = execute_command(&project_dir, cli.command, None).await?;
    if cli.json {
        println!("{}", serde_json::to_string(&output)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&output)?);
    }
    Ok(())
}
