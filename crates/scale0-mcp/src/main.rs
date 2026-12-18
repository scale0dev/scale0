use scale0_mcp::{McpContext, run_stdio_server};
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let env = std::env::var("SCALE0_ENV").unwrap_or_else(|_| "dev".into());
    let ctx = McpContext::from_dir(dir, env);
    run_stdio_server(ctx).await?;
    Ok(())
}
