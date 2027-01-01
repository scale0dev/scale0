// SPDX-License-Identifier: Apache-2.0
//! `scale0`: the command line over the engine.

mod cli;
mod commands;
mod db_connect;
mod mcp;
mod mcp_http;
mod output;
mod project;
mod remote;
mod runtime;
mod template;
mod wiring;

use clap::Parser;
use cli::{Cli, Command, DbAction, RemoteAction, SoloAction, TemplateAction};
use output::{CliError, Success, emit};
use std::process::ExitCode;

fn command_name(c: &Command) -> &'static str {
    match c {
        Command::Init { .. } => "init",
        Command::Template { .. } => "template",
        Command::Plan => "plan",
        Command::Up { .. } => "up",
        Command::Down { .. } => "down",
        Command::Ps => "ps",
        Command::Logs { .. } => "logs",
        Command::Dev => "dev",
        Command::Login { .. } => "login",
        Command::Logout => "logout",
        Command::Mcp { .. } => "mcp",
        Command::Remote { .. } => "remote",
        Command::Runtime { .. } => "runtime",
        Command::Db { .. } => "db",
    }
}

async fn dispatch(cli: Cli) -> Result<Success, CliError> {
    let g = &cli.global;
    match cli.command {
        Command::Init {
            force,
            template: ref source,
            ref inputs,
            ref name,
        } => {
            if source == "auto" {
                commands::init(g, force).await
            } else {
                let name = match name {
                    Some(n) => n.clone(),
                    None => commands::directory_name(g)?,
                };
                template::init(g, force, source, inputs, &name).await
            }
        }
        Command::Template {
            action: TemplateAction::Upgrade { ref source },
        } => template::upgrade(g, source).await,
        Command::Plan => commands::plan(g).await,
        Command::Up { confirm } => commands::up(g, confirm).await,
        Command::Down { yes, confirm } => commands::down(g, yes, confirm).await,
        Command::Ps => commands::ps(g).await,
        Command::Logs {
            service,
            follow,
            tail,
        } => commands::logs(g, service, follow, tail).await,
        Command::Dev => commands::dev(g).await,
        Command::Login { ref web, ref api } => remote::login(web, api, g.quiet).await,
        Command::Logout => remote::logout().await,
        Command::Mcp { ref api, http } => {
            mcp::serve(api, http).await?;
            Ok(Success::new(serde_json::Value::Null, ""))
        }
        Command::Remote { action } => match action {
            RemoteAction::Ps => remote::ps().await,
            RemoteAction::Up { stack } => remote::up(&stack, g.quiet).await,
            RemoteAction::Deploy { stack, inputs } => remote::deploy(g, &stack, &inputs).await,
            RemoteAction::Down { stack, confirm } => {
                remote::down(&stack, confirm.as_deref(), g.quiet).await
            }
            RemoteAction::Price { stack } => remote::price(&stack).await,
            RemoteAction::Usage => remote::usage().await,
            RemoteAction::Cap {
                amount,
                default,
                off,
                on,
                order,
            } => {
                remote::cap(remote::CapArgs {
                    amount,
                    default,
                    off,
                    on,
                    order,
                })
                .await
            }
            RemoteAction::Waitlist => remote::waitlist().await,
            RemoteAction::Solo { action } => match action {
                SoloAction::List => remote::solo_list().await,
                SoloAction::Create { name, size } => remote::solo_create(&name, size).await,
                SoloAction::Remove { name } => remote::solo_remove(&name).await,
                SoloAction::Backup { name } => remote::solo_backup(&name).await,
                SoloAction::Backups { name } => remote::solo_backups(&name).await,
                SoloAction::Restore {
                    name,
                    backup,
                    accept_missing,
                    confirm,
                } => {
                    remote::solo_restore(
                        &name,
                        backup.as_deref(),
                        accept_missing,
                        confirm.as_deref(),
                    )
                    .await
                }
            },
            RemoteAction::Place {
                stack,
                service,
                server,
            } => remote::place(&stack, &service, &server).await,
            RemoteAction::Logs {
                stack,
                service,
                lines,
            } => remote::logs(&stack, service.as_deref(), lines).await,
            RemoteAction::Metrics { stack } => remote::metrics(&stack).await,
            RemoteAction::Where { stack } => remote::whereabouts(&stack).await,
            RemoteAction::Builds { stack } => remote::builds(&stack).await,
            RemoteAction::Backup { stack, store } => remote::backup(&stack, store.as_deref()).await,
            RemoteAction::Backups { stack } => remote::backups(&stack).await,
            RemoteAction::Restore {
                stack,
                point,
                store,
                confirm,
            } => remote::restore(&stack, &store, &point, confirm.as_deref(), g.quiet).await,
        },
        Command::Db { action } => match action {
            DbAction::Connect { stack, store, port } => {
                remote::db_connect(&stack, &store, port).await
            }
        },
        Command::Runtime { project, env } => {
            let p = project::Project::at(&project);
            runtime::run(&p, &env).await?;
            Ok(Success::new(serde_json::Value::Null, ""))
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            // --help and --version are successes; everything else is a usage error (exit 2).
            let code = if e.use_stderr() {
                output::EXIT_USAGE
            } else {
                0
            };
            let json = std::env::args().any(|a| a == "--json");
            if json && code != 0 {
                let err = CliError::usage(e.to_string().trim().to_string());
                return exit(emit(true, "usage", Err(err)));
            }
            let _ = e.print();
            return exit(code);
        }
    };
    // Logs go to stderr so stdout stays a single JSON document.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    let name = command_name(&cli.command);
    let json = cli.global.json;
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start the async runtime: {e}");
            return exit(output::EXIT_INTERNAL);
        }
    };
    let result = rt.block_on(dispatch(cli));
    let code = emit(json && name != "runtime" && name != "mcp", name, result);
    exit(code)
}

fn exit(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
