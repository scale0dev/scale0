// SPDX-License-Identifier: Apache-2.0
//! Command line definition.

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

/// scale0: a zero-ops platform that scales to zero.
#[derive(Debug, Parser)]
#[command(name = "scale0", version, about)]
pub struct Cli {
    #[command(flatten)]
    pub global: Global,
    #[command(subcommand)]
    pub command: Command,
}

/// Flags shared by every command.
#[derive(Debug, Clone, Args)]
pub struct Global {
    /// Print exactly one JSON document on stdout.
    #[arg(long, global = true)]
    pub json: bool,
    /// Path of scale0.toml (default: ./scale0.toml).
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Environment to operate on.
    #[arg(long, global = true, default_value = "default")]
    pub env: String,
    /// No progress output on stderr.
    #[arg(long, short, global = true)]
    pub quiet: bool,
    /// Accepted for compatibility; output is never coloured.
    #[arg(long, global = true)]
    pub no_color: bool,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Write a scale0.toml for this project.
    Init {
        /// The folder to create the project in; the current one by default.
        #[arg(value_name = "FOLDER")]
        dir: Option<PathBuf>,
        /// Overwrite an existing scale0.toml.
        #[arg(long)]
        force: bool,
        /// `auto`, an official template, a directory or an https git address (`url#directory`).
        #[arg(long, default_value = "auto")]
        template: String,
        /// A template's question: `NAME=VALUE`.
        #[arg(long = "input")]
        inputs: Vec<String>,
        /// The project's name; the directory's by default.
        #[arg(long)]
        name: Option<String>,
    },
    /// Work with the template this project was made from.
    Template {
        #[command(subcommand)]
        action: TemplateAction,
    },
    /// Show what `up` would change, without changing anything.
    Plan,
    /// Converge the environment to scale0.toml and start the local runtime.
    Up {
        /// Plan digest approving destructive changes on a prod environment.
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Destroy the environment and stop the local runtime.
    Down {
        /// Skip the interactive question (not accepted as confirmation on prod).
        #[arg(long, short)]
        yes: bool,
        /// Confirmation token (`destroy:<stack>:<env>`), required on prod.
        #[arg(long)]
        confirm: Option<String>,
    },
    /// List services and whether they are awake or sleeping.
    Ps,
    /// Show container logs (works while a service sleeps).
    Logs {
        /// Service name; all services when omitted.
        service: Option<String>,
        /// Keep streaming new output.
        #[arg(long, short)]
        follow: bool,
        /// Lines from the end of each log.
        #[arg(long, default_value_t = 100)]
        tail: usize,
    },
    /// `up`, then stream logs until Ctrl-C (containers stay; `down` removes them).
    Dev,
    /// Sign in to a scale0 control plane (device authorization flow).
    Login {
        /// Web app URL (BetterAuth).
        #[arg(long, env = "SCALE0_WEB_URL", default_value = "https://app.scale0.dev")]
        web: String,
        /// Control plane API URL.
        #[arg(long, env = "SCALE0_API_URL", default_value = "https://api.scale0.dev")]
        api: String,
    },
    /// Forget the stored credentials.
    Logout,
    /// Serve the Model Context Protocol for AI agents (needs `SCALE0_API_KEY`).
    Mcp {
        /// Control plane API URL.
        #[arg(long, env = "SCALE0_API_URL", default_value = "https://api.scale0.dev")]
        api: String,
        /// Serve over HTTP on this loopback address instead of stdio, e.g. 127.0.0.1:7373.
        #[arg(long)]
        http: Option<std::net::SocketAddr>,
    },
    /// Operate hosted stacks through the control plane.
    Remote {
        #[command(subcommand)]
        action: RemoteAction,
    },
    /// Reach a hosted database from this computer.
    Db {
        #[command(subcommand)]
        action: DbAction,
    },
    /// The long-running agent + proxy process (started by `up`).
    #[command(hide = true)]
    Runtime {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        env: String,
    },
}

/// Access to a hosted database.
#[derive(Debug, Subcommand)]
pub enum DbAction {
    /// Open a local port that reaches the database through an authorized tunnel. Press Ctrl-C to
    /// close it. An administrator has to turn the access on first.
    Connect {
        /// `<project>/<env>` or the stack's id.
        stack: String,
        /// The database's service name.
        #[arg(long, default_value = "postgres")]
        store: String,
        /// The local port (0 picks a free one).
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
}

/// Solo servers. One is billed for as long as it exists.
#[derive(Debug, Subcommand)]
pub enum SoloAction {
    /// List your Solo servers, with the memory each has free.
    List,
    /// Buy a Solo server. Needs a paid plan and a signed-in, verified account.
    Create {
        name: String,
        /// Memory in GiB: 8, 16 or 32.
        #[arg(long)]
        size: u32,
    },
    /// Return a Solo server that nothing is placed on.
    Remove { name: String },
    /// Back up everything on a Solo server now.
    Backup { name: String },
    /// Show what is on a Solo server, its backups and its last restore.
    Backups { name: String },
    /// Put a Solo server on a new host and load its backups. Everything on the old host is gone,
    /// and what was written after the backup is lost.
    Restore {
        name: String,
        /// A backup from `backups`; without it, the newest good backup of each thing.
        #[arg(long)]
        backup: Option<String>,
        /// Restore even though something has no good backup and will start empty.
        #[arg(long)]
        accept_missing: bool,
        /// Type the server's name to confirm.
        #[arg(long)]
        confirm: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum TemplateAction {
    /// Take a newer version's images and secrets; every other line stays yours.
    Upgrade {
        /// The template again: its name, directory or git address.
        source: String,
    },
}

/// Hosted operations. A stack is `<project>/<env>` or its id.
#[derive(Debug, Subcommand)]
pub enum RemoteAction {
    /// List hosted stacks.
    Ps,
    /// Converge a hosted stack, streaming progress.
    Up { stack: String },
    /// Save this directory's scale0.toml to a hosted stack, making the stack and any secrets
    /// its template asks for, and deploy it.
    Deploy {
        /// `<project>/<env>`.
        stack: String,
        /// A template's question: `NAME=VALUE`.
        #[arg(long = "input")]
        inputs: Vec<String>,
    },
    /// Destroy a hosted stack.
    Down {
        stack: String,
        /// Type the stack as `<project>/<env>` to confirm.
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Show what the config saved for a hosted stack would cost a month.
    Price { stack: String },
    /// Show what this month has used and costs so far.
    Usage,
    /// Show or change the spend cap. At the cap, apps stop; databases keep running and are
    /// still billed.
    Cap {
        /// US dollars a month.
        #[arg(long, conflicts_with_all = ["default", "off"])]
        amount: Option<u32>,
        /// Return to the default amount.
        #[arg(long, conflicts_with = "off")]
        default: bool,
        /// Turn the cap off: nothing is stopped, whatever the month costs.
        #[arg(long)]
        off: bool,
        /// Turn the cap on again.
        #[arg(long, conflicts_with = "off")]
        on: bool,
        /// The order environments stop in, e.g. `preview,staging,production`.
        #[arg(long, value_delimiter = ',')]
        order: Vec<String>,
    },
    /// Show requests that waited for room, and how each ended.
    Waitlist,
    /// Servers that serve your organization only.
    Solo {
        #[command(subcommand)]
        action: SoloAction,
    },
    /// Choose where a service or database runs: a Solo server, or `shared`.
    Place {
        stack: String,
        /// The service's or database's name in the config.
        service: String,
        /// A Solo server's name, or `shared`.
        server: String,
    },
    /// Show the last lines a hosted service wrote.
    Logs {
        stack: String,
        /// The service's name; optional when the environment has one.
        #[arg(long)]
        service: Option<String>,
        /// How many lines (at most 500).
        #[arg(long, default_value_t = 100)]
        lines: u32,
    },
    /// Show what each service and database of a hosted stack uses now.
    Metrics { stack: String },
    /// Show which host runs each copy of a hosted stack, and how its standby databases are doing.
    Where { stack: String },
    /// Show the builds of a hosted stack's repository and the end of what each wrote.
    Builds { stack: String },
    /// Take a backup of a hosted stack's databases and volumes now.
    Backup {
        stack: String,
        /// One database's service name, or `volume:<name>`; without it, everything.
        #[arg(long)]
        store: Option<String>,
    },
    /// List the restore points of a hosted stack's databases and volumes.
    Backups { stack: String },
    /// Replace the data of a database or volume with a restore point (it is unavailable
    /// meanwhile).
    Restore {
        stack: String,
        /// A restore point from `backups`.
        point: String,
        /// The database's service name, or `volume:<name>`.
        #[arg(long, default_value = "postgres")]
        store: String,
        /// Type the stack as `<project>/<env>` to confirm.
        #[arg(long)]
        confirm: Option<String>,
    },
}
