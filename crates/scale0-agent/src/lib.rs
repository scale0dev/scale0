// SPDX-License-Identifier: BUSL-1.1
//! `scale0-agent`: host agent (ENG-04).

pub mod agent;
pub mod commands;
pub mod control;
pub mod health;
pub mod sync;

pub use agent::{Agent, AgentConfig, AgentError, Scope, ServiceInfo};
pub use commands::{Command, CommandKind, CommandResult};
pub use health::{HealthProbe, NetProbe};
