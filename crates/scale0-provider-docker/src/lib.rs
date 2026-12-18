// SPDX-License-Identifier: BUSL-1.1
//! `scale0-provider-docker`: the local Docker provider (ENG-03).

pub mod backend;
pub mod build;
pub mod engine;
pub mod memory;
pub mod names;
mod provider;

pub use backend::{BackendError, ContainerBackend, LogStream};
pub use engine::BollardBackend;
pub use memory::{Fault, FaultHook, MemoryBackend};
pub use provider::{
    DATA_VERSION, DOCKER_PROVIDER_ID, DockerConfig, DockerProvider, DockerSession, capabilities,
    marker_of,
};
