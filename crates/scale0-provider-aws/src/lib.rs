// SPDX-License-Identifier: BUSL-1.1
//! `scale0-provider-aws`: the AWS provider (eco host topology). See `docs/engineering/03-aws-provider.md`.

pub mod archive;
pub mod balancer;
pub mod builds;
pub mod common;
pub mod connect;
pub mod containers;
pub mod cost;
pub mod database;
pub mod discover;
pub mod error;
pub mod gate;
pub mod iam;
pub mod managed;
pub mod network;
pub mod provider;
pub mod quota;
pub mod registry;
pub mod s3_state;
pub mod tags;

pub use provider::{AWS_PROVIDER_ID, AwsOptions, AwsProvider, AwsSession, capabilities};
pub mod capability;
pub mod channel;
pub mod chanres;
pub mod host;
pub mod hostagent;
pub mod sealed;
pub mod sweep;
