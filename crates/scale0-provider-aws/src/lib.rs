// SPDX-License-Identifier: BUSL-1.1
//! `scale0-provider-aws`: the AWS provider (eco host topology). See `docs/engineering/03-aws-provider.md`.

pub mod connect;
pub mod error;
pub mod gate;
pub mod s3_state;
pub mod tags;
pub mod common;
pub mod network;
pub mod registry;
pub mod discover;
pub mod iam;
pub mod cost;
pub mod provider;

pub use provider::{AWS_PROVIDER_ID, AwsOptions, AwsProvider, AwsSession, capabilities};
