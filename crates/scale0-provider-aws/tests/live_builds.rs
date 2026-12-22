// SPDX-License-Identifier: BUSL-1.1
//! Live: a source build in the account, referred to by digest (PROD-002), then a clean delete.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use scale0_provider_aws::builds::{self, Build, Repo};
use scale0_provider_aws::{AwsOptions, AwsProvider};
use scale0_provider_sdk::{
    ApplyRequest, DiscoveryScope, Provider, RegistrySpec, ResourceKey, ResourceKind, ResourceRef,
    ResourceSpec,
};
use std::collections::BTreeMap;
use std::time::Duration;

const SOURCE: &str =
    "https://github.com/crccheck/docker-hello-world.git#bbed28cb775515c10d98d8e807aae4ac06e0fa8c";

/// Build `source_url` to a digest in a fresh registry named `registry`, delete everything, assert
/// nothing is left, and return the image reference.
async fn build_and_clean(source_url: &str, registry: &str) -> String {
    let live = common::live().await;
    let boundary = format!(
        "arn:aws:iam::{}:policy/scale0-sandbox-boundary",
        live.bound.identity.account
    );
    let mut op = common::op();
    op.deadline = tokio::time::Instant::now() + Duration::from_secs(900);
    let provider = AwsProvider::new(AwsOptions {
        permissions_boundary: Some(boundary),
        channel_bucket: Some(live.bucket.clone()),
        ..AwsOptions::default()
    });
    let session = provider.connect(&common::connection(), &op).await.unwrap();

    let key = ResourceKey::new(ResourceKind::Registry, registry);
    let req = ApplyRequest {
        key: key.clone(),
        spec: ResourceSpec::Registry(RegistrySpec {
            name: registry.into(),
            keep_last: 3,
            builder: true,
        }),
        spec_hash: "hash-1".into(),
        marker: op.marker.for_resource(&key, false),
        prior: None,
        dependencies: BTreeMap::new(),
        runtime_secrets: Default::default(),
    };
    let reference = ResourceRef::from_key(key.clone());
    session.delete(&reference, &op).await.unwrap();

    let result = async {
        let out = session.apply(&req, &op).await?;
        session.apply(&req, &op).await?;
        let uri = out.observed.outputs.endpoints["repository"].clone();
        let name = out.observed.external_id.clone();
        let arn = out.observed.provider_data.value["arn"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let repo = Repo { name, uri, arn };
        let source = builds::parse_git(source_url)?;
        loop {
            match builds::ensure_image(&live.bound, &op, &repo, &source, "hello1").await? {
                Build::Ready { image } => {
                    return Ok::<_, scale0_provider_sdk::ProviderError>(image);
                }
                Build::Building => tokio::time::sleep(Duration::from_secs(10)).await,
            }
        }
    }
    .await;

    // Delete whatever happened, then judge.
    session.delete(&reference, &op).await.unwrap();
    let scope = DiscoveryScope {
        org_id: op.marker.org_id.clone(),
        stack_id: Some(op.marker.stack_id.clone()),
        env: Some(op.marker.env.clone()),
    };
    let left = session.discover(&scope, &op).await.unwrap();
    assert!(left.is_empty(), "{left:?}");
    let image = result.unwrap();
    assert!(image.contains("@sha256:"), "{image}");
    image
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live AWS sandbox: run with --ignored and SCALE0_SANDBOX_BUCKET"]
async fn prod002_a_git_source_builds_to_a_digest_and_leaves_nothing() {
    build_and_clean(SOURCE, "build-live").await;
}

/// CodeBuild builds a service's own directory of a monorepo. The repository
/// root has no Dockerfile, so a build that ignored the directory could not succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live AWS sandbox: run with --ignored and SCALE0_SANDBOX_BUCKET"]
async fn src002_codebuild_uses_the_service_directory() {
    let url = "https://github.com/docker/awesome-compose.git#2fee7d3e736cd8a6576bdbc8ac8b85508b5f5959:react-express-mysql/backend";
    build_and_clean(url, "build-mono").await;
}
