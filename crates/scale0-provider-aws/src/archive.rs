// SPDX-License-Identifier: BUSL-1.1
//! A local build context, packed and uploaded to the state bucket for CodeBuild (ENG-12 §4).

use crate::connect::Bound;
use crate::provider::AwsOptions;
use aws_sdk_s3::primitives::ByteStream;
use scale0_provider_sdk::{ErrorKind, OpContext, ProviderError};
use sha2::{Digest, Sha256};
use std::path::Path;

const SKIPPED: [&str; 4] = [".git", ".scale0", "target", "node_modules"];

#[must_use]
pub fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn add(
    tar: &mut tar::Builder<flate2::write::GzEncoder<Vec<u8>>>,
    root: &Path,
    dir: &Path,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            if !SKIPPED.iter().any(|s| entry.file_name() == *s) {
                add(tar, root, &path)?;
            }
        } else if kind.is_file() {
            // Symbolic links are left out: they could point outside the context.
            let name = path.strip_prefix(root).unwrap_or(&path);
            tar.append_path_with_name(&path, name)?;
        }
    }
    Ok(())
}

fn pack(dir: &Path) -> std::io::Result<Vec<u8>> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    add(&mut tar, dir, dir)?;
    tar.into_inner()?.finish()
}

/// Upload the context and return its `s3://` address.
pub async fn upload(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    context: &str,
    digest: &str,
) -> Result<String, ProviderError> {
    let (Some(bucket), Some(root)) = (&opts.channel_bucket, &opts.context_root) else {
        return Err(ProviderError::new(
            ErrorKind::InvalidSpec,
            "building a local directory needs the state bucket and the project directory",
        ));
    };
    let dir = root.join(context);
    let packed = tokio::task::spawn_blocking(move || pack(&dir))
        .await
        .map_err(|e| ProviderError::internal(e.to_string()))?
        .map_err(|e| {
            ProviderError::new(
                ErrorKind::InvalidSpec,
                format!("cannot read build context `{context}`: {e}"),
            )
        })?;
    let name = if digest.is_empty() {
        sha_hex(&packed)
    } else {
        digest.to_string()
    };
    let key = format!("{}/artifacts/context-{name}.tar.gz", opts.channel_prefix);
    b.gate
        .write(
            op,
            "s3:PutObject",
            b.clients
                .s3
                .put_object()
                .bucket(bucket)
                .key(&key)
                .body(ByteStream::from(packed))
                .send(),
        )
        .await?;
    Ok(format!("s3://{bucket}/{key}"))
}
