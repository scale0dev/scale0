// SPDX-License-Identifier: BUSL-1.1
//! Content digests of build contexts (ADR-0021). Cloud-agnostic: it only reads the local tree.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const SKIPPED_DIRS: [&str; 4] = [".git", ".scale0", "target", "node_modules"];

fn walk(root: &Path, dir: &Path, hasher: &mut Sha256) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read build context {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = entry
            .file_type()
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if kind.is_dir() {
            if !SKIPPED_DIRS.contains(&name.as_str()) {
                walk(root, &path, hasher)?;
            }
        } else if kind.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path);
            hasher.update(rel.to_string_lossy().replace('\\', "/").as_bytes());
            hasher.update([0]);
            let bytes =
                std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
    }
    Ok(())
}

/// Digest of one context directory (hex).
///
/// # Errors
/// A readable message when the directory cannot be read.
pub fn digest_dir(dir: &Path) -> Result<String, String> {
    if !dir.is_dir() {
        return Err(format!(
            "build context {} is not a directory",
            dir.display()
        ));
    }
    let mut hasher = Sha256::new();
    walk(dir, dir, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

/// Digests of every context in `contexts`, resolved against `root`.
///
/// # Errors
/// A readable message naming the context that could not be read.
pub async fn digest_all(
    root: PathBuf,
    contexts: Vec<String>,
) -> Result<BTreeMap<String, String>, String> {
    tokio::task::spawn_blocking(move || {
        let mut out = BTreeMap::new();
        for c in contexts {
            // A git URL names its commit; there is no local tree to hash.
            if c.starts_with("https://") {
                continue;
            }
            let d = digest_dir(&root.join(&c))?;
            out.insert(c, d);
        }
        Ok(out)
    })
    .await
    .map_err(|e| format!("digest task failed: {e}"))?
}
