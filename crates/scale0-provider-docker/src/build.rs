// SPDX-License-Identifier: BUSL-1.1
//! Build-context hashing (DOK-009): rebuild only when the context content changes.

use sha2::{Digest, Sha256};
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
            if SKIPPED_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk(root, &path, hasher)?;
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

/// Content hash of a build context directory (hex).
///
/// # Errors
/// A readable message when the directory cannot be read.
pub async fn hash_context(dir: PathBuf) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        if !dir.is_dir() {
            return Err(format!(
                "build context {} is not a directory",
                dir.display()
            ));
        }
        let mut hasher = Sha256::new();
        walk(&dir, &dir, &mut hasher)?;
        Ok(hex::encode(hasher.finalize()))
    })
    .await
    .map_err(|e| format!("hashing task failed: {e}"))?
}
