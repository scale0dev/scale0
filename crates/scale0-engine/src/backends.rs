// SPDX-License-Identifier: BUSL-1.1
//! State backends: in-memory (tests, hosted wrappers) and local file (CLI).

use crate::error::StateError;
use crate::state::{LockGuard, LockHolder, StackState, StateBackend, StateId};
use async_trait::async_trait;
use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct MemInner {
    states: HashMap<StateId, String>,
    locks: HashMap<StateId, LockHolder>,
}

/// In-memory backend. Cloning shares the same storage (simulates a shared database).
#[derive(Debug, Clone, Default)]
pub struct MemoryBackend {
    inner: Arc<Mutex<MemInner>>,
}

impl MemoryBackend {
    /// An empty backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The raw stored JSON, for tests that scan state for secrets.
    #[must_use]
    pub fn raw(&self, id: &StateId) -> Option<String> {
        guard(&self.inner).states.get(id).cloned()
    }
}

struct MemLock {
    holder: LockHolder,
    id: StateId,
    inner: Arc<Mutex<MemInner>>,
}

impl LockGuard for MemLock {
    fn holder(&self) -> &LockHolder {
        &self.holder
    }
}

impl Drop for MemLock {
    fn drop(&mut self) {
        guard(&self.inner).locks.remove(&self.id);
    }
}

#[async_trait]
impl StateBackend for MemoryBackend {
    async fn load(&self, id: &StateId) -> Result<Option<StackState>, StateError> {
        let raw = guard(&self.inner).states.get(id).cloned();
        raw.map(|r| serde_json::from_str(&r).map_err(|e| StateError::Corrupt(e.to_string())))
            .transpose()
    }

    async fn save(
        &self,
        id: &StateId,
        state: &StackState,
        expected_serial: u64,
    ) -> Result<u64, StateError> {
        let mut next = state.clone();
        next.serial = expected_serial + 1;
        let json = serde_json::to_string_pretty(&next)
            .map_err(|e| StateError::Serialization(e.to_string()))?;
        let mut g = guard(&self.inner);
        let found = match g.states.get(id) {
            Some(raw) => {
                serde_json::from_str::<StackState>(raw)
                    .map_err(|e| StateError::Corrupt(e.to_string()))?
                    .serial
            }
            None => 0,
        };
        if found != expected_serial {
            return Err(StateError::Conflict {
                expected: expected_serial,
                found,
            });
        }
        g.states.insert(id.clone(), json);
        Ok(next.serial)
    }

    async fn lock(
        &self,
        id: &StateId,
        holder: &LockHolder,
        _ttl: Duration,
    ) -> Result<Box<dyn LockGuard>, StateError> {
        let mut g = guard(&self.inner);
        if let Some(existing) = g.locks.get(id) {
            return Err(StateError::Locked(Box::new(existing.clone())));
        }
        g.locks.insert(id.clone(), holder.clone());
        Ok(Box::new(MemLock {
            holder: holder.clone(),
            id: id.clone(),
            inner: Arc::clone(&self.inner),
        }))
    }
}

// ---------------------------------------------------------------------------------------------
// Local file
// ---------------------------------------------------------------------------------------------

/// File backend: `<dir>/<id>.state.json` written atomically (temp file, fsync, rename) and
/// `<dir>/<id>.lock` held with an OS advisory lock that the kernel releases when the process dies.
#[derive(Debug, Clone)]
pub struct LocalFileBackend {
    dir: PathBuf,
    /// Serializes the read-compare-write of `save` within this process.
    cas: Arc<Mutex<()>>,
}

impl LocalFileBackend {
    /// Use `dir` (created on first write).
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            cas: Arc::new(Mutex::new(())),
        }
    }

    fn state_path(&self, id: &StateId) -> PathBuf {
        self.dir.join(format!("{id}.state.json"))
    }

    fn lock_path(&self, id: &StateId) -> PathBuf {
        self.dir.join(format!("{id}.lock"))
    }
}

fn io(e: &std::io::Error) -> StateError {
    StateError::Io(e.to_string())
}

fn read_state(path: &Path) -> Result<Option<StackState>, StateError> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(&e)),
    };
    let mut raw = String::new();
    f.read_to_string(&mut raw).map_err(|e| io(&e))?;
    serde_json::from_str(&raw)
        .map(Some)
        .map_err(|e| StateError::Corrupt(format!("{}: {e}", path.display())))
}

fn write_atomic(dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), StateError> {
    std::fs::create_dir_all(dir).map_err(|e| io(&e))?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| io(&e))?;
        f.write_all(bytes).map_err(|e| io(&e))?;
        f.sync_all().map_err(|e| io(&e))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| io(&e))?;
    // Persist the rename itself where the platform allows opening a directory.
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

struct FileLock {
    holder: LockHolder,
    file: File,
}

impl LockGuard for FileLock {
    fn holder(&self) -> &LockHolder {
        &self.holder
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[async_trait]
impl StateBackend for LocalFileBackend {
    async fn load(&self, id: &StateId) -> Result<Option<StackState>, StateError> {
        let path = self.state_path(id);
        tokio::task::spawn_blocking(move || read_state(&path))
            .await
            .map_err(|e| StateError::Io(e.to_string()))?
    }

    async fn save(
        &self,
        id: &StateId,
        state: &StackState,
        expected_serial: u64,
    ) -> Result<u64, StateError> {
        let path = self.state_path(id);
        let dir = self.dir.clone();
        let cas = Arc::clone(&self.cas);
        let mut next = state.clone();
        next.serial = expected_serial + 1;
        tokio::task::spawn_blocking(move || {
            let json = serde_json::to_vec_pretty(&next)
                .map_err(|e| StateError::Serialization(e.to_string()))?;
            let _g = guard(&cas);
            let found = read_state(&path)?.map_or(0, |s| s.serial);
            if found != expected_serial {
                return Err(StateError::Conflict {
                    expected: expected_serial,
                    found,
                });
            }
            write_atomic(&dir, &path, &json)?;
            Ok(next.serial)
        })
        .await
        .map_err(|e| StateError::Io(e.to_string()))?
    }

    async fn lock(
        &self,
        id: &StateId,
        holder: &LockHolder,
        _ttl: Duration,
    ) -> Result<Box<dyn LockGuard>, StateError> {
        let path = self.lock_path(id);
        let dir = self.dir.clone();
        let holder = holder.clone();
        tokio::task::spawn_blocking(move || -> Result<Box<dyn LockGuard>, StateError> {
            std::fs::create_dir_all(&dir).map_err(|e| io(&e))?;
            let info = path.with_extension("holder");
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
                .map_err(|e| io(&e))?;
            match file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => {
                    // Windows locks are mandatory, so holder info lives in an unlocked sidecar.
                    let raw = std::fs::read_to_string(&info).unwrap_or_default();
                    let other = serde_json::from_str::<LockHolder>(&raw).unwrap_or(LockHolder {
                        op_id: "unknown".into(),
                        operation: "unknown".into(),
                        pid: 0,
                        acquired_at: time::OffsetDateTime::now_utc(),
                    });
                    return Err(StateError::Locked(Box::new(other)));
                }
                Err(TryLockError::Error(e)) => return Err(io(&e)),
            }
            let json = serde_json::to_vec(&holder)
                .map_err(|e| StateError::Serialization(e.to_string()))?;
            std::fs::write(&info, &json).map_err(|e| io(&e))?;
            Ok(Box::new(FileLock { holder, file }))
        })
        .await
        .map_err(|e| StateError::Io(e.to_string()))?
    }
}
