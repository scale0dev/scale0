// SPDX-License-Identifier: BUSL-1.1
//! State in S3 with conditional writes (AWS-016, ADR-0015).
//!
//! * State: `<prefix>/state/<id>.json`. Compare-and-swap uses `If-Match: <etag>` (or
//!   `If-None-Match: *` for the first write); a lost race surfaces as `412`.
//! * Lock: `<prefix>/state/<id>.lock`, created with `If-None-Match: *` and carrying an expiry. An
//!   expired lock is replaced with `If-Match: <its etag>`, so two takers cannot both win. A live
//!   holder renews the expiry in the background and deletes the object on release.

use crate::error::from_sdk;
use async_trait::async_trait;
use aws_sdk_s3::primitives::ByteStream;
use scale0_engine::{LockGuard, LockHolder, StackState, StateBackend, StateError, StateId};
use scale0_provider_sdk::ErrorKind;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;

const CALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LockBody {
    holder: LockHolder,
    expires_at_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// S3-backed [`StateBackend`].
#[derive(Clone)]
pub struct S3Backend {
    s3: aws_sdk_s3::Client,
    bucket: String,
    prefix: String,
}

enum PutResult {
    Done(String),
    PreconditionFailed,
}

impl S3Backend {
    #[must_use]
    pub fn new(
        s3: aws_sdk_s3::Client,
        bucket: impl Into<String>,
        prefix: impl Into<String>,
    ) -> Self {
        Self {
            s3,
            bucket: bucket.into(),
            prefix: prefix.into().trim_matches('/').to_string(),
        }
    }

    fn key(&self, id: &StateId, ext: &str) -> String {
        if self.prefix.is_empty() {
            format!("state/{id}.{ext}")
        } else {
            format!("{}/state/{id}.{ext}", self.prefix)
        }
    }

    async fn get(&self, key: &str) -> Result<Option<(Vec<u8>, String)>, StateError> {
        let call = self.s3.get_object().bucket(&self.bucket).key(key).send();
        match tokio::time::timeout(CALL_TIMEOUT, call).await {
            Err(_) => Err(StateError::Io(format!("s3 get {key}: timed out"))),
            Ok(Ok(out)) => {
                let etag = out.e_tag().unwrap_or_default().to_string();
                let bytes = out
                    .body
                    .collect()
                    .await
                    .map_err(|e| StateError::Io(format!("s3 read {key}: {e}")))?
                    .into_bytes()
                    .to_vec();
                Ok(Some((bytes, etag)))
            }
            Ok(Err(e)) => {
                let pe = from_sdk("s3:GetObject", &e);
                if matches!(pe.kind, ErrorKind::NotFound) {
                    Ok(None)
                } else {
                    Err(StateError::Io(pe.message))
                }
            }
        }
    }

    async fn put(
        &self,
        key: &str,
        body: Vec<u8>,
        if_match: Option<&str>,
        create_only: bool,
    ) -> Result<PutResult, StateError> {
        let mut req = self
            .s3
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .content_type("application/json")
            .body(ByteStream::from(body));
        if let Some(etag) = if_match {
            req = req.if_match(etag);
        }
        if create_only {
            req = req.if_none_match("*");
        }
        match tokio::time::timeout(CALL_TIMEOUT, req.send()).await {
            Err(_) => Err(StateError::Io(format!("s3 put {key}: timed out"))),
            Ok(Ok(out)) => Ok(PutResult::Done(out.e_tag().unwrap_or_default().to_string())),
            Ok(Err(e)) => {
                let pe = from_sdk("s3:PutObject", &e);
                if matches!(pe.kind, ErrorKind::Conflict) {
                    Ok(PutResult::PreconditionFailed)
                } else {
                    Err(StateError::Io(pe.message))
                }
            }
        }
    }

    async fn delete(&self, key: &str, if_match: Option<&str>) {
        let mut req = self.s3.delete_object().bucket(&self.bucket).key(key);
        if let Some(e) = if_match {
            req = req.if_match(e);
        }
        let _ = tokio::time::timeout(CALL_TIMEOUT, req.send()).await;
    }
}

#[async_trait]
impl StateBackend for S3Backend {
    async fn load(&self, id: &StateId) -> Result<Option<StackState>, StateError> {
        let Some((bytes, _)) = self.get(&self.key(id, "json")).await? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| StateError::Corrupt(format!("s3 state {id}: {e}")))
    }

    async fn save(
        &self,
        id: &StateId,
        state: &StackState,
        expected_serial: u64,
    ) -> Result<u64, StateError> {
        let key = self.key(id, "json");
        let mut next = state.clone();
        next.serial = expected_serial + 1;
        let body = serde_json::to_vec_pretty(&next)
            .map_err(|e| StateError::Serialization(e.to_string()))?;
        let current = self.get(&key).await?;
        let (found, etag) = match &current {
            Some((bytes, etag)) => {
                let s: StackState = serde_json::from_slice(bytes)
                    .map_err(|e| StateError::Corrupt(format!("s3 state {id}: {e}")))?;
                (s.serial, Some(etag.clone()))
            }
            None => (0, None),
        };
        if found != expected_serial {
            return Err(StateError::Conflict {
                expected: expected_serial,
                found,
            });
        }
        match self
            .put(&key, body, etag.as_deref(), etag.is_none())
            .await?
        {
            PutResult::Done(_) => Ok(next.serial),
            PutResult::PreconditionFailed => {
                // Someone else won between our read and write.
                let now_found = match self.get(&key).await? {
                    Some((b, _)) => {
                        serde_json::from_slice::<StackState>(&b).map_or(found + 1, |s| s.serial)
                    }
                    None => found,
                };
                Err(StateError::Conflict {
                    expected: expected_serial,
                    found: now_found,
                })
            }
        }
    }

    async fn lock(
        &self,
        id: &StateId,
        holder: &LockHolder,
        ttl: Duration,
    ) -> Result<Box<dyn LockGuard>, StateError> {
        let key = self.key(id, "lock");
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let mine = |expires: u64| LockBody {
            holder: holder.clone(),
            expires_at_ms: expires,
        };
        let body = serde_json::to_vec(&mine(now_ms() + ttl_ms))
            .map_err(|e| StateError::Serialization(e.to_string()))?;
        let etag = match self.put(&key, body, None, true).await? {
            PutResult::Done(etag) => etag,
            PutResult::PreconditionFailed => {
                let Some((bytes, etag)) = self.get(&key).await? else {
                    // Released between our two calls: whoever asks next wins; report busy.
                    return Err(StateError::Locked(Box::new(holder.clone())));
                };
                let other: LockBody = serde_json::from_slice(&bytes).unwrap_or(LockBody {
                    holder: LockHolder {
                        op_id: "unknown".into(),
                        operation: "unknown".into(),
                        pid: 0,
                        acquired_at: OffsetDateTime::now_utc(),
                    },
                    expires_at_ms: 0,
                });
                if other.expires_at_ms > now_ms() {
                    return Err(StateError::Locked(Box::new(other.holder)));
                }
                let body = serde_json::to_vec(&mine(now_ms() + ttl_ms))
                    .map_err(|e| StateError::Serialization(e.to_string()))?;
                match self.put(&key, body, Some(&etag), false).await? {
                    PutResult::Done(etag) => etag,
                    PutResult::PreconditionFailed => {
                        return Err(StateError::Locked(Box::new(other.holder)));
                    }
                }
            }
        };
        let etag = Arc::new(Mutex::new(etag));
        let backend = self.clone();
        let renew_key = key.clone();
        let renew_etag = Arc::clone(&etag);
        let renew_holder = holder.clone();
        let heartbeat = tokio::spawn(async move {
            let every = (ttl / 3).max(Duration::from_millis(500));
            loop {
                tokio::time::sleep(every).await;
                let current = renew_etag
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let body = match serde_json::to_vec(&LockBody {
                    holder: renew_holder.clone(),
                    expires_at_ms: now_ms() + ttl_ms,
                }) {
                    Ok(b) => b,
                    Err(_) => return,
                };
                match backend.put(&renew_key, body, Some(&current), false).await {
                    Ok(PutResult::Done(next)) => {
                        *renew_etag.lock().unwrap_or_else(PoisonError::into_inner) = next;
                    }
                    // Lost the lock (taken over) or the store is unreachable: stop renewing.
                    _ => return,
                }
            }
        });
        Ok(Box::new(S3Lock {
            holder: holder.clone(),
            backend: self.clone(),
            key,
            etag,
            heartbeat,
        }))
    }
}

struct S3Lock {
    holder: LockHolder,
    backend: S3Backend,
    key: String,
    etag: Arc<Mutex<String>>,
    heartbeat: tokio::task::JoinHandle<()>,
}

impl LockGuard for S3Lock {
    fn holder(&self) -> &LockHolder {
        &self.holder
    }

    fn simulate_crash(self: Box<Self>) {
        self.heartbeat.abort();
        std::mem::forget(self);
    }
}

impl Drop for S3Lock {
    fn drop(&mut self) {
        self.heartbeat.abort();
        let backend = self.backend.clone();
        let key = self.key.clone();
        let etag = self
            .etag
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return; // no runtime: the TTL will expire the lock
        };
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            // Release synchronously so the next locker does not see a stale lock.
            tokio::task::block_in_place(|| {
                handle.block_on(async { backend.delete(&key, Some(&etag)).await });
            });
        } else {
            handle.spawn(async move { backend.delete(&key, Some(&etag)).await });
        }
    }
}
