// SPDX-License-Identifier: BUSL-1.1
//! The S3 host channel (ADR-0023): a mailbox between the provider (desktop or control plane)
//! and the agent on the host. The provider writes `desired/` objects, the agent answers in
//! `observed/` and proves liveness with `heartbeat.json`. Secrets never travel through it.

use crate::connect::Bound;
use crate::tags::object_name;
use scale0_provider_sdk::{
    ErrorKind, MarkerBase, Observed, OpContext, OwnershipMarker, ProviderError, ResourceKey,
    ResourceSpec,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// A heartbeat older than this means the agent is not running.
pub const HEARTBEAT_STALE_SECS: i64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Intent {
    Apply,
    Delete,
}

/// What the provider wants on the host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Desired {
    pub key: ResourceKey,
    pub intent: Intent,
    pub spec: Option<ResourceSpec>,
    pub spec_hash: String,
    pub marker: OwnershipMarker,
    /// Stable ordering for the agent: dependencies are applied first by the agent itself.
    pub seq: u64,
    /// Runtime secret environment sealed to the host public key (ADR-0027). Ciphertext only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Applied,
    Deleted,
    Failed,
}

/// The agent's answer for one `Desired`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Answer {
    pub key: ResourceKey,
    pub spec_hash: String,
    pub outcome: Outcome,
    pub observed: Option<Observed>,
    /// Typed failure when `outcome == Failed` (kind rendered with the provider-sdk vocabulary).
    pub error: Option<AnswerError>,
    pub at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnswerError {
    pub kind: ErrorKind,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Heartbeat {
    pub at_ms: i64,
    pub agent_version: String,
    /// Cumulative S3 requests this agent process has made (cost measurement, AWS-020).
    #[serde(default)]
    pub s3_puts: u64,
    #[serde(default)]
    pub s3_gets: u64,
    #[serde(default)]
    pub s3_lists: u64,
    /// Agent start, unix ms.
    #[serde(default)]
    pub started_ms: i64,
    /// Whose mailbox this is, so an orphaned mailbox can be reported and swept.
    #[serde(default)]
    pub org_id: String,
    #[serde(default)]
    pub stack_id: String,
    #[serde(default)]
    pub env: String,
    #[serde(default)]
    pub host_key: String,
    /// Base64 X25519 public key the provider seals runtime secrets to (ADR-0027).
    #[serde(default)]
    pub pubkey: String,
}

/// Static facts the agent needs; written to `/etc/scale0/host.json` by user data.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostConfig {
    pub bucket: String,
    pub prefix: String,
    pub host_id: String,
    pub region: String,
    pub org_id: String,
    pub stack_id: String,
    pub env: String,
    /// The `Host` resource key this mailbox belongs to.
    #[serde(default)]
    pub host_key: String,
}

#[must_use]
pub fn now_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(0)
}

/// Identifier of a host's mailbox.
#[must_use]
pub fn host_id(base: &MarkerBase, host: &ResourceKey) -> String {
    object_name(base, "host", host.name(), 63)
}

#[must_use]
pub fn host_root(prefix: &str, host_id: &str) -> String {
    format!("{prefix}/hosts/{host_id}/")
}

#[must_use]
pub fn object_id(key: &ResourceKey) -> String {
    let h = hex::encode(Sha256::digest(key.to_string().as_bytes()));
    format!("{}-{}", key.kind().as_str(), &h[..16])
}

#[must_use]
pub fn desired_key(prefix: &str, host_id: &str, key: &ResourceKey) -> String {
    format!(
        "{}desired/{}.json",
        host_root(prefix, host_id),
        object_id(key)
    )
}

#[must_use]
pub fn answer_key(prefix: &str, host_id: &str, key: &ResourceKey) -> String {
    format!(
        "{}observed/{}.json",
        host_root(prefix, host_id),
        object_id(key)
    )
}

#[must_use]
pub fn heartbeat_key(prefix: &str, host_id: &str) -> String {
    format!("{}heartbeat.json", host_root(prefix, host_id))
}

#[must_use]
pub fn artifact_key(prefix: &str, sha256: &str) -> String {
    format!("{prefix}/artifacts/scale0-host-agent-{sha256}.gz")
}

/// The provider's end of the mailbox, with every call going through the gate.
#[derive(Clone)]
pub struct Channel<'a> {
    pub b: &'a Bound,
    pub bucket: &'a str,
    pub prefix: &'a str,
    pub host_id: String,
}

fn parse<T: for<'de> Deserialize<'de>>(bytes: &[u8], what: &str) -> Result<T, ProviderError> {
    serde_json::from_slice(bytes)
        .map_err(|e| ProviderError::internal(format!("unreadable {what}: {e}")))
}

impl Channel<'_> {
    async fn get(&self, op: &OpContext, key: &str) -> Result<Option<Vec<u8>>, ProviderError> {
        let r = self
            .b
            .gate
            .read(
                op,
                "s3:GetObject",
                self.b
                    .clients
                    .s3
                    .get_object()
                    .bucket(self.bucket)
                    .key(key)
                    .send(),
            )
            .await;
        match r {
            Ok(o) => {
                let bytes = op
                    .guard(async {
                        o.body
                            .collect()
                            .await
                            .map(aws_smithy_types::byte_stream::AggregatedBytes::into_bytes)
                            .map_err(|e| ProviderError::new(ErrorKind::Transient, e.to_string()))
                    })
                    .await?;
                Ok(Some(bytes.to_vec()))
            }
            Err(e) if matches!(e.kind, ErrorKind::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn put(&self, op: &OpContext, key: &str, body: Vec<u8>) -> Result<(), ProviderError> {
        self.b
            .gate
            .write(
                op,
                "s3:PutObject",
                self.b
                    .clients
                    .s3
                    .put_object()
                    .bucket(self.bucket)
                    .key(key)
                    .content_type("application/json")
                    .body(body.into())
                    .send(),
            )
            .await
            .map(|_| ())
    }

    pub async fn put_desired(&self, op: &OpContext, d: &Desired) -> Result<(), ProviderError> {
        let body = serde_json::to_vec(d).map_err(|e| ProviderError::internal(e.to_string()))?;
        self.put(op, &desired_key(self.prefix, &self.host_id, &d.key), body)
            .await
    }

    pub async fn get_desired(
        &self,
        op: &OpContext,
        key: &ResourceKey,
    ) -> Result<Option<Desired>, ProviderError> {
        match self
            .get(op, &desired_key(self.prefix, &self.host_id, key))
            .await?
        {
            Some(b) => Ok(Some(parse(&b, "desired object")?)),
            None => Ok(None),
        }
    }

    pub async fn get_answer(
        &self,
        op: &OpContext,
        key: &ResourceKey,
    ) -> Result<Option<Answer>, ProviderError> {
        match self
            .get(op, &answer_key(self.prefix, &self.host_id, key))
            .await?
        {
            Some(b) => Ok(Some(parse(&b, "observed object")?)),
            None => Ok(None),
        }
    }

    pub async fn heartbeat(&self, op: &OpContext) -> Result<Option<Heartbeat>, ProviderError> {
        match self
            .get(op, &heartbeat_key(self.prefix, &self.host_id))
            .await?
        {
            Some(b) => Ok(Some(parse(&b, "heartbeat")?)),
            None => Ok(None),
        }
    }

    pub async fn agent_alive(&self, op: &OpContext) -> Result<bool, ProviderError> {
        Ok(self
            .heartbeat(op)
            .await?
            .is_some_and(|h| now_ms() - h.at_ms < HEARTBEAT_STALE_SECS * 1000))
    }

    /// Waits for the agent's answer to `spec_hash`. A `Failed` answer becomes its typed error.
    pub async fn wait_answer(
        &self,
        op: &OpContext,
        key: &ResourceKey,
        spec_hash: &str,
        poll: Duration,
    ) -> Result<Answer, ProviderError> {
        loop {
            if let Some(a) = self.get_answer(op, key).await?
                && a.spec_hash == spec_hash
            {
                if a.outcome == Outcome::Failed {
                    let e = a.error.clone().unwrap_or(AnswerError {
                        kind: ErrorKind::Internal,
                        message: "the host agent reported a failure without detail".into(),
                    });
                    return Err(ProviderError::new(e.kind, e.message).for_resource(key));
                }
                return Ok(a);
            }
            op.guard(async {
                tokio::time::sleep(poll).await;
                Ok(())
            })
            .await?;
        }
    }

    /// Removes every object of this host's mailbox (all versions are irrelevant: the
    /// bucket is versioned, so a delete marker is enough for the provider's view).
    pub async fn purge(&self, op: &OpContext) -> Result<(), ProviderError> {
        let root = host_root(self.prefix, &self.host_id);
        let mut token: Option<String> = None;
        loop {
            let page = self
                .b
                .gate
                .read(
                    op,
                    "s3:ListObjectsV2",
                    self.b
                        .clients
                        .s3
                        .list_objects_v2()
                        .bucket(self.bucket)
                        .prefix(&root)
                        .set_continuation_token(token.clone())
                        .send(),
                )
                .await?;
            for o in page.contents() {
                if let Some(k) = o.key() {
                    self.b
                        .gate
                        .write(
                            op,
                            "s3:DeleteObject",
                            self.b
                                .clients
                                .s3
                                .delete_object()
                                .bucket(self.bucket)
                                .key(k)
                                .send(),
                        )
                        .await?;
                }
            }
            token = page.next_continuation_token().map(str::to_string);
            if token.is_none() {
                return Ok(());
            }
        }
    }

    /// Every desired object of this host (discovery).
    pub async fn list_desired(&self, op: &OpContext) -> Result<Vec<Desired>, ProviderError> {
        let root = format!("{}desired/", host_root(self.prefix, &self.host_id));
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let page = self
                .b
                .gate
                .read(
                    op,
                    "s3:ListObjectsV2",
                    self.b
                        .clients
                        .s3
                        .list_objects_v2()
                        .bucket(self.bucket)
                        .prefix(&root)
                        .set_continuation_token(token.clone())
                        .send(),
                )
                .await?;
            for o in page.contents() {
                if let Some(k) = o.key()
                    && let Some(bytes) = self.get(op, k).await?
                {
                    out.push(parse::<Desired>(&bytes, "desired object")?);
                }
            }
            token = page.next_continuation_token().map(str::to_string);
            if token.is_none() {
                return Ok(out);
            }
        }
    }
}

/// Every host mailbox id under the prefix (for discovery of mailbox leaks).
pub async fn list_hosts(
    b: &Bound,
    op: &OpContext,
    bucket: &str,
    prefix: &str,
) -> Result<Vec<String>, ProviderError> {
    let root = format!("{prefix}/hosts/");
    let mut out = Vec::new();
    let mut token: Option<String> = None;
    loop {
        let page = b
            .gate
            .read(
                op,
                "s3:ListObjectsV2",
                b.clients
                    .s3
                    .list_objects_v2()
                    .bucket(bucket)
                    .prefix(&root)
                    .delimiter("/")
                    .set_continuation_token(token.clone())
                    .send(),
            )
            .await?;
        for p in page.common_prefixes() {
            if let Some(id) = p
                .prefix()
                .and_then(|x| x.strip_prefix(&root))
                .map(|x| x.trim_end_matches('/'))
            {
                out.push(id.to_string());
            }
        }
        token = page.next_continuation_token().map(str::to_string);
        if token.is_none() {
            return Ok(out);
        }
    }
}

impl Channel<'_> {
    /// Removes one mailbox object (idempotent).
    pub async fn remove(&self, op: &OpContext, key: &str) -> Result<(), ProviderError> {
        self.b
            .gate
            .write(
                op,
                "s3:DeleteObject",
                self.b
                    .clients
                    .s3
                    .delete_object()
                    .bucket(self.bucket)
                    .key(key)
                    .send(),
            )
            .await
            .map(|_| ())
    }
}
