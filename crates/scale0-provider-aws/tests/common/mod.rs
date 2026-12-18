// SPDX-License-Identifier: BUSL-1.1
//! Live-test plumbing: refuse to run outside the sandbox, bind credentials through `connect`.
#![allow(dead_code, clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use scale0_provider_aws::connect::{Bound, bind};
use scale0_provider_sdk::{
    AuthSpec, Connection, MarkerBase, OpContext, OrgId, ProviderId, StackId, TraceFields,
};
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub const REGION: &str = "us-east-1";

pub struct Live {
    pub bound: Bound,
    pub clients: scale0_provider_aws::connect::Clients,
    pub bucket: String,
}

pub fn op() -> OpContext {
    OpContext {
        cancel: CancellationToken::new(),
        deadline: Instant::now() + Duration::from_secs(120),
        trace: TraceFields {
            stack_id: "live".into(),
            provider: "aws".into(),
            region: REGION.into(),
            op_id: "live-test".into(),
        },
        marker: MarkerBase {
            org_id: OrgId::new("org-live"),
            stack_id: StackId::new("stk-live"),
            env: "default".into(),
        },
        idempotency_token: "live".into(),
    }
}

pub fn connection() -> Connection {
    Connection {
        provider: ProviderId::new("aws"),
        region: REGION.into(),
        auth: AuthSpec::Ambient,
        hosted: false,
    }
}

/// Connect, and refuse unless the identity is the sandbox deployer (the account itself is never
/// hard-coded in the repository).
pub async fn live() -> Live {
    let bucket = std::env::var("SCALE0_SANDBOX_BUCKET")
        .expect("SCALE0_SANDBOX_BUCKET must name the sandbox state bucket (scale0-sandbox-*)");
    assert!(
        bucket.starts_with("scale0-sandbox-"),
        "bucket must be scale0-sandbox-*"
    );
    let bound = bind(&connection(), &op()).await.expect("connect");
    assert!(
        bound.identity.arn.ends_with(":user/scale0-sandbox"),
        "live tests only run as the scale0-sandbox user, not {}",
        bound.identity.arn.split(':').next_back().unwrap_or("?")
    );
    let clients = bound.clients.clone();
    Live {
        bound,
        clients,
        bucket,
    }
}

/// Delete every object under `prefix` (all versions), so tests leave the bucket as they found it.
pub async fn purge_prefix(live: &Live, prefix: &str) {
    let mut token = None;
    loop {
        let out = live
            .clients
            .s3
            .list_object_versions()
            .bucket(&live.bucket)
            .prefix(prefix)
            .set_key_marker(token.take())
            .send()
            .await
            .unwrap();
        let mut ids = Vec::new();
        for v in out.versions() {
            ids.push((
                v.key().unwrap_or_default().to_string(),
                v.version_id().unwrap_or_default().to_string(),
            ));
        }
        for m in out.delete_markers() {
            ids.push((
                m.key().unwrap_or_default().to_string(),
                m.version_id().unwrap_or_default().to_string(),
            ));
        }
        for (k, v) in ids {
            live.clients
                .s3
                .delete_object()
                .bucket(&live.bucket)
                .key(k)
                .version_id(v)
                .send()
                .await
                .unwrap();
        }
        if out.is_truncated() == Some(true) {
            token = out.next_key_marker().map(str::to_string);
        } else {
            break;
        }
    }
}
