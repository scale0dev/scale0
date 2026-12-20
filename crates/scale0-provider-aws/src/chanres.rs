// SPDX-License-Identifier: BUSL-1.1
//! Workload, Store, Volume and Ingress: reconciled on the host through the S3 channel.

use crate::channel::{
    Channel, Desired, Intent, Outcome, answer_key, desired_key, host_id, list_hosts, now_ms,
};
use crate::common::Scope;
use crate::connect::Bound;
use crate::provider::AwsOptions;
use crate::tags::env_hash;
use aws_sdk_ec2::types::{Filter, Instance};
use scale0_provider_sdk::{
    ApplyOutcome, ApplyRequest, Discovered, DiscoveryScope, ErrorKind, MarkerBase, Observed,
    OpContext, ProviderError, ResourceKey, ResourceKind, ResourceRef, ResourceSpec, Status,
    StorePlacement,
};
use std::time::Duration;

const POLL: Duration = Duration::from_secs(2);

fn channel<'a>(
    b: &'a Bound,
    opts: &'a AwsOptions,
    host_id: String,
) -> Result<Channel<'a>, ProviderError> {
    let bucket = opts.channel_bucket.as_deref().ok_or_else(|| {
        ProviderError::new(
            ErrorKind::InvalidSpec,
            "host resources need the channel bucket (AwsOptions::channel_bucket)",
        )
    })?;
    Ok(Channel {
        b,
        bucket,
        prefix: &opts.channel_prefix,
        host_id,
    })
}

/// The host a spec lives on.
fn host_of(op: &OpContext, req: &ApplyRequest) -> Result<String, ProviderError> {
    let missing = || {
        ProviderError::new(
            ErrorKind::InvalidSpec,
            "this resource is not placed on a host",
        )
    };
    match &req.spec {
        ResourceSpec::Workload(w) => w
            .host
            .as_ref()
            .map(|h| host_id(&op.marker, h))
            .ok_or_else(missing),
        ResourceSpec::Store(s) => match &s.placement {
            StorePlacement::OnHost { host } => Ok(host_id(&op.marker, host)),
            StorePlacement::Managed => Err(missing()),
        },
        ResourceSpec::Volume(v) => Ok(host_id(&op.marker, &v.attach_to)),
        ResourceSpec::Ingress(i) => req
            .dependencies
            .get(&i.target)
            .and_then(|o| o.provider_data.value.get("host_id"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(missing),
        _ => Err(missing()),
    }
}

/// Adds the host id to `provider_data` so later calls find the mailbox from the key alone.
fn wrap(mut o: Observed, host_id: &str) -> Observed {
    // The host-side object id is an implementation detail of the on-host runtime; the provider
    // identifies a channel resource by its key, exactly as `discover` does (PRV-005).
    o.external_id = o.key.to_string();
    let inner = o.provider_data.value.clone();
    o.provider_data.value = serde_json::json!({ "host_id": host_id, "inner": inner });
    o
}

pub async fn apply(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    req: &ApplyRequest,
) -> Result<ApplyOutcome, ProviderError> {
    let hid = host_of(op, req)?;
    let ch = channel(b, opts, hid.clone())?;
    if let Some(a) = ch.get_answer(op, &req.key).await? {
        if a.spec_hash == req.spec_hash
            && a.outcome == Outcome::Applied
            && let Some(o) = a.observed
        {
            let o = with_public_url(b, op, &req.key, &hid, wrap(o, &hid)).await?;
            return Ok(ApplyOutcome::new(o));
        }
        // A stale answer (a failure, or another version) must not satisfy later reads.
        ch.remove(op, &answer_key(&opts.channel_prefix, &hid, &req.key))
            .await?;
    }
    let requested = ch
        .get_desired(op, &req.key)
        .await?
        .is_some_and(|d| d.intent == Intent::Apply && d.spec_hash == req.spec_hash);
    if !requested {
        let sealed = seal_for_host(&ch, op, req).await?;
        ch.put_desired(
            op,
            &Desired {
                key: req.key.clone(),
                intent: Intent::Apply,
                spec: Some(req.spec.clone()),
                spec_hash: req.spec_hash.clone(),
                marker: req.marker.clone(),
                seq: u64::try_from(now_ms()).unwrap_or(0),
                sealed,
            },
        )
        .await?;
    }
    // Non-blocking: the host agent converges asynchronously; the engine polls `observe`.
    Ok(ApplyOutcome::new(pending(
        &req.key,
        &req.spec,
        &req.spec_hash,
        &req.marker,
        &hid,
        Status::Creating,
    )))
}

fn pending(
    key: &ResourceKey,
    spec: &ResourceSpec,
    hash: &str,
    marker: &scale0_provider_sdk::OwnershipMarker,
    hid: &str,
    status: Status,
) -> Observed {
    let ports = spec.declared_public_ports();
    Observed {
        key: key.clone(),
        external_id: key.to_string(),
        status,
        spec_hash: hash.to_string(),
        exposure: if ports.is_empty() {
            scale0_provider_sdk::Exposure::Private
        } else {
            scale0_provider_sdk::Exposure::public(ports)
        },
        outputs: scale0_provider_sdk::Outputs::default(),
        provider_data: scale0_provider_sdk::ProviderData {
            schema_version: 1,
            value: serde_json::json!({ "host_id": hid, "inner": null }),
        },
        marker: Some(marker.clone()),
    }
}

/// Which host mailbox holds `key`: from the stored `provider_data`, else by scanning this
/// environment's hosts (state-lost recovery).
async fn locate(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    r: &ResourceRef,
) -> Result<Option<String>, ProviderError> {
    if let Some(h) = r
        .provider_data
        .as_ref()
        .and_then(|d| d.value.get("host_id"))
        .and_then(|v| v.as_str())
    {
        return Ok(Some(h.to_string()));
    }
    let Some(bucket) = opts.channel_bucket.as_deref() else {
        return Ok(None);
    };
    let want = format!("s0-{}-host-", env_hash(&op.marker));
    for id in list_hosts(b, op, bucket, &opts.channel_prefix).await? {
        if !id.starts_with(&want) {
            continue;
        }
        let ch = channel(b, opts, id.clone())?;
        if ch.get_desired(op, &r.key).await?.is_some() || ch.get_answer(op, &r.key).await?.is_some()
        {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// Ingress reports the address a browser can open: the host's public DNS name (AWS-027).
async fn with_public_url(
    b: &Bound,
    op: &OpContext,
    key: &ResourceKey,
    hid: &str,
    mut o: Observed,
) -> Result<Observed, ProviderError> {
    if key.kind() == ResourceKind::Ingress
        && o.status == Status::Ready
        && let Some(i) = host_instance(b, op, key, hid).await?
        && let Some(dns) = i.public_dns_name().filter(|d| !d.is_empty())
    {
        o.outputs
            .endpoints
            .insert("public".into(), format!("http://{dns}"));
    }
    Ok(o)
}

pub async fn observe(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    r: &ResourceRef,
) -> Result<Option<Observed>, ProviderError> {
    let Some(o) = observe_channel(b, op, opts, r).await? else {
        return Ok(None);
    };
    let hid = o
        .provider_data
        .value
        .get("host_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    with_public_url(b, op, &r.key, &hid, o).await.map(Some)
}

async fn observe_channel(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    r: &ResourceRef,
) -> Result<Option<Observed>, ProviderError> {
    let Some(hid) = locate(b, op, opts, r).await? else {
        return Ok(None);
    };
    let ch = channel(b, opts, hid.clone())?;
    let desired = ch.get_desired(op, &r.key).await?;
    let answer = ch.get_answer(op, &r.key).await?;
    let Some(d) = desired else {
        return Ok(match answer {
            Some(a) if a.outcome == Outcome::Applied => a.observed.map(|o| wrap(o, &hid)),
            _ => None,
        });
    };
    let spec = d.spec.clone();
    let matching = answer.filter(|a| a.spec_hash == d.spec_hash);
    Ok(match (d.intent, matching) {
        (Intent::Apply, Some(a)) => match (a.outcome, a.observed) {
            (Outcome::Applied, Some(o)) => Some(wrap(o, &hid)),
            (Outcome::Failed, _) => spec.map(|s| {
                let reason = a
                    .error
                    .map_or_else(|| "apply failed".to_string(), |e| e.message);
                pending(
                    &r.key,
                    &s,
                    &d.spec_hash,
                    &d.marker,
                    &hid,
                    Status::Failed { reason },
                )
            }),
            _ => None,
        },
        (Intent::Apply, None) => {
            spec.map(|s| pending(&r.key, &s, &d.spec_hash, &d.marker, &hid, Status::Creating))
        }
        (Intent::Delete, Some(_)) => None,
        (Intent::Delete, None) => None,
    })
}

/// Filters for the host named `hid`. Not narrowed by resource key: the caller's resource (an
/// ingress, a workload) has its own, and the host never carries it.
fn host_filters(marker: &MarkerBase, key: &ResourceKey, hid: &str) -> Vec<Filter> {
    let scope = Scope {
        key: None,
        ..Scope::of(marker, key)
    };
    let mut f = scope.ec2_filters(None);
    f.push(Filter::builder().name("tag:Name").values(hid).build());
    f.push(
        Filter::builder()
            .name("instance-state-name")
            .set_values(Some(
                ["pending", "running", "stopping", "stopped"]
                    .map(String::from)
                    .to_vec(),
            ))
            .build(),
    );
    f
}

async fn host_instance(
    b: &Bound,
    op: &OpContext,
    key: &ResourceKey,
    hid: &str,
) -> Result<Option<Instance>, ProviderError> {
    let f = host_filters(&op.marker, key, hid);
    let r = b
        .gate
        .read(
            op,
            "ec2:DescribeInstances",
            b.clients
                .ec2
                .describe_instances()
                .set_filters(Some(f))
                .send(),
        )
        .await?;
    Ok(r.reservations()
        .iter()
        .flat_map(|r| r.instances())
        .next()
        .cloned())
}

pub async fn delete(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    r: &ResourceRef,
) -> Result<(), ProviderError> {
    let Some(hid) = locate(b, op, opts, r).await? else {
        return Ok(());
    };
    let ch = channel(b, opts, hid.clone())?;
    let desired = ch.get_desired(op, &r.key).await?;
    let answered = ch.get_answer(op, &r.key).await?;
    let Some(d) = desired.or_else(|| {
        answered.as_ref().map(|_| Desired {
            key: r.key.clone(),
            intent: Intent::Delete,
            spec: None,
            spec_hash: String::new(),
            marker: op.marker.for_resource(&r.key, false),
            seq: 0,
            sealed: None,
        })
    }) else {
        return Ok(());
    };
    if ch.agent_alive(op).await? {
        let hash = format!("delete-{}", now_ms());
        ch.put_desired(
            op,
            &Desired {
                key: r.key.clone(),
                intent: Intent::Delete,
                spec: None,
                spec_hash: hash.clone(),
                marker: d.marker.clone(),
                seq: u64::try_from(now_ms()).unwrap_or(0),
                sealed: None,
            },
        )
        .await?;
        ch.wait_answer(op, &r.key, &hash, POLL).await?;
    } else if host_instance(b, op, &r.key, &hid).await?.is_some() {
        return Err(ProviderError::new(
            ErrorKind::Transient,
            "the host is up but its agent does not answer; cannot remove the resource",
        ));
    }
    ch.remove(op, &desired_key(&opts.channel_prefix, &hid, &r.key))
        .await?;
    ch.remove(op, &answer_key(&opts.channel_prefix, &hid, &r.key))
        .await
}

pub async fn discover(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    scope: &DiscoveryScope,
) -> Result<Vec<Discovered>, ProviderError> {
    discover_where(b, op, opts, &|m| {
        m.org_id == scope.org_id
            && scope.stack_id.as_ref().is_none_or(|s| *s == m.stack_id)
            && scope.env.as_ref().is_none_or(|e| *e == m.env)
    })
    .await
}

pub async fn discover_all(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
) -> Result<Vec<Discovered>, ProviderError> {
    discover_where(b, op, opts, &|_| true).await
}

async fn discover_where(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    select: &(dyn Fn(&scale0_provider_sdk::OwnershipMarker) -> bool + Sync),
) -> Result<Vec<Discovered>, ProviderError> {
    let Some(bucket) = opts.channel_bucket.as_deref() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for id in list_hosts(b, op, bucket, &opts.channel_prefix).await? {
        let ch = channel(b, opts, id.clone())?;
        // A mailbox whose host is gone still names its owner in the heartbeat: report it, so a
        // sweep removes it (an orphaned mailbox is a leak even though S3 objects carry no tags).
        if let Some(hb) = ch.heartbeat(op).await?
            && !hb.host_key.is_empty()
            && let Ok(key) = hb.host_key.parse::<ResourceKey>()
        {
            let marker = scale0_provider_sdk::OwnershipMarker {
                managed_by: scale0_provider_sdk::MANAGED_BY.to_string(),
                org_id: scale0_provider_sdk::OrgId::new(hb.org_id),
                stack_id: scale0_provider_sdk::StackId::new(hb.stack_id),
                env: hb.env,
                resource_key: key.clone(),
                shared_by: Vec::new(),
            };
            if select(&marker) {
                out.push(Discovered {
                    resource: ResourceRef {
                        key,
                        external_id: Some(id.clone()),
                        adopted: false,
                        provider_data: None,
                    },
                    marker,
                    external_id: id.clone(),
                    status: Status::Ready,
                });
            }
        }
        for d in ch.list_desired(op).await? {
            if !select(&d.marker) || d.intent != Intent::Apply {
                continue;
            }
            out.push(Discovered {
                resource: ResourceRef {
                    key: d.key.clone(),
                    external_id: Some(d.key.to_string()),
                    adopted: false,
                    provider_data: Some(scale0_provider_sdk::ProviderData {
                        schema_version: 1,
                        value: serde_json::json!({ "host_id": id }),
                    }),
                },
                marker: d.marker.clone(),
                external_id: d.key.to_string(),
                status: Status::Ready,
            });
        }
    }
    let _: Option<&ResourceKey> = None;
    Ok(out)
}

/// Seal the request's runtime secrets to the host's public key (ADR-0027). The host must be alive and
/// have published its key; otherwise the apply fails as transient so the engine retries once the
/// agent is up. Nothing is written in plaintext.
async fn seal_for_host(
    ch: &Channel<'_>,
    op: &OpContext,
    req: &ApplyRequest,
) -> Result<Option<String>, ProviderError> {
    if req.runtime_secrets.is_empty() {
        return Ok(None);
    }
    let key = ch
        .heartbeat(op)
        .await?
        .map(|h| h.pubkey)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| {
            ProviderError::new(
                scale0_provider_sdk::ErrorKind::Transient,
                "the host agent has not published its key yet",
            )
        })?;
    crate::sealed::seal(&key, &req.runtime_secrets)
        .map(Some)
        .map_err(|e| ProviderError::new(scale0_provider_sdk::ErrorKind::Internal, e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use scale0_provider_sdk::{OrgId, StackId};

    #[test]
    fn aws027_the_host_is_found_from_another_resources_key() {
        let marker = MarkerBase {
            org_id: OrgId::new("org-1"),
            stack_id: StackId::new("stk-1"),
            env: "dev".into(),
        };
        let key = ResourceKey::new(ResourceKind::Ingress, "web");
        let filters = host_filters(&marker, &key, "s0-abc-host-primary");
        assert!(
            filters
                .iter()
                .all(|f| !f.values().contains(&key.to_string())),
            "the ingress key must not narrow the instance lookup"
        );
        assert!(
            filters.iter().any(|f| f.name() == Some("tag:Name")
                && f.values() == ["s0-abc-host-primary".to_string()])
        );
    }
}
