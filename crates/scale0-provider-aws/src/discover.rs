// SPDX-License-Identifier: BUSL-1.1
//! Discovery: every scale0-marked object in the account/region, found by per-service
//! describes with tag filters (authoritative) and grouped by the resource that owns it
//! (ENG-03 AWS §7). Types scale0 never creates on purpose (NAT gateways, addresses,
//! volumes, interfaces, snapshots) are scanned too, because they are the classic leaks.

use crate::common::{Scope, tags_to_map};
use crate::connect::Bound;
use crate::registry;
use crate::tags::marker_from_tags;
use aws_sdk_ec2::types::Filter;
use scale0_provider_sdk::{
    Discovered, DiscoveryScope, OpContext, OwnershipMarker, ProviderError, ResourceRef, Status,
};
use std::collections::BTreeMap;

/// One AWS object with its tags.
#[derive(Debug, Clone)]
pub struct Object {
    pub service: &'static str,
    pub kind: &'static str,
    pub id: String,
    pub tags: BTreeMap<String, String>,
}

fn scope_of(s: &DiscoveryScope) -> Scope {
    Scope {
        org: Some(s.org_id.as_str().to_string()),
        stack: s.stack_id.as_ref().map(|x| x.as_str().to_string()),
        env: s.env.clone(),
        key: None,
    }
}

/// All objects in scope, across services.
#[allow(clippy::too_many_lines)]
pub async fn objects(
    b: &Bound,
    op: &OpContext,
    scope: &Scope,
    registry: bool,
) -> Result<Vec<Object>, ProviderError> {
    let ec2 = &b.clients.ec2;
    let g = &b.gate;
    let f = || Some(scope.ec2_filters(None));
    let mut out: Vec<Object> = Vec::new();
    let mut push = |kind: &'static str, id: Option<&str>, tags: &[aws_sdk_ec2::types::Tag]| {
        if let Some(id) = id {
            out.push(Object {
                service: "ec2",
                kind,
                id: id.to_string(),
                tags: tags_to_map(tags),
            });
        }
    };

    let r = g
        .read(
            op,
            "ec2:DescribeVpcs",
            ec2.describe_vpcs().set_filters(f()).send(),
        )
        .await?;
    for x in r.vpcs() {
        push("vpc", x.vpc_id(), x.tags());
    }
    let r = g
        .read(
            op,
            "ec2:DescribeSubnets",
            ec2.describe_subnets().set_filters(f()).send(),
        )
        .await?;
    for x in r.subnets() {
        push("subnet", x.subnet_id(), x.tags());
    }
    let r = g
        .read(
            op,
            "ec2:DescribeInternetGateways",
            ec2.describe_internet_gateways().set_filters(f()).send(),
        )
        .await?;
    for x in r.internet_gateways() {
        push("internet-gateway", x.internet_gateway_id(), x.tags());
    }
    let r = g
        .read(
            op,
            "ec2:DescribeRouteTables",
            ec2.describe_route_tables().set_filters(f()).send(),
        )
        .await?;
    for x in r.route_tables() {
        push("route-table", x.route_table_id(), x.tags());
    }
    let r = g
        .read(
            op,
            "ec2:DescribeSecurityGroups",
            ec2.describe_security_groups().set_filters(f()).send(),
        )
        .await?;
    for x in r.security_groups() {
        push("security-group", x.group_id(), x.tags());
    }
    let mut live = scope.ec2_filters(None);
    live.push(
        Filter::builder()
            .name("instance-state-name")
            .set_values(Some(
                ["pending", "running", "stopping", "stopped", "shutting-down"]
                    .map(String::from)
                    .to_vec(),
            ))
            .build(),
    );
    let r = g
        .read(
            op,
            "ec2:DescribeInstances",
            ec2.describe_instances().set_filters(Some(live)).send(),
        )
        .await?;
    for x in r.reservations().iter().flat_map(|r| r.instances()) {
        push("instance", x.instance_id(), x.tags());
    }
    let r = g
        .read(
            op,
            "ec2:DescribeVolumes",
            ec2.describe_volumes().set_filters(f()).send(),
        )
        .await?;
    for x in r.volumes() {
        push("volume", x.volume_id(), x.tags());
    }
    let r = g
        .read(
            op,
            "ec2:DescribeNetworkInterfaces",
            ec2.describe_network_interfaces().set_filters(f()).send(),
        )
        .await?;
    for x in r.network_interfaces() {
        push("network-interface", x.network_interface_id(), x.tag_set());
    }
    let r = g
        .read(
            op,
            "ec2:DescribeAddresses",
            ec2.describe_addresses().set_filters(f()).send(),
        )
        .await?;
    for x in r.addresses() {
        push("elastic-ip", x.allocation_id(), x.tags());
    }
    let r = g
        .read(
            op,
            "ec2:DescribeNatGateways",
            ec2.describe_nat_gateways().set_filter(f()).send(),
        )
        .await?;
    for x in r.nat_gateways() {
        let gone = matches!(
            x.state(),
            Some(aws_sdk_ec2::types::NatGatewayState::Deleted)
        );
        if !gone {
            push("nat-gateway", x.nat_gateway_id(), x.tags());
        }
    }
    let r = g
        .read(
            op,
            "ec2:DescribeSnapshots",
            ec2.describe_snapshots()
                .owner_ids("self")
                .set_filters(f())
                .send(),
        )
        .await?;
    for x in r.snapshots() {
        push("snapshot", x.snapshot_id(), x.tags());
    }

    let repos = crate::capability::optional(registry::list(b, op, scope).await, registry)?;
    for (name, tags) in repos {
        out.push(Object {
            service: "ecr",
            kind: "repository",
            id: name,
            tags,
        });
    }
    out.extend(crate::iam::list(b, op, scope).await?);
    Ok(out)
}

/// Group objects by the scale0 resource they belong to.
#[must_use]
pub fn group(objs: Vec<Object>) -> Vec<Discovered> {
    let mut groups: BTreeMap<String, (OwnershipMarker, Vec<Object>)> = BTreeMap::new();
    for o in objs {
        let Some(m) = marker_from_tags(&o.tags) else {
            continue;
        };
        let id = format!(
            "{}/{}/{}/{}",
            m.org_id.as_str(),
            m.stack_id.as_str(),
            m.env,
            m.resource_key
        );
        groups
            .entry(id)
            .or_insert_with(|| (m, Vec::new()))
            .1
            .push(o);
    }
    groups
        .into_values()
        .map(|(marker, mut members)| {
            // The primary object names the resource; orphaned children still report.
            members.sort_by_key(|o| match o.kind {
                "instance" | "repository" | "vpc" | "service" | "database" | "load-balancer" => 0,
                _ => 1,
            });
            let external_id = members.first().map(|o| o.id.clone()).unwrap_or_default();
            Discovered {
                resource: ResourceRef {
                    key: marker.resource_key.clone(),
                    external_id: Some(external_id.clone()),
                    adopted: false,
                    provider_data: None,
                },
                marker,
                external_id,
                status: Status::Ready,
            }
        })
        .collect()
}

pub async fn discover(
    b: &Bound,
    op: &OpContext,
    scope: &DiscoveryScope,
    registry: bool,
) -> Result<Vec<Discovered>, ProviderError> {
    let scope = scope_of(scope);
    let mut found = objects(b, op, &scope, registry).await?;
    found.extend(Box::pin(crate::managed::objects(b, op, &scope)).await?);
    Ok(group(found))
}

/// Everything scale0-managed in the account/region, whatever its tenant (sweeps, leak reports).
pub async fn discover_all(
    b: &Bound,
    op: &OpContext,
    registry: bool,
) -> Result<Vec<Discovered>, ProviderError> {
    Ok(group(objects(b, op, &Scope::default(), registry).await?))
}
