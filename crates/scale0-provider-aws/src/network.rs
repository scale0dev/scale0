// SPDX-License-Identifier: BUSL-1.1
//! `Network` → VPC + internet gateway + public route table + two public subnets + host
//! security group (ENG-03 AWS §5.1). A `multi_zone` (prod) network adds two private subnets,
//! one NAT gateway with its elastic IP, the security group the tasks share and the cluster they
//! run in (ENG-12 §1); eco never pays for any of it.
//!
//! Every object is found by its scale0 tags, never by a stored id, so an `apply` that
//! died half-way converges and `delete` also removes orphans.

use crate::common::{
    PROVIDER_DATA_VERSION, Scope, TAG_PART, TAG_SPEC_HASH, ec2_tags, ignore_not_found,
    retry_dependency, tag_spec, tags_to_map,
};
use crate::connect::Bound;
use crate::tags::{marker_from_tags, marker_tags, object_name};
use aws_sdk_ec2::types::{
    DomainType, Filter, IpPermission, IpRange, NatGateway, NatGatewayState, ResourceType,
    RouteTable, SecurityGroup, Subnet, UserIdGroupPair, Vpc,
};
use scale0_provider_sdk::{
    ApplyOutcome, ApplyRequest, ErrorKind, Exposure, MarkerBase, NetworkSpec, Observed, OpContext,
    Outputs, ProviderData, ProviderError, ResourceKey, Status,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

const SUBNET_PARTS: [&str; 2] = ["subnet-a", "subnet-b"];
const PRIVATE_PARTS: [&str; 2] = ["priv-a", "priv-b"];

/// What the `Host` needs from its network, carried in `provider_data`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkData {
    pub vpc_id: String,
    pub cidr: String,
    pub igw_id: String,
    pub route_table_id: String,
    pub security_group_id: String,
    /// `(subnet id, availability zone)` in preference order.
    pub subnets: Vec<(String, String)>,
    /// Prod only: subnets without a route from the internet.
    #[serde(default)]
    pub private_subnets: Vec<(String, String)>,
    /// Prod only: the group every task of the stack carries.
    #[serde(default)]
    pub tasks_security_group_id: Option<String>,
    /// Prod only.
    #[serde(default)]
    pub cluster: Option<String>,
}

/// Everything currently found for one network, possibly partial.
#[derive(Debug, Default)]
pub struct Found {
    pub vpc: Option<Vpc>,
    pub igws: Vec<String>,
    pub route_tables: Vec<RouteTable>,
    pub subnets: Vec<Subnet>,
    pub groups: Vec<SecurityGroup>,
    pub nats: Vec<NatGateway>,
    pub eips: Vec<String>,
    pub cluster: Option<String>,
}

impl Found {
    fn is_empty(&self) -> bool {
        self.vpc.is_none()
            && self.igws.is_empty()
            && self.route_tables.is_empty()
            && self.subnets.is_empty()
            && self.groups.is_empty()
            && self.nats.is_empty()
            && self.eips.is_empty()
            && self.cluster.is_none()
    }
}

fn part_of(tags: &[aws_sdk_ec2::types::Tag]) -> Option<String> {
    tags_to_map(tags).get(TAG_PART).cloned()
}

/// The cluster of a network is named after it, so it is found without a tag query.
#[must_use]
pub fn cluster_name(base: &MarkerBase) -> String {
    object_name(base, "ecs", "stack", 255)
}

async fn find_cluster(
    b: &Bound,
    op: &OpContext,
    name: &str,
) -> Result<Option<String>, ProviderError> {
    let r = b
        .gate
        .read(
            op,
            "ecs:DescribeClusters",
            b.clients.ecs.describe_clusters().clusters(name).send(),
        )
        .await;
    match r {
        Ok(o) => Ok(o
            .clusters()
            .iter()
            .find(|c| c.status() == Some("ACTIVE"))
            .and_then(|c| c.cluster_name())
            .map(str::to_string)),
        // A connection without the `containers` capability cannot have created one.
        Err(e) if matches!(e.kind, ErrorKind::PermissionDenied { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

pub async fn find(
    b: &Bound,
    op: &OpContext,
    scope: &Scope,
    cluster: &str,
) -> Result<Found, ProviderError> {
    let ec2 = &b.clients.ec2;
    let vpcs = b
        .gate
        .read(
            op,
            "ec2:DescribeVpcs",
            ec2.describe_vpcs()
                .set_filters(Some(scope.ec2_filters(Some("vpc"))))
                .send(),
        )
        .await?;
    let igws = b
        .gate
        .read(
            op,
            "ec2:DescribeInternetGateways",
            ec2.describe_internet_gateways()
                .set_filters(Some(scope.ec2_filters(Some("igw"))))
                .send(),
        )
        .await?;
    let rtbs = b
        .gate
        .read(
            op,
            "ec2:DescribeRouteTables",
            ec2.describe_route_tables()
                .set_filters(Some(scope.ec2_filters(None)))
                .send(),
        )
        .await?;
    let subnets = b
        .gate
        .read(
            op,
            "ec2:DescribeSubnets",
            ec2.describe_subnets()
                .set_filters(Some(scope.ec2_filters(None)))
                .send(),
        )
        .await?;
    let groups = b
        .gate
        .read(
            op,
            "ec2:DescribeSecurityGroups",
            ec2.describe_security_groups()
                .set_filters(Some(scope.ec2_filters(None)))
                .send(),
        )
        .await?;
    let nats = b
        .gate
        .read(
            op,
            "ec2:DescribeNatGateways",
            ec2.describe_nat_gateways()
                .set_filter(Some(scope.ec2_filters(Some("nat"))))
                .send(),
        )
        .await?;
    let eips = b
        .gate
        .read(
            op,
            "ec2:DescribeAddresses",
            ec2.describe_addresses()
                .set_filters(Some(scope.ec2_filters(Some("eip"))))
                .send(),
        )
        .await?;
    Ok(Found {
        cluster: find_cluster(b, op, cluster).await?,
        nats: nats
            .nat_gateways()
            .iter()
            .filter(|n| {
                !matches!(
                    n.state(),
                    Some(NatGatewayState::Deleted | NatGatewayState::Failed)
                )
            })
            .cloned()
            .collect(),
        eips: eips
            .addresses()
            .iter()
            .filter_map(|a| a.allocation_id().map(str::to_string))
            .collect(),
        vpc: vpcs.vpcs().first().cloned(),
        igws: igws
            .internet_gateways()
            .iter()
            .filter_map(|g| g.internet_gateway_id().map(str::to_string))
            .collect(),
        route_tables: rtbs.route_tables().to_vec(),
        subnets: subnets.subnets().to_vec(),
        groups: groups.security_groups().to_vec(),
    })
}

/// `(subnet id, zone)` of the subnets whose part is one of `parts`, in part order.
fn subnets_of(f: &Found, parts: &[&str]) -> Vec<(String, String)> {
    let mut v: Vec<(String, String, String)> = f
        .subnets
        .iter()
        .filter_map(|s| {
            let part = part_of(s.tags())?;
            parts.contains(&part.as_str()).then_some(())?;
            Some((
                part,
                s.subnet_id()?.to_string(),
                s.availability_zone()?.to_string(),
            ))
        })
        .collect();
    v.sort();
    v.into_iter().map(|(_, id, az)| (id, az)).collect()
}

fn table_of<'a>(f: &'a Found, part: &str) -> Option<&'a RouteTable> {
    f.route_tables
        .iter()
        .find(|r| part_of(r.tags()).as_deref() == Some(part))
}

fn group_of<'a>(f: &'a Found, part: &str) -> Option<&'a SecurityGroup> {
    f.groups
        .iter()
        .find(|g| part_of(g.tags()).as_deref() == Some(part))
}

fn data_of(f: &Found) -> Option<NetworkData> {
    let vpc = f.vpc.as_ref()?;
    let subnets = subnets_of(f, &SUBNET_PARTS);
    if subnets.len() != SUBNET_PARTS.len() {
        return None;
    }
    Some(NetworkData {
        vpc_id: vpc.vpc_id()?.to_string(),
        cidr: vpc.cidr_block()?.to_string(),
        igw_id: f.igws.first()?.clone(),
        route_table_id: table_of(f, "rtb")?.route_table_id()?.to_string(),
        security_group_id: group_of(f, "sg")?.group_id()?.to_string(),
        subnets,
        private_subnets: subnets_of(f, &PRIVATE_PARTS),
        tasks_security_group_id: group_of(f, "sg-tasks")
            .and_then(|g| g.group_id())
            .map(str::to_string),
        cluster: f.cluster.clone(),
    })
}

fn observed(key: &ResourceKey, f: &Found) -> Option<Observed> {
    let vpc = f.vpc.as_ref()?;
    let tags = tags_to_map(vpc.tags());
    let data = data_of(f);
    let converged = data.is_some() && tags.contains_key(TAG_SPEC_HASH);
    let value = data
        .as_ref()
        .and_then(|d| serde_json::to_value(d).ok())
        .unwrap_or(serde_json::Value::Null);
    Some(Observed {
        key: key.clone(),
        external_id: vpc.vpc_id().unwrap_or_default().to_string(),
        status: if converged {
            Status::Ready
        } else {
            Status::Creating
        },
        spec_hash: tags.get(TAG_SPEC_HASH).cloned().unwrap_or_default(),
        exposure: Exposure::Private,
        outputs: Outputs::default(),
        provider_data: ProviderData {
            schema_version: PROVIDER_DATA_VERSION,
            value,
        },
        marker: marker_from_tags(&tags),
    })
}

pub async fn observe(
    b: &Bound,
    op: &OpContext,
    scope: &Scope,
    key: &ResourceKey,
) -> Result<Option<Observed>, ProviderError> {
    let f = find(b, op, scope, &cluster_name(&op.marker)).await?;
    Ok(observed(key, &f))
}

/// `(network address, prefix length)` of an IPv4 CIDR.
fn parse_cidr(c: &str) -> Option<(u32, u8)> {
    let (ip, p) = c.split_once('/')?;
    let prefix: u8 = p.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mut n = 0u32;
    let mut count = 0;
    for part in ip.split('.') {
        n = (n << 8) | u32::from(part.parse::<u8>().ok()?);
        count += 1;
    }
    (count == 4).then_some((n, prefix))
}

fn overlaps(a: (u32, u8), b: (u32, u8)) -> bool {
    let p = a.1.min(b.1);
    let mask = if p == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(p))
    };
    (a.0 & mask) == (b.0 & mask)
}

fn fmt_cidr(net: u32, prefix: u8) -> String {
    format!(
        "{}.{}.{}.{}/{prefix}",
        net >> 24,
        (net >> 16) & 255,
        (net >> 8) & 255,
        net & 255
    )
}

/// Picks `10.N.0.0/16` that overlaps no VPC in the region, starting from a hash of
/// the environment so concurrent environments rarely contend.
async fn pick_cidr(b: &Bound, op: &OpContext, seed: &str) -> Result<String, ProviderError> {
    let all = b
        .gate
        .read(op, "ec2:DescribeVpcs", b.clients.ec2.describe_vpcs().send())
        .await?;
    let used: Vec<(u32, u8)> = all
        .vpcs()
        .iter()
        .flat_map(|v| {
            let mut c: Vec<&str> = v.cidr_block().into_iter().collect();
            c.extend(
                v.cidr_block_association_set()
                    .iter()
                    .filter_map(|a| a.cidr_block()),
            );
            c
        })
        .filter_map(parse_cidr)
        .collect();
    let start = seed
        .bytes()
        .fold(7u32, |h, c| h.wrapping_mul(31).wrapping_add(u32::from(c)))
        % 200;
    for i in 0..200u32 {
        let second = 16 + ((start + i) % 200);
        let net = (10u32 << 24) | (second << 16);
        if !used.iter().any(|u| overlaps(*u, (net, 16))) {
            return Ok(fmt_cidr(net, 16));
        }
    }
    Err(ProviderError::new(
        ErrorKind::QuotaExceeded {
            quota: "free private address space".into(),
            hint_url: None,
        },
        "no collision-free 10.x.0.0/16 range is left in this region",
    ))
}

fn subnet_cidrs(vpc_cidr: &str) -> Result<Vec<String>, ProviderError> {
    let (net, prefix) = parse_cidr(vpc_cidr)
        .filter(|(_, p)| *p <= 22)
        .ok_or_else(|| {
            ProviderError::new(
                ErrorKind::InvalidSpec,
                "network cidr must be IPv4 with a prefix of /22 or larger",
            )
        })?;
    let _ = prefix;
    Ok((0..SUBNET_PARTS.len() as u32)
        .map(|i| fmt_cidr(net + i * 256, 24))
        .collect())
}

fn part_tags(req: &ApplyRequest, name: &str, part: &str) -> BTreeMap<String, String> {
    let mut t = marker_tags(&req.marker, name);
    t.insert(TAG_PART.to_string(), part.to_string());
    t
}

#[allow(clippy::too_many_lines)]
pub async fn apply(
    b: &Bound,
    op: &OpContext,
    scope: &Scope,
    req: &ApplyRequest,
    spec: &NetworkSpec,
) -> Result<ApplyOutcome, ProviderError> {
    let ec2 = &b.clients.ec2;
    let g = &b.gate;
    let cluster = cluster_name(&op.marker);
    let f = find(b, op, scope, &cluster).await?;

    // VPC
    let vpc_name = object_name(&op.marker, "vpc", &spec.name, 63);
    let (vpc_id, vpc_cidr) = if let Some(v) = &f.vpc {
        let existing = v.cidr_block().unwrap_or_default().to_string();
        if let Some(want) = &spec.cidr
            && *want != existing
        {
            return Err(ProviderError::new(
                ErrorKind::InvalidSpec,
                "network cidr is immutable; replace the network to change it",
            ));
        }
        (v.vpc_id().unwrap_or_default().to_string(), existing)
    } else {
        let cidr = match &spec.cidr {
            Some(c) => c.clone(),
            None => pick_cidr(b, op, &vpc_name).await?,
        };
        let out = g
            .write(
                op,
                "ec2:CreateVpc",
                ec2.create_vpc()
                    .cidr_block(&cidr)
                    .tag_specifications(tag_spec(
                        ResourceType::Vpc,
                        &part_tags(req, &vpc_name, "vpc"),
                    ))
                    .send(),
            )
            .await?;
        let id = out
            .vpc()
            .and_then(|v| v.vpc_id())
            .ok_or_else(|| ProviderError::internal("CreateVpc returned no id"))?
            .to_string();
        (id, cidr)
    };
    g.write(
        op,
        "ec2:ModifyVpcAttribute",
        ec2.modify_vpc_attribute()
            .vpc_id(&vpc_id)
            .enable_dns_hostnames(
                aws_sdk_ec2::types::AttributeBooleanValue::builder()
                    .value(true)
                    .build(),
            )
            .send(),
    )
    .await?;

    // Internet gateway
    let igw_id = if let Some(id) = f.igws.first() {
        id.clone()
    } else {
        let out = g
            .write(
                op,
                "ec2:CreateInternetGateway",
                ec2.create_internet_gateway()
                    .tag_specifications(tag_spec(
                        ResourceType::InternetGateway,
                        &part_tags(req, &object_name(&op.marker, "igw", &spec.name, 63), "igw"),
                    ))
                    .send(),
            )
            .await?;
        out.internet_gateway()
            .and_then(|i| i.internet_gateway_id())
            .ok_or_else(|| ProviderError::internal("CreateInternetGateway returned no id"))?
            .to_string()
    };
    let attached = g
        .read(
            op,
            "ec2:DescribeInternetGateways",
            ec2.describe_internet_gateways()
                .internet_gateway_ids(&igw_id)
                .send(),
        )
        .await?
        .internet_gateways()
        .iter()
        .flat_map(|i| i.attachments())
        .any(|a| a.vpc_id() == Some(vpc_id.as_str()));
    if !attached {
        let r = g
            .write(
                op,
                "ec2:AttachInternetGateway",
                ec2.attach_internet_gateway()
                    .internet_gateway_id(&igw_id)
                    .vpc_id(&vpc_id)
                    .send(),
            )
            .await;
        // A concurrent retry may have attached it already.
        if let Err(e) = r
            && !matches!(e.kind, ErrorKind::Conflict)
        {
            return Err(e);
        }
    }

    // Route table with the default route through the gateway
    let rtb = if let Some(r) = table_of(&f, "rtb") {
        r.clone()
    } else {
        let out = g
            .write(
                op,
                "ec2:CreateRouteTable",
                ec2.create_route_table()
                    .vpc_id(&vpc_id)
                    .tag_specifications(tag_spec(
                        ResourceType::RouteTable,
                        &part_tags(req, &object_name(&op.marker, "rtb", &spec.name, 63), "rtb"),
                    ))
                    .send(),
            )
            .await?;
        out.route_table()
            .cloned()
            .ok_or_else(|| ProviderError::internal("CreateRouteTable returned no table"))?
    };
    let rtb_id = rtb.route_table_id().unwrap_or_default().to_string();
    let default_route = rtb
        .routes()
        .iter()
        .find(|r| r.destination_cidr_block() == Some("0.0.0.0/0"));
    match default_route {
        Some(r) if r.gateway_id() == Some(igw_id.as_str()) => {}
        Some(_) => {
            g.write(
                op,
                "ec2:ReplaceRoute",
                ec2.replace_route()
                    .route_table_id(&rtb_id)
                    .destination_cidr_block("0.0.0.0/0")
                    .gateway_id(&igw_id)
                    .send(),
            )
            .await?;
        }
        None => {
            g.write(
                op,
                "ec2:CreateRoute",
                ec2.create_route()
                    .route_table_id(&rtb_id)
                    .destination_cidr_block("0.0.0.0/0")
                    .gateway_id(&igw_id)
                    .send(),
            )
            .await?;
        }
    }

    // Subnets in two availability zones
    let zones = g
        .read(
            op,
            "ec2:DescribeAvailabilityZones",
            ec2.describe_availability_zones()
                .filters(Filter::builder().name("state").values("available").build())
                .filters(
                    Filter::builder()
                        .name("zone-type")
                        .values("availability-zone")
                        .build(),
                )
                .send(),
        )
        .await?;
    let mut zone_names: Vec<String> = zones
        .availability_zones()
        .iter()
        .filter_map(|z| z.zone_name().map(str::to_string))
        .collect();
    zone_names.sort();
    if zone_names.len() < SUBNET_PARTS.len() {
        return Err(ProviderError::new(
            ErrorKind::Unsupported,
            "the region has fewer than two availability zones",
        ));
    }
    let cidrs = subnet_cidrs(&vpc_cidr)?;
    for (i, part) in SUBNET_PARTS.iter().enumerate() {
        let existing = f
            .subnets
            .iter()
            .find(|s| tags_to_map(s.tags()).get(TAG_PART).map(String::as_str) == Some(*part));
        let subnet_id = if let Some(s) = existing {
            s.subnet_id().unwrap_or_default().to_string()
        } else {
            let zone = zone_names.get(i).cloned().unwrap_or_default();
            let cidr = cidrs.get(i).cloned().unwrap_or_default();
            let out = g
                .write(
                    op,
                    "ec2:CreateSubnet",
                    ec2.create_subnet()
                        .vpc_id(&vpc_id)
                        .cidr_block(cidr)
                        .availability_zone(zone)
                        .tag_specifications(tag_spec(
                            ResourceType::Subnet,
                            &part_tags(req, &object_name(&op.marker, part, &spec.name, 63), part),
                        ))
                        .send(),
                )
                .await?;
            out.subnet()
                .and_then(|s| s.subnet_id())
                .ok_or_else(|| ProviderError::internal("CreateSubnet returned no id"))?
                .to_string()
        };
        g.write(
            op,
            "ec2:ModifySubnetAttribute",
            ec2.modify_subnet_attribute()
                .subnet_id(&subnet_id)
                .map_public_ip_on_launch(
                    aws_sdk_ec2::types::AttributeBooleanValue::builder()
                        .value(true)
                        .build(),
                )
                .send(),
        )
        .await?;
        let associated = rtb
            .associations()
            .iter()
            .any(|a| a.subnet_id() == Some(subnet_id.as_str()));
        if !associated {
            g.write(
                op,
                "ec2:AssociateRouteTable",
                ec2.associate_route_table()
                    .route_table_id(&rtb_id)
                    .subnet_id(&subnet_id)
                    .send(),
            )
            .await?;
        }
    }

    // Security group: only the proxy ports are reachable from the internet.
    let sg = if let Some(s) = group_of(&f, "sg") {
        s.clone()
    } else {
        let name = object_name(&op.marker, "sg", &spec.name, 255);
        let out = g
            .write(
                op,
                "ec2:CreateSecurityGroup",
                ec2.create_security_group()
                    .group_name(&name)
                    .description("scale0 host: HTTP and HTTPS only")
                    .vpc_id(&vpc_id)
                    .tag_specifications(tag_spec(
                        ResourceType::SecurityGroup,
                        &part_tags(req, &name, "sg"),
                    ))
                    .send(),
            )
            .await?;
        let id = out
            .group_id()
            .ok_or_else(|| ProviderError::internal("CreateSecurityGroup returned no id"))?
            .to_string();
        g.read(
            op,
            "ec2:DescribeSecurityGroups",
            ec2.describe_security_groups().group_ids(&id).send(),
        )
        .await?
        .security_groups()
        .first()
        .cloned()
        .ok_or_else(|| ProviderError::internal("created security group not visible"))?
    };
    let sg_id = sg.group_id().unwrap_or_default().to_string();
    let open = |port: i32| {
        sg.ip_permissions().iter().any(|p| {
            p.from_port() == Some(port)
                && p.to_port() == Some(port)
                && p.ip_ranges()
                    .iter()
                    .any(|r| r.cidr_ip() == Some("0.0.0.0/0"))
        })
    };
    let missing: Vec<IpPermission> = [80, 443]
        .into_iter()
        .filter(|p| !open(*p))
        .map(|p| {
            IpPermission::builder()
                .ip_protocol("tcp")
                .from_port(p)
                .to_port(p)
                .ip_ranges(IpRange::builder().cidr_ip("0.0.0.0/0").build())
                .build()
        })
        .collect();
    if !missing.is_empty() {
        let r = g
            .write(
                op,
                "ec2:AuthorizeSecurityGroupIngress",
                ec2.authorize_security_group_ingress()
                    .group_id(&sg_id)
                    .set_ip_permissions(Some(missing))
                    .send(),
            )
            .await;
        if let Err(e) = r
            && !matches!(e.kind, ErrorKind::Conflict)
        {
            return Err(e);
        }
    }

    if spec.multi_zone {
        let public_a = find(b, op, scope, &cluster)
            .await
            .map(|f| subnets_of(&f, &SUBNET_PARTS))?;
        Box::pin(apply_private(
            b,
            op,
            req,
            spec,
            &Private {
                vpc_id: &vpc_id,
                vpc_cidr: &vpc_cidr,
                zones: &zone_names,
                public_subnet: public_a.first().map(|(id, _)| id.as_str()),
                cluster: &cluster,
            },
            &f,
        ))
        .await?;
    }

    // Commit point: the spec hash tag marks the network fully converged.
    let mut commit = BTreeMap::new();
    commit.insert(TAG_SPEC_HASH.to_string(), req.spec_hash.clone());
    g.write(
        op,
        "ec2:CreateTags",
        ec2.create_tags()
            .resources(&vpc_id)
            .set_tags(Some(ec2_tags(&commit)))
            .send(),
    )
    .await?;

    let f = find(b, op, scope, &cluster).await?;
    observed(&req.key, &f)
        .map(ApplyOutcome::new)
        .ok_or_else(|| ProviderError::internal("network vanished right after apply"))
}

/// What the private tier of a prod network builds on.
struct Private<'a> {
    vpc_id: &'a str,
    vpc_cidr: &'a str,
    zones: &'a [String],
    public_subnet: Option<&'a str>,
    cluster: &'a str,
}

async fn pause(op: &OpContext, secs: u64) -> Result<(), ProviderError> {
    op.check()?;
    op.guard(async {
        tokio::time::sleep(Duration::from_secs(secs)).await;
        Ok(())
    })
    .await
}

async fn nat_state(
    b: &Bound,
    op: &OpContext,
    id: &str,
) -> Result<Option<NatGatewayState>, ProviderError> {
    let r = b
        .gate
        .read(
            op,
            "ec2:DescribeNatGateways",
            b.clients
                .ec2
                .describe_nat_gateways()
                .nat_gateway_ids(id)
                .send(),
        )
        .await;
    match r {
        Ok(o) => Ok(o.nat_gateways().first().and_then(|n| n.state().cloned())),
        Err(e) if matches!(e.kind, ErrorKind::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Private subnets, elastic IP, NAT gateway, private routes, task group and cluster.
#[allow(clippy::too_many_lines)]
async fn apply_private(
    b: &Bound,
    op: &OpContext,
    req: &ApplyRequest,
    spec: &NetworkSpec,
    p: &Private<'_>,
    f: &Found,
) -> Result<(), ProviderError> {
    let ec2 = &b.clients.ec2;
    let g = &b.gate;
    let name_of = |part: &str| object_name(&op.marker, part, &spec.name, 63);
    let (net, _) = parse_cidr(p.vpc_cidr)
        .ok_or_else(|| ProviderError::internal("unreadable network range"))?;

    let allocation = if let Some(id) = f.eips.first() {
        id.clone()
    } else {
        g.write(
            op,
            "ec2:AllocateAddress",
            ec2.allocate_address()
                .domain(DomainType::Vpc)
                .tag_specifications(tag_spec(
                    ResourceType::ElasticIp,
                    &part_tags(req, &name_of("eip"), "eip"),
                ))
                .send(),
        )
        .await?
        .allocation_id()
        .ok_or_else(|| ProviderError::internal("AllocateAddress returned no id"))?
        .to_string()
    };

    let live = f
        .nats
        .iter()
        .find(|n| !matches!(n.state(), Some(NatGatewayState::Deleting)));
    let nat_id = if let Some(n) = live {
        n.nat_gateway_id().unwrap_or_default().to_string()
    } else {
        let subnet = p
            .public_subnet
            .ok_or_else(|| ProviderError::internal("no public subnet for the NAT gateway"))?;
        g.write(
            op,
            "ec2:CreateNatGateway",
            ec2.create_nat_gateway()
                .subnet_id(subnet)
                .allocation_id(&allocation)
                .tag_specifications(tag_spec(
                    ResourceType::Natgateway,
                    &part_tags(req, &name_of("nat"), "nat"),
                ))
                .send(),
        )
        .await?
        .nat_gateway()
        .and_then(|n| n.nat_gateway_id())
        .ok_or_else(|| ProviderError::internal("CreateNatGateway returned no id"))?
        .to_string()
    };

    let rtb = if let Some(r) = table_of(f, "prtb") {
        r.clone()
    } else {
        g.write(
            op,
            "ec2:CreateRouteTable",
            ec2.create_route_table()
                .vpc_id(p.vpc_id)
                .tag_specifications(tag_spec(
                    ResourceType::RouteTable,
                    &part_tags(req, &name_of("prtb"), "prtb"),
                ))
                .send(),
        )
        .await?
        .route_table()
        .cloned()
        .ok_or_else(|| ProviderError::internal("CreateRouteTable returned no table"))?
    };
    let rtb_id = rtb.route_table_id().unwrap_or_default().to_string();

    for (i, part) in PRIVATE_PARTS.iter().enumerate() {
        let existing = f
            .subnets
            .iter()
            .find(|s| part_of(s.tags()).as_deref() == Some(*part));
        let subnet_id = if let Some(s) = existing {
            s.subnet_id().unwrap_or_default().to_string()
        } else {
            let offset = (SUBNET_PARTS.len() + i) as u32 * 256;
            g.write(
                op,
                "ec2:CreateSubnet",
                ec2.create_subnet()
                    .vpc_id(p.vpc_id)
                    .cidr_block(fmt_cidr(net + offset, 24))
                    .availability_zone(p.zones.get(i).cloned().unwrap_or_default())
                    .tag_specifications(tag_spec(
                        ResourceType::Subnet,
                        &part_tags(req, &name_of(part), part),
                    ))
                    .send(),
            )
            .await?
            .subnet()
            .and_then(|s| s.subnet_id())
            .ok_or_else(|| ProviderError::internal("CreateSubnet returned no id"))?
            .to_string()
        };
        if !rtb
            .associations()
            .iter()
            .any(|a| a.subnet_id() == Some(subnet_id.as_str()))
        {
            g.write(
                op,
                "ec2:AssociateRouteTable",
                ec2.associate_route_table()
                    .route_table_id(&rtb_id)
                    .subnet_id(&subnet_id)
                    .send(),
            )
            .await?;
        }
    }

    // A route needs an available gateway, which takes a minute or two.
    loop {
        match nat_state(b, op, &nat_id).await? {
            Some(NatGatewayState::Available) => break,
            Some(NatGatewayState::Pending) | None => pause(op, 5).await?,
            Some(other) => {
                return Err(ProviderError::new(
                    ErrorKind::Transient,
                    format!("the NAT gateway is {other}"),
                ));
            }
        }
    }
    let routed = rtb.routes().iter().any(|r| {
        r.destination_cidr_block() == Some("0.0.0.0/0")
            && r.nat_gateway_id() == Some(nat_id.as_str())
    });
    if !routed {
        let created = g
            .write(
                op,
                "ec2:CreateRoute",
                ec2.create_route()
                    .route_table_id(&rtb_id)
                    .destination_cidr_block("0.0.0.0/0")
                    .nat_gateway_id(&nat_id)
                    .send(),
            )
            .await;
        match created {
            Ok(_) => {}
            // A route to an earlier gateway is still there.
            Err(e) if matches!(e.kind, ErrorKind::Conflict | ErrorKind::Internal) => {
                g.write(
                    op,
                    "ec2:ReplaceRoute",
                    ec2.replace_route()
                        .route_table_id(&rtb_id)
                        .destination_cidr_block("0.0.0.0/0")
                        .nat_gateway_id(&nat_id)
                        .send(),
                )
                .await?;
            }
            Err(e) => return Err(e),
        }
    }

    let group = if let Some(s) = group_of(f, "sg-tasks") {
        s.group_id().unwrap_or_default().to_string()
    } else {
        let name = object_name(&op.marker, "sgt", &spec.name, 255);
        g.write(
            op,
            "ec2:CreateSecurityGroup",
            ec2.create_security_group()
                .group_name(&name)
                .description("scale0 tasks of one stack")
                .vpc_id(p.vpc_id)
                .tag_specifications(tag_spec(
                    ResourceType::SecurityGroup,
                    &part_tags(req, &name, "sg-tasks"),
                ))
                .send(),
        )
        .await?
        .group_id()
        .ok_or_else(|| ProviderError::internal("CreateSecurityGroup returned no id"))?
        .to_string()
    };
    // Services of the stack reach each other; nothing else does.
    let from_itself = IpPermission::builder()
        .ip_protocol("-1")
        .user_id_group_pairs(UserIdGroupPair::builder().group_id(&group).build())
        .build();
    let r = g
        .write(
            op,
            "ec2:AuthorizeSecurityGroupIngress",
            ec2.authorize_security_group_ingress()
                .group_id(&group)
                .ip_permissions(from_itself)
                .send(),
        )
        .await;
    if let Err(e) = r
        && !matches!(e.kind, ErrorKind::Conflict)
    {
        return Err(e);
    }

    if f.cluster.is_none() {
        let tags = marker_tags(&req.marker, p.cluster)
            .into_iter()
            .map(|(k, v)| aws_sdk_ecs::types::Tag::builder().key(k).value(v).build())
            .collect();
        g.write(
            op,
            "ecs:CreateCluster",
            b.clients
                .ecs
                .create_cluster()
                .cluster_name(p.cluster)
                .set_tags(Some(tags))
                .send(),
        )
        .await?;
    }
    Ok(())
}

/// The billed parts first: cluster, NAT gateway, then (once it is gone) its elastic IP.
async fn delete_private(b: &Bound, op: &OpContext, f: &Found) -> Result<(), ProviderError> {
    let ec2 = &b.clients.ec2;
    let g = &b.gate;
    if let Some(cluster) = &f.cluster {
        retry_dependency(op, || async {
            ignore_not_found(
                g.write(
                    op,
                    "ecs:DeleteCluster",
                    b.clients.ecs.delete_cluster().cluster(cluster).send(),
                )
                .await
                .map(|_| ()),
            )
        })
        .await?;
    }
    for nat in &f.nats {
        let Some(id) = nat.nat_gateway_id() else {
            continue;
        };
        if !matches!(nat.state(), Some(NatGatewayState::Deleting)) {
            ignore_not_found(
                g.write(
                    op,
                    "ec2:DeleteNatGateway",
                    ec2.delete_nat_gateway().nat_gateway_id(id).send(),
                )
                .await
                .map(|_| ()),
            )?;
        }
        while !matches!(
            nat_state(b, op, id).await?,
            None | Some(NatGatewayState::Deleted | NatGatewayState::Failed)
        ) {
            pause(op, 5).await?;
        }
    }
    for allocation in &f.eips {
        retry_dependency(op, || async {
            ignore_not_found(
                g.write(
                    op,
                    "ec2:ReleaseAddress",
                    ec2.release_address().allocation_id(allocation).send(),
                )
                .await
                .map(|_| ()),
            )
        })
        .await?;
    }
    Ok(())
}

/// Removes every object of the scope, children first. Safe to re-run and to run on
/// orphans left by a crash.
pub async fn delete(b: &Bound, op: &OpContext, scope: &Scope) -> Result<(), ProviderError> {
    let ec2 = &b.clients.ec2;
    let g = &b.gate;
    let f = find(b, op, scope, &cluster_name(&op.marker)).await?;
    if f.is_empty() {
        return Ok(());
    }
    delete_private(b, op, &f).await?;
    for sg in &f.groups {
        if let Some(id) = sg.group_id() {
            retry_dependency(op, || async {
                ignore_not_found(
                    g.write(
                        op,
                        "ec2:DeleteSecurityGroup",
                        ec2.delete_security_group().group_id(id).send(),
                    )
                    .await
                    .map(|_| ()),
                )
            })
            .await?;
        }
    }
    for rtb in &f.route_tables {
        for assoc in rtb.associations() {
            if assoc.main() == Some(true) {
                continue;
            }
            if let Some(id) = assoc.route_table_association_id() {
                ignore_not_found(
                    g.write(
                        op,
                        "ec2:DisassociateRouteTable",
                        ec2.disassociate_route_table().association_id(id).send(),
                    )
                    .await
                    .map(|_| ()),
                )?;
            }
        }
        if let Some(id) = rtb.route_table_id() {
            retry_dependency(op, || async {
                ignore_not_found(
                    g.write(
                        op,
                        "ec2:DeleteRouteTable",
                        ec2.delete_route_table().route_table_id(id).send(),
                    )
                    .await
                    .map(|_| ()),
                )
            })
            .await?;
        }
    }
    for s in &f.subnets {
        if let Some(id) = s.subnet_id() {
            retry_dependency(op, || async {
                ignore_not_found(
                    g.write(
                        op,
                        "ec2:DeleteSubnet",
                        ec2.delete_subnet().subnet_id(id).send(),
                    )
                    .await
                    .map(|_| ()),
                )
            })
            .await?;
        }
    }
    for igw in &f.igws {
        if let Some(vpc) = f.vpc.as_ref().and_then(|v| v.vpc_id()) {
            let r = g
                .write(
                    op,
                    "ec2:DetachInternetGateway",
                    ec2.detach_internet_gateway()
                        .internet_gateway_id(igw)
                        .vpc_id(vpc)
                        .send(),
                )
                .await
                .map(|_| ());
            // Not attached (anymore) is fine.
            if let Err(e) = r
                && !matches!(
                    e.kind,
                    ErrorKind::NotFound | ErrorKind::Conflict | ErrorKind::InvalidSpec
                )
            {
                return Err(e);
            }
        }
        retry_dependency(op, || async {
            ignore_not_found(
                g.write(
                    op,
                    "ec2:DeleteInternetGateway",
                    ec2.delete_internet_gateway()
                        .internet_gateway_id(igw)
                        .send(),
                )
                .await
                .map(|_| ()),
            )
        })
        .await?;
    }
    if let Some(vpc) = f.vpc.as_ref().and_then(|v| v.vpc_id()) {
        retry_dependency(op, || async {
            ignore_not_found(
                g.write(op, "ec2:DeleteVpc", ec2.delete_vpc().vpc_id(vpc).send())
                    .await
                    .map(|_| ()),
            )
        })
        .await?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn cidr_math() {
        let a = parse_cidr("10.20.0.0/16").unwrap();
        assert!(overlaps(a, parse_cidr("10.20.5.0/24").unwrap()));
        assert!(!overlaps(a, parse_cidr("10.21.0.0/16").unwrap()));
        assert_eq!(
            subnet_cidrs("10.20.0.0/16").unwrap(),
            vec!["10.20.0.0/24", "10.20.1.0/24"]
        );
        assert!(subnet_cidrs("10.20.0.0/28").is_err());
        assert!(parse_cidr("nope").is_none());
    }
}
