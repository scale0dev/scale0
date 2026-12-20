// SPDX-License-Identifier: BUSL-1.1
//! `Ingress` → an internet-facing load balancer, two target groups for blue/green, listeners,
//! certificates, and the service's attachment to them (ENG-12 §3 and §6).

use crate::common::{
    PROVIDER_DATA_VERSION, Scope, TAG_PART, TAG_SPEC_HASH, ignore_not_found, retry_dependency,
    tag_spec,
};
use crate::connect::Bound;
use crate::containers::{self, CONTAINER, group_id};
use crate::iam;
use crate::provider::AwsOptions;
use crate::tags::{marker_from_tags, marker_tags, object_name};
use aws_sdk_acm::types::{CertificateStatus, ValidationMethod};
use aws_sdk_ec2::types::{Filter, IpPermission, IpRange, ResourceType, UserIdGroupPair};
use aws_sdk_ecs::types::{
    AdvancedConfiguration, DeploymentConfiguration, DeploymentStrategy, LoadBalancer as Attached,
};
use aws_sdk_elasticloadbalancingv2::types::{
    Action, ActionTypeEnum, Certificate, FixedResponseActionConfig, ForwardActionConfig,
    LoadBalancer, LoadBalancerSchemeEnum, LoadBalancerStateEnum, LoadBalancerTypeEnum, Matcher,
    ProtocolEnum, RedirectActionConfig, RedirectActionStatusCodeEnum, RuleCondition,
    TargetGroupAttribute, TargetGroupTuple, TargetTypeEnum,
};
use scale0_provider_sdk::{
    ApplyOutcome, ApplyRequest, ErrorKind, Exposure, IngressSpec, Observed, OpContext, Outputs,
    ProviderData, ProviderError, ResourceKey, ResourceKind, Status,
};
use std::collections::BTreeMap;
use std::time::Duration;

const TAG_TARGET: &str = "scale0:target";
const BAKE_MINUTES: i32 = 2;
const PENDING: &str = "-awaiting-certificate";

/// Load balancer and target group names have 32 characters: a hash keeps long keys apart.
fn short_name(op: &OpContext, key: &ResourceKey, kind: &str) -> String {
    let h = crate::archive::sha_hex(key.to_string().as_bytes());
    object_name(&op.marker, kind, &format!("{}-{}", &h[..6], key.name()), 32)
}

fn infra_role(op: &OpContext, key: &ResourceKey) -> String {
    object_name(&op.marker, "lbr", key.name(), 64)
}

fn group_name(op: &OpContext, key: &ResourceKey) -> String {
    object_name(&op.marker, "lbsg", key.name(), 255)
}

async fn pause(op: &OpContext, secs: u64) -> Result<(), ProviderError> {
    op.check()?;
    op.guard(async {
        tokio::time::sleep(Duration::from_secs(secs)).await;
        Ok(())
    })
    .await
}

fn elb_tags(tags: &BTreeMap<String, String>) -> Vec<aws_sdk_elasticloadbalancingv2::types::Tag> {
    tags.iter()
        .map(|(k, v)| {
            aws_sdk_elasticloadbalancingv2::types::Tag::builder()
                .key(k)
                .value(v)
                .build()
        })
        .collect()
}

async fn balancer(
    b: &Bound,
    op: &OpContext,
    name: &str,
) -> Result<Option<LoadBalancer>, ProviderError> {
    let r = b
        .gate
        .read(
            op,
            "elasticloadbalancing:DescribeLoadBalancers",
            b.clients.elb.describe_load_balancers().names(name).send(),
        )
        .await;
    match r {
        Ok(o) => Ok(o.load_balancers().first().cloned()),
        Err(e)
            if matches!(
                e.kind,
                ErrorKind::NotFound | ErrorKind::PermissionDenied { .. }
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

async fn tags_of(
    b: &Bound,
    op: &OpContext,
    arn: &str,
) -> Result<BTreeMap<String, String>, ProviderError> {
    let out = b
        .gate
        .read(
            op,
            "elasticloadbalancing:DescribeTags",
            b.clients.elb.describe_tags().resource_arns(arn).send(),
        )
        .await?;
    Ok(out
        .tag_descriptions()
        .iter()
        .flat_map(|d| d.tags())
        .filter_map(|t| {
            Some((
                t.key()?.to_string(),
                t.value().unwrap_or_default().to_string(),
            ))
        })
        .collect())
}

/// The host names this ingress answers with a certificate.
fn names_of(opts: &AwsOptions, spec: &IngressSpec) -> Vec<String> {
    let mut names = spec.domains.clone();
    if spec.default_domain {
        names.extend(opts.public_names.iter().cloned());
    }
    names.sort();
    names.dedup();
    names
}

/// `(name, target)` of the records that prove control of a certificate's name.
type Records = Vec<(String, String)>;

struct Cert {
    arn: String,
    issued: bool,
    records: Records,
}

async fn describe_cert(b: &Bound, op: &OpContext, arn: &str) -> Result<Cert, ProviderError> {
    let mut waited = 0;
    loop {
        let out = b
            .gate
            .read(
                op,
                "acm:DescribeCertificate",
                b.clients
                    .acm
                    .describe_certificate()
                    .certificate_arn(arn)
                    .send(),
            )
            .await?;
        let c = out.certificate();
        let records: Records = c
            .map(|c| c.domain_validation_options())
            .unwrap_or_default()
            .iter()
            .filter_map(|o| o.resource_record())
            .map(|r| {
                (
                    r.name().trim_end_matches('.').to_string(),
                    r.value().trim_end_matches('.').to_string(),
                )
            })
            .collect();
        // The records appear a few seconds after the request.
        if !records.is_empty() || waited >= 6 {
            return Ok(Cert {
                arn: arn.to_string(),
                issued: c.and_then(|c| c.status()) == Some(&CertificateStatus::Issued),
                records,
            });
        }
        waited += 1;
        pause(op, 5).await?;
    }
}

/// The certificates of this ingress: `name → ARN`, found by tag.
async fn certificates(
    b: &Bound,
    op: &OpContext,
    key: &ResourceKey,
) -> Result<BTreeMap<String, String>, ProviderError> {
    let listed = b
        .gate
        .read(
            op,
            "acm:ListCertificates",
            b.clients.acm.list_certificates().send(),
        )
        .await;
    let listed = match listed {
        Ok(l) => l,
        Err(e) if matches!(e.kind, ErrorKind::PermissionDenied { .. }) => {
            return Ok(BTreeMap::new());
        }
        Err(e) => return Err(e),
    };
    let scope = Scope::of(&op.marker, key);
    let mut out = BTreeMap::new();
    for c in listed.certificate_summary_list() {
        let (Some(arn), Some(domain)) = (c.certificate_arn(), c.domain_name()) else {
            continue;
        };
        let tags = b
            .gate
            .read(
                op,
                "acm:ListTagsForCertificate",
                b.clients
                    .acm
                    .list_tags_for_certificate()
                    .certificate_arn(arn)
                    .send(),
            )
            .await?;
        let has = |k: &str, v: &str| {
            tags.tags()
                .iter()
                .any(|t| t.key() == k && t.value() == Some(v))
        };
        if scope.pairs().iter().all(|(k, v)| has(k, v)) {
            out.insert(domain.to_string(), arn.to_string());
        }
    }
    Ok(out)
}

/// Request what is missing, publish the proofs, and say which certificates are usable.
async fn ensure_certificates(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    req: &ApplyRequest,
    names: &[String],
) -> Result<(Vec<String>, Records), ProviderError> {
    if names.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let existing = certificates(b, op, &req.key).await?;
    let mut issued = Vec::new();
    let mut pending = Vec::new();
    for name in names {
        let arn = if let Some(arn) = existing.get(name) {
            arn.clone()
        } else {
            let tags: Vec<aws_sdk_acm::types::Tag> = marker_tags(&req.marker, name)
                .iter()
                .filter_map(|(k, v)| {
                    aws_sdk_acm::types::Tag::builder()
                        .key(k)
                        .value(v)
                        .build()
                        .ok()
                })
                .collect();
            let token = crate::archive::sha_hex(
                format!("{}/{}/{name}", op.marker.stack_id, op.marker.env).as_bytes(),
            );
            b.gate
                .write(
                    op,
                    "acm:RequestCertificate",
                    b.clients
                        .acm
                        .request_certificate()
                        .domain_name(name)
                        .validation_method(ValidationMethod::Dns)
                        .idempotency_token(&token[..32])
                        .set_tags(Some(tags))
                        .send(),
                )
                .await?
                .certificate_arn()
                .ok_or_else(|| ProviderError::internal("RequestCertificate returned no ARN"))?
                .to_string()
        };
        let mut cert = describe_cert(b, op, &arn).await?;
        if !cert.issued
            && let Some(dns) = &opts.dns
        {
            for (record, target) in &cert.records {
                if let Err(e) = dns.publish(record, target).await {
                    // A custom domain's proof goes into the owner's zone, not ours.
                    tracing::warn!(record, error = %e, "validation record not published");
                }
            }
            // Issuing usually takes about a minute once the record resolves.
            for _ in 0..24 {
                pause(op, 5).await?;
                cert = describe_cert(b, op, &arn).await?;
                if cert.issued {
                    break;
                }
            }
        }
        if cert.issued {
            issued.push(cert.arn);
        } else {
            pending.extend(cert.records);
        }
    }
    Ok((issued, pending))
}

fn fixed_404() -> Action {
    Action::builder()
        .r#type(ActionTypeEnum::FixedResponse)
        .fixed_response_config(
            FixedResponseActionConfig::builder()
                .status_code("404")
                .build(),
        )
        .build()
}

fn redirect() -> Action {
    Action::builder()
        .r#type(ActionTypeEnum::Redirect)
        .redirect_config(
            RedirectActionConfig::builder()
                .protocol("HTTPS")
                .port("443")
                .status_code(RedirectActionStatusCodeEnum::Http301)
                .build(),
        )
        .build()
}

fn forward(blue: &str, green: &str) -> Action {
    let tuple = |arn: &str, weight: i32| {
        TargetGroupTuple::builder()
            .target_group_arn(arn)
            .weight(weight)
            .build()
    };
    Action::builder()
        .r#type(ActionTypeEnum::Forward)
        .forward_config(
            ForwardActionConfig::builder()
                .target_groups(tuple(blue, 100))
                .target_groups(tuple(green, 0))
                .build(),
        )
        .build()
}

async fn target_group(
    b: &Bound,
    op: &OpContext,
    name: &str,
    vpc: &str,
    port: u16,
    path: &str,
    tags: &BTreeMap<String, String>,
) -> Result<String, ProviderError> {
    let elb = &b.clients.elb;
    let found = b
        .gate
        .read(
            op,
            "elasticloadbalancing:DescribeTargetGroups",
            elb.describe_target_groups().names(name).send(),
        )
        .await;
    let arn = match found {
        Ok(o) => o
            .target_groups()
            .first()
            .and_then(|t| t.target_group_arn())
            .map(str::to_string),
        Err(e) if matches!(e.kind, ErrorKind::NotFound) => None,
        Err(e) => return Err(e),
    };
    let arn = if let Some(arn) = arn {
        b.gate
            .write(
                op,
                "elasticloadbalancing:ModifyTargetGroup",
                elb.modify_target_group()
                    .target_group_arn(&arn)
                    .health_check_path(path)
                    .send(),
            )
            .await?;
        arn
    } else {
        b.gate
            .write(
                op,
                "elasticloadbalancing:CreateTargetGroup",
                elb.create_target_group()
                    .name(name)
                    .protocol(ProtocolEnum::Http)
                    .port(i32::from(port))
                    .vpc_id(vpc)
                    .target_type(TargetTypeEnum::Ip)
                    .health_check_path(path)
                    .health_check_interval_seconds(10)
                    .health_check_timeout_seconds(5)
                    .healthy_threshold_count(2)
                    .unhealthy_threshold_count(3)
                    .matcher(Matcher::builder().http_code("200-399").build())
                    .set_tags(Some(elb_tags(tags)))
                    .send(),
            )
            .await?
            .target_groups()
            .first()
            .and_then(|t| t.target_group_arn())
            .map(str::to_string)
            .ok_or_else(|| ProviderError::internal("CreateTargetGroup returned no ARN"))?
    };
    b.gate
        .write(
            op,
            "elasticloadbalancing:ModifyTargetGroupAttributes",
            elb.modify_target_group_attributes()
                .target_group_arn(&arn)
                .attributes(
                    TargetGroupAttribute::builder()
                        .key("deregistration_delay.timeout_seconds")
                        .value("30")
                        .build(),
                )
                .send(),
        )
        .await?;
    Ok(arn)
}

async fn listener(
    b: &Bound,
    op: &OpContext,
    lb: &str,
    port: i32,
) -> Result<Option<String>, ProviderError> {
    let out = b
        .gate
        .read(
            op,
            "elasticloadbalancing:DescribeListeners",
            b.clients
                .elb
                .describe_listeners()
                .load_balancer_arn(lb)
                .send(),
        )
        .await?;
    Ok(out
        .listeners()
        .iter()
        .find(|l| l.port() == Some(port))
        .and_then(|l| l.listener_arn())
        .map(str::to_string))
}

async fn create_listener(
    b: &Bound,
    op: &OpContext,
    lb: &str,
    port: i32,
    default: Action,
    cert: Option<&str>,
    tags: &BTreeMap<String, String>,
) -> Result<String, ProviderError> {
    let mut c = b
        .clients
        .elb
        .create_listener()
        .load_balancer_arn(lb)
        .port(port)
        .protocol(if cert.is_some() {
            ProtocolEnum::Https
        } else {
            ProtocolEnum::Http
        })
        .default_actions(default)
        .set_tags(Some(elb_tags(tags)));
    if let Some(arn) = cert {
        c = c.certificates(Certificate::builder().certificate_arn(arn).build());
    }
    b.gate
        .write(op, "elasticloadbalancing:CreateListener", c.send())
        .await?
        .listeners()
        .first()
        .and_then(|l| l.listener_arn())
        .map(str::to_string)
        .ok_or_else(|| ProviderError::internal("CreateListener returned no ARN"))
}

async fn rules(b: &Bound, op: &OpContext, listener: &str) -> Result<Option<String>, ProviderError> {
    let out = b
        .gate
        .read(
            op,
            "elasticloadbalancing:DescribeRules",
            b.clients.elb.describe_rules().listener_arn(listener).send(),
        )
        .await?;
    Ok(out
        .rules()
        .iter()
        .find(|r| r.priority() == Some("1"))
        .and_then(|r| r.rule_arn())
        .map(str::to_string))
}

/// The one rule that carries production traffic; ECS moves its weights during a deployment, so
/// an existing rule is left as it is.
async fn production_rule(
    b: &Bound,
    op: &OpContext,
    listener: &str,
    blue: &str,
    green: &str,
    tags: &BTreeMap<String, String>,
) -> Result<String, ProviderError> {
    if let Some(arn) = rules(b, op, listener).await? {
        return Ok(arn);
    }
    b.gate
        .write(
            op,
            "elasticloadbalancing:CreateRule",
            b.clients
                .elb
                .create_rule()
                .listener_arn(listener)
                .priority(1)
                .conditions(
                    RuleCondition::builder()
                        .field("path-pattern")
                        .values("/*")
                        .build(),
                )
                .actions(forward(blue, green))
                .set_tags(Some(elb_tags(tags)))
                .send(),
        )
        .await?
        .rules()
        .first()
        .and_then(|r| r.rule_arn())
        .map(str::to_string)
        .ok_or_else(|| ProviderError::internal("CreateRule returned no ARN"))
}

/// Port 80 only sends browsers to HTTPS once that serves.
async fn redirect_http(
    b: &Bound,
    op: &OpContext,
    lb: &str,
    tags: &BTreeMap<String, String>,
) -> Result<(), ProviderError> {
    let Some(http) = listener(b, op, lb, 80).await? else {
        create_listener(b, op, lb, 80, redirect(), None, tags).await?;
        return Ok(());
    };
    if let Some(rule) = rules(b, op, &http).await? {
        b.gate
            .write(
                op,
                "elasticloadbalancing:DeleteRule",
                b.clients.elb.delete_rule().rule_arn(rule).send(),
            )
            .await?;
    }
    b.gate
        .write(
            op,
            "elasticloadbalancing:ModifyListener",
            b.clients
                .elb
                .modify_listener()
                .listener_arn(http)
                .default_actions(redirect())
                .send(),
        )
        .await?;
    Ok(())
}

async fn authorize(
    b: &Bound,
    op: &OpContext,
    group: &str,
    permission: IpPermission,
) -> Result<(), ProviderError> {
    let r = b
        .gate
        .write(
            op,
            "ec2:AuthorizeSecurityGroupIngress",
            b.clients
                .ec2
                .authorize_security_group_ingress()
                .group_id(group)
                .ip_permissions(permission)
                .send(),
        )
        .await;
    match r {
        Err(e) if !matches!(e.kind, ErrorKind::Conflict) => Err(e),
        _ => Ok(()),
    }
}

/// The load balancer's group (80 and 443 from anywhere) and the one way from it into the
/// service; returns the group, the VPC and the public subnets.
async fn network_side(
    b: &Bound,
    op: &OpContext,
    req: &ApplyRequest,
    service_group: &str,
    port: u16,
) -> Result<(String, String, Vec<String>), ProviderError> {
    let ec2 = &b.clients.ec2;
    let groups = b
        .gate
        .read(
            op,
            "ec2:DescribeSecurityGroups",
            ec2.describe_security_groups()
                .group_ids(service_group)
                .send(),
        )
        .await?;
    let vpc = groups
        .security_groups()
        .first()
        .and_then(|g| g.vpc_id())
        .ok_or_else(|| ProviderError::internal("the service has no network"))?
        .to_string();
    let subnets = b
        .gate
        .read(
            op,
            "ec2:DescribeSubnets",
            ec2.describe_subnets()
                .filters(Filter::builder().name("vpc-id").values(&vpc).build())
                .filters(
                    Filter::builder()
                        .name(format!("tag:{TAG_PART}"))
                        .values("subnet-a")
                        .values("subnet-b")
                        .build(),
                )
                .send(),
        )
        .await?
        .subnets()
        .iter()
        .filter_map(|s| s.subnet_id().map(str::to_string))
        .collect();
    let name = group_name(op, &req.key);
    let sg = if let Some(id) = group_id(b, op, &name).await? {
        id
    } else {
        let mut tags = marker_tags(&req.marker, &name);
        tags.insert(TAG_PART.into(), "lbsg".into());
        b.gate
            .write(
                op,
                "ec2:CreateSecurityGroup",
                ec2.create_security_group()
                    .group_name(&name)
                    .description("scale0 load balancer")
                    .vpc_id(&vpc)
                    .tag_specifications(tag_spec(ResourceType::SecurityGroup, &tags))
                    .send(),
            )
            .await?
            .group_id()
            .ok_or_else(|| ProviderError::internal("CreateSecurityGroup returned no id"))?
            .to_string()
    };
    for p in [80, 443] {
        authorize(
            b,
            op,
            &sg,
            IpPermission::builder()
                .ip_protocol("tcp")
                .from_port(p)
                .to_port(p)
                .ip_ranges(IpRange::builder().cidr_ip("0.0.0.0/0").build())
                .build(),
        )
        .await?;
    }
    authorize(
        b,
        op,
        service_group,
        IpPermission::builder()
            .ip_protocol("tcp")
            .from_port(i32::from(port))
            .to_port(i32::from(port))
            .user_id_group_pairs(UserIdGroupPair::builder().group_id(&sg).build())
            .build(),
    )
    .await?;
    Ok((sg, vpc, subnets))
}

async fn ensure_balancer(
    b: &Bound,
    op: &OpContext,
    name: &str,
    group: &str,
    subnets: &[String],
    tags: &BTreeMap<String, String>,
) -> Result<String, ProviderError> {
    if let Some(lb) = balancer(b, op, name).await? {
        return Ok(lb.load_balancer_arn().unwrap_or_default().to_string());
    }
    let mut c = b
        .clients
        .elb
        .create_load_balancer()
        .name(name)
        .r#type(LoadBalancerTypeEnum::Application)
        .scheme(LoadBalancerSchemeEnum::InternetFacing)
        .security_groups(group)
        .set_tags(Some(elb_tags(tags)));
    for s in subnets {
        c = c.subnets(s);
    }
    b.gate
        .write(op, "elasticloadbalancing:CreateLoadBalancer", c.send())
        .await?
        .load_balancers()
        .first()
        .and_then(|l| l.load_balancer_arn())
        .map(str::to_string)
        .ok_or_else(|| ProviderError::internal("CreateLoadBalancer returned nothing"))
}

/// What ECS may do to move traffic between the two target groups.
const SHIFT_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["elasticloadbalancing:DescribeListeners","elasticloadbalancing:DescribeRules","elasticloadbalancing:DescribeTargetGroups","elasticloadbalancing:DescribeTargetHealth","elasticloadbalancing:ModifyListener","elasticloadbalancing:ModifyRule","elasticloadbalancing:RegisterTargets","elasticloadbalancing:DeregisterTargets"],"Resource":"*"}]}"#;

/// Attach the service, with ECS's own blue/green between the two groups.
#[allow(clippy::too_many_arguments)]
async fn attach(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    req: &ApplyRequest,
    n: &containers::Names,
    service: &aws_sdk_ecs::types::Service,
    port: u16,
    blue: &str,
    green: &str,
    rule: &str,
) -> Result<(), ProviderError> {
    let attached = service.load_balancers().iter().any(|l| {
        l.target_group_arn()
            .is_some_and(|a| a == blue || a == green)
            && l.advanced_configuration()
                .and_then(|c| c.production_listener_rule())
                == Some(rule)
    });
    let role = infra_role(op, &req.key);
    let new_role = !iam::role_exists(b, op, &role).await?;
    let role_arn = iam::ensure_service_role(
        b,
        op,
        &req.marker,
        &role,
        "ecs.amazonaws.com",
        SHIFT_POLICY,
        opts.permissions_boundary.as_deref(),
    )
    .await?;
    if attached {
        return Ok(());
    }
    if new_role {
        pause(op, 10).await?;
    }
    let advanced = AdvancedConfiguration::builder()
        .alternate_target_group_arn(green)
        .production_listener_rule(rule)
        .role_arn(role_arn)
        .build();
    b.gate
        .write(
            op,
            "ecs:UpdateService",
            b.clients
                .ecs
                .update_service()
                .cluster(&n.cluster)
                .service(&n.service)
                .load_balancers(
                    Attached::builder()
                        .target_group_arn(blue)
                        .container_name(CONTAINER)
                        .container_port(i32::from(port))
                        .advanced_configuration(advanced)
                        .build(),
                )
                .deployment_configuration(
                    DeploymentConfiguration::builder()
                        .strategy(DeploymentStrategy::BlueGreen)
                        .bake_time_in_minutes(BAKE_MINUTES)
                        .maximum_percent(200)
                        .minimum_healthy_percent(100)
                        .build(),
                )
                .health_check_grace_period_seconds(60)
                .force_new_deployment(true)
                .send(),
        )
        .await?;
    Ok(())
}

pub async fn apply(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    req: &ApplyRequest,
    spec: &IngressSpec,
) -> Result<ApplyOutcome, ProviderError> {
    let n = containers::names(op, &spec.target);
    let service = containers::describe(b, op, &n).await?.ok_or_else(|| {
        ProviderError::new(
            ErrorKind::Transient,
            "the service behind it is not there yet",
        )
    })?;
    let workload_group = group_id(b, op, &n.group)
        .await?
        .ok_or_else(|| ProviderError::internal("the service has no security group"))?;
    let port = spec.port;
    let (sg, vpc, subnets) = network_side(b, op, req, &workload_group, port).await?;
    let lb_name = short_name(op, &req.key, "lb");
    let mut tags = marker_tags(&req.marker, &lb_name);
    tags.insert(TAG_TARGET.into(), spec.target.name().to_string());
    let path = req
        .dependencies
        .get(&spec.target)
        .and_then(|o| o.provider_data.value.get("healthcheck"))
        .and_then(|v| v.as_str())
        .filter(|p| p.starts_with('/'))
        .unwrap_or("/");

    let lb = ensure_balancer(b, op, &lb_name, &sg, &subnets, &tags).await?;
    let blue_name = short_name(op, &req.key, "tgb");
    let green_name = short_name(op, &req.key, "tgg");
    let blue = target_group(b, op, &blue_name, &vpc, port, path, &tags).await?;
    let green = target_group(b, op, &green_name, &vpc, port, path, &tags).await?;

    let (certs, pending) = ensure_certificates(b, op, opts, req, &names_of(opts, spec)).await?;
    let serving = if let Some((first, rest)) = certs.split_first() {
        let https = match listener(b, op, &lb, 443).await? {
            Some(a) => a,
            None => create_listener(b, op, &lb, 443, fixed_404(), Some(first), &tags).await?,
        };
        for arn in rest {
            b.gate
                .write(
                    op,
                    "elasticloadbalancing:AddListenerCertificates",
                    b.clients
                        .elb
                        .add_listener_certificates()
                        .listener_arn(&https)
                        .certificates(Certificate::builder().certificate_arn(arn).build())
                        .send(),
                )
                .await?;
        }
        https
    } else {
        match listener(b, op, &lb, 80).await? {
            Some(a) => a,
            None => create_listener(b, op, &lb, 80, fixed_404(), None, &tags).await?,
        }
    };
    let rule = production_rule(b, op, &serving, &blue, &green, &tags).await?;
    attach(b, op, opts, req, &n, &service, port, &blue, &green, &rule).await?;
    if !certs.is_empty() {
        redirect_http(b, op, &lb, &tags).await?;
    }

    // Commit point. A pending certificate is marked, so the next `up` finishes it.
    let hash = if pending.is_empty() {
        req.spec_hash.clone()
    } else {
        format!("{}{PENDING}", req.spec_hash)
    };
    b.gate
        .write(
            op,
            "elasticloadbalancing:AddTags",
            b.clients
                .elb
                .add_tags()
                .resource_arns(&lb)
                .set_tags(Some(elb_tags(&BTreeMap::from([(
                    TAG_SPEC_HASH.to_string(),
                    hash,
                )]))))
                .send(),
        )
        .await?;
    let mut observed = observe(b, op, &req.key).await?.ok_or_else(|| {
        ProviderError::new(ErrorKind::Transient, "the balancer is not visible yet")
    })?;
    for (name, target) in pending {
        observed
            .outputs
            .endpoints
            .insert(format!("dns-record:{name}"), target);
    }
    Ok(ApplyOutcome::new(observed))
}

pub async fn observe(
    b: &Bound,
    op: &OpContext,
    key: &ResourceKey,
) -> Result<Option<Observed>, ProviderError> {
    let Some(lb) = balancer(b, op, &short_name(op, key, "lb")).await? else {
        return Ok(None);
    };
    let arn = lb.load_balancer_arn().unwrap_or_default().to_string();
    let tags = tags_of(b, op, &arn).await?;
    let dns = lb.dns_name().unwrap_or_default().to_string();
    let target = tags.get(TAG_TARGET).cloned().unwrap_or_default();
    let n = containers::names(op, &ResourceKey::new(ResourceKind::Workload, target));
    let settled = containers::describe(b, op, &n).await?.is_some_and(|s| {
        !s.load_balancers().is_empty()
            && s.deployments().len() == 1
            && s.running_count() >= s.desired_count()
    });
    let active = lb.state().and_then(|s| s.code()) == Some(&LoadBalancerStateEnum::Active);
    let status = if active && settled && tags.contains_key(TAG_SPEC_HASH) {
        Status::Ready
    } else {
        Status::Creating
    };
    let mut outputs = Outputs::default();
    // Plain HTTP on the balancer's own name; the control plane gives it a name and HTTPS.
    outputs
        .endpoints
        .insert("public".into(), format!("http://{dns}"));
    Ok(Some(Observed {
        key: key.clone(),
        external_id: key.to_string(),
        status,
        spec_hash: tags
            .get(TAG_SPEC_HASH)
            .map(|h| h.trim_end_matches(PENDING).to_string())
            .unwrap_or_default(),
        exposure: Exposure::public(vec![80, 443]),
        outputs,
        provider_data: ProviderData {
            schema_version: PROVIDER_DATA_VERSION,
            value: serde_json::json!({ "address": dns }),
        },
        marker: marker_from_tags(&tags),
    }))
}

async fn detach(b: &Bound, op: &OpContext, target: &str) -> Result<(), ProviderError> {
    let n = containers::names(op, &ResourceKey::new(ResourceKind::Workload, target));
    let attached = containers::describe(b, op, &n)
        .await?
        .is_some_and(|s| !s.load_balancers().is_empty());
    if !attached {
        // An earlier attempt may have asked already; the redeploy can still be running.
        return settle(b, op, &n).await;
    }
    ignore_not_found(
        b.gate
            .write(
                op,
                "ecs:UpdateService",
                b.clients
                    .ecs
                    .update_service()
                    .cluster(&n.cluster)
                    .service(&n.service)
                    .set_load_balancers(Some(Vec::new()))
                    .deployment_configuration(
                        DeploymentConfiguration::builder()
                            .strategy(DeploymentStrategy::Rolling)
                            .bake_time_in_minutes(0)
                            .build(),
                    )
                    .force_new_deployment(true)
                    .send(),
            )
            .await
            .map(|_| ()),
    )?;
    settle(b, op, &n).await
}

/// Wait until ECS has finished redeploying the service. It drains the old tasks out of the
/// target groups using the infrastructure role, so removing either earlier leaves the service
/// unable to stop its tasks, and then neither it nor the network can be deleted.
async fn settle(b: &Bound, op: &OpContext, n: &containers::Names) -> Result<(), ProviderError> {
    loop {
        let Some(s) = containers::describe(b, op, n).await? else {
            return Ok(());
        };
        if settled(&s) {
            return Ok(());
        }
        pause(op, 10).await?;
    }
}

fn settled(s: &aws_sdk_ecs::types::Service) -> bool {
    // A service being deleted no longer redeploys.
    s.status() != Some("ACTIVE")
        || (s.deployments().len() == 1
            && s.pending_count() == 0
            && s.running_count() == s.desired_count())
}

async fn delete_target_group(b: &Bound, op: &OpContext, name: &str) -> Result<(), ProviderError> {
    let elb = &b.clients.elb;
    let found = b
        .gate
        .read(
            op,
            "elasticloadbalancing:DescribeTargetGroups",
            elb.describe_target_groups().names(name).send(),
        )
        .await;
    let arn = match found {
        Ok(o) => o
            .target_groups()
            .first()
            .and_then(|t| t.target_group_arn())
            .map(str::to_string),
        Err(e)
            if matches!(
                e.kind,
                ErrorKind::NotFound | ErrorKind::PermissionDenied { .. }
            ) =>
        {
            None
        }
        Err(e) => return Err(e),
    };
    let Some(arn) = arn else {
        return Ok(());
    };
    retry_dependency(op, || async {
        ignore_not_found(
            b.gate
                .write(
                    op,
                    "elasticloadbalancing:DeleteTargetGroup",
                    elb.delete_target_group().target_group_arn(&arn).send(),
                )
                .await
                .map(|_| ()),
        )
    })
    .await
}

/// A group cannot go while another group's rule names it.
async fn revoke_references(b: &Bound, op: &OpContext, sg: &str) -> Result<(), ProviderError> {
    let ec2 = &b.clients.ec2;
    let out = b
        .gate
        .read(
            op,
            "ec2:DescribeSecurityGroups",
            ec2.describe_security_groups()
                .filters(
                    Filter::builder()
                        .name("ip-permission.group-id")
                        .values(sg)
                        .build(),
                )
                .send(),
        )
        .await?;
    for group in out.security_groups() {
        let Some(id) = group.group_id() else {
            continue;
        };
        for p in group.ip_permissions() {
            if !p
                .user_id_group_pairs()
                .iter()
                .any(|g| g.group_id() == Some(sg))
            {
                continue;
            }
            ignore_not_found(
                b.gate
                    .write(
                        op,
                        "ec2:RevokeSecurityGroupIngress",
                        ec2.revoke_security_group_ingress()
                            .group_id(id)
                            .ip_permissions(p.clone())
                            .send(),
                    )
                    .await
                    .map(|_| ()),
            )?;
        }
    }
    Ok(())
}

pub async fn delete(
    b: &Bound,
    op: &OpContext,
    opts: &AwsOptions,
    key: &ResourceKey,
) -> Result<(), ProviderError> {
    let elb = &b.clients.elb;
    let lb_name = short_name(op, key, "lb");
    if let Some(lb) = balancer(b, op, &lb_name).await? {
        let arn = lb.load_balancer_arn().unwrap_or_default().to_string();
        // Detach the service first, so it does not keep pointing at what goes away.
        if let Some(target) = tags_of(b, op, &arn).await?.get(TAG_TARGET) {
            detach(b, op, target).await?;
        }
        ignore_not_found(
            b.gate
                .write(
                    op,
                    "elasticloadbalancing:DeleteLoadBalancer",
                    elb.delete_load_balancer().load_balancer_arn(&arn).send(),
                )
                .await
                .map(|_| ()),
        )?;
        while balancer(b, op, &lb_name).await?.is_some() {
            pause(op, 5).await?;
        }
    }
    for kind in ["tgb", "tgg"] {
        delete_target_group(b, op, &short_name(op, key, kind)).await?;
    }
    for (_, arn) in certificates(b, op, key).await? {
        if let Some(dns) = &opts.dns {
            for (name, _) in describe_cert(b, op, &arn).await?.records {
                dns.remove(&name).await.map_err(|e| {
                    ProviderError::new(
                        ErrorKind::Transient,
                        format!("validation record {name} was not removed: {e}"),
                    )
                })?;
            }
        }
        retry_dependency(op, || async {
            ignore_not_found(
                b.gate
                    .write(
                        op,
                        "acm:DeleteCertificate",
                        b.clients
                            .acm
                            .delete_certificate()
                            .certificate_arn(&arn)
                            .send(),
                    )
                    .await
                    .map(|_| ()),
            )
        })
        .await?;
    }
    if let Some(sg) = group_id(b, op, &group_name(op, key)).await? {
        revoke_references(b, op, &sg).await?;
        retry_dependency(op, || async {
            ignore_not_found(
                b.gate
                    .write(
                        op,
                        "ec2:DeleteSecurityGroup",
                        b.clients.ec2.delete_security_group().group_id(&sg).send(),
                    )
                    .await
                    .map(|_| ()),
            )
        })
        .await?;
    }
    iam::delete(b, op, &infra_role(op, key)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_ecs::types::{Deployment, Service};

    #[test]
    fn prod008_a_redeploying_service_is_not_settled() {
        let service = |deployments: usize, running: i32| {
            let mut s = Service::builder()
                .status("ACTIVE")
                .desired_count(1)
                .running_count(running);
            for _ in 0..deployments {
                s = s.deployments(Deployment::builder().build());
            }
            s.build()
        };
        assert!(settled(&service(1, 1)));
        assert!(!settled(&service(2, 1)));
        assert!(!settled(&service(1, 2)));
    }
}
