// SPDX-License-Identifier: BUSL-1.1
//! Discovery of what production mode creates (ENG-12 §8), so sweeps and leak reports see every
//! billable object even when `apply` died half-way. Objects are selected by their tags.

use crate::common::Scope;
use crate::connect::Bound;
use crate::discover::Object;
use scale0_provider_sdk::{ErrorKind, OpContext, ProviderError};
use std::collections::BTreeMap;

fn mine(scope: &Scope, tags: &BTreeMap<String, String>) -> bool {
    scope.pairs().iter().all(|(k, v)| tags.get(*k) == Some(v))
}

fn pairs<'a>(
    tags: impl IntoIterator<Item = (Option<&'a str>, Option<&'a str>)>,
) -> BTreeMap<String, String> {
    tags.into_iter()
        .filter_map(|(k, v)| Some((k?.to_string(), v.unwrap_or_default().to_string())))
        .collect()
}

/// A connection without `containers` sees nothing here, and cannot have created anything.
fn visible<T: Default>(r: Result<T, ProviderError>) -> Result<T, ProviderError> {
    match r {
        Err(e) if matches!(e.kind, ErrorKind::PermissionDenied { .. }) => Ok(T::default()),
        other => other,
    }
}

fn push(out: &mut Vec<Object>, scope: &Scope, o: Object) {
    if mine(scope, &o.tags) {
        out.push(o);
    }
}

async fn ecs_objects(
    b: &Bound,
    op: &OpContext,
    scope: &Scope,
    out: &mut Vec<Object>,
) -> Result<(), ProviderError> {
    let ecs = &b.clients.ecs;
    let listed = b
        .gate
        .read(op, "ecs:ListClusters", ecs.list_clusters().send())
        .await?;
    for cluster in listed.cluster_arns() {
        let name = cluster.rsplit('/').next().unwrap_or_default();
        if !name.starts_with("s0-") {
            continue;
        }
        let described = b
            .gate
            .read(
                op,
                "ecs:DescribeClusters",
                ecs.describe_clusters()
                    .clusters(cluster)
                    .include(aws_sdk_ecs::types::ClusterField::Tags)
                    .send(),
            )
            .await?;
        for c in described.clusters() {
            if c.status() == Some("ACTIVE") {
                push(
                    out,
                    scope,
                    Object {
                        service: "ecs",
                        kind: "cluster",
                        id: name.to_string(),
                        tags: pairs(c.tags().iter().map(|t| (t.key(), t.value()))),
                    },
                );
            }
        }
        let services = b
            .gate
            .read(
                op,
                "ecs:ListServices",
                ecs.list_services().cluster(cluster).send(),
            )
            .await?;
        for arn in services.service_arns() {
            let described = b
                .gate
                .read(
                    op,
                    "ecs:DescribeServices",
                    ecs.describe_services()
                        .cluster(cluster)
                        .services(arn)
                        .include(aws_sdk_ecs::types::ServiceField::Tags)
                        .send(),
                )
                .await?;
            for s in described.services() {
                if s.status() != Some("INACTIVE") {
                    push(
                        out,
                        scope,
                        Object {
                            service: "ecs",
                            kind: "service",
                            id: s.service_name().unwrap_or_default().to_string(),
                            tags: pairs(s.tags().iter().map(|t| (t.key(), t.value()))),
                        },
                    );
                }
            }
        }
    }
    Ok(())
}

async fn database_objects(
    b: &Bound,
    op: &OpContext,
    scope: &Scope,
    out: &mut Vec<Object>,
) -> Result<(), ProviderError> {
    let listed = b
        .gate
        .read(
            op,
            "rds:DescribeDBInstances",
            b.clients.rds.describe_db_instances().send(),
        )
        .await?;
    for db in listed.db_instances() {
        push(
            out,
            scope,
            Object {
                service: "rds",
                kind: "database",
                id: db.db_instance_identifier().unwrap_or_default().to_string(),
                tags: pairs(db.tag_list().iter().map(|t| (t.key(), t.value()))),
            },
        );
    }
    let snapshots = b
        .gate
        .read(
            op,
            "rds:DescribeDBSnapshots",
            b.clients
                .rds
                .describe_db_snapshots()
                .snapshot_type("manual")
                .send(),
        )
        .await;
    let snapshots = match snapshots {
        Ok(s) => s,
        // A role from before restore points cannot have made any.
        Err(e) if matches!(e.kind, ErrorKind::PermissionDenied { .. }) => return Ok(()),
        Err(e) => return Err(e),
    };
    for s in snapshots.db_snapshots() {
        push(
            out,
            scope,
            Object {
                service: "rds",
                kind: "database-snapshot",
                id: s.db_snapshot_identifier().unwrap_or_default().to_string(),
                tags: pairs(s.tag_list().iter().map(|t| (t.key(), t.value()))),
            },
        );
    }
    Ok(())
}

async fn balancer_objects(
    b: &Bound,
    op: &OpContext,
    scope: &Scope,
    out: &mut Vec<Object>,
) -> Result<(), ProviderError> {
    let elb = &b.clients.elb;
    let mut found: Vec<(&'static str, String)> = Vec::new();
    let balancers = b
        .gate
        .read(
            op,
            "elasticloadbalancing:DescribeLoadBalancers",
            elb.describe_load_balancers().send(),
        )
        .await?;
    for l in balancers.load_balancers() {
        if l.load_balancer_name().is_some_and(|n| n.starts_with("s0-")) {
            found.push((
                "load-balancer",
                l.load_balancer_arn().unwrap_or_default().into(),
            ));
        }
    }
    let groups = b
        .gate
        .read(
            op,
            "elasticloadbalancing:DescribeTargetGroups",
            elb.describe_target_groups().send(),
        )
        .await?;
    for t in groups.target_groups() {
        if t.target_group_name().is_some_and(|n| n.starts_with("s0-")) {
            found.push((
                "target-group",
                t.target_group_arn().unwrap_or_default().into(),
            ));
        }
    }
    for (kind, arn) in found {
        let described = b
            .gate
            .read(
                op,
                "elasticloadbalancing:DescribeTags",
                elb.describe_tags().resource_arns(&arn).send(),
            )
            .await?;
        let tags = pairs(
            described
                .tag_descriptions()
                .iter()
                .flat_map(|d| d.tags())
                .map(|t| (t.key(), t.value())),
        );
        push(
            out,
            scope,
            Object {
                service: "elasticloadbalancing",
                kind,
                id: arn,
                tags,
            },
        );
    }
    let certs = b
        .gate
        .read(
            op,
            "acm:ListCertificates",
            b.clients.acm.list_certificates().send(),
        )
        .await?;
    for c in certs.certificate_summary_list() {
        let Some(arn) = c.certificate_arn() else {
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
        push(
            out,
            scope,
            Object {
                service: "acm",
                kind: "certificate",
                id: arn.to_string(),
                tags: pairs(tags.tags().iter().map(|t| (Some(t.key()), t.value()))),
            },
        );
    }
    Ok(())
}

/// Every production-mode object of the scope.
pub async fn objects(
    b: &Bound,
    op: &OpContext,
    scope: &Scope,
) -> Result<Vec<Object>, ProviderError> {
    let mut ecs = Vec::new();
    visible(ecs_objects(b, op, scope, &mut ecs).await)?;
    let mut databases = Vec::new();
    visible(database_objects(b, op, scope, &mut databases).await)?;
    let mut balancers = Vec::new();
    visible(balancer_objects(b, op, scope, &mut balancers).await)?;
    ecs.extend(databases);
    ecs.extend(balancers);
    Ok(ecs)
}
