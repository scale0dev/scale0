// SPDX-License-Identifier: BUSL-1.1
//! Credential binding (AWS-001, AWS-002). This is the ONLY module that may read the ambient AWS
//! environment (profile, env vars, instance metadata). A source-scan test enforces it.

use crate::gate::Gate;
use aws_config::retry::RetryConfig;
use aws_config::timeout::TimeoutConfig;
use aws_config::{BehaviorVersion, Region, SdkConfig};
use scale0_provider_sdk::{AuthSpec, Connection, ErrorKind, OpContext, ProviderError};
use std::sync::Arc;
use std::time::Duration;

/// Every service client of one session, built from one bound configuration.
#[derive(Clone)]
pub struct Clients {
    pub ec2: aws_sdk_ec2::Client,
    pub s3: aws_sdk_s3::Client,
    pub iam: aws_sdk_iam::Client,
    pub ecr: aws_sdk_ecr::Client,
    pub codebuild: aws_sdk_codebuild::Client,
    pub logs: aws_sdk_cloudwatchlogs::Client,
    pub ecs: aws_sdk_ecs::Client,
    pub elb: aws_sdk_elasticloadbalancingv2::Client,
    pub rds: aws_sdk_rds::Client,
    pub acm: aws_sdk_acm::Client,
    pub sts: aws_sdk_sts::Client,
    pub ssm: aws_sdk_ssm::Client,
    pub tagging: aws_sdk_resourcegroupstagging::Client,
    pub quotas: aws_sdk_servicequotas::Client,
    pub region: String,
}

impl Clients {
    #[must_use]
    pub fn new(cfg: &SdkConfig, region: &str) -> Self {
        Self {
            ec2: aws_sdk_ec2::Client::new(cfg),
            s3: aws_sdk_s3::Client::new(cfg),
            iam: aws_sdk_iam::Client::new(cfg),
            ecr: aws_sdk_ecr::Client::new(cfg),
            codebuild: aws_sdk_codebuild::Client::new(cfg),
            logs: aws_sdk_cloudwatchlogs::Client::new(cfg),
            ecs: aws_sdk_ecs::Client::new(cfg),
            elb: aws_sdk_elasticloadbalancingv2::Client::new(cfg),
            rds: aws_sdk_rds::Client::new(cfg),
            acm: aws_sdk_acm::Client::new(cfg),
            sts: aws_sdk_sts::Client::new(cfg),
            ssm: aws_sdk_ssm::Client::new(cfg),
            tagging: aws_sdk_resourcegroupstagging::Client::new(cfg),
            quotas: aws_sdk_servicequotas::Client::new(cfg),
            region: region.to_string(),
        }
    }
}

/// Who the session is, as AWS reports it.
#[derive(Debug, Clone)]
pub struct Identity {
    pub account: String,
    pub arn: String,
}

/// A bound session: credentials resolved inside `connect`, never again from the environment.
pub struct Bound {
    pub clients: Clients,
    pub identity: Identity,
    pub gate: Arc<Gate>,
}

fn timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(Duration::from_secs(15))
        .operation_attempt_timeout(Duration::from_secs(60))
        .build()
}

pub(crate) async fn ambient(region: &str) -> SdkConfig {
    aws_config::defaults(BehaviorVersion::latest())
        .region(Region::new(region.to_string()))
        // The engine owns retries (classified, with backoff); the SDK must not hide them.
        .retry_config(RetryConfig::standard().with_max_attempts(3))
        .timeout_config(timeouts())
        .load()
        .await
}

/// The ambient credential chain for the on-host agent (instance profile). Only the host agent
/// binary calls this.
pub async fn ambient_for_agent(region: &str) -> SdkConfig {
    ambient(region).await
}

fn auth_error(what: &str, detail: &str) -> ProviderError {
    ProviderError::new(ErrorKind::Unauthenticated, format!("{what}: {detail}"))
}

/// Build the configuration for `conn` and prove it works with `sts:GetCallerIdentity`.
///
/// # Errors
/// `Unauthenticated` for hosted+ambient, missing or rejected credentials, or an unsupported
/// auth kind; `PermissionDenied` when the role cannot be assumed.
pub async fn bind(conn: &Connection, op: &OpContext) -> Result<Bound, ProviderError> {
    let region = conn.region.clone();
    let cfg = match &conn.auth {
        AuthSpec::Ambient => {
            if conn.hosted {
                return Err(auth_error(
                    "connect",
                    "ambient credentials are not allowed in hosted mode",
                ));
            }
            ambient(&region).await
        }
        AuthSpec::AssumeRole { role, external_id } => {
            let base = ambient(&region).await;
            let provider = aws_config::sts::AssumeRoleProvider::builder(role.clone())
                .external_id(external_id.clone())
                .session_name(format!(
                    "scale0-{}",
                    op.trace.op_id.chars().take(24).collect::<String>()
                ))
                .region(Region::new(region.clone()))
                .configure(&base)
                .build()
                .await;
            aws_config::defaults(BehaviorVersion::latest())
                .region(Region::new(region.clone()))
                .credentials_provider(provider)
                .retry_config(RetryConfig::standard().with_max_attempts(3))
                .timeout_config(timeouts())
                .load()
                .await
        }
        _ => {
            return Err(ProviderError::new(
                ErrorKind::Unsupported,
                "the aws provider supports ambient credentials and assume-role with an external id",
            ));
        }
    };
    let clients = Clients::new(&cfg, &region);
    let gate = Gate::new();
    let mut attempt = 0u32;
    let who = loop {
        match gate
            .read(
                op,
                "sts:GetCallerIdentity",
                clients.sts.get_caller_identity().send(),
            )
            .await
        {
            Ok(w) => break w,
            // Connecting is the one call worth retrying here: nothing has happened yet.
            Err(e) if matches!(e.kind, ErrorKind::Transient) && attempt < 3 => {
                attempt += 1;
                op.guard(async {
                    tokio::time::sleep(Duration::from_millis(500 * u64::from(attempt))).await;
                    Ok(())
                })
                .await?;
            }
            Err(e) => return Err(e),
        }
    };
    Ok(Bound {
        clients,
        identity: Identity {
            account: who.account().unwrap_or_default().to_string(),
            arn: who.arn().unwrap_or_default().to_string(),
        },
        gate,
    })
}

/// Timeouts for large uploads (the host agent artifact) over slow links.
#[must_use]
pub fn upload_timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(Duration::from_secs(15))
        .operation_attempt_timeout(Duration::from_secs(600))
        .build()
}
