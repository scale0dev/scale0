use async_trait::async_trait;
use scale0_core::{CoreError, DriftKind, ProviderContext, StackMode, StoreKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AwsTag {
    pub key: String,
    pub value: String,
}

/// Generates mandatory Spec 02 tags for every AWS resource created by `scale0`.
#[must_use]
pub fn mandatory_tags(ctx: &ProviderContext) -> Vec<AwsTag> {
    vec![
        AwsTag {
            key: "scale0:managed".into(),
            value: "true".into(),
        },
        AwsTag {
            key: "scale0:org_id".into(),
            value: ctx.org_id.clone(),
        },
        AwsTag {
            key: "scale0:stack_id".into(),
            value: ctx.stack_id.clone(),
        },
        AwsTag {
            key: "scale0:env".into(),
            value: ctx.env_name.clone(),
        },
    ]
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AwsAuthOptions {
    pub role_arn: Option<String>,
    pub external_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssumedSession {
    pub account_id: String,
    pub identity_arn: String,
    pub assumed_role: bool,
    pub external_id_used: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaValues {
    pub vpcs_in_use: u32,
    pub vpc_limit: u32,
    pub gpu_vcpu_limit: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpcRecord {
    pub vpc_id: String,
    pub cidr: String,
    pub subnet_ids: Vec<String>,
    pub public_sg_id: String,
    pub internal_sg_id: String,
    pub created_by_scale0: bool,
    pub tags: Vec<AwsTag>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreCreateReq {
    pub name: String,
    pub kind: StoreKind,
    pub mode: StackMode,
    pub vpc_id: String,
    pub internal_sg_id: String,
    pub version: Option<String>,
    pub storage: Option<String>,
    pub branching: bool,
    pub shared: bool,
    pub bucket: Option<String>,
    pub tags: Vec<AwsTag>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreRecord {
    pub resource_id: String,
    pub endpoint: String,
    pub port: u16,
    pub username: String,
    pub password_secret: String,
    pub tags: Vec<AwsTag>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeLaunchReq {
    pub service_name: String,
    pub mode: StackMode,
    pub instance_type: String,
    pub is_fargate: bool,
    pub is_gpu: bool,
    pub gpu_count: u32,
    pub spot: bool,
    pub public: bool,
    pub port: Option<u16>,
    pub vpc_id: String,
    pub subnet_id: String,
    pub sg_id: String,
    pub ecr_repo_uri: String,
    pub weight_cache_volume: Option<String>,
    pub env_vars: BTreeMap<String, String>,
    pub tags: Vec<AwsTag>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeRecord {
    pub resource_id: String,
    pub lb_arn: Option<String>,
    pub eip_alloc_id: Option<String>,
    pub instance_type: String,
    pub used_spot: bool,
    pub running: bool,
    pub tags: Vec<AwsTag>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveResourceStatus {
    pub resource_id: String,
    pub exists: bool,
    pub public_ssh_or_db_exposed: bool,
    pub running: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeletePhase {
    Compute,
    LoadBalancerOrEip,
    Store,
    SecurityGroupOrSubnet,
    Vpc,
}

/// Abstract AWS SDK seam enabling full offline testing with exact call/tag/teardown assertions.
#[async_trait]
pub trait AwsBackend: Send + Sync {
    async fn validate_identity(
        &self,
        ctx: &ProviderContext,
        auth: &AwsAuthOptions,
    ) -> Result<AssumedSession, CoreError>;

    async fn read_quotas(&self, ctx: &ProviderContext) -> Result<QuotaValues, CoreError>;

    async fn find_vpc_by_id(
        &self,
        ctx: &ProviderContext,
        vpc_id: &str,
    ) -> Result<Option<VpcRecord>, CoreError>;

    async fn find_shared_network_vpc(
        &self,
        ctx: &ProviderContext,
        network_name: &str,
    ) -> Result<Option<VpcRecord>, CoreError>;

    async fn create_vpc_stack(
        &self,
        ctx: &ProviderContext,
        network_name: &str,
        tags: Vec<AwsTag>,
    ) -> Result<VpcRecord, CoreError>;

    async fn ensure_ecr_repo(
        &self,
        ctx: &ProviderContext,
        repo_name: &str,
        keep_last_images: u32,
        tags: Vec<AwsTag>,
    ) -> Result<String, CoreError>;

    async fn provision_store_resource(
        &self,
        ctx: &ProviderContext,
        req: &StoreCreateReq,
    ) -> Result<StoreRecord, CoreError>;

    async fn launch_compute(
        &self,
        ctx: &ProviderContext,
        req: &ComputeLaunchReq,
    ) -> Result<ComputeRecord, CoreError>;

    async fn set_compute_running(
        &self,
        ctx: &ProviderContext,
        resource_id: &str,
        running: bool,
    ) -> Result<(), CoreError>;

    async fn delete_resource(
        &self,
        ctx: &ProviderContext,
        phase: DeletePhase,
        resource_id: &str,
    ) -> Result<(), CoreError>;

    async fn has_other_active_stacks_in_vpc(
        &self,
        ctx: &ProviderContext,
        vpc_id: &str,
    ) -> Result<bool, CoreError>;

    async fn inspect_live_resource(
        &self,
        ctx: &ProviderContext,
        resource_id: &str,
        resource_type: &str,
    ) -> Result<LiveResourceStatus, CoreError>;
}

/// Checks if an error indicates AWS Spot capacity exhaustion so `AwsProvider` can fall back to On-Demand.
#[must_use]
pub fn is_spot_capacity_error(err: &CoreError) -> bool {
    matches!(err, CoreError::Provider { message, .. } if message.contains("InsufficientInstanceCapacity") || message.contains("SpotMaxPriceTooLow"))
}

#[must_use]
pub fn drift_kind_for(status: &LiveResourceStatus, expect_running: bool) -> Option<DriftKind> {
    if !status.exists {
        return Some(DriftKind::Missing);
    }
    if status.public_ssh_or_db_exposed {
        return Some(DriftKind::SecurityGroupExposed);
    }
    if let Some(actual_running) = status.running
        && actual_running != expect_running
    {
        return Some(DriftKind::StateMismatch);
    }
    None
}
