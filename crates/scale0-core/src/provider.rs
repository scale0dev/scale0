use crate::config::{
    GpuTier, MachinePreset, QueueProvider, RuntimeType, ServiceKind, StackMode, VolumeSpec,
};
use crate::error::CoreError;
use crate::state::StackState;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tokio_util::sync::CancellationToken;

/// Contextual metadata passed into every `Provider` call.
#[derive(Debug, Clone)]
pub struct ProviderContext {
    pub org_id: String,
    pub stack_id: String,
    pub stack_name: String,
    pub env_name: String,
    pub region: String,
    pub mode: StackMode,
    pub cancel: CancellationToken,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountInfo {
    pub provider: String,
    pub account_id: String,
    pub identity_arn: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuotaReport {
    pub vpc_used: u32,
    pub vpc_limit: u32,
    pub gpu_vcpu_required: u32,
    pub gpu_vcpu_limit: u32,
    pub passed: bool,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkSpec {
    pub name: String,
    pub existing_vpc_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkResource {
    pub network_id: String,
    pub name: String,
    pub cidr: String,
    pub managed_by_scale0: bool,
    pub subnet_ids: Vec<String>,
    pub public_sg_id: Option<String>,
    pub internal_sg_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum StoreKind {
    Postgres,
    Redis,
    Queue,
    Storage,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreSpec {
    pub name: String,
    pub kind: StoreKind,
    pub version: Option<String>,
    pub storage: Option<String>,
    pub branching: bool,
    pub shared: bool,
    pub base_env: Option<String>,
    pub queue_provider: Option<QueueProvider>,
    pub bucket: Option<String>,
    pub network_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreResource {
    pub store_id: String,
    pub name: String,
    pub kind: StoreKind,
    pub internal_endpoint: String,
    pub injected_env: BTreeMap<String, String>,
    pub external_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub kind: ServiceKind,
    pub runtime_type: RuntimeType,
    pub build_context: Option<String>,
    pub image: Option<String>,
    pub command: Option<Vec<String>>,
    pub port: Option<u16>,
    pub public: bool,
    pub domains: Vec<String>,
    pub disable_default_domain: bool,
    pub static_ip: bool,
    pub healthcheck: Option<String>,
    pub grace_period_secs: u64,
    pub size: MachinePreset,
    pub exact_instance: Option<String>,
    pub gpu: Option<GpuTier>,
    pub gpu_count: u32,
    pub spot: bool,
    pub min_replicas: u32,
    pub max_replicas: u32,
    pub idle_timeout_secs: Option<u64>,
    pub volumes: Vec<VolumeSpec>,
    pub network_id: String,
    pub env_vars: BTreeMap<String, String>,
    pub secret_refs: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ServiceRunState {
    Running,
    Sleeping,
    Stopped,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceResource {
    pub service_id: String,
    pub name: String,
    pub external_id: String,
    pub internal_dns: String,
    pub host_port: Option<u16>,
    pub public_url: Option<String>,
    pub image_digest: String,
    pub state: ServiceRunState,
    pub instance_type: String,
    pub gpu: Option<GpuTier>,
    pub spot: bool,
    pub external_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CostBreakdown {
    pub compute_hourly_usd: f64,
    pub stores_hourly_usd: f64,
    pub network_hourly_usd: f64,
    pub gpu_hourly_usd: f64,
    pub total_hourly_usd: f64,
    pub monthly_estimate_usd: f64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    Missing,
    SecurityGroupExposed,
    StateMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriftEntry {
    pub resource_id: String,
    pub resource_type: String,
    pub drift_kind: DriftKind,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DestroyReport {
    pub deleted_resources: Vec<String>,
    pub preserved_shared_resources: Vec<String>,
}

/// Cloud-agnostic hexagonal port implemented by all providers (AWS, Docker local, Hetzner, Managed).
#[async_trait]
pub trait Provider: Send + Sync {
    fn name(&self) -> &'static str;

    async fn validate_credentials(&self, ctx: &ProviderContext) -> Result<AccountInfo, CoreError>;

    async fn check_quotas(
        &self,
        ctx: &ProviderContext,
        required_gpu_vcpus: u32,
        needs_new_vpc: bool,
    ) -> Result<QuotaReport, CoreError>;

    async fn ensure_network(
        &self,
        ctx: &ProviderContext,
        net: &NetworkSpec,
    ) -> Result<NetworkResource, CoreError>;

    async fn provision_store(
        &self,
        ctx: &ProviderContext,
        store: &StoreSpec,
    ) -> Result<StoreResource, CoreError>;

    async fn deploy_service(
        &self,
        ctx: &ProviderContext,
        svc: &ServiceSpec,
    ) -> Result<ServiceResource, CoreError>;

    async fn wake_service(
        &self,
        ctx: &ProviderContext,
        service_id: &str,
    ) -> Result<ServiceResource, CoreError>;

    async fn sleep_service(&self, ctx: &ProviderContext, service_id: &str)
    -> Result<(), CoreError>;

    async fn destroy_stack(
        &self,
        ctx: &ProviderContext,
        state: &StackState,
    ) -> Result<DestroyReport, CoreError>;

    async fn estimate_hourly_cost(
        &self,
        ctx: &ProviderContext,
        state: &StackState,
    ) -> Result<CostBreakdown, CoreError>;

    async fn detect_drift(
        &self,
        ctx: &ProviderContext,
        state: &StackState,
    ) -> Result<Vec<DriftEntry>, CoreError>;
}
