use crate::sdk_backend::AwsSdkBackend;
use crate::seam::{
    AwsAuthOptions, AwsBackend, ComputeLaunchReq, DeletePhase, StoreCreateReq, drift_kind_for,
    is_spot_capacity_error, mandatory_tags,
};
use async_trait::async_trait;
use scale0_core::{
    AccountInfo, CoreError, CostBreakdown, DestroyReport, DriftEntry, DriftKind, NetworkResource,
    NetworkSpec, Provider, ProviderContext, QuotaReport, RuntimeType, ServiceResource,
    ServiceRunState, ServiceSpec, StackMode, StackState, StoreKind, StoreResource, StoreSpec,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

/// AWS BYOK Provider implementing `scale0_core::Provider` behind a testable `AwsBackend` seam.
pub struct AwsProvider<B: AwsBackend = AwsSdkBackend> {
    backend: Arc<B>,
    auth: AwsAuthOptions,
    last_network: Mutex<Option<NetworkResource>>,
    lb_eips: Mutex<HashMap<String, Vec<String>>>,
}

impl AwsProvider<AwsSdkBackend> {
    #[must_use]
    pub fn new() -> Self {
        Self::with_backend(Arc::new(AwsSdkBackend), AwsAuthOptions::default())
    }

    #[must_use]
    pub fn with_assume_role(role_arn: String, external_id: String) -> Self {
        Self::with_backend(
            Arc::new(AwsSdkBackend),
            AwsAuthOptions {
                role_arn: Some(role_arn),
                external_id: Some(external_id),
            },
        )
    }
}

impl Default for AwsProvider<AwsSdkBackend> {
    fn default() -> Self {
        Self::new()
    }
}

impl<B: AwsBackend> AwsProvider<B> {
    #[must_use]
    pub fn with_backend(backend: Arc<B>, auth: AwsAuthOptions) -> Self {
        Self {
            backend,
            auth,
            last_network: Mutex::new(None),
            lb_eips: Mutex::new(HashMap::new()),
        }
    }

    fn resolve_instance_type(svc: &ServiceSpec) -> String {
        if let Some(exact) = &svc.exact_instance {
            return exact.clone();
        }
        if let Some(gpu) = svc.gpu {
            return gpu.aws_instance_type().to_string();
        }
        svc.size.specs().2.to_string()
    }
}

#[async_trait]
impl<B: AwsBackend + 'static> Provider for AwsProvider<B> {
    fn name(&self) -> &'static str {
        "aws"
    }

    async fn validate_credentials(&self, ctx: &ProviderContext) -> Result<AccountInfo, CoreError> {
        let session = self.backend.validate_identity(ctx, &self.auth).await?;
        tracing::info!(
            account_id = %session.account_id,
            assumed_role = session.assumed_role,
            region = %ctx.region,
            "validated AWS credentials"
        );
        Ok(AccountInfo {
            provider: "aws".into(),
            account_id: session.account_id,
            identity_arn: session.identity_arn,
        })
    }

    async fn check_quotas(
        &self,
        ctx: &ProviderContext,
        required_gpu_vcpus: u32,
        needs_new_vpc: bool,
    ) -> Result<QuotaReport, CoreError> {
        let quotas = self.backend.read_quotas(ctx).await?;
        if needs_new_vpc && quotas.vpcs_in_use >= quotas.vpc_limit {
            let msg = format!(
                "AWS VPC quota reached in {} ({}/{}). Request increase at https://{}.console.aws.amazon.com/servicequotas/home/services/vpc/quotas",
                ctx.region, quotas.vpcs_in_use, quotas.vpc_limit, ctx.region
            );
            return Ok(QuotaReport {
                vpc_used: quotas.vpcs_in_use,
                vpc_limit: quotas.vpc_limit,
                gpu_vcpu_required: required_gpu_vcpus,
                gpu_vcpu_limit: quotas.gpu_vcpu_limit,
                passed: false,
                message: Some(msg),
            });
        }
        if required_gpu_vcpus > 0 && quotas.gpu_vcpu_limit < required_gpu_vcpus {
            let msg = format!(
                "AWS GPU vCPU quota insufficient in {} (required {}, limit {}). Request G/P quota at https://{}.console.aws.amazon.com/servicequotas/home/services/ec2/quotas",
                ctx.region, required_gpu_vcpus, quotas.gpu_vcpu_limit, ctx.region
            );
            return Ok(QuotaReport {
                vpc_used: quotas.vpcs_in_use,
                vpc_limit: quotas.vpc_limit,
                gpu_vcpu_required: required_gpu_vcpus,
                gpu_vcpu_limit: quotas.gpu_vcpu_limit,
                passed: false,
                message: Some(msg),
            });
        }
        Ok(QuotaReport {
            vpc_used: quotas.vpcs_in_use,
            vpc_limit: quotas.vpc_limit,
            gpu_vcpu_required: required_gpu_vcpus,
            gpu_vcpu_limit: quotas.gpu_vcpu_limit,
            passed: true,
            message: None,
        })
    }

    async fn ensure_network(
        &self,
        ctx: &ProviderContext,
        net: &NetworkSpec,
    ) -> Result<NetworkResource, CoreError> {
        let vpc = if let Some(vpc_id) = &net.existing_vpc_id {
            self.backend
                .find_vpc_by_id(ctx, vpc_id)
                .await?
                .ok_or_else(|| CoreError::NotFound(format!("existing AWS VPC '{vpc_id}'")))?
        } else if let Some(shared) = self.backend.find_shared_network_vpc(ctx, &net.name).await? {
            shared
        } else {
            let tags = mandatory_tags(ctx);
            self.backend.create_vpc_stack(ctx, &net.name, tags).await?
        };

        let resource = NetworkResource {
            network_id: vpc.vpc_id,
            name: net.name.clone(),
            cidr: vpc.cidr,
            managed_by_scale0: vpc.created_by_scale0,
            subnet_ids: vpc.subnet_ids,
            public_sg_id: Some(vpc.public_sg_id),
            internal_sg_id: Some(vpc.internal_sg_id),
        };
        if let Ok(mut guard) = self.last_network.lock() {
            *guard = Some(resource.clone());
        }
        Ok(resource)
    }

    async fn provision_store(
        &self,
        ctx: &ProviderContext,
        store: &StoreSpec,
    ) -> Result<StoreResource, CoreError> {
        let net_cache = self.last_network.lock().ok().and_then(|g| g.clone());
        let vpc_id = net_cache
            .as_ref()
            .map(|n| n.network_id.clone())
            .unwrap_or_else(|| store.network_id.clone());
        let internal_sg_id = net_cache
            .and_then(|n| n.internal_sg_id)
            .unwrap_or_else(|| "sg-internal".into());

        let req = StoreCreateReq {
            name: store.name.clone(),
            kind: store.kind,
            mode: ctx.mode,
            vpc_id,
            internal_sg_id,
            version: store.version.clone(),
            storage: store.storage.clone(),
            branching: store.branching,
            shared: store.shared,
            bucket: store.bucket.clone(),
            tags: mandatory_tags(ctx),
        };
        let rec = self.backend.provision_store_resource(ctx, &req).await?;

        let mut env = BTreeMap::new();
        match store.kind {
            StoreKind::Postgres => {
                env.insert(
                    "DATABASE_URL".into(),
                    format!(
                        "postgres://{}:{}@{}:{}/{}",
                        rec.username,
                        rec.password_secret,
                        rec.endpoint,
                        rec.port,
                        ctx.stack_name.replace('-', "_")
                    ),
                );
            }
            StoreKind::Redis => {
                env.insert(
                    "REDIS_URL".into(),
                    format!("redis://{}:{}", rec.endpoint, rec.port),
                );
            }
            StoreKind::Queue => {
                env.insert(
                    "QUEUE_URL".into(),
                    format!(
                        "https://sqs.{}.amazonaws.com/000000000000/{}",
                        ctx.region, store.name
                    ),
                );
            }
            StoreKind::Storage => {
                let bucket = store
                    .bucket
                    .clone()
                    .unwrap_or_else(|| format!("scale0-{}-{}", ctx.stack_name, store.name));
                env.insert("S3_BUCKET".into(), bucket);
                env.insert("S3_REGION".into(), ctx.region.clone());
            }
        }

        Ok(StoreResource {
            store_id: rec.resource_id.clone(),
            name: store.name.clone(),
            kind: store.kind,
            internal_endpoint: format!("{}:{}", rec.endpoint, rec.port),
            injected_env: env,
            external_ids: vec![rec.resource_id],
        })
    }

    async fn deploy_service(
        &self,
        ctx: &ProviderContext,
        svc: &ServiceSpec,
    ) -> Result<ServiceResource, CoreError> {
        let tags = mandatory_tags(ctx);
        let repo_name = format!("scale0/{}/{}-{}", ctx.stack_name, ctx.env_name, svc.name);
        let ecr_uri = self
            .backend
            .ensure_ecr_repo(ctx, &repo_name, 20, tags.clone())
            .await?;

        let net_cache = self.last_network.lock().ok().and_then(|g| g.clone());
        let vpc_id = net_cache
            .as_ref()
            .map(|n| n.network_id.clone())
            .unwrap_or_else(|| svc.network_id.clone());
        let subnet_id = net_cache
            .as_ref()
            .and_then(|n| n.subnet_ids.first().cloned())
            .unwrap_or_else(|| "subnet-default".into());
        let sg_id = if svc.public {
            net_cache
                .as_ref()
                .and_then(|n| n.public_sg_id.clone())
                .unwrap_or_else(|| "sg-public".into())
        } else {
            net_cache
                .as_ref()
                .and_then(|n| n.internal_sg_id.clone())
                .unwrap_or_else(|| "sg-internal".into())
        };

        let is_gpu = svc.gpu.is_some();
        let is_fargate =
            !is_gpu && svc.runtime_type == RuntimeType::Container && ctx.mode == StackMode::Prod;
        let instance_type = Self::resolve_instance_type(svc);

        let weight_cache_volume =
            is_gpu.then(|| format!("ebs-weights-{}-{}", ctx.stack_name, svc.name));
        let mut launch_req = ComputeLaunchReq {
            service_name: svc.name.clone(),
            mode: ctx.mode,
            instance_type: instance_type.clone(),
            is_fargate,
            is_gpu,
            gpu_count: svc.gpu_count,
            spot: svc.spot,
            public: svc.public,
            port: svc.port,
            vpc_id,
            subnet_id,
            sg_id,
            ecr_repo_uri: ecr_uri.clone(),
            weight_cache_volume,
            env_vars: svc.env_vars.clone(),
            tags,
        };

        let compute = match self.backend.launch_compute(ctx, &launch_req).await {
            Ok(rec) => rec,
            Err(err) if launch_req.spot && is_spot_capacity_error(&err) => {
                tracing::warn!(
                    service = %svc.name,
                    instance_type = %launch_req.instance_type,
                    "Spot capacity unavailable; falling back to On-Demand"
                );
                launch_req.spot = false;
                self.backend.launch_compute(ctx, &launch_req).await?
            }
            Err(err) => return Err(err),
        };

        let mut ext_ids = vec![compute.resource_id.clone()];
        let mut lb_eip_ids = Vec::new();
        if let Some(lb) = &compute.lb_arn {
            ext_ids.push(lb.clone());
            lb_eip_ids.push(lb.clone());
        }
        if let Some(eip) = &compute.eip_alloc_id {
            ext_ids.push(eip.clone());
            lb_eip_ids.push(eip.clone());
        }
        if !lb_eip_ids.is_empty()
            && let Ok(mut guard) = self.lb_eips.lock()
        {
            guard.insert(compute.resource_id.clone(), lb_eip_ids);
        }

        let public_url = if svc.public {
            if let Some(custom) = svc.domains.first()
                && svc.disable_default_domain
            {
                Some(format!("https://{custom}"))
            } else {
                Some(format!(
                    "https://{}-{}.scale0.app",
                    ctx.env_name, ctx.stack_name
                ))
            }
        } else {
            None
        };

        Ok(ServiceResource {
            service_id: format!("{}-{}", ctx.stack_name, svc.name),
            name: svc.name.clone(),
            external_id: compute.resource_id,
            internal_dns: format!("{}.internal", svc.name),
            host_port: svc.port,
            public_url,
            image_digest: svc
                .image
                .clone()
                .unwrap_or_else(|| format!("{ecr_uri}@sha256:immutable")),
            state: if compute.running {
                ServiceRunState::Running
            } else {
                ServiceRunState::Sleeping
            },
            instance_type: compute.instance_type,
            gpu: svc.gpu,
            spot: compute.used_spot,
            external_ids: ext_ids,
        })
    }

    async fn wake_service(
        &self,
        ctx: &ProviderContext,
        service_id: &str,
    ) -> Result<ServiceResource, CoreError> {
        self.backend
            .set_compute_running(ctx, service_id, true)
            .await?;
        Ok(ServiceResource {
            service_id: service_id.into(),
            name: service_id.into(),
            external_id: service_id.into(),
            internal_dns: format!("{service_id}.internal"),
            host_port: None,
            public_url: None,
            image_digest: String::new(),
            state: ServiceRunState::Running,
            instance_type: "t4g.small".into(),
            gpu: None,
            spot: false,
            external_ids: vec![service_id.into()],
        })
    }

    async fn sleep_service(
        &self,
        ctx: &ProviderContext,
        service_id: &str,
    ) -> Result<(), CoreError> {
        self.backend
            .set_compute_running(ctx, service_id, false)
            .await
    }

    async fn destroy_stack(
        &self,
        ctx: &ProviderContext,
        state: &StackState,
    ) -> Result<DestroyReport, CoreError> {
        let mut deleted = Vec::new();
        let mut preserved = Vec::new();

        // Phase 1: Compute services / GPU EC2 / Fargate tasks
        for svc in state.services.values() {
            self.backend
                .delete_resource(ctx, DeletePhase::Compute, &svc.external_id)
                .await?;
            deleted.push(svc.external_id.clone());
        }

        // Phase 2: Load Balancers / Target Groups / Elastic IPs / NAT Gateways
        for svc in state.services.values() {
            for ext in &svc.external_ids {
                if ext != &svc.external_id {
                    self.backend
                        .delete_resource(ctx, DeletePhase::LoadBalancerOrEip, ext)
                        .await?;
                    deleted.push(ext.clone());
                }
            }
        }
        for res in &state.resources {
            if matches!(res.resource_type.as_str(), "alb" | "eip" | "nat") {
                self.backend
                    .delete_resource(ctx, DeletePhase::LoadBalancerOrEip, &res.resource_id)
                    .await?;
                deleted.push(res.resource_id.clone());
            }
        }

        // Phase 3: Managed Stores
        for store in state.stores.values() {
            for ext in &store.external_ids {
                self.backend
                    .delete_resource(ctx, DeletePhase::Store, ext)
                    .await?;
                deleted.push(ext.clone());
            }
        }

        // Phase 4 & 5: Security Groups, Subnets, and VPC (only if created by scale0 & unshared)
        if let Some(net) = &state.network {
            if !net.managed_by_scale0
                || self
                    .backend
                    .has_other_active_stacks_in_vpc(ctx, &net.network_id)
                    .await?
            {
                preserved.push(net.network_id.clone());
            } else {
                if let Some(sg) = &net.public_sg_id {
                    self.backend
                        .delete_resource(ctx, DeletePhase::SecurityGroupOrSubnet, sg)
                        .await?;
                    deleted.push(sg.clone());
                }
                if let Some(sg) = &net.internal_sg_id {
                    self.backend
                        .delete_resource(ctx, DeletePhase::SecurityGroupOrSubnet, sg)
                        .await?;
                    deleted.push(sg.clone());
                }
                for sub in &net.subnet_ids {
                    self.backend
                        .delete_resource(ctx, DeletePhase::SecurityGroupOrSubnet, sub)
                        .await?;
                    deleted.push(sub.clone());
                }
                self.backend
                    .delete_resource(ctx, DeletePhase::Vpc, &net.network_id)
                    .await?;
                deleted.push(net.network_id.clone());
            }
        }

        Ok(DestroyReport {
            deleted_resources: deleted,
            preserved_shared_resources: preserved,
        })
    }

    async fn estimate_hourly_cost(
        &self,
        _ctx: &ProviderContext,
        state: &StackState,
    ) -> Result<CostBreakdown, CoreError> {
        let mut compute_hourly = 0.0;
        let mut gpu_hourly = 0.0;

        for svc in state.services.values() {
            if svc.state != ServiceRunState::Running {
                continue;
            }
            if let Some(gpu) = svc.gpu {
                gpu_hourly += gpu.hourly_usd(svc.spot);
            } else if svc.instance_type.contains("nano") {
                compute_hourly += scale0_core::MachinePreset::Nano.hourly_eco_usd();
            } else if svc.instance_type.contains("micro") {
                compute_hourly += scale0_core::MachinePreset::Micro.hourly_eco_usd();
            } else if svc.instance_type.contains("medium") {
                compute_hourly += scale0_core::MachinePreset::Medium.hourly_eco_usd();
            } else if svc.instance_type.contains("large") && !svc.instance_type.contains("xlarge") {
                compute_hourly += scale0_core::MachinePreset::Large.hourly_eco_usd();
            } else if svc.instance_type.contains("xlarge") {
                compute_hourly += scale0_core::MachinePreset::Xlarge.hourly_eco_usd();
            } else {
                compute_hourly += scale0_core::MachinePreset::Small.hourly_eco_usd();
            }
        }

        let stores_hourly = if state.mode == StackMode::Prod {
            (state.stores.len() as f64) * 0.021
        } else {
            (state.stores.len() as f64) * 0.0025
        };
        let network_hourly = if state.mode == StackMode::Prod {
            0.0225
        } else {
            0.005
        };
        let total = compute_hourly + gpu_hourly + stores_hourly + network_hourly;

        Ok(CostBreakdown {
            compute_hourly_usd: (compute_hourly * 10000.0).round() / 10000.0,
            stores_hourly_usd: (stores_hourly * 10000.0).round() / 10000.0,
            network_hourly_usd: (network_hourly * 10000.0).round() / 10000.0,
            gpu_hourly_usd: (gpu_hourly * 10000.0).round() / 10000.0,
            total_hourly_usd: (total * 10000.0).round() / 10000.0,
            monthly_estimate_usd: ((total * 730.0) * 100.0).round() / 100.0,
        })
    }

    async fn detect_drift(
        &self,
        ctx: &ProviderContext,
        state: &StackState,
    ) -> Result<Vec<DriftEntry>, CoreError> {
        let mut entries = Vec::new();
        for svc in state.services.values() {
            let live = self
                .backend
                .inspect_live_resource(ctx, &svc.external_id, "service")
                .await?;
            let expect_running = svc.state == ServiceRunState::Running;
            if let Some(kind) = drift_kind_for(&live, expect_running) {
                entries.push(DriftEntry {
                    resource_id: svc.external_id.clone(),
                    resource_type: "service".into(),
                    drift_kind: kind,
                    details: format!("service '{}' live state drifted ({:?})", svc.name, kind),
                });
            }
        }
        if let Some(net) = &state.network {
            let vpc_live = self
                .backend
                .inspect_live_resource(ctx, &net.network_id, "vpc")
                .await?;
            if !vpc_live.exists {
                entries.push(DriftEntry {
                    resource_id: net.network_id.clone(),
                    resource_type: "vpc".into(),
                    drift_kind: DriftKind::Missing,
                    details: "VPC missing in AWS".into(),
                });
            }
            if let Some(sg) = &net.internal_sg_id {
                let sg_live = self.backend.inspect_live_resource(ctx, sg, "sg").await?;
                if let Some(kind) = drift_kind_for(&sg_live, false) {
                    entries.push(DriftEntry {
                        resource_id: sg.clone(),
                        resource_type: "security_group".into(),
                        drift_kind: kind,
                        details: format!("internal security group '{sg}' drifted ({kind:?})"),
                    });
                }
            }
        }
        Ok(entries)
    }
}
