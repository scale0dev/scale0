use crate::seam::{
    AssumedSession, AwsAuthOptions, AwsBackend, AwsTag, ComputeLaunchReq, ComputeRecord,
    DeletePhase, LiveResourceStatus, QuotaValues, StoreCreateReq, StoreRecord, VpcRecord,
};
use async_trait::async_trait;
use scale0_core::{CoreError, ProviderContext};
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Debug, Default)]
pub struct MockAwsState {
    pub ops: Vec<String>,
    pub delete_phases: Vec<(DeletePhase, String)>,
    pub quota_override: Option<QuotaValues>,
    pub fail_spot_once: bool,
    pub fail_next_compute: bool,
    pub shared_vpcs: HashMap<String, VpcRecord>,
    pub existing_vpcs: HashMap<String, VpcRecord>,
    pub other_stacks_in_vpc: bool,
    pub live_overrides: HashMap<String, LiveResourceStatus>,
    pub launched_computes: Vec<ComputeLaunchReq>,
    pub created_stores: Vec<StoreCreateReq>,
    pub created_vpcs: Vec<VpcRecord>,
    pub last_auth: Option<AwsAuthOptions>,
    next_id: u64,
}

/// Deterministic in-memory AWS mock backend for offline testing of all provisioning, quota, Spot, drift, and teardown paths.
#[derive(Debug, Default)]
pub struct MockAwsBackend {
    pub state: Mutex<MockAwsState>,
}

impl MockAwsBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AwsBackend for MockAwsBackend {
    async fn validate_identity(
        &self,
        _ctx: &ProviderContext,
        auth: &AwsAuthOptions,
    ) -> Result<AssumedSession, CoreError> {
        let mut st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        st.ops.push("sts:validate".into());
        st.last_auth = Some(auth.clone());
        Ok(AssumedSession {
            account_id: "123456789012".into(),
            identity_arn: auth
                .role_arn
                .clone()
                .unwrap_or_else(|| "arn:aws:iam::123456789012:user/dev".into()),
            assumed_role: auth.role_arn.is_some(),
            external_id_used: auth.external_id.clone(),
        })
    }

    async fn read_quotas(&self, _ctx: &ProviderContext) -> Result<QuotaValues, CoreError> {
        let mut st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        st.ops.push("servicequotas:read".into());
        Ok(st.quota_override.clone().unwrap_or(QuotaValues {
            vpcs_in_use: 1,
            vpc_limit: 5,
            gpu_vcpu_limit: 16,
        }))
    }

    async fn find_vpc_by_id(
        &self,
        _ctx: &ProviderContext,
        vpc_id: &str,
    ) -> Result<Option<VpcRecord>, CoreError> {
        let st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        Ok(st.existing_vpcs.get(vpc_id).cloned())
    }

    async fn find_shared_network_vpc(
        &self,
        _ctx: &ProviderContext,
        network_name: &str,
    ) -> Result<Option<VpcRecord>, CoreError> {
        let st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        Ok(st.shared_vpcs.get(network_name).cloned())
    }

    async fn create_vpc_stack(
        &self,
        _ctx: &ProviderContext,
        network_name: &str,
        tags: Vec<AwsTag>,
    ) -> Result<VpcRecord, CoreError> {
        let mut st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        if let Some(existing) = st.shared_vpcs.get(network_name).cloned() {
            return Ok(existing);
        }
        st.next_id += 1;
        let id = st.next_id;
        let rec = VpcRecord {
            vpc_id: format!("vpc-{id:08x}"),
            cidr: "10.42.0.0/16".into(),
            subnet_ids: vec![format!("subnet-{id:08x}")],
            public_sg_id: format!("sg-pub-{id:08x}"),
            internal_sg_id: format!("sg-int-{id:08x}"),
            created_by_scale0: true,
            tags,
        };
        st.ops.push(format!("ec2:create_vpc:{}", rec.vpc_id));
        st.shared_vpcs.insert(network_name.to_string(), rec.clone());
        st.created_vpcs.push(rec.clone());
        Ok(rec)
    }

    async fn ensure_ecr_repo(
        &self,
        _ctx: &ProviderContext,
        repo_name: &str,
        _keep_last_images: u32,
        _tags: Vec<AwsTag>,
    ) -> Result<String, CoreError> {
        let mut st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        st.ops.push(format!("ecr:ensure:{repo_name}"));
        Ok(format!(
            "123456789012.dkr.ecr.us-east-1.amazonaws.com/{repo_name}"
        ))
    }

    async fn provision_store_resource(
        &self,
        _ctx: &ProviderContext,
        req: &StoreCreateReq,
    ) -> Result<StoreRecord, CoreError> {
        let mut st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        st.next_id += 1;
        let resource_id = format!("store-{}-{:04x}", req.name, st.next_id);
        st.ops.push(format!("store:create:{resource_id}"));
        st.created_stores.push(req.clone());
        Ok(StoreRecord {
            resource_id,
            endpoint: format!("{}.internal", req.name),
            port: 5432,
            username: "scale0".into(),
            password_secret: "secret".into(),
            tags: req.tags.clone(),
        })
    }

    async fn launch_compute(
        &self,
        _ctx: &ProviderContext,
        req: &ComputeLaunchReq,
    ) -> Result<ComputeRecord, CoreError> {
        let mut st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        if st.fail_next_compute {
            st.fail_next_compute = false;
            return Err(CoreError::Provider {
                provider: "aws".into(),
                message: "simulated transient compute launch failure".into(),
            });
        }
        if req.spot && st.fail_spot_once {
            st.fail_spot_once = false;
            return Err(CoreError::Provider {
                provider: "aws".into(),
                message: "InsufficientInstanceCapacity for Spot".into(),
            });
        }
        st.next_id += 1;
        let id = st.next_id;
        let res_id = format!("i-{id:08x}");
        st.ops.push(format!("compute:launch:{res_id}"));
        st.launched_computes.push(req.clone());
        Ok(ComputeRecord {
            resource_id: res_id,
            lb_arn: (req.public && req.mode == scale0_core::StackMode::Prod)
                .then(|| format!("arn:aws:elasticloadbalancing:us-east-1:123:loadbalancer/{id}")),
            eip_alloc_id: (!req.is_fargate && req.public).then(|| format!("eipalloc-{id:08x}")),
            instance_type: req.instance_type.clone(),
            used_spot: req.spot,
            running: true,
            tags: req.tags.clone(),
        })
    }

    async fn set_compute_running(
        &self,
        _ctx: &ProviderContext,
        resource_id: &str,
        running: bool,
    ) -> Result<(), CoreError> {
        let mut st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        st.ops
            .push(format!("compute:set_running:{resource_id}:{running}"));
        Ok(())
    }

    async fn delete_resource(
        &self,
        _ctx: &ProviderContext,
        phase: DeletePhase,
        resource_id: &str,
    ) -> Result<(), CoreError> {
        let mut st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        st.delete_phases.push((phase, resource_id.to_string()));
        Ok(())
    }

    async fn has_other_active_stacks_in_vpc(
        &self,
        _ctx: &ProviderContext,
        _vpc_id: &str,
    ) -> Result<bool, CoreError> {
        let st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        Ok(st.other_stacks_in_vpc)
    }

    async fn inspect_live_resource(
        &self,
        _ctx: &ProviderContext,
        resource_id: &str,
        _resource_type: &str,
    ) -> Result<LiveResourceStatus, CoreError> {
        let st = self.state.lock().map_err(|_| CoreError::Provider {
            provider: "aws".into(),
            message: "mock lock poisoned".into(),
        })?;
        Ok(st
            .live_overrides
            .get(resource_id)
            .cloned()
            .unwrap_or(LiveResourceStatus {
                resource_id: resource_id.to_string(),
                exists: true,
                public_ssh_or_db_exposed: false,
                running: Some(true),
            }))
    }
}
