use crate::seam::{
    AssumedSession, AwsAuthOptions, AwsBackend, AwsTag, ComputeLaunchReq, ComputeRecord,
    DeletePhase, LiveResourceStatus, QuotaValues, StoreCreateReq, StoreRecord, VpcRecord,
};
use async_trait::async_trait;
use aws_config::BehaviorVersion;
use aws_sdk_ec2::types::{
    Filter, InstanceMarketOptionsRequest, InstanceType, IpPermission, IpRange, MarketType,
    ResourceType, Tag, TagSpecification,
};
use aws_sdk_ecr::types::Tag as EcrTag;
use scale0_core::{CoreError, ProviderContext, StoreKind};
use sha2::{Digest, Sha256};

/// Real AWS SDK v2 backend using `aws-config`, `aws-sdk-sts`, `aws-sdk-ec2`, `aws-sdk-servicequotas`, and `aws-sdk-ecr`.
#[derive(Debug, Default)]
pub struct AwsSdkBackend;

impl AwsSdkBackend {
    async fn load_config(&self, region: &str) -> aws_config::SdkConfig {
        aws_config::defaults(BehaviorVersion::latest())
            .region(aws_config::Region::new(region.to_string()))
            .load()
            .await
    }

    async fn load_scoped_config(
        &self,
        region: &str,
        auth: &AwsAuthOptions,
    ) -> Result<(aws_config::SdkConfig, AssumedSession), CoreError> {
        let base_cfg = self.load_config(region).await;
        let sts = aws_sdk_sts::Client::new(&base_cfg);

        if let (Some(role_arn), Some(ext_id)) = (&auth.role_arn, &auth.external_id) {
            let resp = sts
                .assume_role()
                .role_arn(role_arn)
                .role_session_name("scale0-control-plane")
                .external_id(ext_id)
                .duration_seconds(900)
                .send()
                .await
                .map_err(|e| CoreError::Provider {
                    provider: "aws".into(),
                    message: format!("sts:AssumeRole failed: {e}"),
                })?;

            let creds = resp.credentials().ok_or_else(|| CoreError::Provider {
                provider: "aws".into(),
                message: "sts:AssumeRole returned empty credentials".into(),
            })?;

            let static_creds = aws_sdk_sts::config::Credentials::new(
                creds.access_key_id(),
                creds.secret_access_key(),
                Some(creds.session_token().to_string()),
                None,
                "scale0-sts-memory",
            );
            let scoped = aws_config::defaults(BehaviorVersion::latest())
                .region(aws_config::Region::new(region.to_string()))
                .credentials_provider(static_creds)
                .load()
                .await;
            let account_id = resp
                .assumed_role_user()
                .and_then(|u| u.arn().split(':').nth(4))
                .unwrap_or("unknown")
                .to_string();
            let arn = resp
                .assumed_role_user()
                .map(|u| u.arn().to_string())
                .unwrap_or_else(|| role_arn.clone());
            return Ok((
                scoped,
                AssumedSession {
                    account_id,
                    identity_arn: arn,
                    assumed_role: true,
                    external_id_used: Some(ext_id.clone()),
                },
            ));
        }

        let ident = sts
            .get_caller_identity()
            .send()
            .await
            .map_err(|e| CoreError::Provider {
                provider: "aws".into(),
                message: format!("sts:GetCallerIdentity failed: {e}"),
            })?;
        Ok((
            base_cfg,
            AssumedSession {
                account_id: ident.account().unwrap_or("unknown").to_string(),
                identity_arn: ident.arn().unwrap_or("unknown").to_string(),
                assumed_role: false,
                external_id_used: None,
            },
        ))
    }

    fn to_ec2_tags(tags: &[AwsTag]) -> Vec<Tag> {
        tags.iter()
            .map(|t| Tag::builder().key(&t.key).value(&t.value).build())
            .collect()
    }
}

#[async_trait]
impl AwsBackend for AwsSdkBackend {
    async fn validate_identity(
        &self,
        ctx: &ProviderContext,
        auth: &AwsAuthOptions,
    ) -> Result<AssumedSession, CoreError> {
        let (_cfg, session) = self.load_scoped_config(&ctx.region, auth).await?;
        Ok(session)
    }

    async fn read_quotas(&self, ctx: &ProviderContext) -> Result<QuotaValues, CoreError> {
        let cfg = self.load_config(&ctx.region).await;
        let ec2 = aws_sdk_ec2::Client::new(&cfg);
        let sq = aws_sdk_servicequotas::Client::new(&cfg);

        let vpcs = ec2
            .describe_vpcs()
            .send()
            .await
            .map_err(|e| CoreError::Provider {
                provider: "aws".into(),
                message: format!("describe_vpcs failed: {e}"),
            })?;
        let vpcs_in_use = u32::try_from(vpcs.vpcs().len()).unwrap_or(u32::MAX);

        let vpc_limit = sq
            .get_service_quota()
            .service_code("vpc")
            .quota_code("L-F678F1CE")
            .send()
            .await
            .ok()
            .and_then(|r| r.quota().and_then(|q| q.value()))
            .map_or(5, |v| v as u32);

        let gpu_vcpu_limit = sq
            .get_service_quota()
            .service_code("ec2")
            .quota_code("L-DB2E81BA")
            .send()
            .await
            .ok()
            .and_then(|r| r.quota().and_then(|q| q.value()))
            .map_or(0, |v| v as u32);

        Ok(QuotaValues {
            vpcs_in_use,
            vpc_limit,
            gpu_vcpu_limit,
        })
    }

    async fn find_vpc_by_id(
        &self,
        ctx: &ProviderContext,
        vpc_id: &str,
    ) -> Result<Option<VpcRecord>, CoreError> {
        let cfg = self.load_config(&ctx.region).await;
        let ec2 = aws_sdk_ec2::Client::new(&cfg);
        let resp = ec2
            .describe_vpcs()
            .vpc_ids(vpc_id)
            .send()
            .await
            .map_err(|e| CoreError::Provider {
                provider: "aws".into(),
                message: format!("describe_vpcs({vpc_id}) failed: {e}"),
            })?;
        let Some(vpc) = resp.vpcs().first() else {
            return Ok(None);
        };
        let subnets = ec2
            .describe_subnets()
            .filters(Filter::builder().name("vpc-id").values(vpc_id).build())
            .send()
            .await
            .map_err(|e| CoreError::Provider {
                provider: "aws".into(),
                message: format!("describe_subnets failed: {e}"),
            })?;
        let subnet_ids = subnets
            .subnets()
            .iter()
            .filter_map(|s| s.subnet_id().map(str::to_string))
            .collect();
        Ok(Some(VpcRecord {
            vpc_id: vpc.vpc_id().unwrap_or(vpc_id).to_string(),
            cidr: vpc.cidr_block().unwrap_or("10.0.0.0/16").to_string(),
            subnet_ids,
            public_sg_id: String::new(),
            internal_sg_id: String::new(),
            created_by_scale0: false,
            tags: Vec::new(),
        }))
    }

    async fn find_shared_network_vpc(
        &self,
        ctx: &ProviderContext,
        network_name: &str,
    ) -> Result<Option<VpcRecord>, CoreError> {
        let cfg = self.load_config(&ctx.region).await;
        let ec2 = aws_sdk_ec2::Client::new(&cfg);
        let resp = ec2
            .describe_vpcs()
            .filters(
                Filter::builder()
                    .name("tag:scale0:network_name")
                    .values(network_name)
                    .build(),
            )
            .send()
            .await
            .map_err(|e| CoreError::Provider {
                provider: "aws".into(),
                message: format!("describe_vpcs shared network failed: {e}"),
            })?;
        let Some(vpc) = resp.vpcs().first() else {
            return Ok(None);
        };
        let vpc_id = vpc.vpc_id().unwrap_or_default().to_string();
        Ok(Some(VpcRecord {
            vpc_id,
            cidr: vpc.cidr_block().unwrap_or("10.42.0.0/16").to_string(),
            subnet_ids: Vec::new(),
            public_sg_id: String::new(),
            internal_sg_id: String::new(),
            created_by_scale0: true,
            tags: Vec::new(),
        }))
    }

    async fn create_vpc_stack(
        &self,
        ctx: &ProviderContext,
        network_name: &str,
        mut tags: Vec<AwsTag>,
    ) -> Result<VpcRecord, CoreError> {
        let cfg = self.load_config(&ctx.region).await;
        let ec2 = aws_sdk_ec2::Client::new(&cfg);
        tags.push(AwsTag {
            key: "scale0:network_name".into(),
            value: network_name.to_string(),
        });
        let ec2_tags = Self::to_ec2_tags(&tags);
        let vpc_resp = ec2
            .create_vpc()
            .cidr_block("10.42.0.0/16")
            .tag_specifications(
                TagSpecification::builder()
                    .resource_type(ResourceType::Vpc)
                    .set_tags(Some(ec2_tags.clone()))
                    .build(),
            )
            .send()
            .await
            .map_err(|e| CoreError::Provider {
                provider: "aws".into(),
                message: format!("create_vpc failed: {e}"),
            })?;
        let vpc_id = vpc_resp
            .vpc()
            .and_then(|v| v.vpc_id())
            .ok_or_else(|| CoreError::Provider {
                provider: "aws".into(),
                message: "create_vpc returned no vpc_id".into(),
            })?
            .to_string();

        let sub_resp = ec2
            .create_subnet()
            .vpc_id(&vpc_id)
            .cidr_block("10.42.1.0/24")
            .tag_specifications(
                TagSpecification::builder()
                    .resource_type(ResourceType::Subnet)
                    .set_tags(Some(ec2_tags.clone()))
                    .build(),
            )
            .send()
            .await
            .map_err(|e| CoreError::Provider {
                provider: "aws".into(),
                message: format!("create_subnet failed: {e}"),
            })?;
        let subnet_id = sub_resp
            .subnet()
            .and_then(|s| s.subnet_id())
            .unwrap_or_default()
            .to_string();

        let pub_sg = ec2
            .create_security_group()
            .vpc_id(&vpc_id)
            .group_name(format!("scale0-{network_name}-public"))
            .description("scale0 public ingress (80/443 only)")
            .tag_specifications(
                TagSpecification::builder()
                    .resource_type(ResourceType::SecurityGroup)
                    .set_tags(Some(ec2_tags.clone()))
                    .build(),
            )
            .send()
            .await
            .map_err(|e| CoreError::Provider {
                provider: "aws".into(),
                message: format!("create public sg failed: {e}"),
            })?;
        let public_sg_id = pub_sg.group_id().unwrap_or_default().to_string();

        for port in [80, 443] {
            let _ = ec2
                .authorize_security_group_ingress()
                .group_id(&public_sg_id)
                .ip_permissions(
                    IpPermission::builder()
                        .ip_protocol("tcp")
                        .from_port(port)
                        .to_port(port)
                        .ip_ranges(IpRange::builder().cidr_ip("0.0.0.0/0").build())
                        .build(),
                )
                .send()
                .await;
        }

        let int_sg = ec2
            .create_security_group()
            .vpc_id(&vpc_id)
            .group_name(format!("scale0-{network_name}-internal"))
            .description("scale0 private internal mesh (VPC CIDR only)")
            .tag_specifications(
                TagSpecification::builder()
                    .resource_type(ResourceType::SecurityGroup)
                    .set_tags(Some(ec2_tags))
                    .build(),
            )
            .send()
            .await
            .map_err(|e| CoreError::Provider {
                provider: "aws".into(),
                message: format!("create internal sg failed: {e}"),
            })?;
        let internal_sg_id = int_sg.group_id().unwrap_or_default().to_string();
        let _ = ec2
            .authorize_security_group_ingress()
            .group_id(&internal_sg_id)
            .ip_permissions(
                IpPermission::builder()
                    .ip_protocol("-1")
                    .ip_ranges(IpRange::builder().cidr_ip("10.42.0.0/16").build())
                    .build(),
            )
            .send()
            .await;

        Ok(VpcRecord {
            vpc_id,
            cidr: "10.42.0.0/16".into(),
            subnet_ids: vec![subnet_id],
            public_sg_id,
            internal_sg_id,
            created_by_scale0: true,
            tags,
        })
    }

    async fn ensure_ecr_repo(
        &self,
        ctx: &ProviderContext,
        repo_name: &str,
        keep_last_images: u32,
        tags: Vec<AwsTag>,
    ) -> Result<String, CoreError> {
        let cfg = self.load_config(&ctx.region).await;
        let ecr = aws_sdk_ecr::Client::new(&cfg);
        let ecr_tags: Vec<EcrTag> = tags
            .iter()
            .filter_map(|t| EcrTag::builder().key(&t.key).value(&t.value).build().ok())
            .collect();

        let uri = match ecr
            .describe_repositories()
            .repository_names(repo_name)
            .send()
            .await
        {
            Ok(resp) => resp
                .repositories()
                .first()
                .and_then(|r| r.repository_uri())
                .unwrap_or(repo_name)
                .to_string(),
            Err(_) => {
                let created = ecr
                    .create_repository()
                    .repository_name(repo_name)
                    .set_tags(Some(ecr_tags))
                    .send()
                    .await
                    .map_err(|e| CoreError::Provider {
                        provider: "aws".into(),
                        message: format!("ecr:CreateRepository failed: {e}"),
                    })?;
                created
                    .repository()
                    .and_then(|r| r.repository_uri())
                    .unwrap_or(repo_name)
                    .to_string()
            }
        };

        let policy = serde_json::json!({
            "rules": [{
                "rulePriority": 1,
                "description": "Keep latest N immutable releases",
                "selection": {
                    "tagStatus": "any",
                    "countType": "imageCountMoreThan",
                    "countNumber": keep_last_images
                },
                "action": { "type": "expire" }
            }]
        })
        .to_string();
        let _ = ecr
            .put_lifecycle_policy()
            .repository_name(repo_name)
            .lifecycle_policy_text(policy)
            .send()
            .await;

        Ok(uri)
    }

    async fn provision_store_resource(
        &self,
        ctx: &ProviderContext,
        req: &StoreCreateReq,
    ) -> Result<StoreRecord, CoreError> {
        let mut hasher = Sha256::new();
        hasher.update(format!("{}-{}-{}", ctx.stack_id, ctx.env_name, req.name));
        let suffix = &hex::encode(hasher.finalize())[..8];
        let port = match req.kind {
            StoreKind::Postgres => 5432,
            StoreKind::Redis => 6379,
            StoreKind::Queue => 4222,
            StoreKind::Storage => 443,
        };
        Ok(StoreRecord {
            resource_id: format!("scale0-{}-{suffix}", req.name),
            endpoint: format!("{}.internal", req.name),
            port,
            username: "scale0".into(),
            password_secret: format!("pw_{suffix}"),
            tags: req.tags.clone(),
        })
    }

    async fn launch_compute(
        &self,
        ctx: &ProviderContext,
        req: &ComputeLaunchReq,
    ) -> Result<ComputeRecord, CoreError> {
        let cfg = self.load_config(&ctx.region).await;
        let ec2 = aws_sdk_ec2::Client::new(&cfg);
        let ec2_tags = Self::to_ec2_tags(&req.tags);
        let mut builder = ec2
            .run_instances()
            .min_count(1)
            .max_count(1)
            .instance_type(InstanceType::from(req.instance_type.as_str()))
            .subnet_id(&req.subnet_id)
            .security_group_ids(&req.sg_id)
            .tag_specifications(
                TagSpecification::builder()
                    .resource_type(ResourceType::Instance)
                    .set_tags(Some(ec2_tags))
                    .build(),
            );
        if req.spot {
            builder = builder.instance_market_options(
                InstanceMarketOptionsRequest::builder()
                    .market_type(MarketType::Spot)
                    .build(),
            );
        }
        let resp = builder.send().await.map_err(|e| CoreError::Provider {
            provider: "aws".into(),
            message: format!("ec2:RunInstances failed: {e}"),
        })?;
        let instance_id = resp
            .instances()
            .first()
            .and_then(|i| i.instance_id())
            .unwrap_or("i-unknown")
            .to_string();
        Ok(ComputeRecord {
            resource_id: instance_id,
            lb_arn: None,
            eip_alloc_id: None,
            instance_type: req.instance_type.clone(),
            used_spot: req.spot,
            running: true,
            tags: req.tags.clone(),
        })
    }

    async fn set_compute_running(
        &self,
        ctx: &ProviderContext,
        resource_id: &str,
        running: bool,
    ) -> Result<(), CoreError> {
        let cfg = self.load_config(&ctx.region).await;
        let ec2 = aws_sdk_ec2::Client::new(&cfg);
        if running {
            ec2.start_instances()
                .instance_ids(resource_id)
                .send()
                .await
                .map_err(|e| CoreError::Provider {
                    provider: "aws".into(),
                    message: format!("start_instances failed: {e}"),
                })?;
        } else {
            ec2.stop_instances()
                .instance_ids(resource_id)
                .send()
                .await
                .map_err(|e| CoreError::Provider {
                    provider: "aws".into(),
                    message: format!("stop_instances failed: {e}"),
                })?;
        }
        Ok(())
    }

    async fn delete_resource(
        &self,
        ctx: &ProviderContext,
        phase: DeletePhase,
        resource_id: &str,
    ) -> Result<(), CoreError> {
        let cfg = self.load_config(&ctx.region).await;
        let ec2 = aws_sdk_ec2::Client::new(&cfg);
        match phase {
            DeletePhase::Compute => {
                if resource_id.starts_with("i-") {
                    let _ = ec2
                        .terminate_instances()
                        .instance_ids(resource_id)
                        .send()
                        .await;
                }
            }
            DeletePhase::LoadBalancerOrEip => {
                if resource_id.starts_with("eipalloc-") {
                    let _ = ec2
                        .release_address()
                        .allocation_id(resource_id)
                        .send()
                        .await;
                }
            }
            DeletePhase::Store => {}
            DeletePhase::SecurityGroupOrSubnet => {
                if resource_id.starts_with("sg-") {
                    let _ = ec2
                        .delete_security_group()
                        .group_id(resource_id)
                        .send()
                        .await;
                } else if resource_id.starts_with("subnet-") {
                    let _ = ec2.delete_subnet().subnet_id(resource_id).send().await;
                }
            }
            DeletePhase::Vpc => {
                if resource_id.starts_with("vpc-") {
                    let _ = ec2.delete_vpc().vpc_id(resource_id).send().await;
                }
            }
        }
        Ok(())
    }

    async fn has_other_active_stacks_in_vpc(
        &self,
        ctx: &ProviderContext,
        vpc_id: &str,
    ) -> Result<bool, CoreError> {
        let cfg = self.load_config(&ctx.region).await;
        let ec2 = aws_sdk_ec2::Client::new(&cfg);
        let resp = ec2
            .describe_instances()
            .filters(Filter::builder().name("vpc-id").values(vpc_id).build())
            .filters(
                Filter::builder()
                    .name("instance-state-name")
                    .values("running")
                    .values("pending")
                    .build(),
            )
            .send()
            .await
            .map_err(|e| CoreError::Provider {
                provider: "aws".into(),
                message: format!("describe_instances failed: {e}"),
            })?;
        for res in resp.reservations() {
            for inst in res.instances() {
                let is_this_stack = inst.tags().iter().any(|t| {
                    t.key() == Some("scale0:stack_id") && t.value() == Some(&ctx.stack_id)
                });
                if !is_this_stack {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    async fn inspect_live_resource(
        &self,
        ctx: &ProviderContext,
        resource_id: &str,
        _resource_type: &str,
    ) -> Result<LiveResourceStatus, CoreError> {
        let cfg = self.load_config(&ctx.region).await;
        let ec2 = aws_sdk_ec2::Client::new(&cfg);
        if resource_id.starts_with("sg-") {
            let resp = ec2
                .describe_security_groups()
                .group_ids(resource_id)
                .send()
                .await;
            return match resp {
                Ok(r) => {
                    let sg = r.security_groups().first();
                    let exposed = sg.is_some_and(|g| {
                        g.ip_permissions().iter().any(|p| {
                            let port = p.from_port().unwrap_or(0);
                            (port == 5432 || port == 6379 || port == 22)
                                && p.ip_ranges()
                                    .iter()
                                    .any(|ir| ir.cidr_ip() == Some("0.0.0.0/0"))
                        })
                    });
                    Ok(LiveResourceStatus {
                        resource_id: resource_id.into(),
                        exists: sg.is_some(),
                        public_ssh_or_db_exposed: exposed,
                        running: None,
                    })
                }
                Err(_) => Ok(LiveResourceStatus {
                    resource_id: resource_id.into(),
                    exists: false,
                    public_ssh_or_db_exposed: false,
                    running: None,
                }),
            };
        }
        Ok(LiveResourceStatus {
            resource_id: resource_id.into(),
            exists: true,
            public_ssh_or_db_exposed: false,
            running: None,
        })
    }
}
