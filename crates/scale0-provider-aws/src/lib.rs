pub mod mock_backend;
pub mod provider;
pub mod sdk_backend;
pub mod seam;

pub use provider::AwsProvider;
pub use sdk_backend::AwsSdkBackend;
pub use seam::{AwsAuthOptions, AwsBackend, AwsTag, DeletePhase, LiveResourceStatus, QuotaValues};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_backend::MockAwsBackend;
    use scale0_core::{
        DriftKind, GpuTier, MachinePreset, NetworkSpec, Provider, ProviderContext, RuntimeType,
        ServiceKind, ServiceRunState, ServiceSpec, StackMode, StackState, StoreKind, StoreSpec,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    fn test_ctx(mode: StackMode) -> ProviderContext {
        ProviderContext {
            org_id: "019b1e2a-0000-7000-8000-000000000001".into(),
            stack_id: "019b1e2a-0000-7000-8000-000000000002".into(),
            stack_name: "acme-api".into(),
            env_name: if mode == StackMode::Prod {
                "prod".into()
            } else {
                "staging".into()
            },
            region: "us-east-1".into(),
            mode,
            cancel: CancellationToken::new(),
        }
    }

    fn base_service(name: &str, gpu: Option<GpuTier>, spot: bool) -> ServiceSpec {
        ServiceSpec {
            name: name.into(),
            kind: if gpu.is_some() {
                ServiceKind::Worker
            } else {
                ServiceKind::Http
            },
            runtime_type: RuntimeType::Container,
            build_context: Some(".".into()),
            image: None,
            command: None,
            port: gpu.is_none().then_some(8000),
            public: gpu.is_none(),
            domains: Vec::new(),
            disable_default_domain: false,
            static_ip: false,
            healthcheck: Some("/health".into()),
            grace_period_secs: 30,
            size: MachinePreset::Small,
            exact_instance: None,
            gpu,
            gpu_count: u32::from(gpu.is_some()),
            spot,
            min_replicas: 0,
            max_replicas: 4,
            idle_timeout_secs: Some(300),
            volumes: Vec::new(),
            network_id: "acme-mesh".into(),
            env_vars: BTreeMap::new(),
            secret_refs: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn assumes_role_with_external_id_and_checks_gpu_quota()
    -> Result<(), Box<dyn std::error::Error>> {
        let backend = Arc::new(MockAwsBackend::new());
        {
            let mut st = backend.state.lock().map_err(|_| "lock")?;
            st.quota_override = Some(QuotaValues {
                vpcs_in_use: 1,
                vpc_limit: 5,
                gpu_vcpu_limit: 0,
            });
        }
        let provider = AwsProvider::with_backend(
            Arc::clone(&backend),
            AwsAuthOptions {
                role_arn: Some("arn:aws:iam::123456789012:role/Scale0Role".into()),
                external_id: Some("ext-org-123".into()),
            },
        );
        let ctx = test_ctx(StackMode::Eco);
        let acct = provider.validate_credentials(&ctx).await?;
        assert_eq!(acct.account_id, "123456789012");
        {
            let st = backend.state.lock().map_err(|_| "lock")?;
            assert_eq!(
                st.last_auth.as_ref().and_then(|a| a.external_id.as_deref()),
                Some("ext-org-123")
            );
        }

        let quota = provider.check_quotas(&ctx, 4, true).await?;
        assert!(!quota.passed);
        assert!(quota.message.unwrap_or_default().contains("servicequotas"));
        Ok(())
    }

    #[tokio::test]
    async fn gpu_spot_fallback_tags_and_5_phase_teardown_zero_orphans()
    -> Result<(), Box<dyn std::error::Error>> {
        let backend = Arc::new(MockAwsBackend::new());
        {
            let mut st = backend.state.lock().map_err(|_| "lock")?;
            st.fail_spot_once = true;
        }
        let provider = AwsProvider::with_backend(Arc::clone(&backend), AwsAuthOptions::default());
        let ctx = test_ctx(StackMode::Eco);

        let net = provider
            .ensure_network(
                &ctx,
                &NetworkSpec {
                    name: "acme-mesh".into(),
                    existing_vpc_id: None,
                },
            )
            .await?;
        let store = provider
            .provision_store(
                &ctx,
                &StoreSpec {
                    name: "postgres".into(),
                    kind: StoreKind::Postgres,
                    version: Some("18".into()),
                    storage: Some("20GB".into()),
                    branching: true,
                    shared: true,
                    base_env: None,
                    queue_provider: None,
                    bucket: None,
                    network_id: net.network_id.clone(),
                },
            )
            .await?;
        assert!(store.injected_env.contains_key("DATABASE_URL"));

        let api = provider
            .deploy_service(&ctx, &base_service("api", None, false))
            .await?;
        let gpu = provider
            .deploy_service(&ctx, &base_service("gpu_worker", Some(GpuTier::A10g), true))
            .await?;
        // Spot failed once -> fell back to On-Demand g5.xlarge!
        assert!(!gpu.spot);
        assert_eq!(gpu.instance_type, "g5.xlarge");

        {
            let st = backend.state.lock().map_err(|_| "lock")?;
            assert!(
                st.created_vpcs[0]
                    .tags
                    .iter()
                    .any(|t| t.key == "scale0:managed" && t.value == "true")
            );
            assert!(
                st.launched_computes[0]
                    .tags
                    .iter()
                    .any(|t| t.key == "scale0:stack_id" && t.value == ctx.stack_id)
            );
        }

        let mut stack_state = StackState::empty(
            ctx.stack_id.clone(),
            "acme-api",
            "staging",
            "aws",
            "us-east-1",
            StackMode::Eco,
        );
        stack_state.network = Some(net);
        stack_state.stores.insert("postgres".into(), store);
        stack_state.services.insert("api".into(), api);
        stack_state.services.insert("gpu_worker".into(), gpu);

        let cost = provider.estimate_hourly_cost(&ctx, &stack_state).await?;
        assert!(cost.gpu_hourly_usd > 0.5);

        let report = provider.destroy_stack(&ctx, &stack_state).await?;
        assert!(report.preserved_shared_resources.is_empty());
        {
            let st = backend.state.lock().map_err(|_| "lock")?;
            let phases: Vec<&DeletePhase> = st.delete_phases.iter().map(|(p, _)| p).collect();
            let first_lb = phases
                .iter()
                .position(|p| **p == DeletePhase::LoadBalancerOrEip);
            let first_store = phases.iter().position(|p| **p == DeletePhase::Store);
            let first_sg = phases
                .iter()
                .position(|p| **p == DeletePhase::SecurityGroupOrSubnet);
            let vpc_pos = phases.iter().position(|p| **p == DeletePhase::Vpc);
            assert!(phases.first() == Some(&&DeletePhase::Compute));
            assert!(first_lb < first_store);
            assert!(first_store < first_sg);
            assert!(first_sg < vpc_pos);
        }
        Ok(())
    }

    #[tokio::test]
    async fn drift_detection_catches_missing_and_exposed_security_group()
    -> Result<(), Box<dyn std::error::Error>> {
        let backend = Arc::new(MockAwsBackend::new());
        let provider = AwsProvider::with_backend(Arc::clone(&backend), AwsAuthOptions::default());
        let ctx = test_ctx(StackMode::Prod);
        let net = provider
            .ensure_network(
                &ctx,
                &NetworkSpec {
                    name: "prod-net".into(),
                    existing_vpc_id: None,
                },
            )
            .await?;
        let api = provider
            .deploy_service(&ctx, &base_service("api", None, false))
            .await?;

        {
            let mut st = backend.state.lock().map_err(|_| "lock")?;
            st.live_overrides.insert(
                api.external_id.clone(),
                LiveResourceStatus {
                    resource_id: api.external_id.clone(),
                    exists: false,
                    public_ssh_or_db_exposed: false,
                    running: None,
                },
            );
            if let Some(sg) = &net.internal_sg_id {
                st.live_overrides.insert(
                    sg.clone(),
                    LiveResourceStatus {
                        resource_id: sg.clone(),
                        exists: true,
                        public_ssh_or_db_exposed: true,
                        running: None,
                    },
                );
            }
        }

        let mut stack_state = StackState::empty(
            ctx.stack_id.clone(),
            "acme-api",
            "prod",
            "aws",
            "us-east-1",
            StackMode::Prod,
        );
        stack_state.network = Some(net);
        stack_state.services.insert("api".into(), api);
        if let Some(s) = stack_state.services.get_mut("api") {
            s.state = ServiceRunState::Running;
        }

        let drift = provider.detect_drift(&ctx, &stack_state).await?;
        assert_eq!(drift.len(), 2);
        assert!(drift.iter().any(|d| d.drift_kind == DriftKind::Missing));
        assert!(
            drift
                .iter()
                .any(|d| d.drift_kind == DriftKind::SecurityGroupExposed)
        );
        Ok(())
    }
}
