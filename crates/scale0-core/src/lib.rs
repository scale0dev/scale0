pub mod audit;
pub mod config;
pub mod error;
pub mod planner;
pub mod provider;
pub mod secrets;
pub mod state;

pub use audit::{ActorType, AuditEntry, AuditLogger, CrashCode, CrashDiagnosis};
pub use config::{
    AiConfig, DeployTrigger, EnvEntry, EnvironmentConfig, GpuTier, MachinePreset, NetworkConfig,
    QueueProvider, RuntimeType, ScalingConfig, ServiceConfig, ServiceKind, StackConfig, StackMode,
    VolumeSpec, parse_duration_str,
};
pub use error::CoreError;
pub use planner::{DeploymentPlan, NodeKind, NodeSpec, PlanAction, PlannedNode, build_plan};
pub use provider::{
    AccountInfo, CostBreakdown, DestroyReport, DriftEntry, DriftKind, NetworkResource, NetworkSpec,
    Provider, ProviderContext, QuotaReport, ServiceResource, ServiceRunState, ServiceSpec,
    StoreKind, StoreResource, StoreSpec,
};
pub use secrets::SecretStore;
pub use state::{ReleaseSnapshot, StackState, StateStore, TrackedResource};

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use tokio_util::sync::CancellationToken;

    struct MockProvider {
        calls: Mutex<Vec<String>>,
    }

    impl MockProvider {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
            }
        }

        fn push_call(&self, label: String) {
            if let Ok(mut guard) = self.calls.lock() {
                guard.push(label);
            }
        }
    }

    #[async_trait]
    impl Provider for MockProvider {
        fn name(&self) -> &'static str {
            "mock"
        }

        async fn validate_credentials(
            &self,
            ctx: &ProviderContext,
        ) -> Result<AccountInfo, CoreError> {
            self.push_call(format!("validate:{}", ctx.region));
            Ok(AccountInfo {
                provider: "mock".into(),
                account_id: "000000000000".into(),
                identity_arn: "arn:mock::000000000000:root".into(),
            })
        }

        async fn check_quotas(
            &self,
            _ctx: &ProviderContext,
            required_gpu_vcpus: u32,
            _needs_new_vpc: bool,
        ) -> Result<QuotaReport, CoreError> {
            Ok(QuotaReport {
                vpc_used: 1,
                vpc_limit: 5,
                gpu_vcpu_required: required_gpu_vcpus,
                gpu_vcpu_limit: 32,
                passed: true,
                message: None,
            })
        }

        async fn ensure_network(
            &self,
            _ctx: &ProviderContext,
            net: &NetworkSpec,
        ) -> Result<NetworkResource, CoreError> {
            self.push_call(format!("network:{}", net.name));
            Ok(NetworkResource {
                network_id: format!("net-{}", net.name),
                name: net.name.clone(),
                cidr: "10.0.0.0/16".into(),
                managed_by_scale0: net.existing_vpc_id.is_none(),
                subnet_ids: vec!["sub-1".into()],
                public_sg_id: Some("sg-pub".into()),
                internal_sg_id: Some("sg-int".into()),
            })
        }

        async fn provision_store(
            &self,
            _ctx: &ProviderContext,
            store: &StoreSpec,
        ) -> Result<StoreResource, CoreError> {
            self.push_call(format!("store:{}", store.name));
            let mut env = BTreeMap::new();
            if store.kind == StoreKind::Postgres {
                env.insert(
                    "DATABASE_URL".into(),
                    "postgres://scale0:pw@postgres.internal:5432/app".into(),
                );
            }
            Ok(StoreResource {
                store_id: format!("store-{}", store.name),
                name: store.name.clone(),
                kind: store.kind,
                internal_endpoint: format!("{}.internal", store.name),
                injected_env: env,
                external_ids: vec![format!("ext-{}", store.name)],
            })
        }

        async fn deploy_service(
            &self,
            ctx: &ProviderContext,
            svc: &ServiceSpec,
        ) -> Result<ServiceResource, CoreError> {
            self.push_call(format!("service:{}", svc.name));
            Ok(ServiceResource {
                service_id: format!("{}-{}", ctx.stack_name, svc.name),
                name: svc.name.clone(),
                external_id: format!("ctr-{}", svc.name),
                internal_dns: format!("{}.internal", svc.name),
                host_port: svc.port,
                public_url: svc
                    .public
                    .then(|| format!("https://{}.scale0.app", ctx.stack_name)),
                image_digest: "sha256:deadbeef".into(),
                state: ServiceRunState::Running,
                instance_type: svc
                    .exact_instance
                    .clone()
                    .unwrap_or_else(|| svc.size.specs().2.to_string()),
                gpu: svc.gpu,
                spot: svc.spot,
                external_ids: vec![format!("ctr-{}", svc.name)],
            })
        }

        async fn wake_service(
            &self,
            _ctx: &ProviderContext,
            service_id: &str,
        ) -> Result<ServiceResource, CoreError> {
            Err(CoreError::NotFound(service_id.into()))
        }

        async fn sleep_service(
            &self,
            _ctx: &ProviderContext,
            _service_id: &str,
        ) -> Result<(), CoreError> {
            Ok(())
        }

        async fn destroy_stack(
            &self,
            _ctx: &ProviderContext,
            _state: &StackState,
        ) -> Result<DestroyReport, CoreError> {
            Ok(DestroyReport {
                deleted_resources: vec!["all".into()],
                preserved_shared_resources: Vec::new(),
            })
        }

        async fn estimate_hourly_cost(
            &self,
            _ctx: &ProviderContext,
            _state: &StackState,
        ) -> Result<CostBreakdown, CoreError> {
            Ok(CostBreakdown {
                compute_hourly_usd: 0.0,
                stores_hourly_usd: 0.0,
                network_hourly_usd: 0.0,
                gpu_hourly_usd: 0.0,
                total_hourly_usd: 0.0,
                monthly_estimate_usd: 0.0,
            })
        }

        async fn detect_drift(
            &self,
            _ctx: &ProviderContext,
            _state: &StackState,
        ) -> Result<Vec<DriftEntry>, CoreError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn parses_full_spec_01_and_template_configs() -> Result<(), Box<dyn std::error::Error>> {
        let full_spec = r#"
            name = "acme-api"
            provider = "aws"
            region = "us-east-1"
            mode = "eco"

            [network]
            name = "acme-mesh"

            [services.api]
            build = "."
            port = 8000
            public = true
            domains = ["api.acme.com"]
            disable_default_domain = true
            healthcheck = "/health"
            size = "small"

            [services.api.scaling]
            min = 0
            max = 10
            idle_timeout = "10m"

            [services.gpu_worker]
            build = "./worker"
            gpu = "a10g"
            gpu_count = 1
            spot = true
            min = 0
            max = 4
            idle_timeout = "5m"

            [services.postgres]
            version = "18"
            storage = "20GB"
            branching = true
            shared = true

            [services.redis]
            enabled = true

            [services.queue]
            provider = "sqs"

            [services.storage]
            bucket = "acme-uploads"

            [env]
            NODE_ENV = "production"
            STRIPE_KEY = { secret_ref = "aws-sm://prod/stripe-key" }

            [ai]
            mcp = true
            sandbox = true
            autonomous_mode = false

            [environments.prod]
            branch = "main"
            mode = "prod"
            trigger = "manual"

            [environments.staging]
            branch = "stage"
            mode = "eco"
            trigger = "auto"

            [environments.preview]
            mode = "eco"
            base_env = "staging"
            auto_destroy = true
        "#;
        let cfg = StackConfig::from_toml(full_spec)?;
        assert_eq!(cfg.name, "acme-api");
        assert_eq!(cfg.effective_mode("prod"), StackMode::Prod);
        assert!(!cfg.effective_ai("prod").autonomous_mode);
        assert!(cfg.services["api"].disable_default_domain);
        assert_eq!(
            cfg.services["gpu_worker"]
                .effective_scaling(StackMode::Eco)?
                .min,
            0
        );

        let next_tpl = r#"
            name = "nextjs-postgres-redis"
            provider = "aws"
            mode = "eco"

            [services.web]
            port = 3000
            size = "small"
            scaling = { min = 0, max = 5 }

            [services.postgres]
            version = "18"
            branching = true

            [services.redis]
            enabled = true
        "#;
        let parsed_next = StackConfig::from_toml(next_tpl)?;
        assert_eq!(parsed_next.name, "nextjs-postgres-redis");

        let gpu_tpl = r#"
            name = "fastapi-gpu-worker"
            provider = "aws"
            mode = "eco"

            [services.api]
            port = 8000
            size = "small"
            scaling = { min = 0, max = 5 }

            [services.gpu_worker]
            gpu = "a10g"
            spot = true
            scaling = { min = 0, max = 4 }
        "#;
        let parsed_gpu = StackConfig::from_toml(gpu_tpl)?;
        assert_eq!(parsed_gpu.name, "fastapi-gpu-worker");
        Ok(())
    }

    #[test]
    fn rejects_unknown_keys_bad_names_and_plaintext_secrets() {
        let unknown_key = r#"
            name = "acme-api"
            provider = "aws"
            typo_field = true
        "#;
        assert!(matches!(
            StackConfig::from_toml(unknown_key),
            Err(CoreError::InvalidConfig(_))
        ));

        let bad_name = r#"
            name = "Bad_Name!"
            provider = "aws"
        "#;
        assert!(matches!(
            StackConfig::from_toml(bad_name),
            Err(CoreError::InvalidConfig(_))
        ));

        let plaintext_secret = r#"
            name = "acme-api"
            provider = "aws"
            [env]
            STRIPE_SECRET_KEY = "sk_live_12345"
        "#;
        assert!(matches!(
            StackConfig::from_toml(plaintext_secret),
            Err(CoreError::PlaintextSecretForbidden { .. })
        ));
    }

    #[tokio::test]
    async fn aes_gcm_secrets_roundtrip_and_tamper_detection()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "scale0-core-secrets-test-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let store = SecretStore::new(&dir);
        store
            .set(
                "acme-api",
                "staging",
                "API_SECRET",
                "super-secret-value-123",
            )
            .await?;
        let keys = store.list_keys("acme-api", "staging").await?;
        assert_eq!(keys, vec!["API_SECRET".to_string()]);
        let decrypted = store.get_all_decrypted("acme-api", "staging").await?;
        assert_eq!(
            decrypted.get("API_SECRET").map(String::as_str),
            Some("super-secret-value-123")
        );

        let snap = store
            .export_encrypted_snapshot_b64("acme-api", "staging")
            .await?;
        store
            .set("acme-api", "staging", "API_SECRET", "mutated")
            .await?;
        store
            .restore_encrypted_snapshot_b64("acme-api", "staging", &snap)
            .await?;
        let restored = store.get_all_decrypted("acme-api", "staging").await?;
        assert_eq!(
            restored.get("API_SECRET").map(String::as_str),
            Some("super-secret-value-123")
        );

        // Tamper with ciphertext on disk -> decryption must fail
        let enc_path = dir.join("secrets").join("acme-api-staging.enc.json");
        let raw = tokio::fs::read_to_string(&enc_path).await?;
        let tampered = raw.replace("==", "AA==");
        if tampered != raw {
            tokio::fs::write(&enc_path, tampered).await?;
        } else {
            let mut val: serde_json::Value = serde_json::from_str(&raw)?;
            val["entries"]["API_SECRET"]["ciphertext_b64"] =
                serde_json::Value::String("AAAA".into());
            tokio::fs::write(&enc_path, serde_json::to_string(&val)?).await?;
        }
        assert!(
            store
                .get_all_decrypted("acme-api", "staging")
                .await
                .is_err()
        );

        let _ = tokio::fs::remove_dir_all(&dir).await;
        Ok(())
    }

    #[tokio::test]
    async fn idempotent_planner_create_noop_update_destroy_and_mock_provider()
    -> Result<(), Box<dyn std::error::Error>> {
        let toml_v1 = r#"
            name = "acme-api"
            provider = "aws"
            mode = "eco"
            [services.api]
            port = 8000
            size = "small"
            [services.postgres]
            version = "18"
        "#;
        let cfg_v1 = StackConfig::from_toml(toml_v1)?;
        let secrets = BTreeMap::new();
        let plan1 = build_plan(&cfg_v1, "staging", &secrets, None)?;
        assert_eq!(plan1.steps.len(), 3);
        assert_eq!(plan1.steps[0].kind, NodeKind::Network);
        assert_eq!(plan1.steps[1].kind, NodeKind::Store);
        assert_eq!(plan1.steps[2].kind, NodeKind::Service);
        assert!(plan1.steps.iter().all(|s| s.action == PlanAction::Create));

        let provider = MockProvider::new();
        let ctx = ProviderContext {
            org_id: "org-1".into(),
            stack_id: "stk-1".into(),
            stack_name: "acme-api".into(),
            env_name: "staging".into(),
            region: "us-east-1".into(),
            mode: StackMode::Eco,
            cancel: CancellationToken::new(),
        };
        let mut state = StackState::empty(
            "stk-1",
            "acme-api",
            "staging",
            "mock",
            "us-east-1",
            StackMode::Eco,
        );
        for step in &plan1.steps {
            state
                .node_hashes
                .insert(step.key.clone(), step.spec_hash.clone());
            match &step.spec {
                NodeSpec::Network(n) => {
                    state.network = Some(provider.ensure_network(&ctx, n).await?);
                }
                NodeSpec::Store(s) => {
                    let res = provider.provision_store(&ctx, s).await?;
                    state.stores.insert(s.name.clone(), res);
                }
                NodeSpec::Service(svc) => {
                    let res = provider.deploy_service(&ctx, svc).await?;
                    state.services.insert(svc.name.clone(), res);
                }
                NodeSpec::TrackedOnly { .. } => {}
            }
        }

        // Re-running identical config produces Noop everywhere
        let plan_noop = build_plan(&cfg_v1, "staging", &secrets, Some(&state))?;
        assert!(!plan_noop.has_changes());
        assert!(plan_noop.steps.iter().all(|s| s.action == PlanAction::Noop));

        // Changing service size triggers Update only on service
        let toml_v2 = toml_v1.replace("size = \"small\"", "size = \"medium\"");
        let cfg_v2 = StackConfig::from_toml(&toml_v2)?;
        let plan_update = build_plan(&cfg_v2, "staging", &secrets, Some(&state))?;
        assert_eq!(plan_update.steps[0].action, PlanAction::Noop);
        assert_eq!(plan_update.steps[1].action, PlanAction::Noop);
        assert_eq!(plan_update.steps[2].action, PlanAction::Update);

        // Removing postgres triggers Destroy for store:postgres
        let toml_v3 = r#"
            name = "acme-api"
            provider = "aws"
            mode = "eco"
            [services.api]
            port = 8000
            size = "medium"
        "#;
        let cfg_v3 = StackConfig::from_toml(toml_v3)?;
        let plan_destroy = build_plan(&cfg_v3, "staging", &secrets, Some(&state))?;
        assert!(
            plan_destroy
                .steps
                .iter()
                .any(|s| { s.key == "store:postgres" && s.action == PlanAction::Destroy })
        );
        Ok(())
    }

    #[test]
    fn checked_in_json_schema_matches_stack_config() -> Result<(), Box<dyn std::error::Error>> {
        let generated = StackConfig::json_schema_pretty()?;
        let checked_in = include_str!("../../../schemas/scale0.schema.json");
        let gen_val: serde_json::Value = serde_json::from_str(&generated)?;
        let chk_val: serde_json::Value = serde_json::from_str(checked_in)?;
        assert_eq!(gen_val, chk_val);
        Ok(())
    }

    #[tokio::test]
    async fn validates_cron_worker_store_rules_and_audit_log()
    -> Result<(), Box<dyn std::error::Error>> {
        let bad_cron = r#"
            name = "cron-app"
            provider = "aws"
            [services.job]
            kind = "cron"
        "#;
        assert!(matches!(
            StackConfig::from_toml(bad_cron),
            Err(CoreError::ValidationFailed(_))
        ));

        let bad_store = r#"
            name = "db-app"
            provider = "aws"
            [services.postgres]
            version = "18"
            public = true
        "#;
        assert!(matches!(
            StackConfig::from_toml(bad_store),
            Err(CoreError::ValidationFailed(_))
        ));

        let dir = std::env::temp_dir().join(format!(
            "scale0-core-audit-test-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let logger = AuditLogger::new(&dir);
        logger
            .record(&AuditEntry {
                timestamp: chrono::Utc::now(),
                actor_type: ActorType::AiAgent,
                actor_id: "cursor-mcp".into(),
                stack: "acme-api".into(),
                env: "staging".into(),
                action: "scale0_deploy_preview".into(),
                force: false,
                summary: "deployed staging preview".into(),
            })
            .await?;
        let entries = logger.read_all().await?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].actor_id, "cursor-mcp");
        let _ = tokio::fs::remove_dir_all(&dir).await;
        Ok(())
    }
}
