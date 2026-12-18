use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Errors returned by `scale0-core` and `Provider` adapters.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid scale0.toml configuration: {0}")]
    InvalidConfig(String),
    #[error("provider error ({provider}): {message}")]
    Provider { provider: String, message: String },
}

/// Top-level `scale0.toml` configuration schema (Spec 01).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StackConfig {
    pub name: String,
    pub provider: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default)]
    pub mode: StackMode,
    #[serde(default)]
    pub network: Option<NetworkConfig>,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceConfig>,
    #[serde(default)]
    pub ai: AiConfig,
}

fn default_region() -> String {
    "us-east-1".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum StackMode {
    #[default]
    Eco,
    Prod,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NetworkConfig {
    pub name: String,
    pub vpc_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServiceConfig {
    pub build: Option<String>,
    pub port: Option<u16>,
    #[serde(default = "default_true")]
    pub public: bool,
    pub size: Option<String>,
    pub instance: Option<String>,
    pub gpu: Option<String>,
    pub version: Option<String>,
    #[serde(default)]
    pub shared: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AiConfig {
    #[serde(default)]
    pub mcp: bool,
    #[serde(default)]
    pub sandbox: bool,
    #[serde(default)]
    pub autonomous_mode: bool,
}

impl StackConfig {
    /// Parses and validates a `scale0.toml` string.
    pub fn from_toml(raw: &str) -> Result<Self, CoreError> {
        let cfg: Self = toml::from_str(raw).map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
        if cfg.name.trim().is_empty() {
            return Err(CoreError::InvalidConfig(
                "stack name cannot be empty".into(),
            ));
        }
        tracing::debug!(stack = %cfg.name, "parsed scale0.toml");
        Ok(cfg)
    }
}

#[derive(Debug, Clone)]
pub struct ProviderContext {
    pub org_id: String,
    pub stack_id: String,
    pub region: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploySummary {
    pub stack_id: String,
    pub live_url: Option<String>,
    pub hourly_cost_usd: f64,
}

/// Cloud-agnostic hexagonal port implemented by all providers (AWS, Hetzner, Managed).
#[async_trait]
pub trait Provider: Send + Sync {
    fn name(&self) -> &'static str;
    async fn validate_credentials(&self, ctx: &ProviderContext) -> Result<(), CoreError>;
    async fn deploy_stack(
        &self,
        ctx: &ProviderContext,
        cfg: &StackConfig,
    ) -> Result<DeploySummary, CoreError>;
    async fn destroy_stack(&self, ctx: &ProviderContext) -> Result<(), CoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockProvider;

    #[async_trait]
    impl Provider for MockProvider {
        fn name(&self) -> &'static str {
            "mock"
        }
        async fn validate_credentials(&self, _ctx: &ProviderContext) -> Result<(), CoreError> {
            Ok(())
        }
        async fn deploy_stack(
            &self,
            ctx: &ProviderContext,
            cfg: &StackConfig,
        ) -> Result<DeploySummary, CoreError> {
            Ok(DeploySummary {
                stack_id: ctx.stack_id.clone(),
                live_url: Some(format!("https://{}.scale0.app", cfg.name)),
                hourly_cost_usd: 0.0,
            })
        }
        async fn destroy_stack(&self, _ctx: &ProviderContext) -> Result<(), CoreError> {
            Ok(())
        }
    }

    #[test]
    fn parses_valid_scale0_toml() {
        let raw = r#"
            name = "acme-api"
            provider = "aws"
            mode = "eco"

            [services.api]
            port = 8000
            size = "small"
        "#;
        let parsed = StackConfig::from_toml(raw);
        assert!(parsed.is_ok());
        if let Ok(cfg) = parsed {
            assert_eq!(cfg.name, "acme-api");
            assert_eq!(cfg.mode, StackMode::Eco);
            assert!(cfg.services.contains_key("api"));
        }
        let provider = MockProvider;
        assert_eq!(provider.name(), "mock");
    }
}
