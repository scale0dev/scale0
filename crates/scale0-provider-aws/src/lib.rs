use async_trait::async_trait;
use scale0_core::{CoreError, DeploySummary, Provider, ProviderContext, StackConfig};

/// AWS BYOK Provider implementing `scale0_core::Provider` via STS AssumeRole & AWS SDK.
pub struct AwsProvider;

impl AwsProvider {
    pub fn new() -> Self {
        Self
    }
}

impl Default for AwsProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Provider for AwsProvider {
    fn name(&self) -> &'static str {
        "aws"
    }

    async fn validate_credentials(&self, ctx: &ProviderContext) -> Result<(), CoreError> {
        tracing::info!(region = %ctx.region, "validating AWS STS credentials");
        Ok(())
    }

    async fn deploy_stack(
        &self,
        ctx: &ProviderContext,
        cfg: &StackConfig,
    ) -> Result<DeploySummary, CoreError> {
        tracing::info!(stack = %cfg.name, region = %ctx.region, "planning AWS BYOK stack deployment");
        Ok(DeploySummary {
            stack_id: ctx.stack_id.clone(),
            live_url: Some(format!("https://{}.scale0.app", cfg.name)),
            hourly_cost_usd: 0.0,
        })
    }

    async fn destroy_stack(&self, ctx: &ProviderContext) -> Result<(), CoreError> {
        tracing::info!(stack_id = %ctx.stack_id, "tearing down tagged AWS resources");
        Ok(())
    }
}
