use crate::error::CoreError;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Duration;

/// Top-level `scale0.toml` configuration schema (Specs 01, 05, 09, 10).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StackConfig {
    pub name: String,
    pub provider: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default)]
    pub regions: Vec<String>,
    #[serde(default)]
    pub mode: StackMode,
    #[serde(default)]
    pub network: Option<NetworkConfig>,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceConfig>,
    #[serde(default)]
    pub env: BTreeMap<String, EnvEntry>,
    #[serde(default)]
    pub ai: AiConfig,
    #[serde(default)]
    pub environments: BTreeMap<String, EnvironmentConfig>,
}

fn default_region() -> String {
    "us-east-1".to_string()
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum StackMode {
    #[default]
    Eco,
    Prod,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub name: String,
    #[serde(default)]
    pub vpc_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeType {
    Container,
    Vm,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ServiceKind {
    Http,
    Worker,
    Cron,
    Store,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MachinePreset {
    Nano,
    Micro,
    Small,
    Medium,
    Large,
    Xlarge,
}

impl MachinePreset {
    /// Returns `(vcpu_millicores, ram_mb, aws_ec2_instance, fargate_cpu_units, fargate_mem_mb)` per Spec 01.
    #[must_use]
    pub const fn specs(self) -> (u32, u32, &'static str, u32, u32) {
        match self {
            Self::Nano => (250, 512, "t4g.nano", 256, 512),
            Self::Micro => (500, 1024, "t4g.micro", 512, 1024),
            Self::Small => (1000, 2048, "t4g.small", 1024, 2048),
            Self::Medium => (2000, 4096, "t4g.medium", 2048, 4096),
            Self::Large => (4000, 8192, "t4g.large", 4096, 8192),
            Self::Xlarge => (8000, 16384, "t4g.xlarge", 4096, 16384),
        }
    }

    #[must_use]
    pub const fn hourly_eco_usd(self) -> f64 {
        match self {
            Self::Nano => 0.0042,
            Self::Micro => 0.0084,
            Self::Small => 0.0168,
            Self::Medium => 0.0336,
            Self::Large => 0.0672,
            Self::Xlarge => 0.1344,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GpuTier {
    T4,
    L4,
    A10g,
    A100,
    H100,
}

impl GpuTier {
    #[must_use]
    pub const fn aws_instance_type(self) -> &'static str {
        match self {
            Self::T4 => "g4dn.xlarge",
            Self::L4 => "g6.xlarge",
            Self::A10g => "g5.xlarge",
            Self::A100 => "p4d.24xlarge",
            Self::H100 => "p5.48xlarge",
        }
    }

    #[must_use]
    pub const fn vcpu_count(self) -> u32 {
        match self {
            Self::T4 | Self::L4 | Self::A10g => 4,
            Self::A100 => 96,
            Self::H100 => 192,
        }
    }

    #[must_use]
    pub const fn hourly_usd(self, spot: bool) -> f64 {
        let on_demand = match self {
            Self::T4 => 0.526,
            Self::L4 => 0.805,
            Self::A10g => 1.006,
            Self::A100 => 32.77,
            Self::H100 => 98.32,
        };
        if spot { on_demand * 0.35 } else { on_demand }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum QueueProvider {
    Redis,
    Nats,
    Sqs,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScalingConfig {
    pub min: u32,
    pub max: u32,
    #[serde(default)]
    pub idle_timeout: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VolumeSpec {
    pub name: String,
    pub mount: String,
    pub size: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    #[serde(default)]
    pub build: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(rename = "type", default)]
    pub runtime_type: Option<RuntimeType>,
    #[serde(default)]
    pub kind: Option<ServiceKind>,
    #[serde(default)]
    pub schedule: Option<String>,
    #[serde(default)]
    pub command: Option<Vec<String>>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub public: Option<bool>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub disable_default_domain: bool,
    #[serde(default)]
    pub static_ip: bool,
    #[serde(default)]
    pub healthcheck: Option<String>,
    #[serde(default)]
    pub grace_period: Option<String>,
    #[serde(default)]
    pub size: Option<MachinePreset>,
    #[serde(default)]
    pub instance: Option<String>,
    #[serde(default)]
    pub gpu: Option<GpuTier>,
    #[serde(default)]
    pub gpu_count: Option<u32>,
    #[serde(default)]
    pub spot: bool,
    #[serde(default)]
    pub scaling: Option<ScalingConfig>,
    #[serde(default)]
    pub min: Option<u32>,
    #[serde(default)]
    pub max: Option<u32>,
    #[serde(default)]
    pub idle_timeout: Option<String>,
    #[serde(default)]
    pub volumes: Vec<VolumeSpec>,
    // Store-specific fields
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub storage: Option<String>,
    #[serde(default)]
    pub branching: bool,
    #[serde(default)]
    pub shared: bool,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub provider: Option<QueueProvider>,
    #[serde(default)]
    pub bucket: Option<String>,
}

impl ServiceConfig {
    /// Returns true if this service key represents a managed backing store rather than compute.
    #[must_use]
    pub fn is_store(&self, name: &str) -> bool {
        if self.kind == Some(ServiceKind::Store) {
            return true;
        }
        matches!(name, "postgres" | "redis" | "queue" | "storage")
            || self.version.is_some()
            || self.bucket.is_some()
            || self.enabled.is_some()
            || self.provider.is_some()
    }

    /// Resolves effective scaling from either nested `[services.<name>.scaling]` or shorthand keys.
    pub fn effective_scaling(&self, mode: StackMode) -> Result<ScalingConfig, CoreError> {
        let has_shorthand = self.min.is_some() || self.max.is_some() || self.idle_timeout.is_some();
        let mut cfg = match (&self.scaling, has_shorthand) {
            (Some(nested), true) => {
                if self.min.is_some_and(|m| m != nested.min)
                    || self.max.is_some_and(|m| m != nested.max)
                {
                    return Err(CoreError::ValidationFailed(
                        "conflicting scaling.min/max and shorthand min/max".into(),
                    ));
                }
                nested.clone()
            }
            (Some(nested), false) => nested.clone(),
            (None, true) => ScalingConfig {
                min: self.min.unwrap_or(0),
                max: self.max.unwrap_or(1),
                idle_timeout: self.idle_timeout.clone(),
            },
            (None, false) => ScalingConfig {
                min: u32::from(mode == StackMode::Prod),
                max: 5,
                idle_timeout: None,
            },
        };
        if mode == StackMode::Eco && cfg.min == 0 && cfg.idle_timeout.is_none() {
            cfg.idle_timeout = Some("10m".to_string());
        }
        Ok(cfg)
    }

    /// Resolves effective public exposure (stores, workers, crons default to false).
    #[must_use]
    pub fn is_public(&self, name: &str) -> bool {
        if self.is_store(name)
            || matches!(
                self.kind,
                Some(ServiceKind::Worker | ServiceKind::Cron | ServiceKind::Store)
            )
        {
            return false;
        }
        self.public.unwrap_or(self.port.is_some())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(untagged)]
pub enum EnvEntry {
    Plain(String),
    SecretRef { secret_ref: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AiConfig {
    #[serde(default)]
    pub mcp: bool,
    #[serde(default)]
    pub sandbox: bool,
    #[serde(default)]
    pub autonomous_mode: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DeployTrigger {
    Auto,
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentConfig {
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub mode: Option<StackMode>,
    #[serde(default)]
    pub trigger: Option<DeployTrigger>,
    #[serde(default)]
    pub base_env: Option<String>,
    #[serde(default)]
    pub auto_destroy: Option<bool>,
    #[serde(default)]
    pub ai: Option<AiConfig>,
}

impl StackConfig {
    /// Parses `scale0.toml` strictly and runs domain validation.
    pub fn from_toml(raw: &str) -> Result<Self, CoreError> {
        let cfg: Self = toml::from_str(raw).map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
        cfg.validate()?;
        tracing::debug!(stack = %cfg.name, "validated scale0.toml");
        Ok(cfg)
    }

    /// Validates stack name, scaling invariants, durations, cron definitions, and secret rules.
    pub fn validate(&self) -> Result<(), CoreError> {
        static NAME_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();
        static SECRET_KEY_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();
        static SECRET_VAL_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();

        let name_re = NAME_RE
            .get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$"))
            .as_ref()
            .map_err(|e| CoreError::ValidationFailed(e.to_string()))?;
        if !name_re.is_match(&self.name) {
            return Err(CoreError::InvalidConfig(format!(
                "stack name '{}' must match ^[a-z0-9][a-z0-9-]{{0,38}}[a-z0-9]$ (2-40 chars)",
                self.name
            )));
        }

        if !matches!(
            self.provider.as_str(),
            "aws" | "hetzner" | "scale0" | "local"
        ) {
            return Err(CoreError::ValidationFailed(format!(
                "unsupported provider '{}'; expected aws, hetzner, scale0, or local",
                self.provider
            )));
        }

        let key_re = SECRET_KEY_RE
            .get_or_init(|| {
                Regex::new(r"(?i)(SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|API_KEY|STRIPE_KEY|DATABASE_URL|AWS_SECRET)")
            })
            .as_ref()
            .map_err(|e| CoreError::ValidationFailed(e.to_string()))?;
        let val_re = SECRET_VAL_RE
            .get_or_init(|| {
                Regex::new(r"^(sk_live_|sk_test_|AKIA[0-9A-Z]{16}|ghp_|postgres://[^:]+:[^@]+@)")
            })
            .as_ref()
            .map_err(|e| CoreError::ValidationFailed(e.to_string()))?;

        for (k, entry) in &self.env {
            match entry {
                EnvEntry::Plain(v) => {
                    if key_re.is_match(k) || val_re.is_match(v) {
                        return Err(CoreError::PlaintextSecretForbidden {
                            key: k.clone(),
                            reason: "use `scale0 env set` or `{ secret_ref = \"aws-sm://...\" }` instead of plaintext in scale0.toml".into(),
                        });
                    }
                }
                EnvEntry::SecretRef { secret_ref } => {
                    if !(secret_ref.starts_with("aws-sm://")
                        || secret_ref.starts_with("aws-ssm://"))
                    {
                        return Err(CoreError::ValidationFailed(format!(
                            "env '{k}' secret_ref '{secret_ref}' must start with aws-sm:// or aws-ssm://"
                        )));
                    }
                }
            }
        }

        for (svc_name, svc) in &self.services {
            if svc.is_store(svc_name) {
                if svc.public == Some(true) {
                    return Err(CoreError::ValidationFailed(format!(
                        "store service '{svc_name}' cannot set public = true"
                    )));
                }
                continue;
            }

            if matches!(svc.kind, Some(ServiceKind::Worker | ServiceKind::Cron))
                && svc.public == Some(true)
            {
                return Err(CoreError::ValidationFailed(format!(
                    "non-HTTP service '{svc_name}' cannot set public = true"
                )));
            }

            if svc.kind == Some(ServiceKind::Cron)
                && (svc.schedule.as_deref().unwrap_or("").trim().is_empty()
                    || svc.command.as_ref().is_none_or(Vec::is_empty))
            {
                return Err(CoreError::ValidationFailed(format!(
                    "cron service '{svc_name}' requires both `schedule` and `command`"
                )));
            }

            let scaling = svc.effective_scaling(self.mode)?;
            if scaling.min > scaling.max || scaling.max == 0 {
                return Err(CoreError::ValidationFailed(format!(
                    "service '{svc_name}' has invalid scaling min={} max={}",
                    scaling.min, scaling.max
                )));
            }
            if let Some(idle) = &scaling.idle_timeout {
                parse_duration_str(idle)?;
            }
            if let Some(grace) = &svc.grace_period {
                parse_duration_str(grace)?;
            }
        }

        Ok(())
    }

    /// Returns effective AI config for a given environment (`prod` stays locked unless explicitly allowed).
    #[must_use]
    pub fn effective_ai(&self, env_name: &str) -> AiConfig {
        if let Some(env_cfg) = self.environments.get(env_name)
            && let Some(override_ai) = &env_cfg.ai
        {
            return override_ai.clone();
        }
        if env_name == "prod" {
            return AiConfig {
                mcp: self.ai.mcp,
                sandbox: self.ai.sandbox,
                autonomous_mode: false,
            };
        }
        self.ai.clone()
    }

    /// Returns effective deployment mode (`eco` or `prod`) for an environment.
    #[must_use]
    pub fn effective_mode(&self, env_name: &str) -> StackMode {
        self.environments
            .get(env_name)
            .and_then(|e| e.mode)
            .unwrap_or(self.mode)
    }

    /// Exports the JSON Schema for `scale0.toml`.
    pub fn json_schema_pretty() -> Result<String, CoreError> {
        let schema = schemars::schema_for!(StackConfig);
        serde_json::to_string_pretty(&schema).map_err(|e| CoreError::Serialization(e.to_string()))
    }
}

/// Parses human duration strings like `"10m"`, `"30s"`, `"1h"`, `"500ms"`.
pub fn parse_duration_str(raw: &str) -> Result<Duration, CoreError> {
    let trimmed = raw.trim();
    if let Some(ms) = trimmed.strip_suffix("ms") {
        let val: u64 = ms
            .parse()
            .map_err(|_| CoreError::ValidationFailed(format!("invalid duration '{raw}'")))?;
        return Ok(Duration::from_millis(val));
    }
    if let Some(s) = trimmed.strip_suffix('s') {
        let val: u64 = s
            .parse()
            .map_err(|_| CoreError::ValidationFailed(format!("invalid duration '{raw}'")))?;
        return Ok(Duration::from_secs(val));
    }
    if let Some(m) = trimmed.strip_suffix('m') {
        let val: u64 = m
            .parse()
            .map_err(|_| CoreError::ValidationFailed(format!("invalid duration '{raw}'")))?;
        return Ok(Duration::from_secs(val.saturating_mul(60)));
    }
    if let Some(h) = trimmed.strip_suffix('h') {
        let val: u64 = h
            .parse()
            .map_err(|_| CoreError::ValidationFailed(format!("invalid duration '{raw}'")))?;
        return Ok(Duration::from_secs(val.saturating_mul(3600)));
    }
    Err(CoreError::ValidationFailed(format!(
        "duration '{raw}' must end with ms, s, m, or h"
    )))
}
