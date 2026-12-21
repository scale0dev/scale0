// SPDX-License-Identifier: Apache-2.0
//! `scale0-provider-sdk`: the provider contract every cloud implements.
//!
//! See `docs/engineering/01-provider-contract.md` and ADR-0013. This crate has no cloud
//! vocabulary and no I/O; providers depend on it, never the reverse.

pub mod capabilities;
pub mod context;
mod dns;
pub mod error;
pub mod ids;
pub mod marker;
pub mod observed;
pub mod provider;
pub mod secret;
pub mod spec;

pub use capabilities::{
    Branching, Capabilities, ColdStartClass, GpuSupport, IngressSupport, NetworkSupport,
    OwnershipMode, ScaleToZero, StoreSupport,
};
pub use context::{AuthSpec, Connection, OpContext, TraceFields};
pub use dns::DnsPublisher;
pub use error::{BoxedError, ErrorKind, ProviderError, RetryHint};
pub use ids::{OrgId, ProviderId, ResourceKey, ResourceKind, StackId};
pub use marker::{MANAGED_BY, MarkerBase, OwnershipMarker};
pub use observed::{Observed, Outputs, ProviderData, Status};
pub use provider::{
    API_VERSION, AccountInfo, ApiVersion, ApplyOutcome, ApplyRequest, Backup, Confidence,
    CostEstimate, CostLine, CostRequest, Discovered, DiscoveryScope, Lifecycle, LogLine,
    PreflightCheck, PreflightReport, PreflightRequest, Provider, ResourceRef, Session,
};
pub use secret::{GeneratedSecret, SecretRef, SecretResolver, SecretValue};
pub use spec::{
    Exposure, HostSpec, ImageSource, IngressSpec, NetworkSpec, RegistrySpec, ResourceSpec,
    StorePlacement, StoreSpec, VolumeMount, VolumeSpec, WorkloadSpec,
};
