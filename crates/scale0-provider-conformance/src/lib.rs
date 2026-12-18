// SPDX-License-Identifier: Apache-2.0
//! `scale0-provider-conformance`: the shared provider test kit (ENG-01 §9).
//!
//! * [`FakeCloud`]: in-memory provider that is the executable definition of the contract.
//! * [`FaultInjector`]: fail or crash at an exact provider call.
//! * [`ProviderHarness`] and [`run_all`]: the PRV requirement suite every provider must pass.

pub mod fake;
pub mod fault;
pub mod harness;
pub mod samples;
pub mod suite;

pub use fake::{Defect, FAKE_PROVIDER_ID, FakeCloud, FakeConfig, FakeSession, full_capabilities};
pub use fault::{Decision, FaultInjector, FaultMode, FaultPlan};
pub use harness::{FakeHarness, ProviderHarness, Scenario};
pub use suite::{CaseResult, ConformanceReport, Outcome, run_all};
