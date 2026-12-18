// SPDX-License-Identifier: BUSL-1.1
//! Instance role + profile for a host (ENG-03 AWS §5.3). Placeholder module replaced below.
use crate::common::Scope;
use crate::connect::Bound;
use crate::discover::Object;
use scale0_provider_sdk::{OpContext, ProviderError};

pub async fn list(_b: &Bound, _op: &OpContext, _scope: &Scope) -> Result<Vec<Object>, ProviderError> {
    Ok(Vec::new())
}
