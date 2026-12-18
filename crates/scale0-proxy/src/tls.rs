// SPDX-License-Identifier: BUSL-1.1
//! HTTP-01 challenge answers (RT-012). Certificate storage and ACME follow in this module.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// Tokens the proxy answers on `/.well-known/acme-challenge/<token>`.
#[derive(Clone, Default)]
pub struct ChallengeStore {
    tokens: Arc<Mutex<HashMap<String, String>>>,
}

impl ChallengeStore {
    /// Publish the key authorization for `token`.
    pub fn set(&self, token: &str, key_authorization: &str) {
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(token.to_string(), key_authorization.to_string());
    }

    /// Withdraw a token once validation finished.
    pub fn remove(&self, token: &str) {
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(token);
    }

    pub(crate) fn get(&self, token: &str) -> Option<String> {
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(token)
            .cloned()
    }
}
