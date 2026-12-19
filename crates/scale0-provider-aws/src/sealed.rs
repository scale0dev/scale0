// SPDX-License-Identifier: BUSL-1.1
//! Sealed boxes for runtime secrets (ADR-0027, amending ADR-0023). The host agent owns an X25519 key
//! pair, publishes only the public key in its heartbeat, and keeps the private key on the host. The
//! provider seals the secret environment of a workload to that key; the S3 mailbox therefore carries
//! ciphertext only, readable by that one host.

use base64::Engine as _;
use crypto_box::aead::OsRng;
use crypto_box::{PublicKey, SecretKey};
use scale0_provider_sdk::SecretValue;
use std::collections::BTreeMap;

#[derive(Debug, thiserror::Error)]
pub enum SealError {
    #[error("the host public key is invalid")]
    BadKey,
    #[error("sealing failed")]
    Seal,
    #[error("the sealed secrets could not be opened (wrong host key or corrupted)")]
    Open,
    #[error("the sealed payload is malformed")]
    Format,
}

/// A host key pair. The private half never leaves this value.
pub struct HostKey(SecretKey);

impl HostKey {
    #[must_use]
    pub fn generate() -> Self {
        Self(SecretKey::generate(&mut OsRng))
    }

    /// # Errors
    /// The bytes are not a 32-byte key.
    pub fn from_bytes(b: &[u8]) -> Result<Self, SealError> {
        let arr: [u8; 32] = b.try_into().map_err(|_| SealError::BadKey)?;
        Ok(Self(SecretKey::from(arr)))
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The public key as base64, for the heartbeat.
    #[must_use]
    pub fn public_b64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.0.public_key().as_bytes())
    }

    /// Open a payload produced by [`seal`].
    ///
    /// # Errors
    /// Wrong key, tampering, or a malformed payload.
    pub fn open(&self, sealed_b64: &str) -> Result<BTreeMap<String, SecretValue>, SealError> {
        let ct = base64::engine::general_purpose::STANDARD
            .decode(sealed_b64)
            .map_err(|_| SealError::Format)?;
        let plain = self.0.unseal(&ct).map_err(|_| SealError::Open)?;
        let map: BTreeMap<String, String> =
            serde_json::from_slice(&plain).map_err(|_| SealError::Format)?;
        Ok(map
            .into_iter()
            .map(|(k, v)| (k, SecretValue::new(v)))
            .collect())
    }
}

impl std::fmt::Debug for HostKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostKey(<redacted>)")
    }
}

/// Seal `secrets` (variable name to value) to the host's public key.
///
/// # Errors
/// An invalid key or a sealing failure.
pub fn seal(
    host_public_b64: &str,
    secrets: &BTreeMap<String, SecretValue>,
) -> Result<String, SealError> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(host_public_b64)
        .map_err(|_| SealError::BadKey)?;
    let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| SealError::BadKey)?;
    let pk = PublicKey::from(arr);
    let plain: BTreeMap<&str, &str> = secrets
        .iter()
        .map(|(k, v)| (k.as_str(), v.expose()))
        .collect();
    let json = serde_json::to_vec(&plain).map_err(|_| SealError::Seal)?;
    let ct = pk.seal(&mut OsRng, &json).map_err(|_| SealError::Seal)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(ct))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn secrets() -> BTreeMap<String, SecretValue> {
        BTreeMap::from([("STRIPE_KEY".to_string(), SecretValue::new("sk_test_123"))])
    }

    #[test]
    fn only_the_host_can_open_and_the_wire_form_hides_the_value() {
        let host = HostKey::generate();
        let sealed = seal(&host.public_b64(), &secrets()).unwrap();
        assert!(!sealed.contains("sk_test_123"));
        let opened = host.open(&sealed).unwrap();
        assert_eq!(opened["STRIPE_KEY"].expose(), "sk_test_123");

        let other = HostKey::generate();
        assert!(matches!(other.open(&sealed), Err(SealError::Open)));
    }

    #[test]
    fn two_seals_of_the_same_secret_differ_and_tampering_is_rejected() {
        let host = HostKey::generate();
        let a = seal(&host.public_b64(), &secrets()).unwrap();
        let b = seal(&host.public_b64(), &secrets()).unwrap();
        assert_ne!(a, b);
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(&a)
            .unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        let bad = base64::engine::general_purpose::STANDARD.encode(raw);
        assert!(host.open(&bad).is_err());
    }

    #[test]
    fn a_persisted_key_round_trips() {
        let host = HostKey::generate();
        let again = HostKey::from_bytes(&host.to_bytes()).unwrap();
        assert_eq!(host.public_b64(), again.public_b64());
    }
}
