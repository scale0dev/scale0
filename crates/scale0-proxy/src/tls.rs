use crate::ProxyError;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use scale0_core::secrets::SecretStore;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

/// Stores active ACME HTTP-01 challenge responses served at `/.well-known/acme-challenge/{token}`.
#[derive(Clone, Default)]
pub struct AcmeChallengeStore {
    tokens: Arc<RwLock<HashMap<String, String>>>,
}

impl AcmeChallengeStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, token: impl Into<String>, key_authorization: impl Into<String>) {
        if let Ok(mut guard) = self.tokens.write() {
            guard.insert(token.into(), key_authorization.into());
        }
    }

    #[must_use]
    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens
            .read()
            .ok()
            .and_then(|guard| guard.get(token).cloned())
    }

    pub fn remove(&self, token: &str) {
        if let Ok(mut guard) = self.tokens.write() {
            guard.remove(token);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertMaterial {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Generates TLS certificates (ACME/dev self-signed) and caches them encrypted at rest via `SecretStore`.
pub struct TlsManager;

impl TlsManager {
    pub fn generate_self_signed(domains: &[String]) -> Result<CertMaterial, ProxyError> {
        if domains.is_empty() {
            return Err(ProxyError::Tls(
                "at least one domain SAN is required for certificate generation".into(),
            ));
        }
        let certified = rcgen::generate_simple_self_signed(domains.to_vec())
            .map_err(|e| ProxyError::Tls(format!("rcgen failed: {e}")))?;
        Ok(CertMaterial {
            cert_pem: certified.cert.pem(),
            key_pem: certified.signing_key.serialize_pem(),
        })
    }

    pub async fn load_or_generate_encrypted(
        cache_dir: &Path,
        domain_key: &str,
        sans: &[String],
    ) -> Result<CertMaterial, ProxyError> {
        let store = SecretStore::new(cache_dir);
        let map = store
            .get_all_decrypted("proxy-tls", domain_key)
            .await
            .map_err(|e| ProxyError::Tls(format!("decrypt cached cert failed: {e}")))?;

        if let (Some(cert_pem), Some(key_pem)) = (map.get("cert.pem"), map.get("key.pem")) {
            return Ok(CertMaterial {
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
            });
        }

        let mat = Self::generate_self_signed(sans)?;
        store
            .set("proxy-tls", domain_key, "cert.pem", &mat.cert_pem)
            .await
            .map_err(|e| ProxyError::Tls(format!("encrypt cert.pem failed: {e}")))?;
        store
            .set("proxy-tls", domain_key, "key.pem", &mat.key_pem)
            .await
            .map_err(|e| ProxyError::Tls(format!("encrypt key.pem failed: {e}")))?;
        Ok(mat)
    }

    pub fn build_server_config(mat: &CertMaterial) -> Result<Arc<ServerConfig>, ProxyError> {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(mat.cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| ProxyError::Tls(format!("parse cert PEM failed: {e}")))?;
        let key = PrivateKeyDer::from_pem_slice(mat.key_pem.as_bytes())
            .map_err(|e| ProxyError::Tls(format!("parse key PEM failed: {e}")))?;

        let cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(format!("TLS protocol config failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ProxyError::Tls(format!("TLS cert/key mismatch: {e}")))?;
        Ok(Arc::new(cfg))
    }

    pub fn build_acceptor(mat: &CertMaterial) -> Result<tokio_rustls::TlsAcceptor, ProxyError> {
        let cfg = Self::build_server_config(mat)?;
        Ok(tokio_rustls::TlsAcceptor::from(cfg))
    }
}
