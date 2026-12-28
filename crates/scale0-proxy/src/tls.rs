// SPDX-License-Identifier: BUSL-1.1
//! TLS termination and certificate management (RT-012): HTTP-01 answers, a certificate store, an
//! SNI resolver for rustls and an ACME client.

use arc_swap::ArcSwap;
use async_trait::async_trait;
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Choose the TLS implementation for the whole process. A binary that links several would
/// otherwise panic on the first client connection; a choice already made is kept.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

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

    /// The key authorization published for `token`.
    #[must_use]
    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(token)
            .cloned()
    }
}

/// Where else to look for the answer to a challenge: another proxy that serves the same names
/// may be the one that asked for the certificate.
#[async_trait::async_trait]
pub trait ChallengeSource: Send + Sync {
    async fn challenge(&self, token: &str) -> Option<String>;
}

/// TLS and ACME failures. Messages never contain key material.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate store: {0}")]
    Store(String),
    #[error("invalid certificate or key: {0}")]
    Invalid(String),
    #[error("acme: {0}")]
    Acme(String),
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A certificate chain with its private key.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredCert {
    pub chain_pem: String,
    pub key_pem: String,
    /// Seconds since the epoch when it was issued (drives renewal).
    pub issued_at: u64,
}

impl std::fmt::Debug for StoredCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCert")
            .field("issued_at", &self.issued_at)
            .finish_non_exhaustive()
    }
}

/// Where certificates and the ACME account live between runs.
#[async_trait]
pub trait CertStore: Send + Sync {
    async fn load(&self, domain: &str) -> Result<Option<StoredCert>, TlsError>;
    async fn save(&self, domain: &str, cert: &StoredCert) -> Result<(), TlsError>;
    async fn load_account(&self) -> Result<Option<String>, TlsError>;
    async fn save_account(&self, credentials_json: &str) -> Result<(), TlsError>;
}

/// A directory store for local and eco deployments. Files are private to the owner on Unix.
pub struct DirCertStore {
    dir: PathBuf,
}

impl DirCertStore {
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn cert_path(&self, domain: &str) -> Result<PathBuf, TlsError> {
        let ok = !domain.is_empty()
            && domain
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            && !domain.starts_with('.');
        if !ok {
            return Err(TlsError::Invalid(format!("unusable domain `{domain}`")));
        }
        Ok(self
            .dir
            .join(format!("{}.cert.json", domain.to_ascii_lowercase())))
    }

    async fn write_private(&self, path: PathBuf, bytes: Vec<u8>) -> Result<(), TlsError> {
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            std::fs::create_dir_all(&dir)?;
            let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)
        })
        .await
        .map_err(|e| TlsError::Store(e.to_string()))?
        .map_err(|e| TlsError::Store(e.to_string()))
    }

    async fn read_opt(path: PathBuf) -> Result<Option<Vec<u8>>, TlsError> {
        match tokio::fs::read(path).await {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(TlsError::Store(e.to_string())),
        }
    }
}

#[async_trait]
impl CertStore for DirCertStore {
    async fn load(&self, domain: &str) -> Result<Option<StoredCert>, TlsError> {
        let Some(bytes) = Self::read_opt(self.cert_path(domain)?).await? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| TlsError::Store(format!("corrupt certificate file: {e}")))
    }

    async fn save(&self, domain: &str, cert: &StoredCert) -> Result<(), TlsError> {
        let bytes = serde_json::to_vec(cert).map_err(|e| TlsError::Store(e.to_string()))?;
        self.write_private(self.cert_path(domain)?, bytes).await
    }

    async fn load_account(&self) -> Result<Option<String>, TlsError> {
        Ok(Self::read_opt(self.dir.join("acme-account.json"))
            .await?
            .map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    async fn save_account(&self, credentials_json: &str) -> Result<(), TlsError> {
        self.write_private(
            self.dir.join("acme-account.json"),
            credentials_json.as_bytes().to_vec(),
        )
        .await
    }
}

/// Picks the certificate by SNI name. Certificates can be added while serving.
pub struct SniResolver {
    certs: ArcSwap<HashMap<String, Arc<CertifiedKey>>>,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniResolver")
            .field("domains", &self.domains())
            .finish_non_exhaustive()
    }
}

impl Default for SniResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl SniResolver {
    #[must_use]
    pub fn new() -> Self {
        Self {
            certs: ArcSwap::from_pointee(HashMap::new()),
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        }
    }

    /// Domains with a certificate.
    #[must_use]
    pub fn domains(&self) -> Vec<String> {
        let mut d: Vec<String> = self.certs.load().keys().cloned().collect();
        d.sort();
        d
    }

    /// Install (or replace) the certificate of `domain`.
    ///
    /// # Errors
    /// [`TlsError::Invalid`] for unparsable PEM or a key that does not match.
    pub fn insert(&self, domain: &str, cert: &StoredCert) -> Result<(), TlsError> {
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert.chain_pem.as_bytes())
                .collect::<Result<_, _>>()
                .map_err(|e| TlsError::Invalid(format!("certificate chain: {e}")))?;
        if chain.is_empty() {
            return Err(TlsError::Invalid("empty certificate chain".into()));
        }
        let key = PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes())
            .map_err(|e| TlsError::Invalid(format!("private key: {e}")))?;
        let certified = CertifiedKey::from_der(chain, key, &self.provider)
            .map_err(|e| TlsError::Invalid(e.to_string()))?;
        let mut next: HashMap<String, Arc<CertifiedKey>> = (**self.certs.load()).clone();
        next.insert(domain.to_ascii_lowercase(), Arc::new(certified));
        self.certs.store(Arc::new(next));
        Ok(())
    }

    /// A rustls server config that serves through this resolver (h2 and http/1.1).
    ///
    /// # Errors
    /// Protocol-version selection failures.
    pub fn server_config(self: &Arc<Self>) -> Result<rustls::ServerConfig, TlsError> {
        let mut cfg = rustls::ServerConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| TlsError::Invalid(e.to_string()))?
            .with_no_client_auth()
            .with_cert_resolver(self.clone());
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(cfg)
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?.to_ascii_lowercase();
        self.certs.load().get(&name).cloned()
    }
}

/// Where a certificate came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertSource {
    /// Loaded from the store; the CA was not contacted.
    Cache,
    /// Freshly issued.
    Issued,
}

/// ACME client settings.
#[derive(Debug, Clone)]
pub struct AcmeConfig {
    pub directory_url: String,
    /// PEM file of the CA that signs the directory's TLS certificate (test CAs only).
    pub directory_root_pem: Option<PathBuf>,
    pub contact: Vec<String>,
    /// Certificates older than this are renewed (Let's Encrypt issues 90 days).
    pub renew_after: Duration,
    pub poll: Duration,
}

impl AcmeConfig {
    #[must_use]
    pub fn new(directory_url: impl Into<String>) -> Self {
        Self {
            directory_url: directory_url.into(),
            directory_root_pem: None,
            contact: Vec::new(),
            renew_after: Duration::from_secs(60 * 24 * 3600),
            poll: Duration::from_millis(500),
        }
    }
}

/// Make sure `domain` has a valid certificate in `resolver`: from the store when it is fresh,
/// otherwise through ACME HTTP-01, answered via `challenges` (served by the proxy on port 80).
///
/// # Errors
/// Store, parsing or ACME failures.
pub async fn ensure_certificate(
    cfg: &AcmeConfig,
    domain: &str,
    store: &dyn CertStore,
    challenges: &ChallengeStore,
    resolver: &SniResolver,
) -> Result<CertSource, TlsError> {
    if let Some(cached) = store.load(domain).await? {
        let age = now_unix().saturating_sub(cached.issued_at);
        if age < cfg.renew_after.as_secs() && resolver.insert(domain, &cached).is_ok() {
            return Ok(CertSource::Cache);
        }
    }
    let issued = obtain(cfg, domain, store, challenges).await?;
    resolver.insert(domain, &issued)?;
    store.save(domain, &issued).await?;
    Ok(CertSource::Issued)
}

fn acme<E: std::fmt::Display>(e: E) -> TlsError {
    TlsError::Acme(e.to_string())
}

async fn account(
    cfg: &AcmeConfig,
    store: &dyn CertStore,
) -> Result<instant_acme::Account, TlsError> {
    use instant_acme::{Account, AccountCredentials, NewAccount};
    let builder = || match &cfg.directory_root_pem {
        Some(p) => Account::builder_with_root(p),
        None => Account::builder(),
    };
    if let Some(json) = store.load_account().await? {
        let creds: AccountCredentials = serde_json::from_str(&json).map_err(acme)?;
        return builder()
            .map_err(acme)?
            .from_credentials(creds)
            .await
            .map_err(acme);
    }
    let contact: Vec<&str> = cfg.contact.iter().map(String::as_str).collect();
    let (account, creds) = builder()
        .map_err(acme)?
        .create(
            &NewAccount {
                contact: &contact,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            cfg.directory_url.clone(),
            None,
        )
        .await
        .map_err(acme)?;
    let json = serde_json::to_string(&creds).map_err(acme)?;
    store.save_account(&json).await?;
    Ok(account)
}

async fn obtain(
    cfg: &AcmeConfig,
    domain: &str,
    store: &dyn CertStore,
    challenges: &ChallengeStore,
) -> Result<StoredCert, TlsError> {
    use instant_acme::{
        AuthorizationStatus, ChallengeType, Identifier, NewOrder, OrderStatus, RetryPolicy,
    };
    let account = account(cfg, store).await?;
    let identifiers = [Identifier::Dns(domain.to_string())];
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(acme)?;
    let mut tokens = Vec::new();
    {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result.map_err(acme)?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => return Err(acme(format!("authorization is {other:?}"))),
            }
            let mut challenge = authz
                .challenge(ChallengeType::Http01)
                .ok_or_else(|| acme("the CA offers no http-01 challenge"))?;
            let token = challenge.token.clone();
            challenges.set(&token, challenge.key_authorization().as_str());
            tokens.push(token);
            challenge.set_ready().await.map_err(acme)?;
        }
    }
    let policy = RetryPolicy::default().initial_delay(cfg.poll);
    let status = order.poll_ready(&policy).await;
    for t in &tokens {
        challenges.remove(t);
    }
    let status = status.map_err(acme)?;
    if status != OrderStatus::Ready {
        return Err(acme(format!("order ended as {status:?}")));
    }
    let key_pem = order.finalize().await.map_err(acme)?;
    let chain_pem = order.poll_certificate(&policy).await.map_err(acme)?;
    Ok(StoredCert {
        chain_pem,
        key_pem,
        issued_at: now_unix(),
    })
}
