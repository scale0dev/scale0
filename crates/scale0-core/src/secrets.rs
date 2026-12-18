use crate::error::CoreError;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedSecretEntry {
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SecretFile {
    entries: BTreeMap<String, EncryptedSecretEntry>,
}

/// AES-256-GCM local secret vault (Spec 05). Plaintext secrets exist strictly in memory.
#[derive(Debug, Clone)]
pub struct SecretStore {
    root: PathBuf,
}

impl SecretStore {
    #[must_use]
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    fn key_path(&self) -> PathBuf {
        self.root.join("keys").join("master.key")
    }

    fn secrets_path(&self, stack_name: &str, env_name: &str) -> PathBuf {
        self.root
            .join("secrets")
            .join(format!("{stack_name}-{env_name}.enc.json"))
    }

    async fn ensure_master_key(&self) -> Result<[u8; 32], CoreError> {
        let path = self.key_path();
        match tokio::fs::read_to_string(&path).await {
            Ok(hex_str) => {
                let bytes = hex::decode(hex_str.trim())
                    .map_err(|e| CoreError::Crypto(format!("corrupt master key: {e}")))?;
                let key: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| CoreError::Crypto("master key must be exactly 32 bytes".into()))?;
                Ok(key)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = path.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                let mut key = [0u8; 32];
                rand::rng().fill_bytes(&mut key);
                tokio::fs::write(&path, hex::encode(key)).await?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let perms = std::fs::Permissions::from_mode(0o600);
                    let _ = tokio::fs::set_permissions(&path, perms).await;
                }
                Ok(key)
            }
            Err(e) => Err(CoreError::StateIo(e)),
        }
    }

    async fn load_file(&self, stack_name: &str, env_name: &str) -> Result<SecretFile, CoreError> {
        let path = self.secrets_path(stack_name, env_name);
        match tokio::fs::read_to_string(&path).await {
            Ok(raw) => {
                serde_json::from_str(&raw).map_err(|e| CoreError::Serialization(e.to_string()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SecretFile::default()),
            Err(e) => Err(CoreError::StateIo(e)),
        }
    }

    async fn save_file(
        &self,
        stack_name: &str,
        env_name: &str,
        file: &SecretFile,
    ) -> Result<(), CoreError> {
        let path = self.secrets_path(stack_name, env_name);
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let body = serde_json::to_string_pretty(file)
            .map_err(|e| CoreError::Serialization(e.to_string()))?;
        tokio::fs::write(&path, body).await?;
        Ok(())
    }

    pub async fn set(
        &self,
        stack_name: &str,
        env_name: &str,
        key_name: &str,
        plaintext_value: &str,
    ) -> Result<(), CoreError> {
        let master = self.ensure_master_key().await?;
        let key = Key::<Aes256Gcm>::from(master);
        let cipher = Aes256Gcm::new(&key);
        let mut nonce_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from(nonce_bytes);

        let ciphertext = cipher
            .encrypt(&nonce, plaintext_value.as_bytes())
            .map_err(|e| CoreError::Crypto(e.to_string()))?;

        let mut file = self.load_file(stack_name, env_name).await?;
        file.entries.insert(
            key_name.to_string(),
            EncryptedSecretEntry {
                nonce_b64: B64.encode(nonce_bytes),
                ciphertext_b64: B64.encode(ciphertext),
            },
        );
        self.save_file(stack_name, env_name, &file).await
    }

    pub async fn list_keys(
        &self,
        stack_name: &str,
        env_name: &str,
    ) -> Result<Vec<String>, CoreError> {
        let file = self.load_file(stack_name, env_name).await?;
        Ok(file.entries.keys().cloned().collect())
    }

    pub async fn get_all_decrypted(
        &self,
        stack_name: &str,
        env_name: &str,
    ) -> Result<BTreeMap<String, String>, CoreError> {
        let file = self.load_file(stack_name, env_name).await?;
        if file.entries.is_empty() {
            return Ok(BTreeMap::new());
        }
        let master = self.ensure_master_key().await?;
        let key = Key::<Aes256Gcm>::from(master);
        let cipher = Aes256Gcm::new(&key);

        let mut out = BTreeMap::new();
        for (k, entry) in file.entries {
            let nonce_vec = B64
                .decode(&entry.nonce_b64)
                .map_err(|e| CoreError::Crypto(format!("invalid nonce base64: {e}")))?;
            let nonce_arr: [u8; 12] = nonce_vec
                .try_into()
                .map_err(|_| CoreError::Crypto("invalid 12-byte nonce".into()))?;
            let nonce = Nonce::from(nonce_arr);
            let ct = B64
                .decode(&entry.ciphertext_b64)
                .map_err(|e| CoreError::Crypto(format!("invalid ciphertext base64: {e}")))?;
            let plain_bytes = cipher
                .decrypt(&nonce, ct.as_ref())
                .map_err(|e| CoreError::Crypto(format!("decryption failed for '{k}': {e}")))?;
            let plain = String::from_utf8(plain_bytes)
                .map_err(|e| CoreError::Crypto(format!("non-utf8 secret '{k}': {e}")))?;
            out.insert(k, plain);
        }
        Ok(out)
    }

    pub async fn export_encrypted_snapshot_b64(
        &self,
        stack_name: &str,
        env_name: &str,
    ) -> Result<String, CoreError> {
        let file = self.load_file(stack_name, env_name).await?;
        let raw = serde_json::to_vec(&file).map_err(|e| CoreError::Serialization(e.to_string()))?;
        Ok(B64.encode(raw))
    }

    pub async fn restore_encrypted_snapshot_b64(
        &self,
        stack_name: &str,
        env_name: &str,
        snapshot_b64: &str,
    ) -> Result<(), CoreError> {
        if snapshot_b64.is_empty() {
            return Ok(());
        }
        let raw = B64
            .decode(snapshot_b64)
            .map_err(|e| CoreError::Crypto(format!("invalid secret snapshot: {e}")))?;
        let file: SecretFile =
            serde_json::from_slice(&raw).map_err(|e| CoreError::Serialization(e.to_string()))?;
        self.save_file(stack_name, env_name, &file).await
    }
}
