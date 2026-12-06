use crate::fs_secure::write_private_atomic;
use crate::SecretError;
use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const VAULT_FORMAT_VERSION: u8 = 4;
pub const VAULT_ARGON2_MEMORY_KIB: u32 = 131_072;
pub const VAULT_ARGON2_TIME_COST: u32 = 4;
pub const VAULT_ARGON2_PARALLELISM: u32 = 4;

pub const MIN_VAULT_ARGON2_MEMORY_KIB: u32 = 8_192;
pub const MAX_VAULT_ARGON2_MEMORY_KIB: u32 = 262_144;
pub const MIN_VAULT_ARGON2_TIME_COST: u32 = 2;
pub const MAX_VAULT_ARGON2_TIME_COST: u32 = 10;
pub const MIN_VAULT_ARGON2_PARALLELISM: u32 = 1;
pub const MAX_VAULT_ARGON2_PARALLELISM: u32 = 8;

pub const MIN_VAULT_SALT_LEN: usize = 16;
pub const MAX_VAULT_SALT_LEN: usize = 64;
pub const VAULT_NONCE_LEN: usize = 12;
pub const VAULT_TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultKdfParams {
    pub memory_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

impl Default for VaultKdfParams {
    fn default() -> Self {
        Self {
            memory_kib: VAULT_ARGON2_MEMORY_KIB,
            time_cost: VAULT_ARGON2_TIME_COST,
            parallelism: VAULT_ARGON2_PARALLELISM,
        }
    }
}

impl VaultKdfParams {
    pub fn validate(&self) -> Result<(), SecretError> {
        if !(MIN_VAULT_ARGON2_MEMORY_KIB..=MAX_VAULT_ARGON2_MEMORY_KIB).contains(&self.memory_kib) {
            return Err(SecretError::Crypto(format!(
                "Argon2id memory_kib {} out of allowed bounds ({}..={})",
                self.memory_kib, MIN_VAULT_ARGON2_MEMORY_KIB, MAX_VAULT_ARGON2_MEMORY_KIB
            )));
        }
        if !(MIN_VAULT_ARGON2_TIME_COST..=MAX_VAULT_ARGON2_TIME_COST).contains(&self.time_cost) {
            return Err(SecretError::Crypto(format!(
                "Argon2id time_cost {} out of allowed bounds ({}..={})",
                self.time_cost, MIN_VAULT_ARGON2_TIME_COST, MAX_VAULT_ARGON2_TIME_COST
            )));
        }
        if !(MIN_VAULT_ARGON2_PARALLELISM..=MAX_VAULT_ARGON2_PARALLELISM)
            .contains(&self.parallelism)
        {
            return Err(SecretError::Crypto(format!(
                "Argon2id parallelism {} out of allowed bounds ({}..={})",
                self.parallelism, MIN_VAULT_ARGON2_PARALLELISM, MAX_VAULT_ARGON2_PARALLELISM
            )));
        }
        Ok(())
    }
}

/// Zeroize-on-drop wrapper for a 32-byte derived vault key.
#[derive(Zeroize, ZeroizeOnDrop)]
struct DerivedVaultKey([u8; 32]);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedVaultFile {
    version: u8,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf: Option<VaultKdfParams>,
}

pub fn store_in_os_keyring(service: &str, account: &str, secret: &str) -> Result<(), SecretError> {
    if service.trim().is_empty() || account.trim().is_empty() || secret.is_empty() {
        return Err(SecretError::Crypto(
            "OS keyring service, account, and secret must be non-empty".into(),
        ));
    }
    let entry = keyring::Entry::new(service, account)
        .map_err(|e| SecretError::Crypto(format!("Keyring init failed: {e}")))?;
    entry
        .set_password(secret)
        .map_err(|e| SecretError::Crypto(format!("Keyring write failed: {e}")))
}

pub fn load_from_os_keyring(service: &str, account: &str) -> Option<String> {
    if service.trim().is_empty() || account.trim().is_empty() {
        return None;
    }
    let entry = keyring::Entry::new(service, account).ok()?;
    entry.get_password().ok()
}

pub fn load_from_os_keyring_zeroizing(service: &str, account: &str) -> Option<Zeroizing<String>> {
    load_from_os_keyring(service, account).map(Zeroizing::new)
}

/// Fail-closed helper that retrieves an existing 256-bit hex master key from the OS keyring
/// or generates and persists a fresh CSPRNG key when no entry exists. Fails closed if the
/// OS keyring backend is unavailable rather than falling back to a hardcoded secret.
pub fn get_or_create_os_keyring_master_key(
    service: &str,
    account: &str,
) -> Result<Zeroizing<String>, SecretError> {
    if service.trim().is_empty() || account.trim().is_empty() {
        return Err(SecretError::Crypto(
            "OS keyring service and account must be non-empty".into(),
        ));
    }
    let entry = keyring::Entry::new(service, account)
        .map_err(|e| SecretError::Crypto(format!("OS keyring unavailable: {e}")))?;
    match entry.get_password() {
        Ok(existing) => {
            let trimmed = existing.trim().to_string();
            let mut raw = existing;
            raw.zeroize();
            if trimmed.is_empty() {
                return Err(SecretError::LockedOrInvalidKey);
            }
            Ok(Zeroizing::new(trimmed))
        }
        Err(keyring::Error::NoEntry) => {
            let mut key_bytes = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *key_bytes);
            let encoded = Zeroizing::new(hex::encode(*key_bytes));
            entry
                .set_password(&encoded)
                .map_err(|e| SecretError::Crypto(format!("OS keyring store failed: {e}")))?;
            Ok(encoded)
        }
        Err(e) => Err(SecretError::Crypto(format!("OS keyring read failed: {e}"))),
    }
}

pub fn derive_key(
    passphrase: &str,
    salt: &[u8],
    context: &str,
) -> Result<Zeroizing<[u8; 32]>, SecretError> {
    derive_key_with_params(passphrase, salt, context, VaultKdfParams::default())
}

pub fn derive_key_with_params(
    passphrase: &str,
    salt: &[u8],
    context: &str,
    kdf: VaultKdfParams,
) -> Result<Zeroizing<[u8; 32]>, SecretError> {
    if passphrase.is_empty() {
        return Err(SecretError::LockedOrInvalidKey);
    }
    if !(MIN_VAULT_SALT_LEN..=MAX_VAULT_SALT_LEN).contains(&salt.len()) {
        return Err(SecretError::Crypto(format!(
            "Vault salt length {} out of allowed bounds ({}..={})",
            salt.len(),
            MIN_VAULT_SALT_LEN,
            MAX_VAULT_SALT_LEN
        )));
    }
    kdf.validate()?;

    let params = Params::new(kdf.memory_kib, kdf.time_cost, kdf.parallelism, Some(32))
        .map_err(|e| SecretError::Crypto(format!("Invalid Argon2id parameters: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut master = DerivedVaultKey([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut master.0)
        .map_err(|e| SecretError::Crypto(format!("Argon2id failed: {e}")))?;

    let hk = Hkdf::<Sha512>::new(Some(salt), &master.0);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(context.as_bytes(), &mut *out)
        .map_err(|e| SecretError::Crypto(format!("HKDF failed: {e}")))?;
    Ok(out)
}

pub fn save_encrypted_secrets(
    path: &Path,
    passphrase: &str,
    workspace_id: &str,
    secrets: &HashMap<String, String>,
) -> Result<(), SecretError> {
    save_encrypted_secrets_with_params(
        path,
        passphrase,
        workspace_id,
        secrets,
        VaultKdfParams::default(),
    )
}

fn save_encrypted_secrets_with_params(
    path: &Path,
    passphrase: &str,
    workspace_id: &str,
    secrets: &HashMap<String, String>,
    kdf: VaultKdfParams,
) -> Result<(), SecretError> {
    if passphrase.is_empty() {
        return Err(SecretError::LockedOrInvalidKey);
    }
    kdf.validate()?;

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; VAULT_NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let aad = format!("soclens-vault-v4:{workspace_id}");
    let key = derive_key_with_params(passphrase, &salt, &aad, kdf)?;
    let cipher = Aes256GcmSiv::new_from_slice(&*key)
        .map_err(|e| SecretError::Crypto(format!("Cipher init failed: {e}")))?;

    let plaintext = Zeroizing::new(
        serde_json::to_vec(secrets)
            .map_err(|e| SecretError::Crypto(format!("Serialize failed: {e}")))?,
    );
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| SecretError::Crypto("Encryption failed".into()))?;

    let wrapper = EncryptedVaultFile {
        version: VAULT_FORMAT_VERSION,
        salt_b64: STANDARD.encode(salt),
        nonce_b64: STANDARD.encode(nonce_bytes),
        ciphertext_b64: STANDARD.encode(ciphertext),
        kdf: Some(kdf),
    };
    let encoded =
        serde_json::to_vec_pretty(&wrapper).map_err(|e| SecretError::Crypto(e.to_string()))?;
    write_private_atomic(path, &encoded)?;
    Ok(())
}

pub fn load_encrypted_secrets(
    path: &Path,
    passphrase: &str,
    workspace_id: &str,
) -> Result<HashMap<String, String>, SecretError> {
    if !path.is_file() {
        return Ok(HashMap::new());
    }
    if passphrase.is_empty() {
        return Err(SecretError::LockedOrInvalidKey);
    }
    let raw = fs::read(path)?;
    let wrapper: EncryptedVaultFile =
        serde_json::from_slice(&raw).map_err(|_| SecretError::LockedOrInvalidKey)?;

    if wrapper.version != VAULT_FORMAT_VERSION {
        return Err(SecretError::Crypto(format!(
            "Unsupported vault version: {} (expected {})",
            wrapper.version, VAULT_FORMAT_VERSION
        )));
    }

    let kdf = wrapper.kdf.unwrap_or_default();
    kdf.validate()?;

    let salt = STANDARD
        .decode(&wrapper.salt_b64)
        .map_err(|_| SecretError::LockedOrInvalidKey)?;
    if !(MIN_VAULT_SALT_LEN..=MAX_VAULT_SALT_LEN).contains(&salt.len()) {
        return Err(SecretError::Crypto(format!(
            "Invalid vault salt length: {}",
            salt.len()
        )));
    }

    let nonce_bytes = STANDARD
        .decode(&wrapper.nonce_b64)
        .map_err(|_| SecretError::LockedOrInvalidKey)?;
    if nonce_bytes.len() != VAULT_NONCE_LEN {
        return Err(SecretError::Crypto(format!(
            "Invalid vault nonce length: {} (expected {})",
            nonce_bytes.len(),
            VAULT_NONCE_LEN
        )));
    }

    let ciphertext = STANDARD
        .decode(&wrapper.ciphertext_b64)
        .map_err(|_| SecretError::LockedOrInvalidKey)?;
    if ciphertext.len() < VAULT_TAG_LEN {
        return Err(SecretError::LockedOrInvalidKey);
    }

    let aad = format!("soclens-vault-v4:{workspace_id}");
    let key = derive_key_with_params(passphrase, &salt, &aad, kdf)?;
    let cipher =
        Aes256GcmSiv::new_from_slice(&*key).map_err(|_| SecretError::LockedOrInvalidKey)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| SecretError::LockedOrInvalidKey)?,
    );

    serde_json::from_slice(plaintext.as_slice()).map_err(|_| SecretError::LockedOrInvalidKey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn round_trips_aes_256_gcm_siv_vault() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("nested").join("vault.json");
        let mut secrets = HashMap::new();
        secrets.insert("SPLUNK_TOKEN".into(), "demo-token-val".into());

        save_encrypted_secrets(&vault_path, "correct-horse-battery", "ws_default", &secrets)
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(vault_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "vault file must be 0600");
            assert_eq!(dir_mode, 0o700, "vault parent dir must be 0700");
        }

        let loaded =
            load_encrypted_secrets(&vault_path, "correct-horse-battery", "ws_default").unwrap();
        assert_eq!(loaded.get("SPLUNK_TOKEN").unwrap(), "demo-token-val");

        assert!(load_encrypted_secrets(&vault_path, "wrong-pass", "ws_default").is_err());
        assert!(load_encrypted_secrets(&vault_path, "correct-horse-battery", "other_ws").is_err());
        assert!(load_encrypted_secrets(&vault_path, "", "ws_default").is_err());
    }

    #[test]
    fn rejects_short_or_malformed_nonce_without_panicking() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("bad_nonce.json");
        let payload = serde_json::json!({
            "version": 4,
            "salt_b64": STANDARD.encode([0x11u8; 16]),
            "nonce_b64": STANDARD.encode([0x22u8; 4]),
            "ciphertext_b64": STANDARD.encode([0x33u8; 32]),
        });
        fs::write(&vault_path, payload.to_string()).unwrap();

        let err = load_encrypted_secrets(&vault_path, "test-passphrase", "ws_default").unwrap_err();
        assert!(err.to_string().contains("nonce length"));
    }

    #[test]
    fn rejects_short_salt_and_wrong_version_without_running_kdf() {
        let dir = TempDir::new().unwrap();

        let bad_salt_path = dir.path().join("bad_salt.json");
        fs::write(
            &bad_salt_path,
            serde_json::json!({
                "version": 4,
                "salt_b64": STANDARD.encode([0x11u8; 8]),
                "nonce_b64": STANDARD.encode([0x22u8; 12]),
                "ciphertext_b64": STANDARD.encode([0x33u8; 32]),
            })
            .to_string(),
        )
        .unwrap();
        let err =
            load_encrypted_secrets(&bad_salt_path, "test-passphrase", "ws_default").unwrap_err();
        assert!(err.to_string().contains("salt length"));

        let bad_ver_path = dir.path().join("bad_ver.json");
        fs::write(
            &bad_ver_path,
            serde_json::json!({
                "version": 3,
                "salt_b64": STANDARD.encode([0x11u8; 16]),
                "nonce_b64": STANDARD.encode([0x22u8; 12]),
                "ciphertext_b64": STANDARD.encode([0x33u8; 32]),
            })
            .to_string(),
        )
        .unwrap();
        let err =
            load_encrypted_secrets(&bad_ver_path, "test-passphrase", "ws_default").unwrap_err();
        assert!(err.to_string().contains("Unsupported vault version"));
    }

    #[test]
    fn rejects_unbounded_argon2id_kdf_params_before_execution() {
        let dir = TempDir::new().unwrap();
        let dos_path = dir.path().join("dos_vault.json");
        fs::write(
            &dos_path,
            serde_json::json!({
                "version": 4,
                "salt_b64": STANDARD.encode([0x11u8; 16]),
                "nonce_b64": STANDARD.encode([0x22u8; 12]),
                "ciphertext_b64": STANDARD.encode([0x33u8; 32]),
                "kdf": {
                    "memory_kib": 4_194_304,
                    "time_cost": 4,
                    "parallelism": 4
                }
            })
            .to_string(),
        )
        .unwrap();
        let err = load_encrypted_secrets(&dos_path, "test-passphrase", "ws_default").unwrap_err();
        assert!(err.to_string().contains("memory_kib"));

        let weak_params = VaultKdfParams {
            memory_kib: 1024,
            time_cost: 1,
            parallelism: 1,
        };
        assert!(weak_params.validate().is_err());

        let high_time = VaultKdfParams {
            memory_kib: 131_072,
            time_cost: 50,
            parallelism: 4,
        };
        assert!(high_time.validate().is_err());

        let high_par = VaultKdfParams {
            memory_kib: 131_072,
            time_cost: 4,
            parallelism: 32,
        };
        assert!(high_par.validate().is_err());
    }

    #[test]
    fn default_kdf_uses_strong_argon2id_parameters() {
        let defaults = VaultKdfParams::default();
        assert_eq!(defaults.memory_kib, 131_072);
        assert_eq!(defaults.time_cost, 4);
        assert_eq!(defaults.parallelism, 4);
        assert!(defaults.validate().is_ok());
    }
}
