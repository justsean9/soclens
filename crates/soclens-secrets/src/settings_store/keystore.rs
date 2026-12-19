//! OS keystore integration (via pure `keyring` crate across macOS, Linux Secret Service,
//! and Windows Credential Manager) and fail-closed local keyfile management with random
//! `key_id` generation and `0600` atomic writes.

use super::crypto::wrap_dek_with_kek;
use super::{
    KeystoreFallbackPolicy, CIPHER_GCM_SIV, DEFAULT_KEYCHAIN_ACCOUNT, KEYCHAIN_SERVICE_NAME,
};
use crate::fs_secure::ensure_private_dir;
use crate::SecretError;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{Map, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

/// Abstraction over the platform OS keystore so tests can exercise create/read and
/// fail-closed paths deterministically without touching the host user's live keyring.
pub(crate) trait KeystoreProvider {
    fn platform_type(&self) -> &'static str;
    fn fetch_kek(&self, service: &str, account: &str) -> Result<Zeroizing<Vec<u8>>, SecretError>;
    fn get_or_create_kek(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SecretError>;
}

pub(crate) struct SystemKeystoreProvider;

impl KeystoreProvider for SystemKeystoreProvider {
    fn platform_type(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "macos_keychain"
        }
        #[cfg(target_os = "linux")]
        {
            "linux_secret_service"
        }
        #[cfg(target_os = "windows")]
        {
            "windows_credential_manager"
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            "os_keyring"
        }
    }

    fn fetch_kek(&self, service: &str, account: &str) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| SecretError::Crypto(format!("OS keystore unavailable: {e}")))?;
        fetch_kek_from_keyring_entry(&entry)
    }

    fn get_or_create_kek(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| SecretError::Crypto(format!("OS keystore unavailable: {e}")))?;
        get_or_create_kek_in_keyring_entry(&entry)
    }
}

pub(crate) fn fetch_kek_from_keyring_entry(
    entry: &keyring::Entry,
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    let hex_str = Zeroizing::new(
        entry
            .get_password()
            .map_err(|_| SecretError::LockedOrInvalidKey)?,
    );
    let bytes =
        Zeroizing::new(hex::decode(hex_str.trim()).map_err(|_| SecretError::LockedOrInvalidKey)?);
    if bytes.len() != 32 {
        return Err(SecretError::LockedOrInvalidKey);
    }
    Ok(bytes)
}

pub(crate) fn get_or_create_kek_in_keyring_entry(
    entry: &keyring::Entry,
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    match entry.get_password() {
        Ok(existing_hex) => {
            let existing_hex = Zeroizing::new(existing_hex);
            let bytes = Zeroizing::new(
                hex::decode(existing_hex.trim()).map_err(|_| SecretError::LockedOrInvalidKey)?,
            );
            if bytes.len() != 32 {
                return Err(SecretError::LockedOrInvalidKey);
            }
            Ok(bytes)
        }
        Err(keyring::Error::NoEntry) => {
            let kek_bytes = crate::os_random_zeroizing::<32>()?;
            let kek = Zeroizing::new(kek_bytes.to_vec());
            let encoded = Zeroizing::new(hex::encode(kek.as_slice()));
            entry.set_password(encoded.as_str()).map_err(|e| {
                SecretError::Crypto(format!("Failed to persist master key in OS keystore: {e}"))
            })?;
            let readback = Zeroizing::new(entry.get_password().map_err(|e| {
                SecretError::Crypto(format!("OS keystore verification read failed: {e}"))
            })?);
            if readback.trim() != encoded.as_str() {
                return Err(SecretError::Crypto(
                    "OS keystore readback verification failed".into(),
                ));
            }
            Ok(kek)
        }
        Err(e) => Err(SecretError::Crypto(format!(
            "OS keystore access failed: {e}"
        ))),
    }
}

/// Strictly validate `key_id` so it cannot contain JSON Pointer syntax (`/`, `~`) or
/// path/control characters.
pub(crate) fn validate_key_id(key_id: &str) -> Result<&str, SecretError> {
    if key_id.is_empty()
        || key_id.len() > 64
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SecretError::Crypto("Invalid local keyfile key_id".into()));
    }
    Ok(key_id)
}

/// Pin keystore `service` and `account` strictly to SOCLens constants, rejecting any
/// untrusted overrides supplied in JSON envelopes.
pub(crate) fn validate_pinned_keystore_identity(
    kp: &Map<String, Value>,
) -> Result<(&'static str, &'static str), SecretError> {
    if let Some(raw_service) = kp.get("service") {
        let Some(svc) = raw_service.as_str() else {
            return Err(SecretError::Crypto(
                "Invalid non-string keystore service in envelope".into(),
            ));
        };
        if svc != KEYCHAIN_SERVICE_NAME {
            return Err(SecretError::Crypto(
                "Untrusted keystore service rejected; must match pinned service".into(),
            ));
        }
    }
    if let Some(raw_account) = kp.get("account") {
        let Some(acct) = raw_account.as_str() else {
            return Err(SecretError::Crypto(
                "Invalid non-string keystore account in envelope".into(),
            ));
        };
        if acct != DEFAULT_KEYCHAIN_ACCOUNT {
            return Err(SecretError::Crypto(
                "Untrusted keystore account rejected; must match pinned account".into(),
            ));
        }
    }
    Ok((KEYCHAIN_SERVICE_NAME, DEFAULT_KEYCHAIN_ACCOUNT))
}

pub(crate) fn fetch_kek_from_local_keyfile(
    keyfile: &Path,
    key_id: &str,
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    let valid_id = validate_key_id(key_id)?;
    let raw = Zeroizing::new(fs::read_to_string(keyfile).map_err(|e| {
        SecretError::Crypto(format!("Cannot read keyfile {}: {e}", keyfile.display()))
    })?);
    let parsed: Value =
        serde_json::from_str(raw.as_str()).map_err(|e| SecretError::Crypto(e.to_string()))?;
    let b64 = parsed
        .get("keys")
        .and_then(Value::as_object)
        .and_then(|keys| keys.get(valid_id))
        .and_then(Value::as_str)
        .ok_or_else(|| SecretError::Crypto(format!("Key ID '{valid_id}' missing in keyfile")))?;
    let bytes = Zeroizing::new(
        STANDARD
            .decode(b64.trim())
            .map_err(|e| SecretError::Crypto(format!("Invalid base64 KEK: {e}")))?,
    );
    if bytes.len() != 32 {
        return Err(SecretError::Crypto(
            "Invalid local keyfile KEK length".into(),
        ));
    }
    Ok(bytes)
}

fn read_local_kek_file(keyfile: &Path) -> Result<(String, Zeroizing<Vec<u8>>), SecretError> {
    let raw = fs::read_to_string(keyfile)
        .map_err(|e| SecretError::Crypto(format!("Failed to read local keyfile: {e}")))?;
    let raw = Zeroizing::new(raw);
    let parsed: Value = serde_json::from_str(raw.as_str()).map_err(|e| {
        SecretError::Crypto(format!(
            "Corrupt local keyfile JSON (refusing overwrite): {e}"
        ))
    })?;
    let keys_obj = parsed
        .get("keys")
        .and_then(Value::as_object)
        .ok_or_else(|| SecretError::Crypto("Corrupt local keyfile missing 'keys' object".into()))?;
    let active = parsed
        .get("active_key_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SecretError::Crypto("Corrupt local keyfile missing 'active_key_id'".into())
        })?;
    validate_key_id(active)?;
    let b64 = keys_obj
        .get(active)
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SecretError::Crypto("Local keyfile active_key_id not found in keys".into())
        })?;
    let bytes = Zeroizing::new(
        STANDARD
            .decode(b64.trim())
            .map_err(|e| SecretError::Crypto(format!("Invalid local keyfile base64 KEK: {e}")))?,
    );
    if bytes.len() != 32 {
        return Err(SecretError::Crypto(
            "Invalid local keyfile KEK length (expected 32 bytes)".into(),
        ));
    }
    Ok((active.to_string(), bytes))
}

pub(crate) fn get_or_create_local_kek(
    keyfile: &Path,
) -> Result<(String, Zeroizing<Vec<u8>>), SecretError> {
    if keyfile.as_os_str().is_empty() {
        return Err(SecretError::Crypto(
            "Refusing to use empty local keyfile path".into(),
        ));
    }
    if keyfile.exists() {
        return read_local_kek_file(keyfile);
    }

    if let Ok(meta) = fs::symlink_metadata(keyfile) {
        if meta.file_type().is_symlink() {
            return Err(SecretError::Crypto(
                "Refusing to use symlink at local keyfile path".into(),
            ));
        }
    }

    let parent = match keyfile.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => {
            return Err(SecretError::Crypto(
                "Refusing to use local keyfile without an explicit parent directory".into(),
            ));
        }
    };
    ensure_private_dir(parent)?;

    let mut existing_keys = Map::new();

    let kek_bytes = crate::os_random_zeroizing::<32>()?;
    let kek = Zeroizing::new(kek_bytes.to_vec());

    // Generate an independent random 16-hex-char key identifier (never derived from KEK bytes).
    let mut key_id = String::new();
    for _ in 0..8 {
        let id_bytes: [u8; 8] = crate::os_random_array()?;
        let candidate = hex::encode(id_bytes);
        if !existing_keys.contains_key(&candidate) {
            key_id = candidate;
            break;
        }
    }
    if key_id.is_empty() {
        return Err(SecretError::Crypto(
            "Failed to generate unique random key_id".into(),
        ));
    }

    let encoded_kek = Zeroizing::new(STANDARD.encode(kek.as_slice()));
    existing_keys.insert(key_id.clone(), Value::String(encoded_kek.to_string()));
    let payload = serde_json::json!({
        "schema_version": 1,
        "active_key_id": key_id,
        "keys": Value::Object(existing_keys),
    });
    let serialized = Zeroizing::new(
        serde_json::to_string_pretty(&payload).map_err(|e| SecretError::Crypto(e.to_string()))?,
    );

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }

    match opts.open(keyfile) {
        Ok(mut file) => {
            let write_res = (|| -> Result<(), SecretError> {
                file.write_all(serialized.as_bytes())?;
                file.flush()?;
                file.sync_all()?;
                #[cfg(unix)]
                {
                    file.set_permissions(fs::Permissions::from_mode(0o600))?;
                }
                Ok(())
            })();
            if let Err(e) = write_res {
                let _ = fs::remove_file(keyfile);
                return Err(e);
            }
            Ok((key_id, kek))
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            // Another concurrent caller created the keyfile first; wait briefly if it is
            // still flushing its initial payload, then read and return the existing KEK.
            for attempt in 0..10 {
                match read_local_kek_file(keyfile) {
                    Ok(existing) => return Ok(existing),
                    Err(read_err) if attempt < 9 => {
                        let _ = read_err;
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(read_err) => return Err(read_err),
                }
            }
            read_local_kek_file(keyfile)
        }
        Err(e) => Err(e.into()),
    }
}

fn env_explicitly_requests_local_keyfile() -> bool {
    if let Ok(val) = std::env::var("SOCLENS_SETTINGS_KEYSTORE") {
        if val.trim().eq_ignore_ascii_case("local_keyfile") {
            return true;
        }
    }
    false
}

fn is_local_keyfile_explicitly_allowed(policy: KeystoreFallbackPolicy) -> bool {
    if policy == KeystoreFallbackPolicy::AllowLocalKeyfile
        || env_explicitly_requests_local_keyfile()
    {
        return true;
    }
    if let Ok(val) = std::env::var("SOCLENS_ALLOW_LOCAL_KEYFILE") {
        let trimmed = val.trim();
        if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
            return true;
        }
    }
    false
}

pub(crate) fn build_os_key_protection(
    dek: &[u8],
    keyfile: &Path,
    policy: KeystoreFallbackPolicy,
    provider: &dyn KeystoreProvider,
) -> Result<(Map<String, Value>, &'static str), SecretError> {
    if !env_explicitly_requests_local_keyfile() {
        match provider.get_or_create_kek(KEYCHAIN_SERVICE_NAME, DEFAULT_KEYCHAIN_ACCOUNT) {
            Ok(kek) => {
                let kp_type = provider.platform_type();
                let mut meta = Map::new();
                meta.insert("type".into(), Value::String(kp_type.into()));
                meta.insert(
                    "service".into(),
                    Value::String(KEYCHAIN_SERVICE_NAME.into()),
                );
                meta.insert(
                    "account".into(),
                    Value::String(DEFAULT_KEYCHAIN_ACCOUNT.into()),
                );
                meta.insert("wrap_cipher".into(), Value::String(CIPHER_GCM_SIV.into()));
                let (wrap_nonce, wrapped) = wrap_dek_with_kek(dek, kek.as_slice(), &meta)?;

                let mut kp = meta;
                kp.insert(
                    "wrap_nonce".into(),
                    Value::String(STANDARD.encode(wrap_nonce)),
                );
                kp.insert(
                    "wrapped_dek".into(),
                    Value::String(STANDARD.encode(wrapped)),
                );
                return Ok((kp, kp_type));
            }
            Err(SecretError::LockedOrInvalidKey) => {
                return Err(SecretError::LockedOrInvalidKey);
            }
            Err(keystore_err) => {
                if !is_local_keyfile_explicitly_allowed(policy) {
                    return Err(SecretError::Crypto(format!(
                        "OS keystore unavailable ({keystore_err}); refusing to silently create local keyfile. Configure the OS keystore, use a master passphrase, or explicitly opt in via SOCLENS_ALLOW_LOCAL_KEYFILE=true."
                    )));
                }
            }
        }
    }

    let (key_id, kek) = get_or_create_local_kek(keyfile)?;
    let mut meta = Map::new();
    meta.insert("type".into(), Value::String("local_keyfile".into()));
    meta.insert("key_id".into(), Value::String(key_id));
    meta.insert("wrap_cipher".into(), Value::String(CIPHER_GCM_SIV.into()));
    let (wrap_nonce, wrapped) = wrap_dek_with_kek(dek, kek.as_slice(), &meta)?;

    let mut kp = meta;
    kp.insert(
        "wrap_nonce".into(),
        Value::String(STANDARD.encode(wrap_nonce)),
    );
    kp.insert(
        "wrapped_dek".into(),
        Value::String(STANDARD.encode(wrapped)),
    );
    Ok((kp, "local_keyfile"))
}
