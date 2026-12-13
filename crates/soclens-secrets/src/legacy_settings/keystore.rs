//! OS keystore integration (via pure `keyring` crate across macOS, Linux Secret Service,
//! and Windows Credential Manager), legacy `windows_dpapi` decode support, and fail-closed
//! local keyfile management with random `key_id` generation and `0600` atomic writes.

use super::crypto::wrap_dek_with_kek;
use super::{
    KeystoreFallbackPolicy, CIPHER_GCM_SIV, DEFAULT_KEYCHAIN_ACCOUNT, KEYCHAIN_SERVICE_NAME,
};
use crate::fs_secure::write_private_atomic;
use crate::SecretError;
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::rngs::OsRng;
use rand::Rng;
use serde_json::{Map, Value};
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

const MAX_DPAPI_BLOB_BYTES: usize = 65_536;
const DPAPI_ENTROPY_PREFIX: &[u8] = b"soclens-settings-dpapi-v1:";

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
            let kek_bytes = Zeroizing::new(OsRng.gen::<[u8; 32]>());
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

pub(crate) fn get_or_create_local_kek(
    keyfile: &Path,
) -> Result<(String, Zeroizing<Vec<u8>>), SecretError> {
    if keyfile.exists() {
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
            .ok_or_else(|| {
                SecretError::Crypto("Corrupt local keyfile missing 'keys' object".into())
            })?;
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
        let bytes =
            Zeroizing::new(STANDARD.decode(b64.trim()).map_err(|e| {
                SecretError::Crypto(format!("Invalid local keyfile base64 KEK: {e}"))
            })?);
        if bytes.len() != 32 {
            return Err(SecretError::Crypto(
                "Invalid local keyfile KEK length (expected 32 bytes)".into(),
            ));
        }
        return Ok((active.to_string(), bytes));
    }

    let mut existing_keys = Map::new();

    let kek_bytes = Zeroizing::new(OsRng.gen::<[u8; 32]>());
    let kek = Zeroizing::new(kek_bytes.to_vec());

    // Generate an independent random 16-hex-char key identifier (never derived from KEK bytes).
    let mut key_id = String::new();
    for _ in 0..8 {
        let id_bytes: [u8; 8] = OsRng.gen();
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
    write_private_atomic(keyfile, serialized.as_bytes())?;
    Ok((key_id, kek))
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

pub(crate) fn unwrap_windows_dpapi_dek(
    kp: &Map<String, Value>,
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    unwrap_windows_dpapi_dek_with(kp, platform_dpapi_unprotect)
}

pub(crate) fn unwrap_windows_dpapi_dek_with<F>(
    kp: &Map<String, Value>,
    unprotect: F,
) -> Result<Zeroizing<Vec<u8>>, SecretError>
where
    F: FnOnce(&[u8], &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretError>,
{
    let salt_b64 = kp
        .get("entropy_salt")
        .and_then(Value::as_str)
        .ok_or_else(|| SecretError::Crypto("Missing windows_dpapi entropy_salt".into()))?;
    let entropy_salt = STANDARD
        .decode(salt_b64.trim())
        .map_err(|_| SecretError::Crypto("Invalid windows_dpapi entropy_salt base64".into()))?;
    if entropy_salt.len() != 16 && entropy_salt.len() != 32 {
        return Err(SecretError::Crypto(
            "Invalid windows_dpapi entropy_salt length".into(),
        ));
    }

    let wrapped_b64 = kp
        .get("wrapped_dek")
        .and_then(Value::as_str)
        .ok_or_else(|| SecretError::Crypto("Missing windows_dpapi wrapped_dek".into()))?;
    let wrapped = STANDARD
        .decode(wrapped_b64.trim())
        .map_err(|_| SecretError::Crypto("Invalid windows_dpapi wrapped_dek base64".into()))?;
    if wrapped.is_empty() || wrapped.len() > MAX_DPAPI_BLOB_BYTES {
        return Err(SecretError::Crypto(
            "Invalid windows_dpapi wrapped_dek size".into(),
        ));
    }

    let mut entropy = Zeroizing::new(Vec::with_capacity(
        DPAPI_ENTROPY_PREFIX.len() + entropy_salt.len(),
    ));
    entropy.extend_from_slice(DPAPI_ENTROPY_PREFIX);
    entropy.extend_from_slice(&entropy_salt);

    let dek = unprotect(&wrapped, entropy.as_slice())?;
    if dek.len() != 32 {
        return Err(SecretError::Crypto(
            "Unwrapped windows_dpapi DEK has unexpected length".into(),
        ));
    }
    Ok(dek)
}

#[cfg(target_os = "windows")]
fn platform_dpapi_unprotect(
    wrapped: &[u8],
    entropy: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    use crate::fs_secure::resolve_verified_windows_system_binary;
    use std::io::Write;
    use std::process::{Command, Stdio};

    let ps_exe = resolve_verified_windows_system_binary(&[
        "System32",
        "WindowsPowerShell",
        "v1.0",
        "powershell.exe",
    ])?;

    // Static script reads validated base64 payload + entropy strictly from stdin (zero arg interpolation).
    const DPAPI_SCRIPT: &str = r#"
Add-Type -AssemblyName System.Security
$lines = @([Console]::In.ReadToEnd() -split "`n")
$cipher = [Convert]::FromBase64String($lines[0].Trim())
$ent = [Convert]::FromBase64String($lines[1].Trim())
$plain = [System.Security.Cryptography.ProtectedData]::Unprotect($cipher, $ent, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Convert]::ToBase64String($plain))
"#;

    let mut child = Command::new(ps_exe)
        .args(["-NoProfile", "-NonInteractive", "-Command", DPAPI_SCRIPT])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| SecretError::Crypto(format!("Windows DPAPI decode failed: {e}")))?;

    let stdin_payload = Zeroizing::new(format!(
        "{}\n{}\n",
        STANDARD.encode(wrapped),
        STANDARD.encode(entropy)
    ));
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_payload.as_bytes())
            .map_err(|e| SecretError::Crypto(format!("Windows DPAPI stdin write failed: {e}")))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| SecretError::Crypto(format!("Windows DPAPI process wait failed: {e}")))?;
    let stdout_bytes = Zeroizing::new(output.stdout);
    let _stderr_bytes = Zeroizing::new(output.stderr);
    if !output.status.success() {
        return Err(SecretError::LockedOrInvalidKey);
    }
    let stdout_str = Zeroizing::new(
        String::from_utf8(stdout_bytes.as_slice().to_vec())
            .map_err(|_| SecretError::LockedOrInvalidKey)?,
    );
    let dek = Zeroizing::new(
        STANDARD
            .decode(stdout_str.trim())
            .map_err(|_| SecretError::LockedOrInvalidKey)?,
    );
    Ok(dek)
}

#[cfg(not(target_os = "windows"))]
fn platform_dpapi_unprotect(
    _wrapped: &[u8],
    _entropy: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    Err(SecretError::Crypto(
        "windows_dpapi envelopes can only be decrypted on Windows".into(),
    ))
}
