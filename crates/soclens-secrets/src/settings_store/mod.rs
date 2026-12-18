//! Encrypted settings store (`settings.json`) envelope load/save with OS keystore
//! protection, bounded Argon2id passphrase derivation, and owner-only atomic writes.

pub(crate) mod crypto;
pub(crate) mod keystore;
#[cfg(test)]
mod tests;

use crate::fs_secure::{write_private_atomic, write_private_atomic_if_absent};
use crate::SecretError;
use base64::{engine::general_purpose::STANDARD, Engine};
use crypto::{
    aead_decrypt, aead_encrypt_siv, canonical_json_bytes, derive_argon2id_kek, unwrap_dek,
    wrap_dek_with_kek, ValidatedArgon2Params, DEFAULT_ARGON2_MEMORY_KIB,
    DEFAULT_ARGON2_PARALLELISM, DEFAULT_ARGON2_TIME_COST,
};
use keystore::{build_os_key_protection, KeystoreProvider, SystemKeystoreProvider};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use soclens_core::redaction::redact_secrets;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const ENCRYPTED_SETTINGS_FORMAT: &str = "soclens-encrypted-settings-v1";
pub const CIPHER_GCM_SIV: &str = "AES-256-GCM-SIV";
pub const CIPHER_GCM: &str = "AES-256-GCM";
pub const KEYCHAIN_SERVICE_NAME: &str = "soclens.core_config.settings";
pub const DEFAULT_KEYCHAIN_ACCOUNT: &str = "master-kek-v1";
pub const MAX_ROAMING_MIGRATION_BYTES: u64 = 2 * 1024 * 1024;

/// Controls whether saving settings may fall back to a local `0600` `.settings.key` file
/// when the OS keystore is unavailable. Defaults to [`KeystoreFallbackPolicy::FailClosed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeystoreFallbackPolicy {
    /// Refuse to silently create a local keyfile if the OS keystore is unavailable
    /// (unless explicitly opted in via `SOCLENS_SETTINGS_KEYSTORE=local_keyfile`
    /// or `SOCLENS_ALLOW_LOCAL_KEYFILE=true`).
    #[default]
    FailClosed,
    /// Explicitly permit falling back to a `0600` local keyfile if the OS keystore fails.
    AllowLocalKeyfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsProtectionMode {
    NotCreated,
    OsKeystore,
    Passphrase,
    LocalKeyfile,
    Unencrypted,
    Corrupt,
}

/// Inspect the protection mode of `settings.json` from unencrypted envelope
/// metadata only, without touching the OS keyring or decrypting secrets.
pub fn inspect_settings_protection_mode(path: &Path) -> SettingsProtectionMode {
    if !path.is_file() {
        return SettingsProtectionMode::NotCreated;
    }
    let Ok(raw_text) = fs::read_to_string(path) else {
        return SettingsProtectionMode::Corrupt;
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&raw_text) else {
        return SettingsProtectionMode::Corrupt;
    };
    if parsed.get("encrypted").and_then(Value::as_bool) == Some(true)
        && parsed.get("format").and_then(Value::as_str) == Some(ENCRYPTED_SETTINGS_FORMAT)
    {
        let kp_type = parsed
            .get("key_protection")
            .and_then(|kp| kp.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("");
        return match kp_type {
            "argon2id_passphrase" => SettingsProtectionMode::Passphrase,
            "local_keyfile" => SettingsProtectionMode::LocalKeyfile,
            "macos_keychain"
            | "linux_secret_service"
            | "windows_credential_manager"
            | "os_keyring" => SettingsProtectionMode::OsKeystore,
            _ => SettingsProtectionMode::Corrupt,
        };
    }
    if parsed.is_object() {
        SettingsProtectionMode::Unencrypted
    } else {
        SettingsProtectionMode::Corrupt
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsStore {
    pub schema_version: u32,
    pub active_profile: String,
    pub profiles: HashMap<String, HashMap<String, String>>,
}

impl Default for SettingsStore {
    fn default() -> Self {
        let mut profiles = HashMap::new();
        profiles.insert("default".to_string(), HashMap::new());
        Self {
            schema_version: 2,
            active_profile: "default".to_string(),
            profiles,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedSettingsResult {
    pub store: SettingsStore,
    pub settings_path: String,
    pub encryption_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_error: Option<String>,
}

impl LoadedSettingsResult {
    pub(crate) fn from_load_result(
        path: &Path,
        res: Result<(SettingsStore, String), SecretError>,
    ) -> Self {
        match res {
            Ok((store, summary)) => Self {
                store,
                settings_path: path.to_string_lossy().to_string(),
                encryption_summary: summary,
                load_error: None,
            },
            Err(e) => {
                let err_msg = e.to_string();
                Self {
                    store: SettingsStore::default(),
                    settings_path: path.to_string_lossy().to_string(),
                    encryption_summary: format!("Locked/Error: {err_msg}"),
                    load_error: Some(err_msg),
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathPlatform {
    Macos,
    Windows,
    Unix,
}

impl PathPlatform {
    const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Unix
        }
    }
}

pub(crate) fn resolve_path_from_dirs(
    platform: PathPlatform,
    home_dir: Option<PathBuf>,
    data_local_dir: Option<PathBuf>,
    xdg_dir: Option<String>,
    file_name: &str,
    unix_home_subdir: &str,
    err_label: &str,
) -> Result<PathBuf, SecretError> {
    let resolved = match platform {
        PathPlatform::Macos => home_dir.filter(|p| !p.as_os_str().is_empty()).map(|h| {
            h.join("Library/Application Support/soclens")
                .join(file_name)
        }),
        PathPlatform::Windows => data_local_dir
            .filter(|p| !p.as_os_str().is_empty())
            .map(|d| d.join("soclens").join(file_name)),
        PathPlatform::Unix => xdg_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && Path::new(s).is_absolute())
            .map(|s| PathBuf::from(s).join("soclens").join(file_name))
            .or_else(|| {
                home_dir
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(|h| h.join(unix_home_subdir).join("soclens").join(file_name))
            }),
    };
    resolved.ok_or_else(|| SecretError::Crypto(format!("Cannot resolve {err_label}")))
}

pub fn resolve_default_settings_path() -> Result<PathBuf, SecretError> {
    resolve_path_from_dirs(
        PathPlatform::current(),
        dirs::home_dir(),
        dirs::data_local_dir(),
        std::env::var("XDG_CONFIG_HOME").ok(),
        "settings.json",
        ".config",
        "user settings directory",
    )
}

pub fn resolve_default_local_keyfile_path() -> Result<PathBuf, SecretError> {
    resolve_path_from_dirs(
        PathPlatform::current(),
        dirs::home_dir(),
        dirs::data_local_dir(),
        std::env::var("XDG_DATA_HOME").ok(),
        ".settings.key",
        ".local/share",
        "user local keyfile directory",
    )
}

pub fn default_settings_path() -> PathBuf {
    resolve_default_settings_path().unwrap_or_default()
}

pub fn default_local_keyfile_path() -> PathBuf {
    resolve_default_local_keyfile_path().unwrap_or_default()
}

/// Return the Windows roaming settings path when distinct from the current pinned path.
pub fn roaming_windows_settings_path() -> Option<PathBuf> {
    let roaming = dirs::config_dir()?.join("soclens").join("settings.json");
    let current = resolve_default_settings_path().ok()?;
    let same = if cfg!(windows) {
        current
            .to_string_lossy()
            .eq_ignore_ascii_case(&roaming.to_string_lossy())
    } else {
        current == roaming
    };
    (!same).then_some(roaming)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoamingMigrationOutcome {
    NotNeeded,
    Migrated,
    /// Non-blocking roaming-side rejection (e.g., hostile symlink or non-regular roaming source).
    RejectedPolicy(String),
    /// Fail-closed rejection (target-side symlink/non-dir, empty path, or oversized roaming file)
    /// that must keep the workspace locked rather than starting fresh onboarding.
    RejectedBlocking(String),
}

fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn reject_symlink_or_non_dir_parent(
    path: &Path,
    label: &str,
    blocking: bool,
) -> Result<Option<RoamingMigrationOutcome>, SecretError> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(None);
    };
    let wrap = |msg: String| {
        if blocking {
            RoamingMigrationOutcome::RejectedBlocking(msg)
        } else {
            RoamingMigrationOutcome::RejectedPolicy(msg)
        }
    };
    match fs::symlink_metadata(parent) {
        Ok(meta) if is_symlink_or_reparse_point(&meta) => {
            Ok(Some(wrap(format!("{label} parent directory is a symlink"))))
        }
        Ok(meta) if !meta.is_dir() => Ok(Some(wrap(format!(
            "{label} parent path is not a directory"
        )))),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Non-destructively copy a Windows roaming `settings.json` to `target` if `target` does
/// not already exist, rejecting symlinked/reparse-point parents, symlinks, non-regular files,
/// and oversized files (`> MAX_ROAMING_MIGRATION_BYTES`). Leaves `roaming` untouched as a backup.
pub fn migrate_roaming_windows_settings_if_needed(
    target: &Path,
    roaming: &Path,
) -> Result<RoamingMigrationOutcome, SecretError> {
    if target.as_os_str().is_empty() || roaming.as_os_str().is_empty() {
        return Ok(RoamingMigrationOutcome::RejectedBlocking(
            "Settings migration path is empty".into(),
        ));
    }
    let same_path = if cfg!(windows) {
        target
            .to_string_lossy()
            .eq_ignore_ascii_case(&roaming.to_string_lossy())
    } else {
        target == roaming
    };
    if same_path {
        return Ok(RoamingMigrationOutcome::NotNeeded);
    }
    if let Some(rejected) = reject_symlink_or_non_dir_parent(target, "Target settings", true)? {
        return Ok(rejected);
    }
    match fs::symlink_metadata(target) {
        Ok(_) => return Ok(RoamingMigrationOutcome::NotNeeded),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if let Some(rejected) = reject_symlink_or_non_dir_parent(roaming, "Roaming settings", false)? {
        return Ok(rejected);
    }
    let roaming_meta = match fs::symlink_metadata(roaming) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(RoamingMigrationOutcome::NotNeeded);
        }
        Err(e) => return Err(e.into()),
    };
    if is_symlink_or_reparse_point(&roaming_meta) {
        return Ok(RoamingMigrationOutcome::RejectedPolicy(
            "Roaming settings file is a symlink".into(),
        ));
    }
    if !roaming_meta.file_type().is_file() {
        return Ok(RoamingMigrationOutcome::RejectedPolicy(
            "Roaming settings path is not a regular file".into(),
        ));
    }
    if roaming_meta.len() > MAX_ROAMING_MIGRATION_BYTES {
        return Ok(RoamingMigrationOutcome::RejectedBlocking(format!(
            "Roaming settings file exceeds {MAX_ROAMING_MIGRATION_BYTES} byte limit"
        )));
    }

    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        open_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match open_opts.open(roaming) {
        Ok(f) => f,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Ok(RoamingMigrationOutcome::RejectedPolicy(
                "Roaming settings file is a symlink".into(),
            ));
        }
        Err(e) => return Err(e.into()),
    };
    let open_meta = file.metadata()?;
    if is_symlink_or_reparse_point(&open_meta) || !open_meta.file_type().is_file() {
        return Ok(RoamingMigrationOutcome::RejectedPolicy(
            "Opened roaming settings path is not a regular file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_meta.dev() != roaming_meta.dev() || open_meta.ino() != roaming_meta.ino() {
            return Ok(RoamingMigrationOutcome::RejectedPolicy(
                "Roaming settings file changed during migration".into(),
            ));
        }
    }
    if open_meta.len() > MAX_ROAMING_MIGRATION_BYTES {
        return Ok(RoamingMigrationOutcome::RejectedBlocking(format!(
            "Roaming settings file exceeds {MAX_ROAMING_MIGRATION_BYTES} byte limit"
        )));
    }

    let initial_cap = usize::try_from(open_meta.len()).unwrap_or(0).min(64 * 1024);
    let mut bytes = Zeroizing::new(Vec::with_capacity(initial_cap));
    file.take(MAX_ROAMING_MIGRATION_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ROAMING_MIGRATION_BYTES {
        return Ok(RoamingMigrationOutcome::RejectedBlocking(format!(
            "Roaming settings file exceeds {MAX_ROAMING_MIGRATION_BYTES} byte limit"
        )));
    }

    if write_private_atomic_if_absent(target, bytes.as_slice())? {
        Ok(RoamingMigrationOutcome::Migrated)
    } else {
        Ok(RoamingMigrationOutcome::NotNeeded)
    }
}

/// Convert a startup roaming migration result into an optional redacted load error: logs
/// roaming-side policy rejections as warnings (allowing startup to continue), while surfacing
/// blocking rejections (target-side symlink/non-dir, oversized roaming file) and I/O failures so
/// callers keep the workspace locked instead of starting fresh onboarding.
pub fn finish_roaming_windows_migration(
    outcome: Result<RoamingMigrationOutcome, SecretError>,
) -> Option<String> {
    match outcome {
        Ok(RoamingMigrationOutcome::RejectedPolicy(reason)) => {
            eprintln!(
                "[soclens] Skipped rejected roaming settings migration: {}",
                redact_secrets(&reason)
            );
            None
        }
        Ok(RoamingMigrationOutcome::RejectedBlocking(reason)) => Some(redact_secrets(&format!(
            "Failed to migrate roaming Windows settings: {reason}"
        ))),
        Err(err) => Some(redact_secrets(&format!(
            "Failed to migrate roaming Windows settings: {err}"
        ))),
        Ok(RoamingMigrationOutcome::NotNeeded | RoamingMigrationOutcome::Migrated) => None,
    }
}

pub fn load_settings_from_path(
    path: &Path,
    keyfile_path: &Path,
    passphrase: Option<&str>,
) -> Result<(SettingsStore, String), SecretError> {
    load_settings_from_path_with_provider(path, keyfile_path, passphrase, &SystemKeystoreProvider)
}

pub(crate) fn load_settings_from_path_with_provider(
    path: &Path,
    keyfile_path: &Path,
    passphrase: Option<&str>,
    provider: &dyn KeystoreProvider,
) -> Result<(SettingsStore, String), SecretError> {
    if !path.is_file() {
        return Ok((
            SettingsStore::default(),
            "Not created yet (AES-256-GCM-SIV on first save)".into(),
        ));
    }
    let raw_text = Zeroizing::new(fs::read_to_string(path)?);
    let parsed: Value = serde_json::from_str(raw_text.as_str())
        .map_err(|e| SecretError::Crypto(format!("Invalid settings JSON: {e}")))?;

    if parsed.get("encrypted").and_then(Value::as_bool) == Some(true)
        && parsed.get("format").and_then(Value::as_str) == Some(ENCRYPTED_SETTINGS_FORMAT)
    {
        let kp = parsed
            .get("key_protection")
            .and_then(Value::as_object)
            .ok_or_else(|| SecretError::Crypto("Missing key_protection".into()))?;
        let kp_type = kp.get("type").and_then(Value::as_str).unwrap_or("unknown");
        let cipher = parsed
            .get("cipher")
            .and_then(Value::as_str)
            .unwrap_or(CIPHER_GCM_SIV);
        let mode = parsed
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("os_keystore");
        let schema_version = parsed
            .get("schema_version")
            .and_then(Value::as_u64)
            .unwrap_or(2);

        let nonce = STANDARD
            .decode(parsed.get("nonce").and_then(Value::as_str).unwrap_or(""))
            .map_err(|_| SecretError::LockedOrInvalidKey)?;
        if nonce.len() != 12 {
            return Err(SecretError::Crypto("Invalid payload nonce length".into()));
        }
        let ciphertext = STANDARD
            .decode(
                parsed
                    .get("ciphertext")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            )
            .map_err(|_| SecretError::LockedOrInvalidKey)?;
        if ciphertext.len() < 16 {
            return Err(SecretError::LockedOrInvalidKey);
        }

        let dek = unwrap_dek(kp, keyfile_path, passphrase, provider)?;

        let mut aad_obj = Map::new();
        aad_obj.insert(
            "format".into(),
            Value::String(ENCRYPTED_SETTINGS_FORMAT.into()),
        );
        aad_obj.insert(
            "schema_version".into(),
            Value::Number(schema_version.into()),
        );
        aad_obj.insert("mode".into(), Value::String(mode.into()));
        aad_obj.insert("cipher".into(), Value::String(cipher.into()));
        aad_obj.insert("key_protection".into(), Value::Object(kp.clone()));
        let aad = canonical_json_bytes(&Value::Object(aad_obj))?;

        let plaintext = aead_decrypt(cipher, dek.as_slice(), &nonce, &ciphertext, &aad)?;
        let store = normalize_store_json(
            &serde_json::from_slice(plaintext.as_slice())
                .map_err(|e| SecretError::Crypto(e.to_string()))?,
        );
        return Ok((store, format!("Encrypted ({cipher} | {kp_type})")));
    }

    let store = normalize_store_json(&parsed);
    Ok((store, "Unencrypted JSON (encrypts on save)".into()))
}

fn normalize_store_json(val: &Value) -> SettingsStore {
    let active_profile = val
        .get("active_profile")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .trim()
        .to_string();
    let mut profiles: HashMap<String, HashMap<String, String>> = HashMap::new();
    if let Some(map) = val.get("profiles").and_then(Value::as_object) {
        for (pname, pval) in map {
            if let Some(inner) = pval.as_object() {
                let mut entries = HashMap::new();
                for (k, v) in inner {
                    if let Some(s) = v.as_str() {
                        if !s.trim().is_empty() {
                            entries.insert(k.clone(), s.trim().to_string());
                        }
                    } else if !v.is_null() {
                        entries.insert(k.clone(), v.to_string());
                    }
                }
                profiles.insert(pname.clone(), entries);
            }
        }
    }
    profiles.entry("default".into()).or_default();
    SettingsStore {
        schema_version: 2,
        active_profile: if profiles.contains_key(&active_profile) {
            active_profile
        } else {
            "default".into()
        },
        profiles,
    }
}

pub fn load_settings_store(passphrase: Option<&str>) -> LoadedSettingsResult {
    let primary = match resolve_default_settings_path() {
        Ok(p) => p,
        Err(e) => return LoadedSettingsResult::from_load_result(&PathBuf::new(), Err(e)),
    };
    let keyfile = match resolve_default_local_keyfile_path() {
        Ok(k) => k,
        Err(e) => return LoadedSettingsResult::from_load_result(&primary, Err(e)),
    };
    let res = load_settings_from_path(&primary, &keyfile, passphrase);
    LoadedSettingsResult::from_load_result(&primary, res)
}

pub fn try_load_settings_store(
    passphrase: Option<&str>,
) -> Result<LoadedSettingsResult, SecretError> {
    let primary = resolve_default_settings_path()?;
    let keyfile = resolve_default_local_keyfile_path()?;
    let (store, summary) = load_settings_from_path(&primary, &keyfile, passphrase)?;
    Ok(LoadedSettingsResult {
        store,
        settings_path: primary.to_string_lossy().to_string(),
        encryption_summary: summary,
        load_error: None,
    })
}

pub async fn load_settings_store_async(
    passphrase: Option<Zeroizing<String>>,
) -> Result<LoadedSettingsResult, SecretError> {
    tokio::task::spawn_blocking(move || {
        load_settings_store(passphrase.as_deref().map(|s| s.as_str()))
    })
    .await
    .map_err(|e| SecretError::Crypto(format!("Settings load task failed: {e}")))
}

pub async fn try_load_settings_store_async(
    passphrase: Option<Zeroizing<String>>,
) -> Result<LoadedSettingsResult, SecretError> {
    tokio::task::spawn_blocking(move || {
        try_load_settings_store(passphrase.as_deref().map(|s| s.as_str()))
    })
    .await
    .map_err(|e| SecretError::Crypto(format!("Settings load task failed: {e}")))?
}

pub async fn load_settings_from_path_async(
    path: PathBuf,
    keyfile_path: PathBuf,
    passphrase: Option<Zeroizing<String>>,
) -> Result<(SettingsStore, String), SecretError> {
    tokio::task::spawn_blocking(move || {
        load_settings_from_path(
            &path,
            &keyfile_path,
            passphrase.as_deref().map(|s| s.as_str()),
        )
    })
    .await
    .map_err(|e| SecretError::Crypto(format!("Settings load task failed: {e}")))?
}

pub fn save_settings_store(store: &SettingsStore) -> Result<String, SecretError> {
    let path = resolve_default_settings_path()?;
    let keyfile = resolve_default_local_keyfile_path()?;
    save_settings_to_path(store, &path, &keyfile, KeystoreFallbackPolicy::FailClosed)
}

pub async fn save_settings_store_async(store: SettingsStore) -> Result<String, SecretError> {
    tokio::task::spawn_blocking(move || save_settings_store(&store))
        .await
        .map_err(|e| SecretError::Crypto(format!("Settings save task failed: {e}")))?
}

pub async fn save_settings_to_path_async(
    store: SettingsStore,
    path: PathBuf,
    keyfile: PathBuf,
    policy: KeystoreFallbackPolicy,
) -> Result<String, SecretError> {
    tokio::task::spawn_blocking(move || save_settings_to_path(&store, &path, &keyfile, policy))
        .await
        .map_err(|e| SecretError::Crypto(format!("Settings save task failed: {e}")))?
}

pub fn save_settings_to_path(
    store: &SettingsStore,
    path: &Path,
    keyfile: &Path,
    policy: KeystoreFallbackPolicy,
) -> Result<String, SecretError> {
    save_settings_to_path_with_provider(store, path, keyfile, policy, &SystemKeystoreProvider)
}

pub(crate) fn save_settings_to_path_with_provider(
    store: &SettingsStore,
    path: &Path,
    keyfile: &Path,
    policy: KeystoreFallbackPolicy,
    provider: &dyn KeystoreProvider,
) -> Result<String, SecretError> {
    let dek = crate::os_random_zeroizing::<32>()?;

    let (kp_obj, label) = build_os_key_protection(dek.as_slice(), keyfile, policy, provider)?;
    write_encrypted_envelope(store, path, dek.as_slice(), "os_keystore", kp_obj)?;
    Ok(format!("Encrypted ({CIPHER_GCM_SIV} | {label})"))
}

pub fn save_settings_with_passphrase(
    store: &SettingsStore,
    path: &Path,
    passphrase: &str,
) -> Result<String, SecretError> {
    if passphrase.is_empty() {
        return Err(SecretError::LockedOrInvalidKey);
    }
    let dek = crate::os_random_zeroizing::<32>()?;
    let salt: [u8; 32] = crate::os_random_array()?;

    let kdf_params = ValidatedArgon2Params {
        memory_cost: DEFAULT_ARGON2_MEMORY_KIB,
        time_cost: DEFAULT_ARGON2_TIME_COST,
        parallelism: DEFAULT_ARGON2_PARALLELISM,
        dklen: 32,
    };
    let kek = derive_argon2id_kek(passphrase, &salt, kdf_params)?;

    let mut meta = Map::new();
    meta.insert("type".into(), Value::String("argon2id_passphrase".into()));
    meta.insert("kdf".into(), Value::String("argon2id".into()));
    meta.insert("salt".into(), Value::String(STANDARD.encode(salt)));
    meta.insert(
        "time_cost".into(),
        Value::Number(kdf_params.time_cost.into()),
    );
    meta.insert(
        "memory_cost".into(),
        Value::Number(kdf_params.memory_cost.into()),
    );
    meta.insert(
        "parallelism".into(),
        Value::Number(kdf_params.parallelism.into()),
    );
    meta.insert(
        "dklen".into(),
        Value::Number((kdf_params.dklen as u64).into()),
    );
    meta.insert("wrap_cipher".into(), Value::String(CIPHER_GCM_SIV.into()));

    let (wrap_nonce, wrapped) = wrap_dek_with_kek(dek.as_slice(), kek.as_slice(), &meta)?;
    let mut kp = meta;
    kp.insert(
        "wrap_nonce".into(),
        Value::String(STANDARD.encode(wrap_nonce)),
    );
    kp.insert(
        "wrapped_dek".into(),
        Value::String(STANDARD.encode(wrapped)),
    );

    write_encrypted_envelope(store, path, dek.as_slice(), "passphrase", kp)?;
    Ok(format!(
        "Encrypted ({CIPHER_GCM_SIV} | argon2id_passphrase)"
    ))
}

pub async fn save_settings_with_passphrase_async(
    store: SettingsStore,
    path: PathBuf,
    passphrase: Zeroizing<String>,
) -> Result<String, SecretError> {
    tokio::task::spawn_blocking(move || {
        save_settings_with_passphrase(&store, &path, passphrase.as_str())
    })
    .await
    .map_err(|e| SecretError::Crypto(format!("Settings save task failed: {e}")))?
}

fn write_encrypted_envelope(
    store: &SettingsStore,
    path: &Path,
    dek: &[u8],
    mode: &str,
    kp_obj: Map<String, Value>,
) -> Result<(), SecretError> {
    let nonce: [u8; 12] = crate::os_random_array()?;

    let mut aad_obj = Map::new();
    aad_obj.insert(
        "format".into(),
        Value::String(ENCRYPTED_SETTINGS_FORMAT.into()),
    );
    aad_obj.insert("schema_version".into(), Value::Number(2.into()));
    aad_obj.insert("mode".into(), Value::String(mode.into()));
    aad_obj.insert("cipher".into(), Value::String(CIPHER_GCM_SIV.into()));
    aad_obj.insert("key_protection".into(), Value::Object(kp_obj.clone()));
    let aad = canonical_json_bytes(&Value::Object(aad_obj))?;

    let plaintext =
        Zeroizing::new(serde_json::to_vec(store).map_err(|e| SecretError::Crypto(e.to_string()))?);
    let ciphertext = aead_encrypt_siv(dek, &nonce, plaintext.as_slice(), &aad)?;

    let envelope = serde_json::json!({
        "schema_version": 2,
        "encrypted": true,
        "format": ENCRYPTED_SETTINGS_FORMAT,
        "mode": mode,
        "cipher": CIPHER_GCM_SIV,
        "key_protection": Value::Object(kp_obj),
        "nonce": STANDARD.encode(nonce),
        "ciphertext": STANDARD.encode(ciphertext),
    });
    let serialized = Zeroizing::new(
        serde_json::to_string_pretty(&envelope).map_err(|e| SecretError::Crypto(e.to_string()))?,
    );
    write_private_atomic(path, serialized.as_bytes())
}
