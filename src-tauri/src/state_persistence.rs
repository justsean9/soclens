//! Secure local persistence helpers for non-secret backend metadata, local-only user
//! preferences, OS keyring master keys, and AdminSettingsKey provisioning.

use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use soclens_core::AppPreferences;
use soclens_secrets::fs_secure::write_private_atomic;
#[cfg(not(test))]
use soclens_secrets::local_vault::{
    get_or_create_os_keyring_master_key, get_or_create_os_keyring_master_key_async,
    load_from_os_keyring_zeroizing, load_from_os_keyring_zeroizing_async, store_in_os_keyring,
    store_in_os_keyring_async,
};
use soclens_storage::{AdminSettingsKey, DbPool};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const VAULT_KEYRING_SERVICE: &str = "soclens";
pub const VAULT_KEYRING_ACCOUNT: &str = "vault_master";
pub const ADMIN_KEYRING_ACCOUNT: &str = "admin_settings_key";
pub const DB_DSN_KEYRING_ACCOUNT: &str = "postgres_db_dsn";

pub(crate) fn os_keyring_load_zeroizing(service: &str, account: &str) -> Option<Zeroizing<String>> {
    #[cfg(not(test))]
    {
        load_from_os_keyring_zeroizing(service, account)
    }
    #[cfg(test)]
    {
        let _ = (service, account);
        None
    }
}

pub(crate) async fn os_keyring_load_zeroizing_async(
    service: String,
    account: String,
) -> Result<Option<Zeroizing<String>>, String> {
    #[cfg(not(test))]
    {
        load_from_os_keyring_zeroizing_async(service, account)
            .await
            .map_err(|e| e.to_string())
    }
    #[cfg(test)]
    {
        let _ = (service, account);
        Ok(None)
    }
}

pub(crate) fn os_keyring_store(service: &str, account: &str, secret: &str) -> Result<(), String> {
    #[cfg(not(test))]
    {
        store_in_os_keyring(service, account, secret).map_err(|e| e.to_string())
    }
    #[cfg(test)]
    {
        let _ = (service, account, secret);
        Err("OS keyring disabled in unit tests".into())
    }
}

pub(crate) async fn os_keyring_store_async(
    service: String,
    account: String,
    secret: Zeroizing<String>,
) -> Result<(), String> {
    #[cfg(not(test))]
    {
        store_in_os_keyring_async(service, account, secret)
            .await
            .map_err(|e| e.to_string())
    }
    #[cfg(test)]
    {
        let _ = (service, account, secret);
        Err("OS keyring disabled in unit tests".into())
    }
}

fn os_keyring_get_or_create_master_key(
    service: &str,
    account: &str,
) -> Result<Zeroizing<String>, String> {
    #[cfg(not(test))]
    {
        get_or_create_os_keyring_master_key(service, account).map_err(|e| e.to_string())
    }
    #[cfg(test)]
    {
        let _ = (service, account);
        Err("OS keyring disabled in unit tests".into())
    }
}

async fn os_keyring_get_or_create_master_key_async(
    service: String,
    account: String,
) -> Result<Zeroizing<String>, String> {
    #[cfg(not(test))]
    {
        get_or_create_os_keyring_master_key_async(service, account)
            .await
            .map_err(|e| e.to_string())
    }
    #[cfg(test)]
    {
        let _ = (service, account);
        Err("OS keyring disabled in unit tests".into())
    }
}

fn default_backend_kind() -> String {
    "sqlite".to_string()
}

/// Non-secret backend selector stored in `db_backend.json`.
/// Never contains connection strings, passwords, or DSN credentials.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DbBackendFile {
    #[serde(default = "default_backend_kind")]
    pub backend_kind: String,
}

impl Default for DbBackendFile {
    fn default() -> Self {
        Self {
            backend_kind: default_backend_kind(),
        }
    }
}

pub fn validate_postgres_dsn(dsn: &str) -> Result<String, String> {
    validate_postgres_dsn_with_insecure(dsn, false)
}

pub(crate) fn resolve_allow_insecure_certs_from_profile(
    profile_map: &HashMap<String, String>,
) -> bool {
    lookup_ci(profile_map, "allow_insecure_certs")
        .map(|v| {
            let t = v.trim();
            t.eq_ignore_ascii_case("true") || t == "1"
        })
        .unwrap_or_else(|| {
            lookup_ci(profile_map, "verify_ssl")
                .map(|v| {
                    let t = v.trim();
                    t.eq_ignore_ascii_case("false") || t == "0"
                })
                .unwrap_or(false)
        })
}

pub fn validate_postgres_dsn_with_insecure(
    dsn: &str,
    allow_insecure_certs: bool,
) -> Result<String, String> {
    let trimmed = dsn.trim();
    if trimmed.is_empty() {
        return Err("PostgreSQL DSN cannot be empty.".into());
    }
    let lower = trimmed.to_lowercase();
    if !lower.starts_with("postgres://") && !lower.starts_with("postgresql://") {
        return Err("PostgreSQL DSN must start with postgres:// or postgresql://".into());
    }
    soclens_storage::build_hardened_pg_connect_options_with_insecure(trimmed, allow_insecure_certs)
        .map_err(|e| redact_secrets(&e.to_string()))?;
    Ok(trimmed.to_string())
}

pub fn read_db_backend_kind(workspace_dir: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(workspace_dir.join("db_backend.json")).ok()?;
    let parsed = serde_json::from_str::<DbBackendFile>(&raw).ok()?;
    let kind = parsed.backend_kind.trim().to_ascii_lowercase();
    if kind == "postgres" || kind == "sqlite" {
        Some(kind)
    } else {
        None
    }
}

/// Format a PostgreSQL connection error with secrets redacted and actionable TLS hints.
pub fn format_postgres_connection_error(raw_err: &str) -> String {
    let safe = redact_secrets(raw_err);
    let lower = safe.to_ascii_lowercase();
    if lower.contains("server does not support tls") {
        format!(
            "{safe} (enable ssl=on on your PostgreSQL server, or connect via a loopback SSH tunnel)"
        )
    } else if lower.contains("invalid peer certificate")
        || lower.contains("unknownissuer")
        || lower.contains("notvalidforname")
        || lower.contains("certificate")
    {
        format!(
            "{safe} (for private/self-signed PostgreSQL certs, append ?sslmode=verify-full&sslrootcert=/path/to/ca.crt or ?sslmode=require)"
        )
    } else {
        safe
    }
}

pub fn write_db_backend_kind(workspace_dir: &Path, backend_kind: &str) -> Result<(), String> {
    let normalized = if backend_kind.trim().eq_ignore_ascii_case("postgres") {
        "postgres"
    } else {
        "sqlite"
    };
    let cfg = DbBackendFile {
        backend_kind: normalized.to_string(),
    };
    let serialized = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    write_private_atomic(
        &workspace_dir.join("db_backend.json"),
        serialized.as_bytes(),
    )
    .map_err(|e| redact_secrets(&e.to_string()))
}

pub(crate) fn lookup_ci<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    let mut fallback: Option<&'a str> = None;
    for (k, v) in map {
        let trim_k = k.trim();
        let val = v.trim();
        if val.is_empty() || !trim_k.eq_ignore_ascii_case(key) {
            continue;
        }
        if trim_k == key {
            return Some(val);
        }
        if fallback.is_none() {
            fallback = Some(val);
        }
    }
    fallback
}

pub(crate) fn lookup_ci_zeroizing<'a>(
    map: &'a HashMap<String, Zeroizing<String>>,
    key: &str,
) -> Option<&'a str> {
    let mut fallback: Option<&'a str> = None;
    for (k, v) in map {
        let trim_k = k.trim();
        let val = v.as_str().trim();
        if val.is_empty() || !trim_k.eq_ignore_ascii_case(key) {
            continue;
        }
        if trim_k == key {
            return Some(val);
        }
        if fallback.is_none() {
            fallback = Some(val);
        }
    }
    fallback
}

pub fn sync_db_backend_file(
    workspace_dir: &Path,
    profile_map: &HashMap<String, String>,
) -> Result<(), String> {
    let backend = lookup_ci(profile_map, "db_backend")
        .map(str::to_lowercase)
        .unwrap_or_default();
    let dsn = lookup_ci(profile_map, "db_dsn")
        .filter(|v| !v.is_empty() && *v != "********")
        .or_else(|| {
            lookup_ci(profile_map, "postgres_url").filter(|v| !v.is_empty() && *v != "********")
        })
        .map(str::to_string);

    if backend.is_empty() {
        // Preserve existing db_backend.json when profile omits db_backend.
        return Ok(());
    }

    if backend == "postgres" {
        match dsn.as_deref() {
            Some("********") | None => return write_db_backend_kind(workspace_dir, "postgres"),
            Some(raw) => {
                let valid = validate_postgres_dsn(raw)?;
                let _ = os_keyring_store(VAULT_KEYRING_SERVICE, DB_DSN_KEYRING_ACCOUNT, &valid);
                return write_db_backend_kind(workspace_dir, "postgres");
            }
        }
    }

    write_db_backend_kind(workspace_dir, "sqlite")
}

pub async fn sync_db_backend_file_async(
    workspace_dir: PathBuf,
    profile_map: HashMap<String, String>,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || sync_db_backend_file(&workspace_dir, &profile_map))
        .await
        .map_err(|e| format!("DB backend sync task failed: {e}"))?
}

pub fn load_db_dsn_from_keyring() -> Option<Zeroizing<String>> {
    os_keyring_load_zeroizing(VAULT_KEYRING_SERVICE, DB_DSN_KEYRING_ACCOUNT)
        .filter(|u| !u.trim().is_empty() && u.trim() != "********")
}

pub async fn load_db_dsn_from_keyring_async() -> Option<Zeroizing<String>> {
    os_keyring_load_zeroizing_async(
        VAULT_KEYRING_SERVICE.to_string(),
        DB_DSN_KEYRING_ACCOUNT.to_string(),
    )
    .await
    .ok()
    .flatten()
    .filter(|u| !u.trim().is_empty() && u.trim() != "********")
}

pub fn store_db_dsn_in_keyring(dsn: &str) {
    if !dsn.trim().is_empty() {
        let _ = os_keyring_store(VAULT_KEYRING_SERVICE, DB_DSN_KEYRING_ACCOUNT, dsn.trim());
    }
}

pub async fn store_db_dsn_in_keyring_async(dsn: Zeroizing<String>) {
    let trimmed = dsn.trim().to_string();
    if !trimmed.is_empty() {
        let _ = os_keyring_store_async(
            VAULT_KEYRING_SERVICE.to_string(),
            DB_DSN_KEYRING_ACCOUNT.to_string(),
            Zeroizing::new(trimmed),
        )
        .await;
    }
}

pub fn local_preferences_path(workspace_dir: &Path) -> PathBuf {
    workspace_dir.join("local_preferences.json")
}

pub fn load_local_preferences(workspace_dir: &Path) -> Option<AppPreferences> {
    let raw = std::fs::read_to_string(local_preferences_path(workspace_dir)).ok()?;
    serde_json::from_str::<AppPreferences>(&raw).ok()
}

pub fn save_local_preferences(workspace_dir: &Path, prefs: &AppPreferences) -> Result<(), String> {
    let json = serde_json::to_string_pretty(prefs).map_err(|e| e.to_string())?;
    write_private_atomic(&local_preferences_path(workspace_dir), json.as_bytes())
        .map_err(|e| redact_secrets(&e.to_string()))
}

/// Fail-closed vault master key resolution for creating a new vault (does not overwrite OS keyring
/// or runtime cache with an explicit passphrase until vault unlock/write succeeds).
pub fn resolve_candidate_vault_key_for_new_vault(
    explicit_passphrase: Option<&str>,
    cached_key: Option<&Zeroizing<String>>,
) -> Result<(Zeroizing<String>, bool), String> {
    if let Some(raw) = explicit_passphrase.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok((Zeroizing::new(raw.to_string()), true));
    }

    if let Some(cached) = cached_key.filter(|k| !k.trim().is_empty()) {
        return Ok((cached.clone(), false));
    }

    os_keyring_get_or_create_master_key(VAULT_KEYRING_SERVICE, VAULT_KEYRING_ACCOUNT)
        .map(|k| (k, false))
        .map_err(|e| {
            format!(
                "OS keyring is unavailable ({}); provide an explicit master passphrase to encrypt secrets.",
                redact_secrets(&e)
            )
        })
}

pub async fn resolve_candidate_vault_key_for_new_vault_async(
    explicit_passphrase: Option<String>,
    cached_key: Option<Zeroizing<String>>,
) -> Result<(Zeroizing<String>, bool), String> {
    if let Some(raw) = explicit_passphrase
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok((Zeroizing::new(raw.to_string()), true));
    }

    if let Some(cached) = cached_key.filter(|k| !k.trim().is_empty()) {
        return Ok((cached, false));
    }

    os_keyring_get_or_create_master_key_async(
        VAULT_KEYRING_SERVICE.to_string(),
        VAULT_KEYRING_ACCOUNT.to_string(),
    )
    .await
    .map(|k| (k, false))
    .map_err(|e| {
        format!(
            "OS keyring is unavailable ({}); provide an explicit master passphrase to encrypt secrets.",
            redact_secrets(&e)
        )
    })
}

pub fn persist_vault_master_key_to_keyring(pass: &Zeroizing<String>) {
    let _ = os_keyring_store(VAULT_KEYRING_SERVICE, VAULT_KEYRING_ACCOUNT, pass);
}

pub async fn persist_vault_master_key_to_keyring_async(pass: Zeroizing<String>) {
    let _ = os_keyring_store_async(
        VAULT_KEYRING_SERVICE.to_string(),
        VAULT_KEYRING_ACCOUNT.to_string(),
        pass,
    )
    .await;
}

/// Fail-closed vault master key resolution for writing encrypted vault secrets.
///
/// Order:
/// 1. Explicit user-supplied master passphrase (best-effort cached in OS keyring).
/// 2. Runtime cached master key (if previously unlocked in this process).
/// 3. OS keyring (`get_or_create_os_keyring_master_key`).
///
/// Fails closed if none are available.
pub fn resolve_vault_master_key_for_write(
    explicit_passphrase: Option<&str>,
    cached_key: Option<&Zeroizing<String>>,
) -> Result<Zeroizing<String>, String> {
    let (pass, persist) =
        resolve_candidate_vault_key_for_new_vault(explicit_passphrase, cached_key)?;
    if persist {
        persist_vault_master_key_to_keyring(&pass);
    }
    Ok(pass)
}

pub async fn resolve_vault_master_key_for_write_async(
    explicit_passphrase: Option<String>,
    cached_key: Option<Zeroizing<String>>,
) -> Result<Zeroizing<String>, String> {
    let (pass, persist) =
        resolve_candidate_vault_key_for_new_vault_async(explicit_passphrase, cached_key).await?;
    if persist {
        persist_vault_master_key_to_keyring_async(pass.clone()).await;
    }
    Ok(pass)
}

/// Non-creating vault master key lookup for reading an existing `vault.enc.json`.
pub fn resolve_vault_master_key_for_read(
    cached_key: Option<&Zeroizing<String>>,
) -> Option<Zeroizing<String>> {
    if let Some(cached) = cached_key.filter(|k| !k.trim().is_empty()) {
        return Some(cached.clone());
    }
    os_keyring_load_zeroizing(VAULT_KEYRING_SERVICE, VAULT_KEYRING_ACCOUNT)
        .filter(|k| !k.trim().is_empty())
}

pub async fn resolve_vault_master_key_for_read_async(
    cached_key: Option<Zeroizing<String>>,
) -> Option<Zeroizing<String>> {
    if let Some(cached) = cached_key.filter(|k| !k.trim().is_empty()) {
        return Some(cached);
    }
    os_keyring_load_zeroizing_async(
        VAULT_KEYRING_SERVICE.to_string(),
        VAULT_KEYRING_ACCOUNT.to_string(),
    )
    .await
    .ok()
    .flatten()
    .filter(|k| !k.trim().is_empty())
}

pub async fn load_or_provision_admin_settings_key_async() -> Option<AdminSettingsKey> {
    tokio::task::spawn_blocking(load_or_provision_admin_settings_key)
        .await
        .ok()
        .flatten()
}

/// Load or provision `AdminSettingsKey` from `SOCLENS_ADMIN_SETTINGS_KEY` or OS keyring.
/// Fails closed (returns `None`) if the environment variable is malformed or the OS keyring
/// is unavailable, preventing silent ephemeral encryption keys.
pub fn load_or_provision_admin_settings_key() -> Option<AdminSettingsKey> {
    match AdminSettingsKey::from_env() {
        Ok(Some(key)) => return Some(key),
        Ok(None) => {}
        Err(e) => {
            eprintln!(
                "[soclens] Invalid SOCLENS_ADMIN_SETTINGS_KEY (failing closed): {}",
                redact_secrets(&e.to_string())
            );
            return None;
        }
    }

    if let Some(raw) = os_keyring_load_zeroizing(VAULT_KEYRING_SERVICE, ADMIN_KEYRING_ACCOUNT) {
        if let Ok(key) = AdminSettingsKey::from_base64(&raw) {
            return Some(key);
        }
    }

    let generated = AdminSettingsKey::generate();
    let encoded = generated.to_base64();
    if os_keyring_store(VAULT_KEYRING_SERVICE, ADMIN_KEYRING_ACCOUNT, &encoded).is_ok() {
        Some(generated)
    } else {
        None
    }
}

/// Query PostgreSQL session user and admin/tier2 role membership (`superuser`, `soclens_admin`/`soclens_admin_role`, `soclens_tier2`/`soclens_tier2_role`).
pub async fn probe_postgres_session_identity_with_tier2(
    pool: &DbPool,
) -> (Option<String>, bool, bool) {
    let DbPool::Postgres(pg) = pool else {
        return (None, false, false);
    };
    let user = sqlx::query_scalar::<_, String>("SELECT current_user::text")
        .fetch_one(pg)
        .await
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let is_admin = sqlx::query_scalar::<_, bool>(
        "SELECT (current_setting('is_superuser') = 'on') OR EXISTS (
            SELECT 1 FROM pg_roles
            WHERE rolname IN ('soclens_admin', 'soclens_admin_role')
              AND pg_has_role(current_user, oid, 'MEMBER')
         )",
    )
    .fetch_one(pg)
    .await
    .unwrap_or(false);

    let is_tier2 = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
            SELECT 1 FROM pg_roles
            WHERE rolname IN ('soclens_tier2', 'soclens_tier2_role')
              AND pg_has_role(current_user, oid, 'MEMBER')
         )",
    )
    .fetch_one(pg)
    .await
    .unwrap_or(false);

    (user, is_admin, is_tier2)
}

/// Query PostgreSQL session user and admin role membership (`superuser` or `soclens_admin`).
pub async fn probe_postgres_session_identity(pool: &DbPool) -> (Option<String>, bool) {
    let (user, is_admin, _is_tier2) = probe_postgres_session_identity_with_tier2(pool).await;
    (user, is_admin)
}

impl crate::state::AppState {
    pub fn get_cached_splunk_token_identity(&self, key: &str) -> Option<String> {
        let guard = self.splunk_token_identity_cache.lock().ok()?;
        let (cached_at, username) = guard.get(key)?;
        if cached_at.elapsed()
            < std::time::Duration::from_secs(crate::state::SPLUNK_TOKEN_IDENTITY_CACHE_TTL_SECS)
        {
            Some(username.clone())
        } else {
            None
        }
    }

    pub fn set_cached_splunk_token_identity(&self, key: String, username: String) {
        if let Ok(mut guard) = self.splunk_token_identity_cache.lock() {
            if guard.len() >= 32 {
                guard.clear();
            }
            guard.insert(key, (std::time::Instant::now(), username));
        }
    }

    pub fn invalidate_splunk_token_identity_cache(&self) {
        if let Ok(mut guard) = self.splunk_token_identity_cache.lock() {
            guard.clear();
        }
    }
}
