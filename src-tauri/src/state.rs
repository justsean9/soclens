use crate::commands::rbac::{is_caller_admin, RbacContext};
use crate::hydration::{
    apply_effective_to_runtime, is_dynamic_secret_key, redact_connector_settings_with_db_rows,
    SECRET_KEY_PAIRS,
};
use crate::pam_auto::has_pam_ref_prefix;
pub use crate::state_persistence::{
    format_postgres_connection_error, load_db_dsn_from_keyring, load_db_dsn_from_keyring_async,
    load_local_preferences, local_preferences_path, persist_vault_master_key_to_keyring,
    persist_vault_master_key_to_keyring_async, read_db_backend_kind,
    resolve_candidate_vault_key_for_new_vault, resolve_candidate_vault_key_for_new_vault_async,
    resolve_vault_master_key_for_read, resolve_vault_master_key_for_read_async,
    resolve_vault_master_key_for_write, resolve_vault_master_key_for_write_async,
    save_local_preferences, store_db_dsn_in_keyring, store_db_dsn_in_keyring_async,
    sync_db_backend_file, sync_db_backend_file_async, validate_postgres_dsn, write_db_backend_kind,
    DbBackendFile,
};
use crate::state_persistence::{
    load_or_provision_admin_settings_key_async, probe_postgres_session_identity_with_tier2,
};
use soclens_ai::orchestrator::KillSwitchController;
use soclens_connectors::servicenow::ServiceNowHydrationBundle;
use soclens_connectors::splunk::EsClosingSchema;
use soclens_core::settings_specs::SETTING_SPECS;
use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings, SplunkEsUser, UiBranding};
use soclens_secrets::fs_secure::ensure_private_dir;
use soclens_secrets::local_vault::load_encrypted_secrets_zeroizing_async;
use soclens_secrets::settings_store::{load_settings_store_async, SettingsStore};
use soclens_storage::admin_settings_repo::{
    load_effective_admin_rows_for_policy, AdminControlledSettingRow,
};
use soclens_storage::{audit_repo, AdminSettingsKey, DbPool, StorageEngine};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const ES_SCHEMA_CACHE_TTL_SECS: u64 = 300;
pub const ES_USERS_CACHE_TTL_SECS: u64 = 300;
pub const SNOW_HYDRATION_CACHE_TTL_SECS: u64 = 300;
type EsSchemaCacheSlot = Option<(String, String, Instant, EsClosingSchema)>;
type EsUsersCacheSlot = Option<(String, String, Instant, Vec<SplunkEsUser>)>;
type SnowHydrationCacheMap = HashMap<String, (Instant, ServiceNowHydrationBundle)>;

#[derive(Clone, Default)]
pub struct RuntimeSnapshot {
    pub policy: AIPolicyConfig,
    pub preferences: AppPreferences,
    pub branding: UiBranding,
    pub settings: ConnectorSettings,
    /// Persisted local/profile/db-admin secrets (never holds PAM-hydrated secrets).
    pub secrets: HashMap<String, Zeroizing<String>>,
    /// Strictly in-memory PAM-hydrated secrets (never persisted to disk; scrubbed on lock/exit).
    pub pam_secrets: HashMap<String, Zeroizing<String>>,
    pub secret_sources: HashMap<String, String>,
    pub db_admin_rows: Vec<AdminControlledSettingRow>,
    /// Pre-computed merged secrets (`secrets` overlaid with `pam_secrets`) for O(1) Arc reads.
    pub effective_secrets: HashMap<String, String>,
    /// Pre-computed merged secret source labels (`secret_sources` overlaid with `"pam"`).
    pub effective_secret_sources: HashMap<String, String>,
}

impl RuntimeSnapshot {
    pub fn recompute_effective(&mut self) {
        let mut eff_sec: HashMap<String, String> = self
            .secrets
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().to_string()))
            .collect();
        let mut eff_src: HashMap<String, String> = self.secret_sources.clone();
        for (k, v) in &self.pam_secrets {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                let key_lc = k.trim().to_ascii_lowercase();
                if !key_lc.is_empty() {
                    eff_sec.retain(|ok, _| !ok.trim().eq_ignore_ascii_case(&key_lc));
                    eff_sec.insert(key_lc.clone(), trimmed.to_string());
                    eff_src.retain(|ok, _| !ok.trim().eq_ignore_ascii_case(&key_lc));
                    eff_src.insert(key_lc, "pam".to_string());
                }
            }
        }
        self.effective_secrets = eff_sec;
        self.effective_secret_sources = eff_src;
    }
}

pub struct AppState {
    pub workspace_dir: PathBuf,
    pub storage: StorageEngine,
    pub kill_switch: KillSwitchController,
    pub runtime_snapshot: Arc<RwLock<Arc<RuntimeSnapshot>>>,
    pub settings_store: Arc<Mutex<SettingsStore>>,
    pub settings_path: String,
    pub encryption_summary: Arc<Mutex<String>>,
    pub settings_load_error: Arc<Mutex<Option<String>>>,
    pub vault_master_key: Arc<Mutex<Option<Zeroizing<String>>>>,
    pub admin_settings_key: Option<AdminSettingsKey>,
    pub rbac: Arc<Mutex<RbacContext>>,
    pub extra_allowed_fs_roots: Arc<Mutex<Vec<PathBuf>>>,
    pub es_schema_cache: Arc<Mutex<EsSchemaCacheSlot>>,
    pub es_users_cache: Arc<Mutex<EsUsersCacheSlot>>,
    pub snow_hydration_cache: Arc<Mutex<SnowHydrationCacheMap>>,
    pub notification_cooldowns: Arc<Mutex<soclens_connectors::teams::NotificationCooldownTracker>>,
    pub webhook_cooldowns: Arc<Mutex<soclens_connectors::webhooks::NotificationCooldownTracker>>,
    pub tray_icon: Arc<Mutex<Option<tauri::tray::TrayIcon>>>,
    pub entity_rebuild_pending: Arc<AtomicBool>,
    pub runtime_commit_gate: tokio::sync::Mutex<()>,
    pub ui_prefs_gate: tokio::sync::Mutex<()>,
    pub custom_themes_gate: tokio::sync::Mutex<()>,
    pub swarm_cancel_tokens: Arc<Mutex<HashMap<String, tokio_util::sync::CancellationToken>>>,
    pub swarm_models_cache: Arc<
        Mutex<
            Option<(
                String,
                std::time::Instant,
                soclens_core::AccessibleSwarmModelsReport,
            )>,
        >,
    >,
}

impl AppState {
    pub fn is_shared_db_mode(&self) -> bool {
        if matches!(self.storage.pool, DbPool::Postgres(_)) {
            return true;
        }
        self.rbac.lock().map(|r| r.shared_db_mode).unwrap_or(true)
    }

    pub fn admin_key_clone(&self) -> Option<AdminSettingsKey> {
        self.admin_settings_key.clone()
    }

    pub fn vault_master_key_for_read(&self) -> Option<Zeroizing<String>> {
        let cached = self.vault_master_key.lock().ok().and_then(|g| g.clone());
        resolve_vault_master_key_for_read(cached.as_ref())
    }

    pub async fn vault_master_key_for_read_async(&self) -> Option<Zeroizing<String>> {
        let cached = self.vault_master_key.lock().ok().and_then(|g| g.clone());
        resolve_vault_master_key_for_read_async(cached).await
    }

    pub fn peek_vault_master_key_for_new_vault(
        &self,
        explicit_passphrase: Option<&str>,
    ) -> Result<(Zeroizing<String>, bool), String> {
        let cached = self
            .vault_master_key
            .lock()
            .map_err(|_| "Vault key state unavailable.".to_string())?
            .clone();
        resolve_candidate_vault_key_for_new_vault(explicit_passphrase, cached.as_ref())
    }

    pub async fn peek_vault_master_key_for_new_vault_async(
        &self,
        explicit_passphrase: Option<String>,
    ) -> Result<(Zeroizing<String>, bool), String> {
        let cached = self
            .vault_master_key
            .lock()
            .map_err(|_| "Vault key state unavailable.".to_string())?
            .clone();
        resolve_candidate_vault_key_for_new_vault_async(explicit_passphrase, cached).await
    }

    pub fn commit_vault_master_key(&self, pass: &Zeroizing<String>, persist_keyring: bool) {
        if persist_keyring {
            persist_vault_master_key_to_keyring(pass);
        }
        if let Ok(mut guard) = self.vault_master_key.lock() {
            *guard = Some(pass.clone());
        }
    }

    pub async fn commit_vault_master_key_async(
        &self,
        pass: &Zeroizing<String>,
        persist_keyring: bool,
    ) {
        if persist_keyring {
            persist_vault_master_key_to_keyring_async(pass.clone()).await;
        }
        if let Ok(mut guard) = self.vault_master_key.lock() {
            *guard = Some(pass.clone());
        }
    }

    pub fn resolve_vault_master_key_for_write(
        &self,
        explicit_passphrase: Option<&str>,
    ) -> Result<Zeroizing<String>, String> {
        let cached = self.vault_master_key.lock().ok().and_then(|g| g.clone());
        let resolved = resolve_vault_master_key_for_write(explicit_passphrase, cached.as_ref())?;
        if let Ok(mut guard) = self.vault_master_key.lock() {
            *guard = Some(resolved.clone());
        }
        Ok(resolved)
    }

    pub async fn resolve_vault_master_key_for_write_async(
        &self,
        explicit_passphrase: Option<String>,
    ) -> Result<Zeroizing<String>, String> {
        let cached = self.vault_master_key.lock().ok().and_then(|g| g.clone());
        let resolved =
            resolve_vault_master_key_for_write_async(explicit_passphrase, cached).await?;
        if let Ok(mut guard) = self.vault_master_key.lock() {
            *guard = Some(resolved.clone());
        }
        Ok(resolved)
    }

    pub fn snapshot(&self) -> Result<Arc<RuntimeSnapshot>, String> {
        self.runtime_snapshot
            .read()
            .map(|g| Arc::clone(&*g))
            .map_err(|e| format!("Runtime snapshot lock poisoned: {e}"))
    }

    pub fn update_snapshot<R>(
        &self,
        f: impl FnOnce(&mut RuntimeSnapshot) -> R,
    ) -> Result<R, String> {
        let mut guard = self
            .runtime_snapshot
            .write()
            .map_err(|e| format!("Runtime snapshot lock poisoned: {e}"))?;
        let mut next = (**guard).clone();
        let res = f(&mut next);
        next.recompute_effective();
        *guard = Arc::new(next);
        Ok(res)
    }

    /// Return merged runtime secrets combining local/DB-admin secrets overlaid with
    /// memory-only PAM secrets. Used strictly for in-memory connector/AI execution.
    pub fn effective_secrets_snapshot(&self) -> Result<HashMap<String, String>, String> {
        Ok(self.snapshot()?.effective_secrets.clone())
    }

    /// Return merged secret source labels including memory-only `"pam"` entries.
    pub fn effective_secret_sources_snapshot(&self) -> Result<HashMap<String, String>, String> {
        Ok(self.snapshot()?.effective_secret_sources.clone())
    }

    /// Overlay PAM-fetched secrets strictly into process memory (`pam_secrets`).
    /// Never persists PAM secrets to `vault.enc.json` or `settings.json`, and refuses to
    /// overwrite administrator-locked keys unless authorized via active `pam://` resolution.
    pub fn apply_pam_secrets_in_memory(
        &self,
        fetched: HashMap<String, String>,
    ) -> Result<usize, String> {
        self.apply_pam_secrets_in_memory_scoped(fetched, false)
    }

    pub(crate) fn apply_pam_secrets_in_memory_scoped(
        &self,
        fetched: HashMap<String, String>,
        allow_locked_pam_refs: bool,
    ) -> Result<usize, String> {
        let count = self.update_snapshot(|snap| {
            let mut blocked_keys: HashSet<String> = HashSet::new();
            for row in snap.db_admin_rows.iter().filter(|r| r.locked_for_analysts) {
                let key_lc = row.key.trim().to_ascii_lowercase();
                if key_lc.is_empty() {
                    continue;
                }
                let is_active_pam =
                    soclens_storage::admin_crypto::is_pam_reference(row.value_text.trim());
                if !allow_locked_pam_refs || !is_active_pam {
                    blocked_keys.insert(key_lc.clone());
                    for alias in crate::commands::rbac::secret_key_aliases(&key_lc) {
                        blocked_keys.insert(alias.to_ascii_lowercase());
                    }
                }
            }

            let mut count = 0usize;
            for (k, v) in fetched {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_string();
                if key.is_empty() || val.is_empty() || has_pam_ref_prefix(&val) {
                    continue;
                }
                let mut targets = vec![key.clone()];
                for alias in crate::commands::rbac::secret_key_aliases(&key) {
                    let alias_lc = alias.to_ascii_lowercase();
                    if !targets.contains(&alias_lc) {
                        targets.push(alias_lc);
                    }
                }
                if targets.iter().any(|t| blocked_keys.contains(t)) {
                    continue;
                }
                count += 1;
                for target in targets {
                    snap.pam_secrets
                        .retain(|pk, _| !pk.trim().eq_ignore_ascii_case(&target));
                    snap.pam_secrets.insert(target, Zeroizing::new(val.clone()));
                }
            }
            count
        })?;
        self.invalidate_snow_hydration_cache();
        Ok(count)
    }

    /// Fail-closed scrub and clear of all memory-only PAM secrets.
    pub fn try_clear_pam_secrets(&self) -> Result<(), String> {
        self.update_snapshot(|snap| {
            snap.pam_secrets.clear();
            snap.secret_sources.retain(|_, v| v != "pam");
        })?;
        self.invalidate_snow_hydration_cache();
        Ok(())
    }

    /// Scrub and clear all memory-only PAM secrets (invoked on lock, profile switch, or shutdown).
    pub fn clear_pam_secrets(&self) {
        let _ = self.try_clear_pam_secrets();
    }

    /// Remove a single setting key (and its mapped runtime aliases) from memory-only `pam_secrets`.
    pub fn try_remove_pam_secret_key(&self, raw_key: &str) -> Result<(), String> {
        let key = raw_key.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Ok(());
        }
        let mut targets: Vec<String> = vec![key.clone()];
        for alias in crate::commands::rbac::secret_key_aliases(&key) {
            let alias_lc = alias.to_ascii_lowercase();
            if !targets.iter().any(|t| t == &alias_lc) {
                targets.push(alias_lc);
            }
        }
        self.update_snapshot(|snap| {
            snap.pam_secrets
                .retain(|pk, _| !targets.iter().any(|t| pk.trim().eq_ignore_ascii_case(t)));
            snap.secret_sources.retain(|sk, v| {
                !(v == "pam" && targets.iter().any(|t| sk.trim().eq_ignore_ascii_case(t)))
            });
        })?;
        self.invalidate_snow_hydration_cache();
        Ok(())
    }

    /// Remove a single setting key (and its mapped runtime aliases) from memory-only `pam_secrets`.
    pub fn remove_pam_secret_key(&self, raw_key: &str) {
        let _ = self.try_remove_pam_secret_key(raw_key);
    }

    pub fn get_cached_es_schema(&self, base_url: &str, app: &str) -> Option<EsClosingSchema> {
        let guard = self.es_schema_cache.lock().ok()?;
        let (cached_url, cached_app, cached_at, schema) = guard.as_ref()?;
        if cached_url == base_url
            && cached_app == app
            && cached_at.elapsed() < Duration::from_secs(ES_SCHEMA_CACHE_TTL_SECS)
        {
            Some(schema.clone())
        } else {
            None
        }
    }

    pub fn set_cached_es_schema(&self, base_url: &str, app: &str, schema: EsClosingSchema) {
        if let Ok(mut guard) = self.es_schema_cache.lock() {
            *guard = Some((
                base_url.to_string(),
                app.to_string(),
                Instant::now(),
                schema,
            ));
        }
    }

    pub fn invalidate_es_schema_cache(&self) {
        if let Ok(mut guard) = self.es_schema_cache.lock() {
            *guard = None;
        }
        self.invalidate_es_users_cache();
        self.invalidate_snow_hydration_cache();
    }

    pub fn get_cached_snow_hydration(&self, key: &str) -> Option<ServiceNowHydrationBundle> {
        let guard = self.snow_hydration_cache.lock().ok()?;
        let (cached_at, bundle) = guard.get(key)?;
        if cached_at.elapsed() < Duration::from_secs(SNOW_HYDRATION_CACHE_TTL_SECS) {
            Some(bundle.clone())
        } else {
            None
        }
    }

    pub fn set_cached_snow_hydration(&self, key: String, bundle: ServiceNowHydrationBundle) {
        if let Ok(mut guard) = self.snow_hydration_cache.lock() {
            if guard.len() >= 32 {
                guard.clear();
            }
            guard.insert(key, (Instant::now(), bundle));
        }
    }

    pub fn invalidate_snow_hydration_cache(&self) {
        if let Ok(mut guard) = self.snow_hydration_cache.lock() {
            guard.clear();
        }
    }

    pub fn get_cached_es_users(&self, base_url: &str, app: &str) -> Option<Vec<SplunkEsUser>> {
        let guard = self.es_users_cache.lock().ok()?;
        let (cached_url, cached_app, cached_at, users) = guard.as_ref()?;
        if cached_url == base_url
            && cached_app == app
            && cached_at.elapsed() < Duration::from_secs(ES_USERS_CACHE_TTL_SECS)
        {
            Some(users.clone())
        } else {
            None
        }
    }

    pub fn set_cached_es_users(&self, base_url: &str, app: &str, users: Vec<SplunkEsUser>) {
        if let Ok(mut guard) = self.es_users_cache.lock() {
            *guard = Some((base_url.to_string(), app.to_string(), Instant::now(), users));
        }
    }

    pub fn invalidate_es_users_cache(&self) {
        if let Ok(mut guard) = self.es_users_cache.lock() {
            *guard = None;
        }
    }

    /// Schedule a debounced background entity-map rebuild so interactive knowledge/static-context
    /// writes return immediately without blocking on a full-corpus SQLite/Postgres rebuild.
    pub fn schedule_entity_map_rebuild(&self) {
        if self
            .entity_rebuild_pending
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        let pool = self.storage.pool.clone();
        let pending = Arc::clone(&self.entity_rebuild_pending);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            pending.store(false, std::sync::atomic::Ordering::SeqCst);
            if let Err(err) =
                soclens_storage::entity_repo::rebuild_entity_map_from_storage(&pool).await
            {
                eprintln!("[soclens] Background entity map rebuild failed: {err}");
            }
        });
    }
}

pub fn apply_profile_to_runtime(
    profile_map: &HashMap<String, String>,
    cleared_keys: &[String],
    settings: &mut ConnectorSettings,
    secrets: &mut HashMap<String, String>,
    prefs: &mut AppPreferences,
) {
    let cleared_set: HashSet<String> = cleared_keys
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut profile_lc: HashMap<String, &str> = HashMap::with_capacity(profile_map.len());
    for (k, v) in profile_map {
        let trim_k = k.trim();
        let lc = trim_k.to_ascii_lowercase();
        let val = v.trim();
        if !lc.is_empty() && !val.is_empty() && (!profile_lc.contains_key(&lc) || trim_k == lc) {
            profile_lc.insert(lc, val);
        }
    }
    let get = |k: &str| profile_lc.get(k).copied();

    settings.splunk_base_url = get("splunk_host").unwrap_or("").to_string();
    settings.splunk_verify_ssl = get("splunk_verify_ssl")
        .map(|v| !v.eq_ignore_ascii_case("false") && v != "0")
        .unwrap_or(true);
    settings.splunk_ca_bundle = get("ca_bundle")
        .or_else(|| get("splunk_ca_bundle"))
        .unwrap_or("")
        .to_string();
    settings.s1_base_url = get("s1_console_url").unwrap_or("").to_string();
    settings.s1_verify_ssl = get("s1_verify_ssl")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(true);
    settings.rf_base_url = get("rf_base_url").unwrap_or("").to_string();
    settings.llm_provider = get("rf_llm_provider").unwrap_or("").to_string();
    settings.llm_model = get("rf_llm_model").unwrap_or("").to_string();
    settings.llm_base_url = get("rf_llm_base_url").unwrap_or("").to_string();
    settings.copilot_transport = get("ms_copilot_auth_mode").unwrap_or("").to_string();
    settings.copilot_tenant_id = get("ms_copilot_tenant_id").unwrap_or("").to_string();
    settings.copilot_client_id = get("ms_copilot_client_id").unwrap_or("").to_string();
    settings.pam_provider = match get("secret_provider") {
        Some(v) if v.eq_ignore_ascii_case("none") => String::new(),
        None => String::new(),
        Some(v) => v.to_string(),
    };
    settings.pam_url = match settings.pam_provider.trim().to_ascii_lowercase().as_str() {
        "hashicorp_vault" => get("vault_url").unwrap_or("").to_string(),
        "onepassword_connect" | "one_password_connect" => {
            get("onepassword_url").unwrap_or("").to_string()
        }
        "bitwarden" => get("bitwarden_url").unwrap_or("").to_string(),
        "secret_server" | "delinea_secret_server" => get("tss_url").unwrap_or("").to_string(),
        "akeyless" => get("akeyless_url").unwrap_or("").to_string(),
        _ => get("vault_url")
            .or_else(|| get("onepassword_url"))
            .or_else(|| get("bitwarden_url"))
            .or_else(|| get("tss_url"))
            .or_else(|| get("akeyless_url"))
            .unwrap_or("")
            .to_string(),
    };

    const DEDICATED_RUNTIME_KEYS: &[&str] = &[
        "splunk_host",
        "splunk_verify_ssl",
        "ca_bundle",
        "splunk_ca_bundle",
        "s1_console_url",
        "s1_verify_ssl",
        "rf_base_url",
        "rf_llm_provider",
        "rf_llm_model",
        "rf_llm_base_url",
        "ms_copilot_auth_mode",
        "ms_copilot_tenant_id",
        "ms_copilot_client_id",
        "secret_provider",
        "vault_url",
        "onepassword_url",
        "bitwarden_url",
        "tss_url",
        "akeyless_url",
        "soclens_timezone",
        "soclens_analyst_id",
        "db_dsn",
        "postgres_url",
    ];
    // Canonicalize existing custom_fields keys to trimmed ASCII lowercase before applying.
    let old_cf = std::mem::take(&mut settings.custom_fields);
    for (k, v) in old_cf {
        let kl = k.trim().to_ascii_lowercase();
        if !kl.is_empty() {
            settings.custom_fields.insert(kl, v);
        }
    }
    for spec in SETTING_SPECS {
        if spec.secret || DEDICATED_RUNTIME_KEYS.contains(&spec.key) {
            continue;
        }
        if spec.key == "db_backend" {
            if let Some(val) = get(spec.key) {
                settings
                    .custom_fields
                    .insert(spec.key.to_string(), val.to_string());
            } else if cleared_set.contains(spec.key) {
                settings.custom_fields.remove(spec.key);
            }
            continue;
        }
        settings
            .custom_fields
            .retain(|k, _| !k.trim().eq_ignore_ascii_case(spec.key));
        if let Some(val) = get(spec.key) {
            settings
                .custom_fields
                .insert(spec.key.to_string(), val.to_string());
        }
    }
    // Non-spec user-profile, containment, and portal-URL override keys also carried in custom_fields.
    for &extra_key in crate::commands::settings_store_guard::EXTRA_RUNTIME_KEYS {
        settings
            .custom_fields
            .retain(|k, _| !k.trim().eq_ignore_ascii_case(extra_key));
        if let Some(val) = get(extra_key) {
            settings
                .custom_fields
                .insert(extra_key.to_string(), val.to_string());
        }
    }
    for cleared in &cleared_set {
        if get(cleared).is_none() {
            settings.custom_fields.remove(cleared);
        }
    }
    // Never retain credential-bearing DSN, secret-store, dynamic secret, or dedicated struct/pref shadow keys in custom_fields.
    settings.custom_fields.retain(|k, _| {
        !crate::commands::rbac::is_secret_store_key(k)
            && !is_dynamic_secret_key(k)
            && !crate::commands::rbac::is_dedicated_struct_or_pref_key(k)
    });

    prefs.timezone = get("soclens_timezone")
        .unwrap_or("America/New_York")
        .to_string();
    prefs.manual_analyst_id = get("soclens_analyst_id").map(str::to_string);

    for &(src_key, dst_key) in SECRET_KEY_PAIRS {
        if let Some(val) = get(src_key)
            .filter(|v| *v != "********")
            .or_else(|| get(dst_key).filter(|v| *v != "********"))
        {
            secrets.retain(|k, _| {
                !k.trim().eq_ignore_ascii_case(dst_key) && !k.trim().eq_ignore_ascii_case(src_key)
            });
            if !has_pam_ref_prefix(val) {
                secrets.insert(dst_key.to_string(), val.to_string());
            }
        } else if cleared_set.contains(src_key) || cleared_set.contains(dst_key) {
            secrets.retain(|k, _| {
                !k.trim().eq_ignore_ascii_case(dst_key) && !k.trim().eq_ignore_ascii_case(src_key)
            });
        }
    }

    // Route dynamic per-instance/target Grafana, webhook, and notification secret keys strictly into `secrets` (never `custom_fields`).
    for (key, &raw_v) in &profile_lc {
        if !is_dynamic_secret_key(key) {
            continue;
        }
        let val = raw_v.trim();
        if val == "********" {
            continue;
        }
        secrets.retain(|k, _| !k.trim().eq_ignore_ascii_case(key));
        if !val.is_empty() && !has_pam_ref_prefix(val) {
            secrets.insert(key.to_string(), val.to_string());
        }
    }
    for cleared in &cleared_set {
        if is_dynamic_secret_key(cleared) && get(cleared).is_none() {
            secrets.retain(|k, _| !k.trim().eq_ignore_ascii_case(cleared));
        }
    }

    if let Some(val) = get("rf_llm_api_key")
        .filter(|v| *v != "********")
        .or_else(|| get("llm_api_key").filter(|v| *v != "********"))
    {
        secrets.retain(|k, _| {
            !k.trim().eq_ignore_ascii_case("llm_api_key")
                && !k.trim().eq_ignore_ascii_case("rf_llm_api_key")
        });
        if !has_pam_ref_prefix(val) {
            secrets.insert("rf_llm_api_key".to_string(), val.to_string());
            secrets.insert("llm_api_key".to_string(), val.to_string());
        }
    } else if cleared_set.contains("rf_llm_api_key") || cleared_set.contains("llm_api_key") {
        secrets.retain(|k, _| {
            !k.trim().eq_ignore_ascii_case("llm_api_key")
                && !k.trim().eq_ignore_ascii_case("rf_llm_api_key")
        });
    }
}

/// Persist runtime preferences locally (never overwriting shared PostgreSQL `app_preferences`).
/// In shared DB mode, only authorized admins persist shared `connector_settings` to DB KV.
pub async fn persist_runtime_settings_kv(state: &AppState) -> Result<(), String> {
    state.invalidate_es_schema_cache();
    let snap = state.snapshot()?;
    let db_rows = &snap.db_admin_rows;
    let mut kv_settings = snap.settings.clone();
    let mut kv_prefs = snap.preferences.clone();
    let local_prefs = kv_prefs.clone();
    redact_connector_settings_with_db_rows(&mut kv_settings, Some(&mut kv_prefs), db_rows, true);
    let settings_json = serde_json::to_string(&kv_settings).map_err(|e| e.to_string())?;
    save_local_preferences(&state.workspace_dir, &local_prefs)?;

    if state.is_shared_db_mode() {
        if is_caller_admin(state).unwrap_or(false) {
            audit_repo::set_kv_setting(&state.storage.pool, "connector_settings", &settings_json)
                .await
                .map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let prefs_json = serde_json::to_string(&kv_prefs).map_err(|e| e.to_string())?;
    audit_repo::set_kv_setting(&state.storage.pool, "connector_settings", &settings_json)
        .await
        .map_err(|e| e.to_string())?;
    audit_repo::set_kv_setting(&state.storage.pool, "app_preferences", &prefs_json)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

impl AppState {
    pub async fn init() -> Result<Self, String> {
        let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        let workspace_dir = base.join("soclens").join("workspace");
        ensure_private_dir(&workspace_dir).map_err(|e| e.to_string())?;

        let loaded_orig = load_settings_store_async(None)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(ref err) = loaded_orig.load_error {
            eprintln!(
                "[soclens] Settings store locked/corrupt (refusing silent overwrite): {}",
                soclens_core::redaction::redact_secrets(err)
            );
        }
        let active_prof_map = loaded_orig
            .store
            .profiles
            .get(&loaded_orig.store.active_profile)
            .cloned()
            .unwrap_or_default();

        let prof_backend = crate::state_persistence::lookup_ci(&active_prof_map, "db_backend")
            .map(str::to_lowercase);
        let file_backend = read_db_backend_kind(&workspace_dir);
        let wants_postgres = prof_backend.as_deref() == Some("postgres")
            || (prof_backend.is_none() && file_backend.as_deref() == Some("postgres"));

        // Read PostgreSQL DSN exclusively from encrypted settings store or OS keyring.
        let pg_url = if wants_postgres {
            match crate::state_persistence::lookup_ci(&active_prof_map, "db_dsn")
                .filter(|s| *s != "********")
                .map(|s| Zeroizing::new(s.to_string()))
            {
                Some(dsn) => Some(dsn),
                None => load_db_dsn_from_keyring_async().await,
            }
        } else {
            None
        };

        let storage = match pg_url {
            Some(url) => match tokio::time::timeout(
                std::time::Duration::from_secs(8),
                StorageEngine::connect_postgres(&url),
            )
            .await
            {
                Ok(Ok(pg)) => {
                    store_db_dsn_in_keyring(&url);
                    if file_backend.as_deref() != Some("postgres") {
                        let _ = write_db_backend_kind(&workspace_dir, "postgres");
                    }
                    pg
                }
                Ok(Err(e)) => {
                    eprintln!(
                        "[soclens] PostgreSQL init failed, falling back to SQLite: {}",
                        format_postgres_connection_error(&e.to_string())
                    );
                    StorageEngine::connect_sqlite(&workspace_dir.join("soclens.db"))
                        .await
                        .map_err(|e| e.to_string())?
                }
                Err(_) => {
                    eprintln!("[soclens] PostgreSQL init timed out, falling back to SQLite");
                    StorageEngine::connect_sqlite(&workspace_dir.join("soclens.db"))
                        .await
                        .map_err(|e| e.to_string())?
                }
            },
            None => StorageEngine::connect_sqlite(&workspace_dir.join("soclens.db"))
                .await
                .map_err(|e| e.to_string())?,
        };

        let is_postgres = matches!(storage.pool, DbPool::Postgres(_));
        let (db_session_user, db_role_is_admin, db_role_is_tier2) =
            probe_postgres_session_identity_with_tier2(&storage.pool).await;
        let rbac = RbacContext::from_runtime_with_tier2(
            is_postgres,
            db_session_user,
            db_role_is_admin,
            db_role_is_tier2,
        );

        let mut policy: AIPolicyConfig = load_kv(&storage, "ai_policy").await.unwrap_or_default();
        let mut preferences: AppPreferences = if is_postgres {
            load_local_preferences(&workspace_dir).unwrap_or_default()
        } else {
            load_local_preferences(&workspace_dir)
                .or(load_kv(&storage, "app_preferences").await)
                .unwrap_or_default()
        };
        let branding: UiBranding = load_kv(&storage, "ui_branding").await.unwrap_or_default();
        let mut settings: ConnectorSettings = load_kv(&storage, "connector_settings")
            .await
            .unwrap_or_default();
        settings
            .custom_fields
            .retain(|k, _| !crate::commands::rbac::is_secret_store_key(k));

        let ks = KillSwitchController::default();
        ks.set_engaged(policy.kill_switch_engaged);

        let vault_key = resolve_vault_master_key_for_read_async(None).await;
        let mut secrets_plain: HashMap<String, String> = match vault_key.as_ref() {
            Some(pass) => load_encrypted_secrets_zeroizing_async(
                workspace_dir.join("vault.enc.json"),
                pass.clone(),
                "ws_default".to_string(),
            )
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(k, v)| {
                let key_lc = k.trim().to_ascii_lowercase();
                let val = v.trim();
                (!key_lc.is_empty() && !val.is_empty()).then(|| (key_lc, val.to_string()))
            })
            .collect(),
            None => HashMap::new(),
        };
        let mut secret_sources: HashMap<String, String> = secrets_plain
            .keys()
            .map(|k| (k.clone(), "vault".to_string()))
            .collect();

        let admin_settings_key = load_or_provision_admin_settings_key_async().await;
        let db_admin_rows = load_effective_admin_rows_for_policy(
            &storage.pool,
            Some(&loaded_orig.store.active_profile),
            admin_settings_key.as_ref(),
        )
        .await
        .map_err(|e| format!("Failed to load administrator policy settings: {e}"))?;

        if !db_admin_rows.is_empty()
            || !active_prof_map.is_empty()
            || Path::new(&loaded_orig.settings_path).is_file()
        {
            apply_effective_to_runtime(
                &active_prof_map,
                &db_admin_rows,
                &[],
                &mut settings,
                &mut secrets_plain,
                &mut secret_sources,
                &mut preferences,
                &mut policy,
            );
        }

        let secrets: HashMap<String, Zeroizing<String>> = secrets_plain
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect();

        if !db_admin_rows.is_empty() && (!is_postgres || db_role_is_admin) {
            let mut kv_settings = settings.clone();
            redact_connector_settings_with_db_rows(&mut kv_settings, None, &db_admin_rows, true);
            if let Ok(s_json) = serde_json::to_string(&kv_settings) {
                let _ =
                    audit_repo::set_kv_setting(&storage.pool, "connector_settings", &s_json).await;
            }
            if let Ok(p_json) = serde_json::to_string(&policy) {
                let _ = audit_repo::set_kv_setting(&storage.pool, "ai_policy", &p_json).await;
            }
        }

        let mut snapshot = RuntimeSnapshot {
            policy,
            preferences,
            branding,
            settings,
            secrets,
            pam_secrets: HashMap::new(),
            secret_sources,
            db_admin_rows,
            effective_secrets: HashMap::new(),
            effective_secret_sources: HashMap::new(),
        };
        snapshot.recompute_effective();

        let app_state = Self {
            workspace_dir,
            storage,
            kill_switch: ks,
            runtime_snapshot: Arc::new(RwLock::new(Arc::new(snapshot))),
            settings_store: Arc::new(Mutex::new(loaded_orig.store)),
            settings_path: loaded_orig.settings_path,
            encryption_summary: Arc::new(Mutex::new(loaded_orig.encryption_summary)),
            settings_load_error: Arc::new(Mutex::new(loaded_orig.load_error)),
            vault_master_key: Arc::new(Mutex::new(vault_key)),
            admin_settings_key,
            rbac: Arc::new(Mutex::new(rbac)),
            extra_allowed_fs_roots: Arc::new(Mutex::new(Vec::new())),
            es_schema_cache: Arc::new(Mutex::new(None)),
            es_users_cache: Arc::new(Mutex::new(None)),
            snow_hydration_cache: Arc::new(Mutex::new(HashMap::new())),
            notification_cooldowns: Arc::new(Mutex::new(
                soclens_connectors::teams::NotificationCooldownTracker::new(),
            )),
            webhook_cooldowns: Arc::new(Mutex::new(
                soclens_connectors::webhooks::NotificationCooldownTracker::new(),
            )),
            tray_icon: Arc::new(Mutex::new(None)),
            entity_rebuild_pending: Arc::new(AtomicBool::new(false)),
            runtime_commit_gate: tokio::sync::Mutex::new(()),
            ui_prefs_gate: tokio::sync::Mutex::new(()),
            custom_themes_gate: tokio::sync::Mutex::new(()),
            swarm_cancel_tokens: Arc::new(Mutex::new(HashMap::new())),
            swarm_models_cache: Arc::new(Mutex::new(None)),
        };
        Ok(app_state)
    }
}

async fn load_kv<T: serde::de::DeserializeOwned>(storage: &StorageEngine, key: &str) -> Option<T> {
    let raw = audit_repo::get_kv_setting(&storage.pool, key)
        .await
        .ok()??;
    serde_json::from_str(&raw).ok()
}

#[cfg(test)]
impl AppState {
    pub async fn new_for_test(workspace_dir: PathBuf) -> Self {
        std::fs::create_dir_all(&workspace_dir).unwrap();
        let storage = StorageEngine::connect_sqlite(&workspace_dir.join("test.db"))
            .await
            .unwrap();
        let ephemeral_vault_key = AdminSettingsKey::generate().to_base64();
        let ephemeral_admin_key = AdminSettingsKey::generate();
        Self {
            workspace_dir: workspace_dir.clone(),
            storage,
            kill_switch: KillSwitchController::default(),
            runtime_snapshot: Arc::new(RwLock::new(Arc::new(RuntimeSnapshot::default()))),
            settings_store: Arc::new(Mutex::new(SettingsStore::default())),
            settings_path: workspace_dir.join("settings.json").to_string_lossy().into(),
            encryption_summary: Arc::new(Mutex::new("test".into())),
            settings_load_error: Arc::new(Mutex::new(None)),
            vault_master_key: Arc::new(Mutex::new(Some(ephemeral_vault_key))),
            admin_settings_key: Some(ephemeral_admin_key),
            rbac: Arc::new(Mutex::new(RbacContext::for_local_sqlite())),
            extra_allowed_fs_roots: Arc::new(Mutex::new(Vec::new())),
            es_schema_cache: Arc::new(Mutex::new(None)),
            es_users_cache: Arc::new(Mutex::new(None)),
            snow_hydration_cache: Arc::new(Mutex::new(HashMap::new())),
            notification_cooldowns: Arc::new(Mutex::new(
                soclens_connectors::teams::NotificationCooldownTracker::new(),
            )),
            webhook_cooldowns: Arc::new(Mutex::new(
                soclens_connectors::webhooks::NotificationCooldownTracker::new(),
            )),
            tray_icon: Arc::new(Mutex::new(None)),
            entity_rebuild_pending: Arc::new(AtomicBool::new(false)),
            runtime_commit_gate: tokio::sync::Mutex::new(()),
            ui_prefs_gate: tokio::sync::Mutex::new(()),
            custom_themes_gate: tokio::sync::Mutex::new(()),
            swarm_cancel_tokens: Arc::new(Mutex::new(HashMap::new())),
            swarm_models_cache: Arc::new(Mutex::new(None)),
        }
    }
}
