use crate::auth_state::{detect_initial_auth_phase, detect_initial_unlock_mode, AuthRuntimeState};
#[cfg(test)]
use crate::auth_state::{AuthPhase, UnlockMode};
use crate::commands::rbac::{is_caller_admin, RbacContext};
use crate::hydration::{
    is_dynamic_secret_key, redact_connector_settings_with_db_rows, SECRET_KEY_PAIRS,
};
use crate::pam_auto::has_pam_ref_prefix;
use crate::state_persistence::probe_postgres_session_identity_with_tier2;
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
use soclens_ai::orchestrator::KillSwitchController;
use soclens_connectors::servicenow::ServiceNowHydrationBundle;
use soclens_connectors::splunk::EsClosingSchema;
use soclens_core::settings_specs::SETTING_SPECS;
use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings, SplunkEsUser, UiBranding};
use soclens_secrets::fs_secure::ensure_private_dir;
use soclens_secrets::settings_store::SettingsStore;
#[cfg(test)]
use soclens_secrets::StaticOsAuthenticator;
use soclens_secrets::{NativeOsAuthenticator, OsAuthenticator};
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use soclens_storage::{
    audit_repo, probe_can_write_admin_settings, AdminSettingsKey, DbPool, StorageEngine,
    WorkspaceSyncEvent,
};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

pub const ES_SCHEMA_CACHE_TTL_SECS: u64 = 300;
pub const ES_USERS_CACHE_TTL_SECS: u64 = 300;
pub const SNOW_HYDRATION_CACHE_TTL_SECS: u64 = 300;
pub const INTEGRATION_USERS_CACHE_TTL_SECS: u64 = 300;
pub const SPLUNK_TOKEN_IDENTITY_CACHE_TTL_SECS: u64 = 120;
type EsSchemaCacheSlot = Option<(String, String, Instant, EsClosingSchema)>;
type EsUsersCacheSlot = Option<(String, String, Instant, Vec<SplunkEsUser>)>;
type SnowHydrationCacheMap = HashMap<String, (Instant, ServiceNowHydrationBundle)>;
type IntegrationUsersCacheMap = HashMap<
    String,
    (
        Instant,
        soclens_connectors::user_directory::IntegrationUsersResponse,
    ),
>;
type SplunkTokenIdentityCacheMap = HashMap<String, (Instant, String)>;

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
    pub storage_cell: Arc<RwLock<StorageEngine>>,
    pub events_tx: broadcast::Sender<WorkspaceSyncEvent>,
    pub os_authenticator: Arc<dyn OsAuthenticator>,
    pub auth: Arc<Mutex<AuthRuntimeState>>,
    pub app_handle: Arc<Mutex<Option<tauri::AppHandle>>>,
    pub kill_switch: KillSwitchController,
    pub runtime_snapshot: Arc<RwLock<Arc<RuntimeSnapshot>>>,
    pub settings_store: Arc<Mutex<SettingsStore>>,
    pub settings_path: String,
    pub encryption_summary: Arc<Mutex<String>>,
    pub settings_load_error: Arc<Mutex<Option<String>>>,
    pub vault_master_key: Arc<Mutex<Option<Zeroizing<String>>>>,
    pub admin_settings_key: Arc<Mutex<Option<AdminSettingsKey>>>,
    pub rbac: Arc<Mutex<RbacContext>>,
    pub extra_allowed_fs_roots: Arc<Mutex<Vec<PathBuf>>>,
    pub es_schema_cache: Arc<Mutex<EsSchemaCacheSlot>>,
    pub es_users_cache: Arc<Mutex<EsUsersCacheSlot>>,
    pub snow_hydration_cache: Arc<Mutex<SnowHydrationCacheMap>>,
    pub integration_users_cache: Arc<Mutex<IntegrationUsersCacheMap>>,
    pub splunk_token_identity_cache: Arc<Mutex<SplunkTokenIdentityCacheMap>>,
    pub notification_cooldowns: Arc<Mutex<soclens_connectors::teams::NotificationCooldownTracker>>,
    pub webhook_cooldowns: Arc<Mutex<soclens_connectors::webhooks::NotificationCooldownTracker>>,
    pub tray_icon: Arc<Mutex<Option<tauri::tray::TrayIcon>>>,
    pub entity_rebuild_pending: Arc<AtomicBool>,
    pub auth_epoch: Arc<AtomicU64>,
    pub runtime_commit_gate: tokio::sync::Mutex<()>,
    pub ui_prefs_gate: tokio::sync::Mutex<()>,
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
    pub fn storage(&self) -> StorageEngine {
        self.storage_cell
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn pool(&self) -> DbPool {
        self.storage().pool
    }

    pub async fn swap_storage(&self, next: StorageEngine) {
        let old = {
            let mut guard = self.storage_cell.write().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *guard, next.clone())
        };
        old.shutdown().await;

        let is_postgres = matches!(next.pool, DbPool::Postgres(_));
        let (db_session_user, db_role_is_admin, db_role_is_tier2, can_write) = if is_postgres {
            let (user, is_adm, is_t2) =
                probe_postgres_session_identity_with_tier2(&next.pool).await;
            let cw = probe_can_write_admin_settings(&next.pool).await;
            (user, is_adm, is_t2, cw)
        } else {
            (None, false, false, true)
        };

        if let Ok(mut rbac) = self.rbac.lock() {
            rbac.shared_db_mode = is_postgres;
            rbac.db_session_user = db_session_user;
            rbac.db_role_is_admin = db_role_is_admin;
            rbac.db_role_is_tier2 = db_role_is_tier2;
            rbac.can_write_admin_settings = can_write;
            rbac.elevated_role = None;
            rbac.elevated_until = None;
        }
        crate::commands::role_elevation::sync_role_policy_flags_into_rbac(&self.rbac, &next.pool)
            .await;

        if let Err(err) =
            crate::hydration::rehydrate_state_from_storage(self, &next, None, true).await
        {
            eprintln!("[soclens] Snapshot rehydration after storage swap failed: {err}");
        }
    }

    pub fn emit_auth_state_changed(&self) {
        if let Ok(guard) = self.app_handle.lock() {
            if let Some(handle) = guard.as_ref() {
                let _ = tauri::Emitter::emit(handle, "auth:state_changed", serde_json::json!({}));
            }
        }
    }

    pub fn is_shared_db_mode(&self) -> bool {
        if matches!(self.pool(), DbPool::Postgres(_)) {
            return true;
        }
        self.rbac.lock().map(|r| r.shared_db_mode).unwrap_or(true)
    }

    pub fn current_auth_epoch(&self) -> u64 {
        self.auth_epoch.load(Ordering::SeqCst)
    }

    pub fn is_unlocked_at_epoch(&self, expected_epoch: u64) -> bool {
        self.auth.lock().is_ok_and(|a| {
            a.phase == crate::auth_state::AuthPhase::Unlocked
                && self.current_auth_epoch() == expected_epoch
        })
    }

    pub fn admin_key_clone(&self) -> Option<AdminSettingsKey> {
        self.admin_settings_key.lock().ok().and_then(|g| g.clone())
    }

    pub fn set_admin_settings_key_in_memory(&self, key: Option<AdminSettingsKey>) {
        if let Ok(mut guard) = self.admin_settings_key.lock() {
            *guard = key;
        }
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

    pub async fn commit_vault_master_key_at_epoch_async(
        &self,
        pass: &Zeroizing<String>,
        persist_keyring: bool,
        expected_epoch: u64,
    ) -> Result<(), String> {
        if !self.is_unlocked_at_epoch(expected_epoch) {
            return Err("Permission denied: workspace locked during vault save.".into());
        }
        if persist_keyring {
            persist_vault_master_key_to_keyring_async(pass.clone()).await;
        }
        let mut guard = self
            .vault_master_key
            .lock()
            .map_err(|e| format!("Vault master key lock poisoned: {e}"))?;
        if !self.is_unlocked_at_epoch(expected_epoch) {
            return Err("Permission denied: workspace locked during vault save.".into());
        }
        *guard = Some(pass.clone());
        Ok(())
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
        self.update_snapshot_if_unlocked_at_epoch(None, f)
    }

    pub fn update_snapshot_if_unlocked_at_epoch<R>(
        &self,
        expected_auth_epoch: Option<u64>,
        f: impl FnOnce(&mut RuntimeSnapshot) -> R,
    ) -> Result<R, String> {
        let mut guard = self
            .runtime_snapshot
            .write()
            .map_err(|e| format!("Runtime snapshot lock poisoned: {e}"))?;
        if let Some(epoch) = expected_auth_epoch {
            if !self.is_unlocked_at_epoch(epoch) {
                return Err("Permission denied: workspace locked during state update.".into());
            }
        }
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
        self.apply_pam_secrets_in_memory_guarded(fetched, allow_locked_pam_refs, None)
    }

    pub(crate) fn apply_pam_secrets_in_memory_guarded(
        &self,
        fetched: HashMap<String, String>,
        allow_locked_pam_refs: bool,
        expected_auth_epoch: Option<u64>,
    ) -> Result<usize, String> {
        let count = self.update_snapshot_if_unlocked_at_epoch(expected_auth_epoch, |snap| {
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
        if let Ok(mut guard) = self.swarm_models_cache.lock() {
            *guard = None;
        }
        self.invalidate_es_users_cache();
        self.invalidate_snow_hydration_cache();
        self.invalidate_integration_users_cache();
        self.invalidate_splunk_token_identity_cache();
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

    pub fn get_cached_integration_users(
        &self,
        key: &str,
    ) -> Option<soclens_connectors::user_directory::IntegrationUsersResponse> {
        let guard = self.integration_users_cache.lock().ok()?;
        let (cached_at, resp) = guard.get(key)?;
        if cached_at.elapsed() < Duration::from_secs(INTEGRATION_USERS_CACHE_TTL_SECS) {
            Some(resp.clone())
        } else {
            None
        }
    }

    pub fn set_cached_integration_users(
        &self,
        key: String,
        resp: soclens_connectors::user_directory::IntegrationUsersResponse,
    ) {
        if let Ok(mut guard) = self.integration_users_cache.lock() {
            if guard.len() >= 32 {
                guard.clear();
            }
            guard.insert(key, (Instant::now(), resp));
        }
    }

    pub fn invalidate_integration_users_cache(&self) {
        if let Ok(mut guard) = self.integration_users_cache.lock() {
            guard.clear();
        }
    }

    pub fn get_cached_splunk_token_identity(&self, key: &str) -> Option<String> {
        let guard = self.splunk_token_identity_cache.lock().ok()?;
        let (cached_at, username) = guard.get(key)?;
        if cached_at.elapsed() < Duration::from_secs(SPLUNK_TOKEN_IDENTITY_CACHE_TTL_SECS) {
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
            guard.insert(key, (Instant::now(), username));
        }
    }

    pub fn invalidate_splunk_token_identity_cache(&self) {
        if let Ok(mut guard) = self.splunk_token_identity_cache.lock() {
            guard.clear();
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
        let pool = self.pool();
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

    settings.allow_insecure_certs = match get("allow_insecure_certs") {
        Some(v) => v.eq_ignore_ascii_case("true") || v == "1",
        None => get("verify_ssl")
            .map(|v| v.eq_ignore_ascii_case("false") || v == "0")
            .unwrap_or(false),
    };
    let effective_verify = !settings.allow_insecure_certs;
    settings.splunk_base_url = get("splunk_host").unwrap_or("").to_string();
    settings.splunk_verify_ssl = if settings.allow_insecure_certs {
        false
    } else {
        get("splunk_verify_ssl")
            .map(|_| effective_verify)
            .unwrap_or(true)
    };
    settings.splunk_ca_bundle = get("ca_bundle")
        .or_else(|| get("splunk_ca_bundle"))
        .unwrap_or("")
        .to_string();
    settings.s1_base_url = get("s1_console_url").unwrap_or("").to_string();
    settings.s1_verify_ssl = if settings.allow_insecure_certs {
        false
    } else {
        get("s1_verify_ssl")
            .map(|_| effective_verify)
            .unwrap_or(true)
    };
    settings.rf_base_url = get("rf_base_url").unwrap_or("").to_string();
    settings.llm_provider = get("rf_llm_provider")
        .or_else(|| get("llm_provider"))
        .unwrap_or("")
        .to_string();
    settings.llm_model = get("rf_llm_model")
        .or_else(|| get("llm_model"))
        .unwrap_or("")
        .to_string();
    settings.llm_base_url = get("rf_llm_base_url")
        .or_else(|| get("llm_base_url"))
        .unwrap_or("")
        .to_string();
    settings.llm_bypass_proxy = get("llm_bypass_proxy")
        .map(|v| !v.eq_ignore_ascii_case("false") && v != "0")
        .unwrap_or(false);
    settings.copilot_transport = get("ms_copilot_auth_mode")
        .or_else(|| get("copilot_auth_mode"))
        .unwrap_or("")
        .to_string();
    settings.copilot_tenant_id = get("ms_copilot_tenant_id")
        .or_else(|| get("copilot_tenant_id"))
        .unwrap_or("")
        .to_string();
    settings.copilot_client_id = get("ms_copilot_client_id")
        .or_else(|| get("copilot_client_id"))
        .unwrap_or("")
        .to_string();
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
        "allow_insecure_certs",
        "verify_ssl",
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
        "llm_bypass_proxy",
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
        if let Some(val) = get(spec.key).or_else(|| {
            (spec.key == "rf_llm_reasoning_effort")
                .then(|| get("llm_reasoning_effort"))
                .flatten()
        }) {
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
    for (key, &val) in &profile_lc {
        if soclens_core::settings_specs::is_personal_profile_mapping_key(key)
            && !crate::commands::rbac::is_secret_store_key(key)
        {
            settings
                .custom_fields
                .insert(key.to_string(), val.to_string());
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

    let pool = state.pool();
    if state.is_shared_db_mode() {
        if is_caller_admin(state).unwrap_or(false) {
            audit_repo::set_kv_setting(&pool, "connector_settings", &settings_json)
                .await
                .map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let prefs_json = serde_json::to_string(&kv_prefs).map_err(|e| e.to_string())?;
    audit_repo::set_kv_setting(&pool, "connector_settings", &settings_json)
        .await
        .map_err(|e| e.to_string())?;
    audit_repo::set_kv_setting(&pool, "app_preferences", &prefs_json)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

impl AppState {
    /// Deferred cold-boot initialization: opens only a lightweight local SQLite boot handle
    /// with ZERO OS keyring reads, ZERO `settings.json`/`vault.enc.json` decryption,
    /// ZERO Postgres connections, and ZERO PAM hydration.
    pub async fn init() -> Result<Self, String> {
        let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        let workspace_dir = base.join("soclens").join("workspace");
        ensure_private_dir(&workspace_dir).map_err(|e| e.to_string())?;

        let settings_path_buf = soclens_secrets::settings_store::default_settings_path();
        let phase = detect_initial_auth_phase(&workspace_dir, &settings_path_buf);
        let unlock_mode = detect_initial_unlock_mode(&workspace_dir, &settings_path_buf);

        let storage =
            StorageEngine::connect_sqlite_with_options(&workspace_dir.join("soclens.db"), false)
                .await
                .map_err(|e| e.to_string())?;
        let events_tx = storage.events_tx.clone();

        let mut snapshot = RuntimeSnapshot::default();
        snapshot.recompute_effective();

        Ok(Self {
            workspace_dir,
            storage_cell: Arc::new(RwLock::new(storage)),
            events_tx,
            os_authenticator: Arc::new(NativeOsAuthenticator::new()),
            auth: Arc::new(Mutex::new(AuthRuntimeState::new(phase, unlock_mode))),
            app_handle: Arc::new(Mutex::new(None)),
            kill_switch: KillSwitchController::default(),
            runtime_snapshot: Arc::new(RwLock::new(Arc::new(snapshot))),
            settings_store: Arc::new(Mutex::new(SettingsStore::default())),
            settings_path: settings_path_buf.to_string_lossy().to_string(),
            encryption_summary: Arc::new(Mutex::new("Locked".to_string())),
            settings_load_error: Arc::new(Mutex::new(None)),
            vault_master_key: Arc::new(Mutex::new(None)),
            admin_settings_key: Arc::new(Mutex::new(None)),
            rbac: Arc::new(Mutex::new(RbacContext::for_local_sqlite())),
            extra_allowed_fs_roots: Arc::new(Mutex::new(Vec::new())),
            es_schema_cache: Arc::new(Mutex::new(None)),
            es_users_cache: Arc::new(Mutex::new(None)),
            snow_hydration_cache: Arc::new(Mutex::new(HashMap::new())),
            integration_users_cache: Arc::new(Mutex::new(HashMap::new())),
            splunk_token_identity_cache: Arc::new(Mutex::new(HashMap::new())),
            notification_cooldowns: Arc::new(Mutex::new(
                soclens_connectors::teams::NotificationCooldownTracker::new(),
            )),
            webhook_cooldowns: Arc::new(Mutex::new(
                soclens_connectors::webhooks::NotificationCooldownTracker::new(),
            )),
            tray_icon: Arc::new(Mutex::new(None)),
            entity_rebuild_pending: Arc::new(AtomicBool::new(false)),
            auth_epoch: Arc::new(AtomicU64::new(0)),
            runtime_commit_gate: tokio::sync::Mutex::new(()),
            ui_prefs_gate: tokio::sync::Mutex::new(()),
            swarm_cancel_tokens: Arc::new(Mutex::new(HashMap::new())),
            swarm_models_cache: Arc::new(Mutex::new(None)),
        })
    }
}

#[cfg(test)]
impl AppState {
    async fn build_test_state(
        workspace_dir: PathBuf,
        phase: AuthPhase,
        os_authenticator: Arc<dyn OsAuthenticator>,
        with_ephemeral_keys: bool,
    ) -> Self {
        std::fs::create_dir_all(&workspace_dir).unwrap();
        let storage = StorageEngine::connect_sqlite(&workspace_dir.join("test.db"))
            .await
            .unwrap();
        let events_tx = storage.events_tx.clone();
        let (vault_key, admin_key) = if with_ephemeral_keys {
            (
                Some(AdminSettingsKey::generate().to_base64()),
                Some(AdminSettingsKey::generate()),
            )
        } else {
            (None, None)
        };
        Self {
            workspace_dir: workspace_dir.clone(),
            storage_cell: Arc::new(RwLock::new(storage)),
            events_tx,
            os_authenticator,
            auth: Arc::new(Mutex::new(AuthRuntimeState::new(
                phase,
                UnlockMode::OsNative,
            ))),
            app_handle: Arc::new(Mutex::new(None)),
            kill_switch: KillSwitchController::default(),
            runtime_snapshot: Arc::new(RwLock::new(Arc::new(RuntimeSnapshot::default()))),
            settings_store: Arc::new(Mutex::new(SettingsStore::default())),
            settings_path: workspace_dir.join("settings.json").to_string_lossy().into(),
            encryption_summary: Arc::new(Mutex::new("test".into())),
            settings_load_error: Arc::new(Mutex::new(None)),
            vault_master_key: Arc::new(Mutex::new(vault_key)),
            admin_settings_key: Arc::new(Mutex::new(admin_key)),
            rbac: Arc::new(Mutex::new(RbacContext::for_local_sqlite())),
            extra_allowed_fs_roots: Arc::new(Mutex::new(Vec::new())),
            es_schema_cache: Arc::new(Mutex::new(None)),
            es_users_cache: Arc::new(Mutex::new(None)),
            snow_hydration_cache: Arc::new(Mutex::new(HashMap::new())),
            integration_users_cache: Arc::new(Mutex::new(HashMap::new())),
            splunk_token_identity_cache: Arc::new(Mutex::new(HashMap::new())),
            notification_cooldowns: Arc::new(Mutex::new(
                soclens_connectors::teams::NotificationCooldownTracker::new(),
            )),
            webhook_cooldowns: Arc::new(Mutex::new(
                soclens_connectors::webhooks::NotificationCooldownTracker::new(),
            )),
            tray_icon: Arc::new(Mutex::new(None)),
            entity_rebuild_pending: Arc::new(AtomicBool::new(false)),
            auth_epoch: Arc::new(AtomicU64::new(0)),
            runtime_commit_gate: tokio::sync::Mutex::new(()),
            ui_prefs_gate: tokio::sync::Mutex::new(()),
            swarm_cancel_tokens: Arc::new(Mutex::new(HashMap::new())),
            swarm_models_cache: Arc::new(Mutex::new(None)),
        }
    }

    pub async fn new_for_test(workspace_dir: PathBuf) -> Self {
        Self::build_test_state(
            workspace_dir,
            AuthPhase::Unlocked,
            Arc::new(StaticOsAuthenticator::always_ok()),
            true,
        )
        .await
    }

    pub async fn new_locked_for_test(
        workspace_dir: PathBuf,
        os_authenticator: Arc<dyn OsAuthenticator>,
    ) -> Self {
        Self::build_test_state(workspace_dir, AuthPhase::Locked, os_authenticator, false).await
    }

    pub async fn new_onboarding_for_test(
        workspace_dir: PathBuf,
        os_authenticator: Arc<dyn OsAuthenticator>,
    ) -> Self {
        Self::build_test_state(
            workspace_dir,
            AuthPhase::OnboardingRequired,
            os_authenticator,
            false,
        )
        .await
    }
}
