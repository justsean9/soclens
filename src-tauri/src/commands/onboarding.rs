//! First-run onboarding IPC commands (`probe_onboarding_database`, `complete_onboarding`,
//! `test_onboarding_integration_connection`, `test_onboarding_ai_connection`).

#[path = "onboarding_probes.rs"]
pub mod probes;

#[cfg(test)]
#[path = "onboarding_tests.rs"]
mod tests;

pub use probes::{
    OnboardingConnectionTestResult, OnboardingNetworkConfig, TestOnboardingAiPayload,
    TestOnboardingIntegrationPayload,
};

use crate::auth_state::{save_onboarding_state, AuthPhase, OnboardingStateFile, UnlockMode};
use crate::commands::chat_core::get_bootstrap_state_inner;
use crate::commands::rbac::{is_secret_store_key, redacted_audit_log, resolve_verified_identity};
use crate::commands::settings_store_guard::validate_notification_setting_value;
use crate::hydration::rehydrate_state_from_storage;
use crate::state::{
    format_postgres_connection_error, store_db_dsn_in_keyring_async, write_db_backend_kind_async,
    AppState,
};
use crate::state_persistence::{
    os_keyring_store_async, validate_postgres_dsn_with_insecure, ADMIN_KEYRING_ACCOUNT,
    VAULT_KEYRING_SERVICE,
};
use serde::Deserialize;
use soclens_connectors::http_client::{validate_ollama_base_url, validate_outbound_url};
use soclens_core::integrations::integration_meta;
use soclens_core::multi_instance::{
    canonicalize_integration_instances_json, integration_instance_secret_key,
    is_multi_instance_integration, validate_instance_slug, ConnectorInstanceMeta,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::{
    setting_scope_for_key, validate_verify_ssl_setting_value, SETTING_SCOPE_PERSONAL, SETTING_SPECS,
};
use soclens_core::timezone::validate_timezone;
use soclens_core::BootstrapState;
use soclens_secrets::local_vault::save_encrypted_secrets_zeroizing_async;
use soclens_secrets::settings_store::{
    default_local_keyfile_path, save_settings_to_path_async, KeystoreFallbackPolicy, SettingsStore,
};
use soclens_secrets::{hash_role_password, save_settings_with_passphrase_async};
use soclens_storage::role_passwords_repo::upsert_role_policy;
use soclens_storage::{
    admin_settings_repo, audit_repo, probe_postgres_onboarding_with_options, AdminSettingsKey,
    PostgresOnboardingProbe, StorageEngine,
};
use std::collections::HashMap;
use std::path::PathBuf;
use tauri::State;
use zeroize::{Zeroize, Zeroizing};

pub async fn probe_onboarding_database_inner(
    state: &AppState,
    postgres_url: String,
    allow_insecure_certs: Option<bool>,
) -> Result<PostgresOnboardingProbe, String> {
    probes::ensure_onboarding_or_unlocked_phase(state)?;
    let phase = state
        .auth
        .lock()
        .map_err(|_| "Auth state unavailable.".to_string())?
        .phase;
    let allow_insecure = if phase == AuthPhase::Unlocked {
        let effective_insecure = state
            .snapshot()
            .map(|s| s.settings.allow_insecure_certs_enabled())
            .unwrap_or(false);
        let is_admin = crate::commands::rbac::is_caller_admin(state).unwrap_or(false);
        if allow_insecure_certs == Some(true) && !is_admin && !effective_insecure {
            let actor = resolve_verified_identity(state)
                .map(|i| i.analyst_id)
                .unwrap_or_else(|_| "unknown".to_string());
            let _ = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "probe_onboarding_database",
                    "allow_insecure_certs",
                    "denied",
                    "Non-admin attempted to probe PostgreSQL with allow_insecure_certs=true",
                ),
            )
            .await;
            return Err(
                "Permission denied: administrator role is required to probe with allow_insecure_certs."
                    .to_string(),
            );
        }
        if is_admin {
            allow_insecure_certs.unwrap_or(effective_insecure)
        } else {
            effective_insecure
        }
    } else {
        allow_insecure_certs.unwrap_or(false)
    };
    let valid_dsn = validate_postgres_dsn_with_insecure(&postgres_url, allow_insecure)?;
    probe_postgres_onboarding_with_options(&valid_dsn, allow_insecure)
        .await
        .map_err(|e| format_postgres_connection_error(&e.to_string()))
}

#[tauri::command]
pub async fn probe_onboarding_database(
    state: State<'_, AppState>,
    postgres_url: String,
    allow_insecure_certs: Option<bool>,
) -> Result<PostgresOnboardingProbe, crate::ipc_error::IpcError> {
    probe_onboarding_database_inner(&state, postgres_url, allow_insecure_certs)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn test_onboarding_integration_connection(
    state: State<'_, AppState>,
    payload: TestOnboardingIntegrationPayload,
) -> Result<OnboardingConnectionTestResult, crate::ipc_error::IpcError> {
    probes::test_onboarding_integration_connection_inner(&state, payload)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn test_onboarding_ai_connection(
    state: State<'_, AppState>,
    payload: TestOnboardingAiPayload,
) -> Result<OnboardingConnectionTestResult, crate::ipc_error::IpcError> {
    probes::test_onboarding_ai_connection_inner(&state, payload)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OnboardingPamConfig {
    pub secret_provider: String,
    pub url: Option<String>,
    pub token: Option<String>,
}

impl Drop for OnboardingPamConfig {
    fn drop(&mut self) {
        if let Some(ref mut t) = self.token {
            t.zeroize();
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OnboardingInstanceEntry {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub settings: HashMap<String, String>,
    #[serde(default)]
    pub secrets: HashMap<String, String>,
}

impl Drop for OnboardingInstanceEntry {
    fn drop(&mut self) {
        for v in self.secrets.values_mut() {
            v.zeroize();
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OnboardingIntegrationEntry {
    pub integration_id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub instances: Vec<OnboardingInstanceEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OnboardingAiConfig {
    pub provider: String,
    pub model: Option<String>,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub reasoning_effort: Option<String>,
    pub copilot_auth_mode: Option<String>,
    pub copilot_tenant_id: Option<String>,
    pub copilot_client_id: Option<String>,
    pub copilot_client_secret: Option<String>,
}

impl Drop for OnboardingAiConfig {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.api_key {
            k.zeroize();
        }
        if let Some(ref mut s) = self.copilot_client_secret {
            s.zeroize();
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompleteOnboardingPayload {
    pub setup_mode: String,
    pub unlock_mode: UnlockMode,
    pub master_passphrase: Option<String>,
    pub postgres_url: Option<String>,
    #[serde(default)]
    pub seed_demo_alerts: bool,
    #[serde(default)]
    pub allow_insecure_certs: bool,
    pub admin_settings_key_b64: Option<String>,
    pub initial_admin_password: Option<String>,
    pub initial_tier2_password: Option<String>,
    pub role_session_ttl_minutes: Option<i32>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub network: Option<OnboardingNetworkConfig>,
    #[serde(default)]
    pub pam: Option<OnboardingPamConfig>,
    #[serde(default)]
    pub integrations: Vec<OnboardingIntegrationEntry>,
    #[serde(default, rename = "ai")]
    pub ai_config: Option<OnboardingAiConfig>,
    #[serde(default)]
    pub personal_overrides: HashMap<String, String>,
}

impl Drop for CompleteOnboardingPayload {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.master_passphrase {
            p.zeroize();
        }
        if let Some(ref mut p) = self.postgres_url {
            p.zeroize();
        }
        if let Some(ref mut p) = self.admin_settings_key_b64 {
            p.zeroize();
        }
        if let Some(ref mut p) = self.initial_admin_password {
            p.zeroize();
        }
        if let Some(ref mut p) = self.initial_tier2_password {
            p.zeroize();
        }
        for v in self.personal_overrides.values_mut() {
            v.zeroize();
        }
    }
}

fn is_pam_local_key(key: &str) -> bool {
    matches!(
        key,
        "secret_provider"
            | "vault_url"
            | "vault_token"
            | "onepassword_url"
            | "onepassword_token"
            | "bitwarden_url"
            | "bitwarden_token"
            | "tss_url"
            | "tss_access_token"
            | "akeyless_url"
            | "akeyless_token"
            | "vault_secret_map"
    )
}

fn populate_onboarding_settings_and_secrets(
    payload: &CompleteOnboardingPayload,
    prof: &mut HashMap<String, String>,
    vault_secrets: &mut HashMap<String, String>,
) -> Result<(), String> {
    if let Some(name) = payload
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        prof.insert("soclens_analyst_id".to_string(), name.to_string());
        prof.insert("display_name".to_string(), name.to_string());
    }
    if let Some(tz) = payload
        .timezone
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !validate_timezone(tz) {
            return Err(format!("Validation error: unknown IANA timezone `{tz}`."));
        }
        prof.insert("soclens_timezone".to_string(), tz.to_string());
    }

    let mut net_settings = soclens_core::ConnectorSettings::default();
    probes::apply_network_to_settings(payload.network.as_ref(), &mut net_settings)?;
    for (k, v) in net_settings.custom_fields {
        prof.insert(k, v);
    }
    if !net_settings.splunk_ca_bundle.is_empty() {
        prof.insert(
            "splunk_ca_bundle".to_string(),
            net_settings.splunk_ca_bundle,
        );
    }

    if let Some(ref pam) = payload.pam {
        let provider = pam.secret_provider.trim().to_ascii_lowercase();
        if !provider.is_empty() && provider != "none" {
            prof.insert("secret_provider".to_string(), provider.clone());
            let (url_key, tok_key) = match provider.as_str() {
                "vault" => ("vault_url", "vault_token"),
                "1password" => ("onepassword_url", "onepassword_token"),
                "bitwarden" => ("bitwarden_url", "bitwarden_token"),
                "secret_server" | "delinea" => ("tss_url", "tss_access_token"),
                "akeyless" => ("akeyless_url", "akeyless_token"),
                other => {
                    return Err(format!(
                        "Validation error: unsupported PAM provider `{other}`."
                    ));
                }
            };
            if let Some(url) = pam.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                validate_outbound_url(url).map_err(|e| format!("Invalid PAM URL: {e}"))?;
                prof.insert(url_key.to_string(), url.to_string());
            }
            if let Some(tok) = pam
                .token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                vault_secrets.insert(tok_key.to_string(), tok.to_string());
            }
        }
    }

    for entry in &payload.integrations {
        let integ_id = entry.integration_id.trim().to_ascii_lowercase();
        let Some(meta) = integration_meta(&integ_id) else {
            return Err(format!(
                "Validation error: unknown integration `{}`.",
                entry.integration_id
            ));
        };
        prof.insert(
            meta.enabled_key.to_string(),
            if entry.enabled { "true" } else { "false" }.to_string(),
        );

        let mut named_metas: Vec<ConnectorInstanceMeta> = Vec::new();
        for inst in &entry.instances {
            let raw_id = inst.id.trim();
            let is_primary = raw_id.is_empty() || raw_id.eq_ignore_ascii_case("default");
            if is_primary {
                for (k, v) in &inst.settings {
                    let k_lc = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    if k_lc.is_empty() || val.is_empty() {
                        continue;
                    }
                    if is_secret_store_key(&k_lc) {
                        return Err(format!(
                            "Validation error: secret key `{k_lc}` must be provided via secrets, not settings."
                        ));
                    }
                    validate_verify_ssl_setting_value(&k_lc, val)?;
                    validate_notification_setting_value(&k_lc, val)?;
                    if SETTING_SPECS
                        .iter()
                        .any(|s| s.key == k_lc && s.value_type == "url")
                    {
                        validate_outbound_url(val)
                            .map_err(|e| format!("Invalid URL for `{k_lc}`: {e}"))?;
                    }
                    prof.insert(k_lc, val.to_string());
                }
                for (k, v) in &inst.secrets {
                    let k_lc = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    if k_lc.is_empty() || val.is_empty() {
                        continue;
                    }
                    if !is_secret_store_key(&k_lc)
                        || !SETTING_SPECS
                            .iter()
                            .any(|s| s.category == integ_id && s.secret && s.key == k_lc)
                    {
                        return Err(format!(
                            "Validation error: `{k_lc}` is not a valid secret key for `{integ_id}`."
                        ));
                    }
                    vault_secrets.insert(k_lc, val.to_string());
                }
            } else {
                if !is_multi_instance_integration(&integ_id) {
                    return Err(format!(
                        "Validation error: integration `{integ_id}` does not support generic multi-instance entries."
                    ));
                }
                let slug = validate_instance_slug(raw_id)?;
                let mut clean_settings = HashMap::new();
                for (k, v) in &inst.settings {
                    let k_lc = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    if !k_lc.is_empty() && !val.is_empty() {
                        validate_verify_ssl_setting_value(&k_lc, val)?;
                        clean_settings.insert(k_lc, val.to_string());
                    }
                }
                named_metas.push(ConnectorInstanceMeta {
                    id: slug.clone(),
                    name: if inst.name.trim().is_empty() {
                        slug.clone()
                    } else {
                        inst.name.trim().to_string()
                    },
                    enabled: inst.enabled,
                    settings: clean_settings,
                });
                for (k, v) in &inst.secrets {
                    let k_lc = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    if k_lc.is_empty() || val.is_empty() {
                        continue;
                    }
                    if !SETTING_SPECS
                        .iter()
                        .any(|s| s.category == integ_id && s.secret && s.key == k_lc)
                    {
                        return Err(format!(
                            "Validation error: `{k_lc}` is not a valid secret key for `{integ_id}`."
                        ));
                    }
                    let vk = integration_instance_secret_key(&integ_id, &slug, &k_lc);
                    vault_secrets.insert(vk, val.to_string());
                }
            }
        }

        if !named_metas.is_empty() {
            let raw_json = serde_json::to_string(&named_metas).map_err(|e| e.to_string())?;
            let canonical = canonicalize_integration_instances_json(&integ_id, &raw_json)?;
            prof.insert(format!("{integ_id}_instances_json"), canonical);
        }
    }

    if let Some(ref ai) = payload.ai_config {
        let provider = soclens_ai::providers::normalize_ai_provider_id(&ai.provider);
        if !provider.is_empty() {
            prof.insert("rf_llm_provider".to_string(), provider.clone());
        }
        if let Some(m) = ai.model.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            prof.insert("rf_llm_model".to_string(), m.to_string());
        }
        if let Some(u) = ai
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if provider == "ollama" {
                validate_ollama_base_url(u).map_err(|e| format!("Invalid AI base URL: {e}"))?;
                prof.insert("ollama_base_url".to_string(), u.to_string());
                prof.insert("rf_llm_base_url".to_string(), u.to_string());
            } else if provider == "copilot_directline" {
                let normalized = soclens_ai::providers::validate_directline_base_url(u)
                    .map_err(|e| format!("Invalid Direct Line URL: {e}"))?;
                prof.insert("ms_copilot_directline_url".to_string(), normalized);
            } else if matches!(provider.as_str(), "openai" | "anthropic" | "gemini") {
                soclens_ai::providers::validate_provider_gateway_base_url(u)
                    .map_err(|e| format!("Invalid AI base URL: {e}"))?;
                prof.insert(format!("{provider}_base_url"), u.to_string());
                prof.insert("rf_llm_base_url".to_string(), u.to_string());
            } else {
                validate_outbound_url(u).map_err(|e| format!("Invalid AI base URL: {e}"))?;
                prof.insert("rf_llm_base_url".to_string(), u.to_string());
            }
        }
        if let Some(re) = ai
            .reasoning_effort
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            prof.insert("rf_llm_reasoning_effort".to_string(), re.to_string());
        }
        if let Some(cm) = ai
            .copilot_auth_mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            prof.insert("ms_copilot_auth_mode".to_string(), cm.to_string());
        }
        if let Some(tid) = ai
            .copilot_tenant_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            prof.insert("ms_copilot_tenant_id".to_string(), tid.to_string());
        }
        if let Some(cid) = ai
            .copilot_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            prof.insert("ms_copilot_client_id".to_string(), cid.to_string());
        }
        if let Some(cs) = ai
            .copilot_client_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            vault_secrets.insert("ms_copilot_client_secret".to_string(), cs.to_string());
        }
        if let Some(k) = ai
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let sec_key = match provider.as_str() {
                "ollama" => "ollama_api_key",
                "openai" => "openai_api_key",
                "gemini" => "gemini_api_key",
                "anthropic" => "anthropic_api_key",
                "copilot_directline" => "ms_copilot_directline_secret",
                "m365_copilot" | "copilot_studio" | "security_copilot" => "ms_copilot_bearer_token",
                _ => "rf_llm_api_key",
            };
            vault_secrets.insert(sec_key.to_string(), k.to_string());
        }
    }

    for (k, v) in &payload.personal_overrides {
        let k_lc = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if k_lc.is_empty() || val.is_empty() {
            continue;
        }
        if !is_secret_store_key(&k_lc) {
            return Err(format!(
                "Validation error: personal override `{k_lc}` must reference a secret key."
            ));
        }
        vault_secrets.insert(k_lc, val.to_string());
    }
    Ok(())
}

pub(crate) async fn reconcile_allow_insecure_certs_if_locked_false(
    state: &AppState,
    cached_pass: Option<&Zeroizing<String>>,
    pg_url_if_opened_insecure: Option<&Zeroizing<String>>,
    active_profile: &str,
    expected_epoch: u64,
) -> Result<(), String> {
    if state.current_auth_epoch() != expected_epoch {
        return Err("Workspace lock state changed before TLS reconciliation.".into());
    }
    let effective_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);
    if effective_insecure {
        return Ok(());
    }
    let needs_local_reconcile = {
        let st = state.settings_store.lock().map_err(|e| e.to_string())?;
        st.profiles
            .get(active_profile)
            .is_some_and(crate::state_persistence::resolve_allow_insecure_certs_from_profile)
    };
    if needs_local_reconcile {
        reconcile_team_join_allow_insecure_certs(state, cached_pass, expected_epoch).await?;
    }
    if let Some(url) = pg_url_if_opened_insecure {
        let verified_engine = StorageEngine::connect_postgres_with_tls_options(
            url,
            Some(state.events_tx.clone()),
            false,
            false,
        )
        .await
        .map_err(|e| format_postgres_connection_error(&e.to_string()))?;
        state
            .swap_storage_at_epoch(verified_engine, expected_epoch, false)
            .await?;
        if state.current_auth_epoch() != expected_epoch {
            return Err("Workspace lock state changed after TLS upgrade.".into());
        }
        let storage = state.storage();
        rehydrate_state_from_storage(state, &storage, Some(active_profile), false).await?;
    }
    Ok(())
}

pub(crate) async fn upgrade_postgres_tls_if_secured(
    state: &AppState,
    prev_allow_insecure: bool,
    next_allow_insecure: bool,
) -> Result<(), String> {
    if !(prev_allow_insecure
        && !next_allow_insecure
        && matches!(state.pool(), soclens_storage::DbPool::Postgres(_)))
    {
        return Ok(());
    }
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let profile_dsn = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let lookup_dsn = |m: &HashMap<String, String>| {
            crate::state_persistence::lookup_ci(m, "db_dsn")
                .or_else(|| crate::state_persistence::lookup_ci(m, "postgres_url"))
                .filter(|s| *s != "********" && !s.trim().is_empty())
                .map(|s| Zeroizing::new(s.to_string()))
        };
        store
            .profiles
            .get(&store.active_profile)
            .and_then(lookup_dsn)
            .or_else(|| store.profiles.values().find_map(lookup_dsn))
    };
    let pg_url = match profile_dsn {
        Some(dsn) => Some(dsn),
        None => crate::state::load_db_dsn_from_keyring_async().await,
    };
    if let Some(url) = pg_url {
        let verified_engine = StorageEngine::connect_postgres_with_tls_options(
            &url,
            Some(state.events_tx.clone()),
            false,
            false,
        )
        .await
        .map_err(|e| format_postgres_connection_error(&e.to_string()))?;
        state
            .swap_storage_at_epoch(verified_engine, start_epoch, true)
            .await?;
    }
    Ok(())
}

pub(crate) async fn reconcile_team_join_allow_insecure_certs(
    state: &AppState,
    cached_pass: Option<&Zeroizing<String>>,
    expected_epoch: u64,
) -> Result<(), String> {
    if state.current_auth_epoch() != expected_epoch {
        return Err("Workspace lock state changed before local TLS profile reconciliation.".into());
    }
    let effective_insecure = state
        .snapshot()
        .map(|s| s.settings.allow_insecure_certs_enabled())
        .unwrap_or(false);
    if effective_insecure {
        return Ok(());
    }
    let reconciled_store = {
        let mut st = state.settings_store.lock().map_err(|e| e.to_string())?;
        if state.current_auth_epoch() != expected_epoch {
            return Err("Workspace lock state changed before mutating settings_store.".into());
        }
        let active = st.active_profile.clone();
        let entry = st.profiles.entry(active).or_default();
        entry.retain(|k, _| {
            let kl = k.trim().to_ascii_lowercase();
            kl != "allow_insecure_certs" && kl != "verify_ssl"
        });
        entry.insert("allow_insecure_certs".to_string(), "false".to_string());
        st.clone()
    };
    if state.current_auth_epoch() != expected_epoch {
        return Err("Workspace lock state changed before persisting reconciled settings.".into());
    }
    let settings_path = PathBuf::from(&state.settings_path);
    let reconciled_summary = match cached_pass {
        Some(pw) => {
            save_settings_with_passphrase_async(reconciled_store, settings_path, pw.clone())
                .await
                .map_err(|e| redact_secrets(&e.to_string()))?
        }
        None => save_settings_to_path_async(
            reconciled_store,
            settings_path,
            default_local_keyfile_path(),
            KeystoreFallbackPolicy::FailClosed,
        )
        .await
        .map_err(|e| redact_secrets(&e.to_string()))?,
    };
    if let Ok(mut es) = state.encryption_summary.lock() {
        *es = reconciled_summary;
    }
    Ok(())
}

pub async fn complete_onboarding_inner(
    state: &AppState,
    payload: CompleteOnboardingPayload,
) -> Result<BootstrapState, String> {
    let _unlock_guard = state.unlock_gate.lock().await;
    let ob_epoch = {
        let auth = state
            .auth
            .lock()
            .map_err(|_| "Auth state unavailable.".to_string())?;
        if auth.phase != AuthPhase::OnboardingRequired {
            return Err("Onboarding has already been completed.".to_string());
        }
        state.current_auth_epoch()
    };

    let onboarding_file = OnboardingStateFile::new(payload.unlock_mode, &payload.setup_mode)?;
    let setup_mode = onboarding_file.setup_mode.as_str();
    let is_local_sqlite = setup_mode == "local_sqlite";

    let valid_dsn = if is_local_sqlite {
        None
    } else {
        let raw = payload
            .postgres_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "PostgreSQL DSN is required for team onboarding.".to_string())?;
        Some(Zeroizing::new(validate_postgres_dsn_with_insecure(
            raw,
            payload.allow_insecure_certs,
        )?))
    };

    let provided_admin_key = if let Some(raw_b64) = payload
        .admin_settings_key_b64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(AdminSettingsKey::from_base64(raw_b64).map_err(|e| e.to_string())?)
    } else {
        None
    };

    let mut store = SettingsStore::default();
    let mut vault_secrets: HashMap<String, String> = HashMap::new();
    let prof = store
        .profiles
        .entry(store.active_profile.clone())
        .or_default();
    populate_onboarding_settings_and_secrets(&payload, prof, &mut vault_secrets)?;

    let pass_for_mode = match payload.unlock_mode {
        UnlockMode::OsNative => {
            let os_auth = state.os_authenticator.clone();
            tokio::task::spawn_blocking(move || {
                os_auth.verify_local_user("Initialize SOCLens credential vault")
            })
            .await
            .map_err(|e| format!("OS authentication task failed: {e}"))?
            .map_err(|e| format!("Permission denied: {e}"))?;
            None
        }
        UnlockMode::MasterPassphrase => {
            let pw = payload
                .master_passphrase
                .as_deref()
                .map(str::trim)
                .filter(|s| s.chars().count() >= 12)
                .map(|s| Zeroizing::new(s.to_string()))
                .ok_or_else(|| "Master passphrase must be at least 12 characters.".to_string())?;
            Some(pw)
        }
    };

    let backend_kind = if valid_dsn.is_some() {
        "postgres"
    } else {
        "sqlite"
    };
    write_db_backend_kind_async(state.workspace_dir.clone(), backend_kind.into()).await?;

    prof.insert("db_backend".to_string(), backend_kind.to_string());
    prof.insert(
        "allow_insecure_certs".to_string(),
        payload.allow_insecure_certs.to_string(),
    );
    if let Some(ref dsn) = valid_dsn {
        prof.insert("db_dsn".to_string(), dsn.as_str().to_string());
        if payload.unlock_mode == UnlockMode::OsNative {
            if let Err(err) = store_db_dsn_in_keyring_async(dsn.clone()).await {
                eprintln!("[soclens] Keyring DSN mirror write failed: {err}");
            }
        }
    }

    let settings_path = PathBuf::from(&state.settings_path);
    let vault_path = state.workspace_dir.join("vault.enc.json");
    let zeroized_vault_secrets: HashMap<String, Zeroizing<String>> = vault_secrets
        .iter()
        .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
        .collect();
    let (enc_summary, vault_key, cached_pass) = match pass_for_mode {
        Some(pw) => {
            let summary =
                save_settings_with_passphrase_async(store.clone(), settings_path, pw.clone())
                    .await
                    .map_err(|e| redact_secrets(&e.to_string()))?;
            save_encrypted_secrets_zeroizing_async(
                vault_path,
                pw.clone(),
                "ws_default".to_string(),
                zeroized_vault_secrets,
            )
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?;
            (summary, pw.clone(), Some(pw))
        }
        None => {
            let summary = save_settings_to_path_async(
                store.clone(),
                settings_path,
                default_local_keyfile_path(),
                KeystoreFallbackPolicy::FailClosed,
            )
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?;
            let vk = state.resolve_vault_master_key_for_write_async(None).await?;
            if let Ok(mut g) = state.vault_master_key.lock() {
                *g = None;
            }
            save_encrypted_secrets_zeroizing_async(
                vault_path,
                vk.clone(),
                "ws_default".to_string(),
                zeroized_vault_secrets,
            )
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?;
            (summary, vk, None)
        }
    };

    let next_engine = if let Some(ref dsn) = valid_dsn {
        StorageEngine::connect_postgres_with_tls_options(
            dsn,
            Some(state.events_tx.clone()),
            false,
            payload.allow_insecure_certs,
        )
        .await
        .map_err(|e| format_postgres_connection_error(&e.to_string()))?
    } else {
        StorageEngine::connect_sqlite_with_options(
            &state.workspace_dir.join("soclens.db"),
            payload.seed_demo_alerts,
        )
        .await
        .map_err(|e| e.to_string())?
    };

    let admin_key = match provided_admin_key {
        Some(k) => Some(k),
        None if setup_mode == "team_admin" || is_local_sqlite => Some(AdminSettingsKey::generate()),
        None => None,
    };
    if let Some(ref k) = admin_key {
        let _ = os_keyring_store_async(
            VAULT_KEYRING_SERVICE.to_string(),
            ADMIN_KEYRING_ACCOUNT.to_string(),
            k.to_base64(),
        )
        .await;
    }

    if let Err(err) = state
        .swap_storage_at_epoch(next_engine, ob_epoch, false)
        .await
    {
        for v in vault_secrets.values_mut() {
            v.zeroize();
        }
        if state.current_auth_epoch() != ob_epoch {
            crate::commands::auth::perform_lock_workspace_sync(state);
        }
        return Err(err);
    }

    let commit_res: Result<(), String> = async {
        if state.current_auth_epoch() != ob_epoch {
            return Err("Onboarding state changed before committing secrets.".to_string());
        }
        state.set_admin_settings_key_in_memory(admin_key.clone());
        if let Ok(mut vk) = state.vault_master_key.lock() {
            *vk = Some(vault_key);
        }
        if let Ok(mut st) = state.settings_store.lock() {
            *st = store.clone();
        }
        if let Ok(mut es) = state.encryption_summary.lock() {
            *es = enc_summary;
        }
        if state.current_auth_epoch() != ob_epoch {
            return Err("Onboarding state changed while committing secrets.".to_string());
        }

        if setup_mode == "team_admin" {
            let ttl = payload
                .role_session_ttl_minutes
                .unwrap_or(60)
                .clamp(1, 1440);
            let actor = resolve_verified_identity(state)
                .map(|i| i.analyst_id)
                .unwrap_or_else(|_| "onboarding_admin".to_string());
            for (role_name, raw_pw) in [
                ("admin", payload.initial_admin_password.as_deref()),
                ("tier2", payload.initial_tier2_password.as_deref()),
            ] {
                if let Some(pw_str) = raw_pw.map(str::trim).filter(|s| !s.is_empty()) {
                    let pw_zero = Zeroizing::new(pw_str.to_string());
                    let hash =
                        tokio::task::spawn_blocking(move || hash_role_password(pw_zero.as_str()))
                            .await
                            .map_err(|e| format!("Role password hash task failed: {e}"))?
                            .map_err(|e| e.to_string())?;
                    upsert_role_policy(&state.pool(), role_name, &hash, true, ttl, &actor)
                        .await
                        .map_err(|e| e.to_string())?;
                }
            }
            if let Some(profile_map) = store.profiles.get(&store.active_profile) {
                for (k, v) in profile_map {
                    if matches!(k.as_str(), "db_dsn" | "db_backend" | "allow_insecure_certs")
                        || is_pam_local_key(k)
                        || setting_scope_for_key(k) == SETTING_SCOPE_PERSONAL
                    {
                        continue;
                    }
                    let cat = SETTING_SPECS
                        .iter()
                        .find(|s| s.key == k)
                        .map(|s| s.category);
                    admin_settings_repo::upsert_admin_controlled_setting_with_key(
                        &state.pool(),
                        Some(&store.active_profile),
                        k,
                        v,
                        cat,
                        Some(false),
                        Some(true),
                        &actor,
                        admin_key.as_ref(),
                    )
                    .await
                    .map_err(|e| redact_secrets(&e.to_string()))?;
                }
            }
            admin_settings_repo::upsert_admin_controlled_setting_with_key(
                &state.pool(),
                Some(&store.active_profile),
                "allow_insecure_certs",
                &payload.allow_insecure_certs.to_string(),
                Some("network"),
                Some(false),
                Some(true),
                &actor,
                admin_key.as_ref(),
            )
            .await
            .map_err(|e| {
                format!("Failed to persist allow_insecure_certs to admin_controlled_settings: {e}")
            })?;
            for (k, v) in &vault_secrets {
                if is_pam_local_key(k) {
                    continue;
                }
                let locked = setting_scope_for_key(k) != SETTING_SCOPE_PERSONAL;
                let cat = SETTING_SPECS
                    .iter()
                    .find(|s| s.key == k)
                    .map(|s| s.category);
                admin_settings_repo::upsert_admin_controlled_setting_with_key(
                    &state.pool(),
                    Some(&store.active_profile),
                    k,
                    v,
                    cat,
                    Some(true),
                    Some(locked),
                    &actor,
                    admin_key.as_ref(),
                )
                .await
                .map_err(|e| redact_secrets(&e.to_string()))?;
            }
            state.storage().emit_sync(
                "settings_updated",
                "settings",
                &store.active_profile,
                "default",
            );
        }

        save_onboarding_state(&state.workspace_dir, &onboarding_file)?;
        let storage = state.storage();
        let _ =
            rehydrate_state_from_storage(state, &storage, Some(&store.active_profile), false).await;
        if state.current_auth_epoch() != ob_epoch {
            return Err("Onboarding state changed during storage rehydration.".to_string());
        }

        if setup_mode == "team_join" && payload.allow_insecure_certs {
            reconcile_allow_insecure_certs_if_locked_false(
                state,
                cached_pass.as_ref(),
                valid_dsn.as_ref(),
                &store.active_profile,
                ob_epoch,
            )
            .await?;
        }

        let mut auth = state.auth.lock().map_err(|e| e.to_string())?;
        if auth.phase != AuthPhase::OnboardingRequired || state.current_auth_epoch() != ob_epoch {
            return Err("Onboarding state changed before completion; aborting.".to_string());
        }
        state
            .auth_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        auth.phase = AuthPhase::Unlocked;
        auth.unlock_mode = payload.unlock_mode;
        auth.settings_passphrase = cached_pass;
        auth.db_connection_error = None;
        auth.touch_activity();
        Ok(())
    }
    .await;
    for v in vault_secrets.values_mut() {
        v.zeroize();
    }
    if let Err(err) = commit_res {
        crate::commands::auth::perform_lock_workspace_sync(state);
        return Err(err);
    }

    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    state.emit_auth_state_changed();

    if let Ok(id) = resolve_verified_identity(state) {
        let _ = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &id.analyst_id,
                "onboarding_completed",
                setup_mode,
                "ok",
                &format!(
                    "Completed onboarding in `{setup_mode}` mode (allow_insecure_certs={})",
                    payload.allow_insecure_certs
                ),
            ),
        )
        .await;
    }

    get_bootstrap_state_inner(state).await
}

#[tauri::command]
pub async fn complete_onboarding(
    state: State<'_, AppState>,
    payload: CompleteOnboardingPayload,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    complete_onboarding_inner(&state, payload)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
