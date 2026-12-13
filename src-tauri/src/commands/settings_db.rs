//! Privileged kill-switch, workspace settings persistence, and database backend commands.

use crate::commands::chat_core::get_bootstrap_state_inner;
use crate::commands::rbac::{
    enforce_save_settings_rbac, is_dedicated_struct_or_pref_key, is_secret_store_key,
    redacted_audit_log, refresh_active_db_admin_rows, require_admin, secret_key_aliases,
};
use crate::commands::settings_store_guard::{
    canonicalize_profile_map, canonicalize_structured_json_setting,
    sync_runtime_settings_into_profile_map, validate_notification_setting_value,
};
use crate::hydration::{
    apply_effective_to_runtime, redact_connector_settings_with_db_rows,
    scrub_stale_pam_secrets_from_effective, sensitive_keys_from_db_rows, SECRET_KEY_PAIRS,
};
use crate::pam_auto::has_pam_ref_prefix;
use crate::secret_keys::{scrub_pam_maps_for_locked_rows, scrub_pam_maps_for_saved_keys};
use crate::state::{
    format_postgres_connection_error, load_db_dsn_from_keyring, persist_runtime_settings_kv,
    save_local_preferences, validate_postgres_dsn, write_db_backend_kind, AppState,
};
use serde::Deserialize;
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::{
    validate_verify_ssl_setting_value, TLS_VERIFICATION_REQUIRED_MSG,
};
use soclens_core::{AIPolicyConfig, AppPreferences, BootstrapState, ConnectorSettings, UiBranding};
use soclens_secrets::local_vault::{load_encrypted_secrets_async, save_encrypted_secrets_async};
use soclens_secrets::settings_store::{
    default_local_keyfile_path, save_settings_store_async, save_settings_to_path_async,
    KeystoreFallbackPolicy,
};
use soclens_storage::audit_repo;
use std::collections::{HashMap, HashSet};
use tauri::State;
use zeroize::{Zeroize, Zeroizing};

/// Apply a kill-switch state transition across in-memory controller, `AIPolicyConfig`,
/// persistent `ai_policy` KV store, `workspace:sync_event`, and redacted `ForensicAuditLog`.
pub async fn apply_kill_switch_state(
    state: &AppState,
    engaged: bool,
    actor: &str,
    origin: &str,
) -> Result<bool, String> {
    let _commit_guard = state.runtime_commit_gate.lock().await;
    state.kill_switch.set_engaged(engaged);
    crate::tray::update_tray_kill_switch(state, engaged);
    let policy_json = state.update_snapshot(|snap| {
        snap.policy.kill_switch_engaged = engaged;
        serde_json::to_string(&snap.policy).map_err(|e| e.to_string())
    })??;
    audit_repo::set_kv_setting(&state.storage.pool, "ai_policy", &policy_json)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage
        .emit_sync("policy_updated", "policy", "kill_switch", "default");
    let status = if engaged { "engaged" } else { "disengaged" };
    if let Err(err) = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            actor,
            "kill_switch_updated",
            "ai_policy",
            status,
            &format!("AI Kill Switch {status} via {origin}"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(engaged)
}

pub async fn set_kill_switch_inner(state: &AppState, engaged: bool) -> Result<bool, String> {
    let actor = require_admin(state, "set_kill_switch").await?;
    apply_kill_switch_state(state, engaged, &actor, "ipc").await
}

#[tauri::command]
pub async fn set_kill_switch(
    state: State<'_, AppState>,
    engaged: bool,
) -> Result<bool, crate::ipc_error::IpcError> {
    set_kill_switch_inner(&state, engaged)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveSettingsPayload {
    pub settings: ConnectorSettings,
    pub policy: AIPolicyConfig,
    pub preferences: AppPreferences,
    pub branding: UiBranding,
    pub secrets: Option<HashMap<String, String>>,
    #[serde(alias = "vault_passphrase")]
    pub vault_passphrase: Option<String>,
}

impl Drop for SaveSettingsPayload {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.vault_passphrase {
            p.zeroize();
        }
        if let Some(ref mut sec) = self.secrets {
            for v in sec.values_mut() {
                v.zeroize();
            }
        }
    }
}

struct ZeroizeSecretMap(HashMap<String, String>);

impl Drop for ZeroizeSecretMap {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

pub async fn save_settings_inner(
    state: &AppState,
    mut payload: SaveSettingsPayload,
) -> Result<BootstrapState, String> {
    let vault_passphrase = payload.vault_passphrase.take().map(Zeroizing::new);
    let db_rows = refresh_active_db_admin_rows(state).await?;

    let (actor, is_admin) = enforce_save_settings_rbac(state, &payload, &db_rows).await?;

    if !payload.settings.splunk_verify_ssl || !payload.settings.s1_verify_ssl {
        return Err(TLS_VERIFICATION_REQUIRED_MSG.into());
    }
    for (k, v) in &payload.settings.custom_fields {
        validate_verify_ssl_setting_value(k, v)?;
        validate_notification_setting_value(k, v)?;
    }
    for (k, v) in &payload.settings.custom_fields {
        let key_lc = k.trim().to_ascii_lowercase();
        let val_trim = v.trim();
        if is_secret_store_key(&key_lc)
            && !matches!(key_lc.as_str(), "db_dsn" | "postgres_url")
            && !val_trim.is_empty()
            && val_trim != "********"
        {
            return Err(format!(
                "Validation error: secret setting `{key_lc}` must be provided via secrets, not custom_fields."
            ));
        }
    }

    for special_key in [
        "grafana_instances_json",
        "salesforce_instances_json",
        "salesforce_api_url",
        "salesforce_login_url",
        "salesforce_web_base_url",
        "slack_targets_json",
        "teams_targets_json",
    ] {
        let count = payload
            .settings
            .custom_fields
            .keys()
            .filter(|k| k.trim().eq_ignore_ascii_case(special_key))
            .count();
        if count > 1 {
            return Err(format!(
                "Validation error: duplicate {special_key} keys are not permitted."
            ));
        }
    }

    let wt_entries: Vec<(&String, &String)> = payload
        .settings
        .custom_fields
        .iter()
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("webhook_targets_json"))
        .collect();
    if wt_entries.len() > 1 {
        return Err(
            "Validation error: duplicate webhook_targets_json keys are not permitted.".into(),
        );
    }
    let canonical_webhook_targets = match wt_entries.first() {
        Some((_, raw)) if !raw.trim().is_empty() => Some(
            soclens_connectors::webhooks::canonicalize_webhook_targets_json(raw.trim())
                .map_err(|e| format!("Validation error: {e}"))?,
        ),
        _ => None,
    };

    let wr_entries: Vec<(&String, &String)> = payload
        .settings
        .custom_fields
        .iter()
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("webhook_rules_json"))
        .collect();
    if wr_entries.len() > 1 {
        return Err(
            "Validation error: duplicate webhook_rules_json keys are not permitted.".into(),
        );
    }
    let canonical_webhook_rules = match wr_entries.first() {
        Some((_, raw)) if !raw.trim().is_empty() => {
            let rules = soclens_connectors::webhooks::validate_notification_rules_json(raw.trim())
                .map_err(|e| format!("Validation error: {e}"))?;
            if rules.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&rules).map_err(|e| e.to_string())?)
            }
        }
        _ => None,
    };

    let mut clean_settings = payload.settings.clone();
    clean_settings.custom_fields = canonicalize_profile_map(&clean_settings.custom_fields);
    for special_key in [
        "grafana_instances_json",
        "salesforce_instances_json",
        "salesforce_api_url",
        "salesforce_login_url",
        "salesforce_web_base_url",
        "slack_targets_json",
        "teams_targets_json",
    ] {
        if let Some(raw) = clean_settings.custom_fields.remove(special_key) {
            if let Some(canonical) = canonicalize_structured_json_setting(special_key, raw.trim())?
            {
                if !canonical.is_empty() {
                    clean_settings
                        .custom_fields
                        .insert(special_key.to_string(), canonical);
                }
            }
        }
    }
    clean_settings.custom_fields.remove("webhook_targets_json");
    if let Some(canonical) = canonical_webhook_targets.filter(|s| !s.is_empty()) {
        clean_settings
            .custom_fields
            .insert("webhook_targets_json".to_string(), canonical);
    }
    clean_settings.custom_fields.remove("webhook_rules_json");
    if let Some(canonical) = canonical_webhook_rules.filter(|s| !s.is_empty()) {
        clean_settings
            .custom_fields
            .insert("webhook_rules_json".to_string(), canonical);
    }

    if let Some(ref incoming_secrets) = payload.secrets {
        let wt_raw = clean_settings
            .custom_fields
            .get("webhook_targets_json")
            .map(String::as_str)
            .unwrap_or("");
        let wt_targets =
            soclens_connectors::webhooks::validate_webhook_targets_json(wt_raw).unwrap_or_default();
        for (k, v) in incoming_secrets {
            let trimmed = v.trim();
            if trimmed.is_empty() || trimmed == "********" || has_pam_ref_prefix(trimmed) {
                continue;
            }
            if let Some((target_id, "_url")) =
                crate::commands::rbac::parse_webhook_target_secret_key(k)
            {
                let meta = wt_targets.iter().find(|t| t.id == target_id);
                if meta.is_some_and(|t| {
                    !matches!(
                        t.auth_mode,
                        soclens_connectors::webhooks::WebhookAuthMode::SignedUrl
                    )
                }) {
                    return Err(format!(
                        "Validation error: `webhook_target_{target_id}_url` requires auth_mode 'signed_url'."
                    ));
                }
                let allow_priv = meta.is_some_and(|t| t.allow_private_network);
                let allow_http = meta.is_some_and(|t| t.allow_insecure_http);
                soclens_connectors::webhooks::validate_webhook_url(trimmed, allow_priv, allow_http)
                    .map_err(|e| format!("Validation error: {e}"))?;
            }
        }
    }

    clean_settings
        .custom_fields
        .retain(|k, _| !is_secret_store_key(k) && !is_dedicated_struct_or_pref_key(k));
    let sensitive_keys = sensitive_keys_from_db_rows(&db_rows);
    let mut clean_prefs = payload.preferences.clone();
    if !sensitive_keys.is_empty() {
        if let Ok(snap) = state.snapshot() {
            let cur_s = &snap.settings;
            let cur_p = &snap.preferences;
            for k in &sensitive_keys {
                if clean_settings
                    .custom_fields
                    .get(k)
                    .is_some_and(|v| v == "********")
                {
                    if let Some(prev) = cur_s
                        .custom_fields
                        .iter()
                        .find(|(ck, _)| ck.trim().eq_ignore_ascii_case(k))
                        .map(|(_, cv)| cv.clone())
                    {
                        clean_settings.custom_fields.insert(k.clone(), prev);
                    } else {
                        clean_settings.custom_fields.remove(k);
                    }
                }
            }
            let restore_field = |key: &str, dst: &mut String, cur_src: &str| {
                if sensitive_keys.contains(key) && dst.trim() == "********" {
                    *dst = cur_src.to_string();
                }
            };
            restore_field(
                "splunk_host",
                &mut clean_settings.splunk_base_url,
                &cur_s.splunk_base_url,
            );
            restore_field(
                "ca_bundle",
                &mut clean_settings.splunk_ca_bundle,
                &cur_s.splunk_ca_bundle,
            );
            restore_field(
                "splunk_ca_bundle",
                &mut clean_settings.splunk_ca_bundle,
                &cur_s.splunk_ca_bundle,
            );
            restore_field(
                "s1_console_url",
                &mut clean_settings.s1_base_url,
                &cur_s.s1_base_url,
            );
            restore_field(
                "rf_base_url",
                &mut clean_settings.rf_base_url,
                &cur_s.rf_base_url,
            );
            restore_field(
                "rf_llm_provider",
                &mut clean_settings.llm_provider,
                &cur_s.llm_provider,
            );
            restore_field(
                "rf_llm_model",
                &mut clean_settings.llm_model,
                &cur_s.llm_model,
            );
            restore_field(
                "rf_llm_base_url",
                &mut clean_settings.llm_base_url,
                &cur_s.llm_base_url,
            );
            restore_field(
                "ms_copilot_auth_mode",
                &mut clean_settings.copilot_transport,
                &cur_s.copilot_transport,
            );
            restore_field(
                "ms_copilot_tenant_id",
                &mut clean_settings.copilot_tenant_id,
                &cur_s.copilot_tenant_id,
            );
            restore_field(
                "ms_copilot_client_id",
                &mut clean_settings.copilot_client_id,
                &cur_s.copilot_client_id,
            );
            restore_field(
                "secret_provider",
                &mut clean_settings.pam_provider,
                &cur_s.pam_provider,
            );
            for uk in [
                "vault_url",
                "onepassword_url",
                "bitwarden_url",
                "tss_url",
                "akeyless_url",
            ] {
                restore_field(uk, &mut clean_settings.pam_url, &cur_s.pam_url);
            }
            if sensitive_keys.contains("soclens_timezone")
                && clean_prefs.timezone.trim() == "********"
            {
                clean_prefs.timezone = cur_p.timezone.clone();
            }
            if sensitive_keys.contains("soclens_analyst_id")
                && clean_prefs.manual_analyst_id.as_deref().map(str::trim) == Some("********")
            {
                clean_prefs.manual_analyst_id = cur_p.manual_analyst_id.clone();
            }
        }
    }
    for (field_name, val) in [
        ("splunk_host", clean_settings.splunk_base_url.as_str()),
        ("ca_bundle", clean_settings.splunk_ca_bundle.as_str()),
        ("s1_console_url", clean_settings.s1_base_url.as_str()),
        ("rf_base_url", clean_settings.rf_base_url.as_str()),
        ("rf_llm_provider", clean_settings.llm_provider.as_str()),
        ("rf_llm_model", clean_settings.llm_model.as_str()),
        ("rf_llm_base_url", clean_settings.llm_base_url.as_str()),
        (
            "ms_copilot_auth_mode",
            clean_settings.copilot_transport.as_str(),
        ),
        (
            "ms_copilot_tenant_id",
            clean_settings.copilot_tenant_id.as_str(),
        ),
        (
            "ms_copilot_client_id",
            clean_settings.copilot_client_id.as_str(),
        ),
        ("secret_provider", clean_settings.pam_provider.as_str()),
        ("pam_url", clean_settings.pam_url.as_str()),
        ("soclens_timezone", clean_prefs.timezone.as_str()),
        (
            "soclens_analyst_id",
            clean_prefs.manual_analyst_id.as_deref().unwrap_or(""),
        ),
    ] {
        if val.trim() == "********" {
            return Err(format!(
                "Validation error: masked placeholder '********' cannot overwrite non-sensitive `{field_name}` setting."
            ));
        }
    }
    let mut cf_keys: Vec<(&String, &String)> = clean_settings.custom_fields.iter().collect();
    cf_keys.sort_by_key(|(k, _)| *k);
    for (k, v) in cf_keys {
        if v.trim() == "********" {
            return Err(format!(
                "Validation error: masked placeholder '********' cannot overwrite non-sensitive setting `{k}`."
            ));
        }
    }

    // Fail closed if any required runtime state lock is poisoned BEFORE writing vault/local files.
    if state.runtime_snapshot.is_poisoned() || state.settings_store.is_poisoned() {
        return Err("Permission denied: runtime state unavailable.".into());
    }

    // Persist encrypted vault secrets BEFORE mutating runtime state so a missing keyring/passphrase
    // fails closed cleanly without leaving partial state.
    let mut vault_rotated_keys: Vec<String> = Vec::new();
    if let Some(new_secrets) = payload.secrets.take().map(ZeroizeSecretMap) {
        let mut updates: Vec<(String, Zeroizing<String>)> = Vec::new();
        let mut entries: Vec<(&String, &String)> = new_secrets.0.iter().collect();
        entries.sort_by_key(|(k, _)| *k);
        for (k, v) in entries {
            let key = k.trim().to_ascii_lowercase();
            let val = Zeroizing::new(v.trim().to_string());
            if !key.is_empty()
                && !val.is_empty()
                && val.as_str() != "********"
                && !has_pam_ref_prefix(&val)
            {
                updates.push((key, val));
            }
        }
        if !updates.is_empty() {
            let vault_path = state.workspace_dir.join("vault.enc.json");
            let (pass, persist_passphrase, initial_candidate) = if vault_path.is_file() {
                let (cand_pass, persist) = match vault_passphrase
                    .as_deref()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => (Zeroizing::new(raw.to_string()), true),
                    None => (
                        state.vault_master_key_for_read_async().await.ok_or_else(|| {
                            "Existing vault is locked; provide your master passphrase to update secrets."
                                .to_string()
                        })?,
                        false,
                    ),
                };
                let loaded = load_encrypted_secrets_async(
                    vault_path.clone(),
                    cand_pass.clone(),
                    "ws_default".to_string(),
                )
                .await
                .map_err(|e| {
                    format!(
                        "Failed to unlock existing vault: {}",
                        redact_secrets(&e.to_string())
                    )
                })?;
                let filtered: HashMap<String, String> = loaded
                    .into_iter()
                    .filter_map(|(k, v)| {
                        let klc = k.trim().to_ascii_lowercase();
                        let val = v.trim();
                        (!klc.is_empty() && !val.is_empty() && !has_pam_ref_prefix(val))
                            .then(|| (klc, val.to_string()))
                    })
                    .collect();
                (cand_pass, persist, filtered)
            } else {
                let (cand_pass, persist) = state
                    .peek_vault_master_key_for_new_vault_async(
                        vault_passphrase.as_deref().map(|s| s.as_str().to_string()),
                    )
                    .await?;
                let snap = state.snapshot()?;
                let guard = &snap.secrets;
                let src_guard = &snap.secret_sources;
                let initial = guard
                    .iter()
                    .filter(|(k, _)| {
                        let kl = k.trim().to_ascii_lowercase();
                        let non_vault_src = [kl.as_str()]
                            .into_iter()
                            .chain(secret_key_aliases(&kl))
                            .any(|alias| {
                                matches!(
                                    src_guard.get(alias).map(String::as_str),
                                    Some("pam" | "pam_ref" | "db_admin" | "settings_file")
                                )
                            });
                        let supplied_by_db = db_rows.iter().any(|r| {
                            let rk = r.key.trim().to_ascii_lowercase();
                            !r.value_text.trim().is_empty()
                                && (rk == kl
                                    || secret_key_aliases(&kl)
                                        .into_iter()
                                        .any(|a| a.eq_ignore_ascii_case(&rk)))
                        });
                        !non_vault_src && !supplied_by_db
                    })
                    .map(|(k, v)| (k.clone(), v.as_str().to_string()))
                    .collect::<HashMap<String, String>>();
                (cand_pass, persist, initial)
            };
            let mut candidate = ZeroizeSecretMap(initial_candidate);
            let mut updated_keys = Vec::with_capacity(updates.len());
            for (key, val) in updates {
                candidate
                    .0
                    .retain(|ck, _| !ck.trim().eq_ignore_ascii_case(&key));
                for alias in secret_key_aliases(&key) {
                    candidate
                        .0
                        .retain(|ck, _| !ck.trim().eq_ignore_ascii_case(alias));
                }
                updated_keys.push(key.clone());
                candidate.0.insert(key, val.as_str().to_string());
            }
            save_encrypted_secrets_async(
                vault_path,
                pass.clone(),
                "ws_default".to_string(),
                candidate.0.clone(),
            )
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?;
            state
                .commit_vault_master_key_async(&pass, persist_passphrase)
                .await;

            state.update_snapshot(|snap| {
                let guard = &mut snap.secrets;
                let src_guard = &mut snap.secret_sources;
                for k in &updated_keys {
                    if let Some(v) = candidate.0.get(k) {
                        guard.retain(|sk, _| !sk.trim().eq_ignore_ascii_case(k));
                        src_guard.retain(|sk, _| !sk.trim().eq_ignore_ascii_case(k));
                        vault_rotated_keys.push(k.clone());
                        for alias in secret_key_aliases(k) {
                            guard.retain(|sk, _| !sk.trim().eq_ignore_ascii_case(alias));
                            src_guard.retain(|sk, _| !sk.trim().eq_ignore_ascii_case(alias));
                            vault_rotated_keys.push(alias.to_ascii_lowercase());
                        }
                        let mut runtime_keys: Vec<&str> = SECRET_KEY_PAIRS
                            .iter()
                            .filter(|(spec, _)| *spec == k)
                            .map(|(_, runtime)| *runtime)
                            .collect();
                        let mut spec_key_match: Option<&str> = SECRET_KEY_PAIRS
                            .iter()
                            .find(|(spec, runtime)| *spec == k || *runtime == k)
                            .map(|(spec, _)| *spec);
                        if k == "rf_llm_api_key" || k == "llm_api_key" {
                            runtime_keys.push("rf_llm_api_key");
                            runtime_keys.push("llm_api_key");
                            spec_key_match = Some("rf_llm_api_key");
                        }
                        if runtime_keys.is_empty() {
                            guard.insert(k.clone(), Zeroizing::new(v.clone()));
                        } else {
                            for rk in runtime_keys {
                                guard.insert(rk.to_string(), Zeroizing::new(v.clone()));
                            }
                        }
                        let src_key = spec_key_match.unwrap_or(k.as_str()).to_string();
                        src_guard.insert(src_key, "vault".to_string());
                    }
                }
                scrub_pam_maps_for_saved_keys(
                    &updated_keys,
                    &db_rows,
                    &mut snap.pam_secrets,
                    &mut snap.secret_sources,
                );
            })?;
        }
    }

    state.update_snapshot(|snap| {
        snap.settings = clean_settings.clone();
    })?;
    let (stale_removed, next_store, out_map) = {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let active = if store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            store.active_profile.clone()
        };
        let entry = store.profiles.entry(active).or_default();
        sync_runtime_settings_into_profile_map(
            entry,
            &clean_settings,
            &clean_prefs,
            &db_rows,
            is_admin,
        );
        // Remove stale settings_store secret copies (case-insensitively) whenever save_settings
        // rotates those secrets into vault.enc.json so local_profile cannot shadow vault.
        let rotated_set: HashSet<String> = vault_rotated_keys.into_iter().collect();
        let mut stale_removed = false;
        if !rotated_set.is_empty() {
            entry.retain(|k, _| {
                let kl = k.trim().to_ascii_lowercase();
                if rotated_set.contains(&kl) {
                    stale_removed = true;
                    false
                } else {
                    true
                }
            });
        }
        let out_map = entry.clone();
        (stale_removed, store.clone(), out_map)
    };
    let active_profile_map = out_map;
    if stale_removed && !state.settings_path.trim().is_empty() {
        let sp = std::path::PathBuf::from(&state.settings_path);
        if sp.is_file() {
            let summary = save_settings_to_path_async(
                next_store,
                sp,
                default_local_keyfile_path(),
                KeystoreFallbackPolicy::FailClosed,
            )
            .await
            .map_err(|e| {
                redact_secrets(&format!(
                    "Failed to remove stale secrets from settings store: {e}"
                ))
            })?;
            if let Ok(mut es) = state.encryption_summary.lock() {
                *es = summary;
            }
        }
    }
    state.invalidate_es_schema_cache();
    if is_admin {
        state
            .kill_switch
            .set_engaged(payload.policy.kill_switch_engaged);
    }

    // Re-apply authoritative DB policy rows over runtime state so newly locked DB values
    // cannot be shadowed by stale in-memory state in shared DB mode.
    let (eff, effective_prefs) = state.update_snapshot(|snap| {
        if is_admin {
            snap.policy = payload.policy.clone();
            snap.branding = payload.branding.clone();
        }
        snap.preferences = clean_prefs.clone();
        let mut sec_plain: HashMap<String, String> = snap
            .secrets
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().to_string()))
            .collect();
        let eff = apply_effective_to_runtime(
            &active_profile_map,
            &db_rows,
            &[],
            &mut snap.settings,
            &mut sec_plain,
            &mut snap.secret_sources,
            &mut snap.preferences,
            &mut snap.policy,
        );
        snap.secrets = sec_plain
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect();
        scrub_pam_maps_for_locked_rows(&db_rows, &mut snap.pam_secrets, &mut snap.secret_sources);
        clean_settings = snap.settings.clone();
        (eff, snap.preferences.clone())
    })?;
    scrub_stale_pam_secrets_from_effective(state, &db_rows, &eff);

    // Per-user preferences are always persisted locally; shared Postgres `app_preferences` is never overwritten.
    save_local_preferences(&state.workspace_dir, &effective_prefs)?;

    let mut kv_settings = clean_settings.clone();
    let mut kv_prefs = effective_prefs.clone();
    redact_connector_settings_with_db_rows(&mut kv_settings, Some(&mut kv_prefs), &db_rows, true);

    let is_shared = state.is_shared_db_mode();
    if !is_shared {
        audit_repo::set_kv_setting(
            &state.storage.pool,
            "connector_settings",
            &serde_json::to_string(&kv_settings).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
        audit_repo::set_kv_setting(
            &state.storage.pool,
            "app_preferences",
            &serde_json::to_string(&kv_prefs).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
    } else if is_admin {
        audit_repo::set_kv_setting(
            &state.storage.pool,
            "connector_settings",
            &serde_json::to_string(&kv_settings).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    if is_admin {
        payload.policy.normalize_manual_only();
        audit_repo::set_kv_setting(
            &state.storage.pool,
            "ai_policy",
            &serde_json::to_string(&payload.policy).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
        audit_repo::set_kv_setting(
            &state.storage.pool,
            "ui_branding",
            &serde_json::to_string(&payload.branding).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
    }

    if let Err(err) = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "settings_saved",
            "workspace_settings",
            "ok",
            &format!(
                "Saved settings (admin={is_admin}, shared_db={is_shared}, kill_switch={})",
                state.kill_switch.is_engaged()
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    get_bootstrap_state_inner(state).await
}

#[tauri::command]
pub async fn save_settings(
    state: State<'_, AppState>,
    payload: SaveSettingsPayload,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    save_settings_inner(&state, payload)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn test_database_connection_impl_zeroizing(
    postgres_url: Option<Zeroizing<String>>,
    db_backend: Option<String>,
) -> serde_json::Value {
    let backend = db_backend
        .as_deref()
        .map(str::trim)
        .map(str::to_lowercase)
        .unwrap_or_default();
    let cleaned = postgres_url
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "********");

    if backend == "sqlite" || (cleaned.is_none() && backend != "postgres") {
        return serde_json::json!({
            "ok": true,
            "dialect": "sqlite",
            "detail": "Local-first SQLite backend ready.",
        });
    }
    let Some(raw_url) = cleaned else {
        return serde_json::json!({
            "ok": false,
            "dialect": "postgres",
            "detail": "PostgreSQL DSN is required when db_backend is postgres.",
        });
    };
    let valid_url = match validate_postgres_dsn(raw_url) {
        Ok(u) => Zeroizing::new(u),
        Err(msg) => {
            return serde_json::json!({
                "ok": false,
                "dialect": "postgres",
                "detail": msg,
            });
        }
    };
    match soclens_storage::test_postgres_connection(&valid_url).await {
        Ok(()) => serde_json::json!({
            "ok": true,
            "dialect": "postgres",
            "detail": "PostgreSQL connection verified (TLS & query probe ready).",
        }),
        Err(e) => serde_json::json!({
            "ok": false,
            "dialect": "postgres",
            "detail": format_postgres_connection_error(&format!("PostgreSQL connection failed: {e}")),
        }),
    }
}

pub async fn test_database_connection_impl(
    postgres_url: Option<String>,
    db_backend: Option<String>,
) -> serde_json::Value {
    test_database_connection_impl_zeroizing(postgres_url.map(Zeroizing::new), db_backend).await
}

pub async fn test_database_connection_with_state(
    state: &AppState,
    postgres_url: Option<String>,
    db_backend: Option<String>,
) -> Result<serde_json::Value, String> {
    let actor = require_admin(state, "test_database_connection").await?;
    let active_map = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        canonicalize_profile_map(
            &store
                .profiles
                .get(&store.active_profile)
                .cloned()
                .unwrap_or_default(),
        )
    };
    let eff_backend = db_backend
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .or_else(|| {
            crate::state_persistence::lookup_ci(&active_map, "db_backend").map(str::to_lowercase)
        })
        .unwrap_or_default();

    let provided_url = postgres_url
        .map(|raw| Zeroizing::new(raw.trim().to_string()))
        .filter(|s| !s.is_empty() && s.as_str() != "********");

    let eff_url = if provided_url.is_some() {
        provided_url
    } else if eff_backend == "postgres" {
        crate::state_persistence::lookup_ci(&active_map, "db_dsn")
            .filter(|s| *s != "********")
            .map(|s| Zeroizing::new(s.to_string()))
            .or_else(load_db_dsn_from_keyring)
    } else {
        None
    };

    let result = test_database_connection_impl_zeroizing(eff_url, Some(eff_backend)).await;
    let ok = result.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let dialect = result
        .get("dialect")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let detail = result.get("detail").and_then(|v| v.as_str()).unwrap_or("");
    if let Err(err) = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "database_connection_tested",
            dialect,
            if ok { "ok" } else { "error" },
            detail,
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(result)
}

#[tauri::command]
pub async fn test_database_connection(
    state: State<'_, AppState>,
    postgres_url: Option<String>,
    db_backend: Option<String>,
) -> Result<serde_json::Value, crate::ipc_error::IpcError> {
    test_database_connection_with_state(&state, postgres_url, db_backend)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn configure_database_backend_inner(
    state: &AppState,
    postgres_url: Option<String>,
    persist_settings_file: bool,
) -> Result<String, String> {
    let actor = require_admin(state, "configure_database_backend").await?;
    if postgres_url.as_deref().map(str::trim) == Some("********") {
        return Err(
            "Enter a valid PostgreSQL connection string or clear the URL to switch to SQLite."
                .into(),
        );
    }
    let cleaned = postgres_url
        .map(|s| Zeroizing::new(s.trim().to_string()))
        .filter(|s| !s.is_empty());
    let valid_url = if let Some(url) = &cleaned {
        let parsed = Zeroizing::new(validate_postgres_dsn(url)?);
        soclens_storage::test_postgres_connection(&parsed)
            .await
            .map_err(|e| {
                format_postgres_connection_error(&format!("PostgreSQL connection test failed: {e}"))
            })?;
        Some(parsed)
    } else {
        None
    };

    let backend_val = if valid_url.is_some() {
        "postgres"
    } else {
        "sqlite"
    };

    // Preflight all target mutexes in canonical order BEFORE mutating keyring, disk, or runtime state.
    let (next_store, next_settings) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let _es = state.encryption_summary.lock().map_err(|e| e.to_string())?;
        let snap = state.snapshot()?;
        let s = &snap.settings;

        let mut next_store = store.clone();
        let active = next_store.active_profile.clone();
        let entry = next_store.profiles.entry(active).or_default();
        entry.retain(|k, _| {
            !matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "db_backend" | "db_dsn" | "postgres_url"
            )
        });
        entry.insert("db_backend".into(), backend_val.into());
        if let Some(url) = &valid_url {
            entry.insert("db_dsn".into(), url.as_str().to_string());
        }

        let mut next_settings = s.clone();
        next_settings.custom_fields.retain(|k, _| {
            !matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "db_backend" | "db_dsn" | "postgres_url"
            )
        });
        next_settings
            .custom_fields
            .insert("db_backend".into(), backend_val.into());
        (next_store, next_settings)
    };

    // Persist ONLY non-secret backend metadata to db_backend.json (never plaintext DSN).
    write_db_backend_kind(&state.workspace_dir, backend_val)?;
    let new_summary = if persist_settings_file {
        Some(
            save_settings_store_async(next_store.clone())
                .await
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    if let Some(url) = &valid_url {
        crate::state::store_db_dsn_in_keyring_async(url.clone()).await;
    }

    {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let mut es = state.encryption_summary.lock().map_err(|e| e.to_string())?;
        *store = next_store;
        if let Some(summary) = new_summary {
            *es = summary;
        }
    }
    state.update_snapshot(|snap| {
        snap.settings = next_settings;
    })?;
    let _ = persist_runtime_settings_kv(state).await;
    if let Err(err) = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "database_backend_configured",
            backend_val,
            "ok",
            &format!("Configured database backend selector to `{backend_val}`"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    Ok(if cleaned.is_some() {
        "PostgreSQL verified & saved (restart SOCLens to switch active pool).".into()
    } else {
        "Reverted to local-first SQLite backend.".into()
    })
}

#[tauri::command]
pub async fn configure_database_backend(
    state: State<'_, AppState>,
    postgres_url: Option<String>,
) -> Result<String, crate::ipc_error::IpcError> {
    configure_database_backend_inner(&state, postgres_url, true)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
