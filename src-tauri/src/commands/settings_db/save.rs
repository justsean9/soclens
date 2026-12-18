use super::{SaveSettingsPayload, ZeroizeSecretMap};
use crate::commands::auth::{ensure_still_unlocked_at_epoch, require_unlocked_epoch};
use crate::commands::chat_core::get_bootstrap_state_inner;
use crate::commands::rbac::{
    enforce_save_settings_rbac, is_dedicated_struct_or_pref_key, is_secret_store_key,
    redacted_audit_log, refresh_active_db_admin_rows, secret_key_aliases,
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
use crate::state::{save_local_preferences_async, AppState};
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::{
    validate_allow_insecure_certs_value, validate_verify_ssl_setting_value,
};
use soclens_core::BootstrapState;
use soclens_secrets::local_vault::{load_encrypted_secrets_async, save_encrypted_secrets_async};
use soclens_storage::audit_repo;
use std::collections::{HashMap, HashSet};
use zeroize::Zeroizing;

pub async fn save_settings_inner(
    state: &AppState,
    mut payload: SaveSettingsPayload,
) -> Result<BootstrapState, String> {
    let auth_epoch = require_unlocked_epoch(state)?;
    let vault_passphrase = payload.vault_passphrase.take().map(Zeroizing::new);
    let db_rows = refresh_active_db_admin_rows(state).await?;
    ensure_still_unlocked_at_epoch(state, auth_epoch)?;

    let (prev_allow_insecure, prev_policy_json, prev_branding_json) = state
        .snapshot()
        .map(|s| {
            (
                s.settings.allow_insecure_certs_enabled(),
                serde_json::to_string(&s.policy).ok(),
                serde_json::to_string(&s.branding).ok(),
            )
        })
        .unwrap_or((false, None, None));
    let (actor, is_admin) = enforce_save_settings_rbac(state, &payload, &db_rows).await?;

    for (k, v) in &payload.settings.custom_fields {
        validate_allow_insecure_certs_value(k, v)?;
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

    let mut multi_instance_json_keys: Vec<String> =
        soclens_core::multi_instance::MULTI_INSTANCE_INTEGRATIONS
            .iter()
            .filter_map(|id| soclens_core::multi_instance::instances_json_setting_key(id))
            .collect();
    for special_key in [
        "grafana_instances_json",
        "salesforce_instances_json",
        "salesforce_api_url",
        "salesforce_login_url",
        "salesforce_web_base_url",
        "slack_targets_json",
        "teams_targets_json",
    ]
    .into_iter()
    .map(str::to_string)
    .chain(multi_instance_json_keys.iter().cloned())
    {
        let count = payload
            .settings
            .custom_fields
            .keys()
            .filter(|k| k.trim().eq_ignore_ascii_case(&special_key))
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
    ]
    .into_iter()
    .map(str::to_string)
    .chain(multi_instance_json_keys.drain(..))
    {
        if let Some(raw) = clean_settings.custom_fields.remove(&special_key) {
            if let Some(canonical) = canonicalize_structured_json_setting(&special_key, raw.trim())?
            {
                if !canonical.is_empty() {
                    clean_settings.custom_fields.insert(special_key, canonical);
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
    validate_notification_setting_value("rf_llm_base_url", &clean_settings.llm_base_url)?;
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
            ensure_still_unlocked_at_epoch(state, auth_epoch)?;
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
                ensure_still_unlocked_at_epoch(state, auth_epoch)?;
                #[cfg(test)]
                crate::commands::test_support::maybe_hit_pause_gate(&format!(
                    "save_vault:{}",
                    state.workspace_dir.display()
                ))
                .await;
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
            ensure_still_unlocked_at_epoch(state, auth_epoch)?;
            save_encrypted_secrets_async(
                vault_path,
                pass.clone(),
                "ws_default".to_string(),
                candidate.0.clone(),
            )
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?;
            state
                .commit_vault_master_key_at_epoch_async(&pass, persist_passphrase, auth_epoch)
                .await?;

            state.update_snapshot_if_unlocked_at_epoch(Some(auth_epoch), |snap| {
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

    let _commit_guard = state.runtime_commit_gate.lock().await;
    let (stale_removed, personal_pref_changed, next_store, out_map) = {
        let mut next_store = {
            let store = state.settings_store.lock().map_err(|e| e.to_string())?;
            if !state.is_unlocked_at_epoch(auth_epoch) {
                return Err("Permission denied: workspace locked during settings save.".into());
            }
            store.clone()
        };
        let active = if next_store.active_profile.trim().is_empty() {
            "default".to_string()
        } else {
            next_store.active_profile.clone()
        };
        let entry = next_store.profiles.entry(active).or_default();
        let identity_snapshot = |m: &HashMap<String, String>| -> [Option<String>; 3] {
            [
                m.get("soclens_analyst_id").cloned(),
                m.get("display_name").cloned(),
                m.get("soclens_timezone").cloned(),
            ]
        };
        let before_identity_keys = identity_snapshot(entry);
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
        let tls_changed = clean_settings.allow_insecure_certs_enabled() != prev_allow_insecure;
        if tls_changed {
            entry.retain(|k, _| !k.trim().eq_ignore_ascii_case("verify_ssl"));
            entry.insert(
                "allow_insecure_certs".to_string(),
                clean_settings.allow_insecure_certs_enabled().to_string(),
            );
        }
        let personal_pref_changed = identity_snapshot(entry) != before_identity_keys;
        let out_map = entry.clone();
        (
            stale_removed || tls_changed,
            personal_pref_changed,
            next_store,
            out_map,
        )
    };
    let active_profile_map = out_map;
    let can_persist_settings_file = state
        .settings_load_error
        .lock()
        .map(|g| g.is_none())
        .unwrap_or(false);
    let mut saved_summary: Option<String> = None;
    if (stale_removed || personal_pref_changed)
        && can_persist_settings_file
        && !state.settings_path.trim().is_empty()
    {
        let sp = std::path::PathBuf::from(&state.settings_path);
        if sp.is_file() {
            if !state.is_unlocked_at_epoch(auth_epoch) {
                return Err("Permission denied: workspace locked during settings save.".into());
            }
            let summary =
                crate::commands::auth::save_settings_store_for_state(state, next_store.clone())
                    .await
                    .map_err(|e| {
                        redact_secrets(&format!("Failed to persist settings store updates: {e}"))
                    })?;
            saved_summary = Some(summary);
        }
    }
    {
        let mut store = state.settings_store.lock().map_err(|e| e.to_string())?;
        if !state.is_unlocked_at_epoch(auth_epoch) {
            return Err("Permission denied: workspace locked during settings save.".into());
        }
        *store = next_store;
        if let Some(summary) = saved_summary {
            if let Ok(mut es) = state.encryption_summary.lock() {
                *es = summary;
            }
        }
    }
    state.invalidate_es_schema_cache();

    // Re-apply authoritative DB policy rows over runtime state so newly locked DB values
    // cannot be shadowed by stale in-memory state in shared DB mode.
    let (eff, effective_prefs) =
        state.update_snapshot_if_unlocked_at_epoch(Some(auth_epoch), |snap| {
            if is_admin {
                state
                    .kill_switch
                    .set_engaged(payload.policy.kill_switch_engaged);
            }
            snap.settings = clean_settings.clone();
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
            scrub_pam_maps_for_locked_rows(
                &db_rows,
                &mut snap.pam_secrets,
                &mut snap.secret_sources,
            );
            clean_settings = snap.settings.clone();
            (eff, snap.preferences.clone())
        })?;
    scrub_stale_pam_secrets_from_effective(state, &db_rows, &eff);

    // Per-user preferences are always persisted locally; shared Postgres `app_preferences` is never overwritten.
    ensure_still_unlocked_at_epoch(state, auth_epoch)?;
    save_local_preferences_async(state.workspace_dir.clone(), effective_prefs.clone()).await?;
    ensure_still_unlocked_at_epoch(state, auth_epoch)?;

    let mut kv_settings = clean_settings.clone();
    let mut kv_prefs = effective_prefs.clone();
    redact_connector_settings_with_db_rows(&mut kv_settings, Some(&mut kv_prefs), &db_rows, true);

    let is_shared = state.is_shared_db_mode();
    if !is_shared {
        audit_repo::set_kv_setting(
            &state.pool(),
            "connector_settings",
            &serde_json::to_string(&kv_settings).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
        ensure_still_unlocked_at_epoch(state, auth_epoch)?;
        audit_repo::set_kv_setting(
            &state.pool(),
            "app_preferences",
            &serde_json::to_string(&kv_prefs).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
    } else if is_admin {
        audit_repo::set_kv_setting(
            &state.pool(),
            "connector_settings",
            &serde_json::to_string(&kv_settings).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    if is_admin {
        payload.policy.normalize_manual_only();
        let next_policy_json = serde_json::to_string(&payload.policy).map_err(|e| e.to_string())?;
        let next_branding_json =
            serde_json::to_string(&payload.branding).map_err(|e| e.to_string())?;
        ensure_still_unlocked_at_epoch(state, auth_epoch)?;
        audit_repo::set_kv_setting(&state.pool(), "ai_policy", &next_policy_json)
            .await
            .map_err(|e| e.to_string())?;
        ensure_still_unlocked_at_epoch(state, auth_epoch)?;
        audit_repo::set_kv_setting(&state.pool(), "ui_branding", &next_branding_json)
            .await
            .map_err(|e| e.to_string())?;
        if is_shared
            && (prev_policy_json.as_deref() != Some(next_policy_json.as_str())
                || prev_branding_json.as_deref() != Some(next_branding_json.as_str()))
        {
            ensure_still_unlocked_at_epoch(state, auth_epoch)?;
            state
                .storage()
                .emit_sync("policy_updated", "policy", "ai_policy", "default");
        }
    }

    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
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

    if clean_settings.allow_insecure_certs_enabled() != prev_allow_insecure {
        ensure_still_unlocked_at_epoch(state, auth_epoch)?;
        crate::commands::onboarding::upgrade_postgres_tls_if_secured(
            state,
            prev_allow_insecure,
            clean_settings.allow_insecure_certs_enabled(),
        )
        .await?;
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "allow_insecure_certs_changed",
                "allow_insecure_certs",
                "ok",
                &format!(
                    "allow_insecure_certs changed from {} to {}",
                    prev_allow_insecure,
                    clean_settings.allow_insecure_certs_enabled()
                ),
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
    }

    let _ = crate::pam_auto::resolve_pam_references_in_memory(state).await;
    get_bootstrap_state_inner(state).await
}

#[cfg(test)]
mod multi_instance_tests {
    use super::*;
    use crate::commands::test_support::TestWorkspace;
    use crate::secret_keys::summarize_configured_secrets;
    use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings, UiBranding};

    #[tokio::test]
    async fn t03_save_settings_rejects_inline_secrets_in_instances_json() {
        let ws = TestWorkspace::new("save_t03");
        let state = ws.state().await;
        let mut settings = ConnectorSettings::default();
        settings.custom_fields.insert(
            "sentinelone_instances_json".into(),
            r#"[{"id":"mssp","name":"MSSP","enabled":true,"settings":{"s1_console_url":"https://s1-mssp.example.test","s1_api_token":"leaked-token"}}]"#.into(),
        );
        let payload = SaveSettingsPayload {
            settings,
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        };
        let err = save_settings_inner(&state, payload).await.unwrap_err();
        assert!(
            err.contains("secret") || err.contains("Secret"),
            "expected secret rejection, got: {err}"
        );
    }

    #[test]
    fn dynamic_instance_secret_keys_are_summarized_without_raw_values() {
        let mut secrets = HashMap::new();
        secrets.insert(
            "sentinelone_instance_mssp_s1_api_token".to_string(),
            "super-secret-value".to_string(),
        );
        let mut sources = HashMap::new();
        sources.insert(
            "sentinelone_instance_mssp_s1_api_token".to_string(),
            "vault".to_string(),
        );
        let (keys, out_sources) = summarize_configured_secrets(&secrets, &sources);
        assert!(keys.contains(&"sentinelone_instance_mssp_s1_api_token".to_string()));
        assert_eq!(
            out_sources
                .get("sentinelone_instance_mssp_s1_api_token")
                .map(String::as_str),
            Some("vault")
        );
    }
}
