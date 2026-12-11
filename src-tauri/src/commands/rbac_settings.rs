//! Settings-level RBAC enforcement for `save_settings` (policy, branding, privileged
//! `custom_fields`, locked secrets/aliases, and locked org settings).

use crate::commands::rbac::{
    is_caller_admin, is_privileged_setting_key, redacted_audit_log, resolve_verified_identity,
    secret_key_aliases,
};
use crate::commands::settings_db::SaveSettingsPayload;
use crate::state::AppState;
use soclens_core::settings_specs::is_secret_setting_key;
use soclens_core::ConnectorSettings;
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use soclens_storage::audit_repo;
use std::collections::HashSet;

fn dedicated_setting_value(settings: &ConnectorSettings, key: &str) -> Option<String> {
    match key.trim().to_ascii_lowercase().as_str() {
        "splunk_host" => Some(settings.splunk_base_url.trim().to_string()),
        "splunk_verify_ssl" => Some(settings.splunk_verify_ssl.to_string()),
        "ca_bundle" => Some(settings.splunk_ca_bundle.trim().to_string()),
        "s1_console_url" => Some(settings.s1_base_url.trim().to_string()),
        "s1_verify_ssl" => Some(settings.s1_verify_ssl.to_string()),
        "rf_base_url" => Some(settings.rf_base_url.trim().to_string()),
        "rf_llm_provider" => Some(settings.llm_provider.trim().to_string()),
        "rf_llm_model" => Some(settings.llm_model.trim().to_string()),
        "rf_llm_base_url" => Some(settings.llm_base_url.trim().to_string()),
        "ms_copilot_auth_mode" => Some(settings.copilot_transport.trim().to_string()),
        "ms_copilot_tenant_id" => Some(settings.copilot_tenant_id.trim().to_string()),
        "ms_copilot_client_id" => Some(settings.copilot_client_id.trim().to_string()),
        "secret_provider" => Some(settings.pam_provider.trim().to_string()),
        "vault_url" | "onepassword_url" | "bitwarden_url" | "tss_url" | "akeyless_url" => {
            Some(settings.pam_url.trim().to_string())
        }
        _ => None,
    }
}

fn custom_field_entries<'a>(settings: &'a ConnectorSettings, key: &str) -> Vec<(&'a str, &'a str)> {
    settings
        .custom_fields
        .iter()
        .filter(|(ck, _)| ck.trim().eq_ignore_ascii_case(key))
        .map(|(ck, v)| (ck.as_str(), v.trim()))
        .collect()
}

async fn deny_save_settings<T>(
    state: &AppState,
    actor: &str,
    target: &str,
    detail: &str,
    msg: String,
) -> Result<T, String> {
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(actor, "save_settings", target, "denied", detail),
    )
    .await;
    Err(msg)
}

/// Verify authorization for `save_settings`:
/// - Non-admins may never modify `policy` (including kill switch), `branding`, privileged
///   keys in `custom_fields`, or any key governed by a locked `admin_controlled_settings` row.
///
/// Returns `(actor, is_admin)`.
pub async fn enforce_save_settings_rbac(
    state: &AppState,
    payload: &SaveSettingsPayload,
    db_rows: &[AdminControlledSettingRow],
) -> Result<(String, bool), String> {
    let identity = resolve_verified_identity(state)?;
    let is_admin = is_caller_admin(state)?;
    if is_admin {
        return Ok((identity.analyst_id, true));
    }

    let current_policy = state
        .policy
        .lock()
        .map_err(|_| "Policy state unavailable".to_string())?
        .clone();
    let cur_pol_val = serde_json::to_value(&current_policy).map_err(|e| e.to_string())?;
    let new_pol_val = serde_json::to_value(&payload.policy).map_err(|e| e.to_string())?;
    if cur_pol_val != new_pol_val {
        return deny_save_settings(
            state,
            &identity.analyst_id,
            "ai_policy",
            "Non-admin attempted to modify AI policy via save_settings",
            "Permission denied: administrator role is required to modify AI policy settings."
                .into(),
        )
        .await;
    }

    let current_branding = state
        .branding
        .lock()
        .map_err(|_| "Branding state unavailable".to_string())?
        .clone();
    let cur_brand_val = serde_json::to_value(&current_branding).map_err(|e| e.to_string())?;
    let new_brand_val = serde_json::to_value(&payload.branding).map_err(|e| e.to_string())?;
    if cur_brand_val != new_brand_val {
        return deny_save_settings(
            state,
            &identity.analyst_id,
            "ui_branding",
            "Non-admin attempted to modify workspace branding via save_settings",
            "Permission denied: administrator role is required to modify workspace branding."
                .into(),
        )
        .await;
    }

    let current_settings = state
        .settings
        .lock()
        .map_err(|_| "Settings state unavailable".to_string())?
        .clone();
    let current_prefs = state
        .preferences
        .lock()
        .map_err(|_| "Preferences state unavailable".to_string())?
        .clone();

    let mut priv_keys: HashSet<String> = HashSet::new();
    for k in current_settings
        .custom_fields
        .keys()
        .chain(payload.settings.custom_fields.keys())
    {
        if is_privileged_setting_key(k) {
            priv_keys.insert(k.trim().to_ascii_lowercase());
        }
    }
    for k in priv_keys {
        let cur_matches = custom_field_entries(&current_settings, &k);
        let inc_matches = custom_field_entries(&payload.settings, &k);
        let cur = cur_matches.first().map(|(_, v)| *v).unwrap_or("");
        let inc = inc_matches.first().map(|(_, v)| *v).unwrap_or("");
        let non_canonical = inc_matches.iter().any(|(ik, _)| *ik != k.as_str());
        if inc_matches.len() > 1 || cur_matches.len() > 1 || non_canonical || cur != inc {
            return deny_save_settings(
                state,
                &identity.analyst_id,
                &k,
                &format!(
                    "Non-admin attempted to modify privileged setting `{k}` via save_settings"
                ),
                format!("Permission denied: administrator role is required to modify `{k}`."),
            )
            .await;
        }
    }

    if let Some(ref incoming_secrets) = payload.secrets {
        for (k, v) in incoming_secrets {
            let k_trim = k.trim();
            let v_trim = v.trim();
            if v_trim.is_empty() || (v_trim == "********" && is_secret_setting_key(k_trim)) {
                continue;
            }
            if is_privileged_setting_key(k_trim) {
                return deny_save_settings(
                    state,
                    &identity.analyst_id,
                    k_trim,
                    &format!(
                        "Non-admin attempted to write privileged secret `{k_trim}` via save_settings"
                    ),
                    format!(
                        "Permission denied: administrator role is required to modify `{k_trim}`."
                    ),
                )
                .await;
            }
        }
    }

    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        let key = row.key.trim();
        if key.is_empty() {
            continue;
        }
        let locked_val = row.value_text.trim();
        let aliases = secret_key_aliases(key);

        // Reject attempts to overwrite locked secrets via `payload.secrets`.
        if let Some(ref incoming_secrets) = payload.secrets {
            for (k, v) in incoming_secrets {
                let k_trim = k.trim();
                let v_trim = v.trim();
                if v_trim.is_empty() || v_trim == "********" {
                    continue;
                }
                if k_trim.eq_ignore_ascii_case(key)
                    || aliases.iter().any(|a| k_trim.eq_ignore_ascii_case(a))
                {
                    return deny_save_settings(
                        state,
                        &identity.analyst_id,
                        key,
                        &format!("Non-admin attempted to overwrite locked secret `{key}`"),
                        format!(
                            "Permission denied: setting `{key}` is locked by administrator policy."
                        ),
                    )
                    .await;
                }
            }
        }

        if key.eq_ignore_ascii_case("soclens_timezone")
            && payload.preferences.timezone.trim() != locked_val
            && payload.preferences.timezone.trim() != current_prefs.timezone.trim()
        {
            return deny_save_settings(
                state,
                &identity.analyst_id,
                key,
                &format!("Non-admin attempted to overwrite locked setting `{key}`"),
                format!("Permission denied: setting `{key}` is locked by administrator policy."),
            )
            .await;
        }

        if key.eq_ignore_ascii_case("soclens_analyst_id") {
            let cur_id = current_prefs
                .manual_analyst_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("");
            let new_id = payload
                .preferences
                .manual_analyst_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("");
            if new_id != locked_val && new_id != cur_id {
                return deny_save_settings(
                    state,
                    &identity.analyst_id,
                    key,
                    &format!("Non-admin attempted to overwrite locked setting `{key}`"),
                    format!(
                        "Permission denied: setting `{key}` is locked by administrator policy."
                    ),
                )
                .await;
            }
        }

        if row.is_sensitive || is_secret_setting_key(key) {
            for (ck, cv) in &payload.settings.custom_fields {
                let k_trim = ck.trim();
                let v_trim = cv.trim();
                if v_trim.is_empty() || v_trim == "********" {
                    continue;
                }
                if k_trim.eq_ignore_ascii_case(key)
                    || aliases.iter().any(|a| k_trim.eq_ignore_ascii_case(a))
                {
                    return deny_save_settings(
                        state,
                        &identity.analyst_id,
                        key,
                        &format!("Non-admin attempted to overwrite locked secret `{key}`"),
                        format!(
                            "Permission denied: setting `{key}` is locked by administrator policy."
                        ),
                    )
                    .await;
                }
            }
        } else {
            if let (Some(cur_str), Some(new_str)) = (
                dedicated_setting_value(&current_settings, key),
                dedicated_setting_value(&payload.settings, key),
            ) {
                if new_str != cur_str && new_str != locked_val {
                    return deny_save_settings(
                        state,
                        &identity.analyst_id,
                        key,
                        &format!("Non-admin attempted to overwrite locked setting `{key}`"),
                        format!(
                            "Permission denied: setting `{key}` is locked by administrator policy."
                        ),
                    )
                    .await;
                }
            }
            let key_lc = key.to_ascii_lowercase();
            let cur_cf = custom_field_entries(&current_settings, key);
            let new_cf = custom_field_entries(&payload.settings, key);
            let cur_str = cur_cf.first().map(|(_, v)| *v).unwrap_or("");
            let cf_conflict = new_cf.len() > 1
                || new_cf
                    .iter()
                    .any(|&(rk, v)| rk != key_lc.as_str() || (v != cur_str && v != locked_val))
                || (new_cf.is_empty() && !cur_str.is_empty() && !locked_val.is_empty());
            if cf_conflict {
                return deny_save_settings(
                    state,
                    &identity.analyst_id,
                    key,
                    &format!("Non-admin attempted to overwrite locked setting `{key}`"),
                    format!(
                        "Permission denied: setting `{key}` is locked by administrator policy."
                    ),
                )
                .await;
            }
        }
    }

    Ok((identity.analyst_id, false))
}
