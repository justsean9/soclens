//! Settings-level RBAC enforcement for `save_settings` (policy, branding, privileged
//! `custom_fields`, locked secrets/aliases, webhook targets, and locked org settings).

use crate::commands::rbac::{
    is_caller_admin, is_privileged_setting_key, is_secret_store_key, locked_webhook_target_ids,
    policy_key_aliases, redacted_audit_log, resolve_verified_identity,
    rule_referenced_webhook_target_ids, secret_key_aliases, webhook_target_secret_requires_admin,
    webhook_targets_mutates_privileged_opt_in,
};
use crate::commands::settings_db::SaveSettingsPayload;
use crate::commands::settings_store_guard::{merge_runtime_baseline, DEDICATED_RUNTIME_KEYS};
use crate::state::AppState;
use soclens_core::ConnectorSettings;
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use soclens_storage::audit_repo;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

fn lock_clone<T: Clone>(m: &Mutex<T>, label: &str) -> Result<T, String> {
    m.lock()
        .map(|g| g.clone())
        .map_err(|_| format!("{label} state unavailable"))
}

fn json_differs<T: serde::Serialize>(a: &T, b: &T) -> Result<bool, String> {
    Ok(serde_json::to_value(a).map_err(|e| e.to_string())?
        != serde_json::to_value(b).map_err(|e| e.to_string())?)
}

fn has_non_masked_key_override(map: &HashMap<String, String>, key: &str, aliases: &[&str]) -> bool {
    map.iter().any(|(k, v)| {
        let (k_trim, v_trim) = (k.trim(), v.trim());
        !v_trim.is_empty()
            && v_trim != "********"
            && (k_trim.eq_ignore_ascii_case(key)
                || aliases.iter().any(|a| k_trim.eq_ignore_ascii_case(a)))
    })
}

fn custom_field_ci<'a>(fields: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    let target = key.trim();
    let lower = target.to_ascii_lowercase();
    fields
        .get(&lower)
        .or_else(|| fields.get(target))
        .map(|v| v.trim())
        .or_else(|| {
            fields
                .iter()
                .filter(|(k, _)| k.trim().eq_ignore_ascii_case(target))
                .min_by(|(a, _), (b, _)| a.cmp(b))
                .map(|(_, v)| v.trim())
        })
}

fn dedicated_struct_setting_value(settings: &ConnectorSettings, lower: &str) -> Option<String> {
    match lower.trim().to_ascii_lowercase().as_str() {
        "allow_insecure_certs" => Some(settings.allow_insecure_certs.to_string()),
        "splunk_host" => Some(settings.splunk_base_url.trim().to_string()),
        "splunk_verify_ssl" => Some(settings.splunk_verify_ssl.to_string()),
        "ca_bundle" | "splunk_ca_bundle" => Some(settings.splunk_ca_bundle.trim().to_string()),
        "s1_console_url" => Some(settings.s1_base_url.trim().to_string()),
        "s1_verify_ssl" => Some(settings.s1_verify_ssl.to_string()),
        "rf_base_url" => Some(settings.rf_base_url.trim().to_string()),
        "rf_llm_provider" => Some(settings.llm_provider.trim().to_string()),
        "rf_llm_model" => Some(settings.llm_model.trim().to_string()),
        "rf_llm_base_url" => Some(settings.llm_base_url.trim().to_string()),
        "llm_bypass_proxy" => Some(settings.llm_bypass_proxy.to_string()),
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

pub(crate) fn is_dedicated_struct_or_pref_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "soclens_timezone"
            | "soclens_analyst_id"
            | "verify_ssl"
            | "llm_provider"
            | "llm_model"
            | "llm_base_url"
            | "copilot_auth_mode"
            | "copilot_tenant_id"
            | "copilot_client_id"
    ) || dedicated_struct_setting_value(&ConnectorSettings::default(), &lower).is_some()
}

fn dedicated_alias_values(
    current: &ConnectorSettings,
    incoming: &ConnectorSettings,
    canonical: &str,
    aliases: &[&str],
) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    let mut pairs = Vec::new();
    for k in std::iter::once(canonical).chain(aliases.iter().copied()) {
        let kl = k.trim().to_ascii_lowercase();
        if !seen.insert(kl.clone()) {
            continue;
        }
        if let (Some(c), Some(n)) = (
            dedicated_struct_setting_value(current, &kl),
            dedicated_struct_setting_value(incoming, &kl),
        ) {
            pairs.push((c, n));
        }
    }
    pairs
}

fn setting_value_in_connector_settings(settings: &ConnectorSettings, key: &str) -> Option<String> {
    let lower = key.trim().to_ascii_lowercase();
    dedicated_struct_setting_value(settings, &lower)
        .or_else(|| custom_field_ci(&settings.custom_fields, &lower).map(str::to_string))
}

async fn deny_save_settings<T>(
    state: &AppState,
    actor: &str,
    target: &str,
    detail: &str,
    msg: String,
) -> Result<T, String> {
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(actor, "save_settings", target, "denied", detail),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Err(msg)
}

/// Verify authorization for `save_settings` (policy, branding, privileged keys, locked rows).
/// Returns `(actor, is_admin)`.
pub async fn enforce_save_settings_rbac(
    state: &AppState,
    payload: &SaveSettingsPayload,
    db_rows: &[AdminControlledSettingRow],
) -> Result<(String, bool), String> {
    let identity = resolve_verified_identity(state)?;
    let actor = identity.analyst_id.as_str();
    let new_manual = payload
        .preferences
        .manual_analyst_id
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    let cf_system = payload.settings.custom_fields.iter().any(|(k, v)| {
        k.trim().eq_ignore_ascii_case("soclens_analyst_id")
            && v.trim().eq_ignore_ascii_case("system")
    });
    if new_manual.eq_ignore_ascii_case("system") || cf_system {
        return deny_save_settings(
            state,
            actor,
            "soclens_analyst_id",
            "Attempted to persist reserved `system` analyst identity",
            "Permission denied: reserved identity `system` cannot be impersonated.".into(),
        )
        .await;
    }
    if is_caller_admin(state)? {
        return Ok((identity.analyst_id, true));
    }

    let priv_err = |k: &str| {
        format!(
            "Permission denied: administrator role is required to modify privileged setting `{k}`."
        )
    };
    let lock_err =
        |k: &str| format!("Permission denied: setting `{k}` is locked by administrator policy.");

    let snap = state.snapshot()?;
    if json_differs(&snap.policy, &payload.policy)? {
        return deny_save_settings(
            state,
            actor,
            "ai_policy",
            "Non-admin attempted to modify AI policy via save_settings",
            "Permission denied: administrator role is required to modify AI policy settings."
                .into(),
        )
        .await;
    }
    if json_differs(&snap.branding, &payload.branding)? {
        return deny_save_settings(
            state,
            actor,
            "ui_branding",
            "Non-admin attempted to modify workspace branding via save_settings",
            "Permission denied: administrator role is required to modify workspace branding."
                .into(),
        )
        .await;
    }

    let current_settings = snap.settings.clone();
    if payload.settings.allow_insecure_certs != current_settings.allow_insecure_certs {
        return deny_save_settings(
            state,
            actor,
            "allow_insecure_certs",
            "Non-admin attempted to modify `allow_insecure_certs` via save_settings",
            priv_err("allow_insecure_certs"),
        )
        .await;
    }
    let llm_base_is_sensitive = db_rows.iter().any(|r| {
        r.is_sensitive
            && (r.key.trim().eq_ignore_ascii_case("rf_llm_base_url")
                || r.key.trim().eq_ignore_ascii_case("llm_base_url"))
    });
    let next_llm_base = payload.settings.llm_base_url.trim();
    if next_llm_base != current_settings.llm_base_url.trim()
        && !(llm_base_is_sensitive && next_llm_base == "********")
    {
        return deny_save_settings(
            state,
            actor,
            "rf_llm_base_url",
            "Non-admin attempted to modify `llm_base_url` via save_settings",
            priv_err("rf_llm_base_url"),
        )
        .await;
    }
    for (field_name, changed) in [
        (
            "splunk_verify_ssl",
            payload.settings.splunk_verify_ssl != current_settings.splunk_verify_ssl,
        ),
        (
            "s1_verify_ssl",
            payload.settings.s1_verify_ssl != current_settings.s1_verify_ssl,
        ),
        (
            "llm_bypass_proxy",
            payload.settings.llm_bypass_proxy != current_settings.llm_bypass_proxy,
        ),
        (
            "ai_task_routing",
            json_differs(
                &current_settings.ai_task_routing,
                &payload.settings.ai_task_routing,
            )?,
        ),
    ] {
        if changed {
            return deny_save_settings(
                state,
                actor,
                field_name,
                &format!("Non-admin attempted to modify `{field_name}` via save_settings"),
                priv_err(field_name),
            )
            .await;
        }
    }
    let current_prefs = snap.preferences.clone();
    let active_profile_map = {
        let store = lock_clone(&state.settings_store, "Settings store")?;
        let active = if store.active_profile.trim().is_empty() {
            "default"
        } else {
            store.active_profile.as_str()
        };
        store.profiles.get(active).cloned().unwrap_or_default()
    };
    let baseline_cf = merge_runtime_baseline(&active_profile_map, &current_settings);
    let cur_manual = current_prefs
        .manual_analyst_id
        .as_deref()
        .map(str::trim)
        .unwrap_or("");

    let mut locked_keys_lc: HashSet<String> = HashSet::new();
    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        let kl = row.key.trim().to_ascii_lowercase();
        if !kl.is_empty() {
            for alias in policy_key_aliases(&kl) {
                locked_keys_lc.insert(alias.to_ascii_lowercase());
            }
            if kl == "allow_insecure_certs" {
                locked_keys_lc.insert("verify_ssl".to_string());
            } else if kl == "verify_ssl" {
                locked_keys_lc.insert("allow_insecure_certs".to_string());
            }
            locked_keys_lc.insert(kl);
        }
    }

    // Reject conflicting duplicate case-variant keys deterministically before checking fields.
    let mut cf_sorted: Vec<(&String, &String)> = payload.settings.custom_fields.iter().collect();
    cf_sorted.sort_by_key(|(k, _)| *k);
    let mut seen_cf: HashMap<String, String> = HashMap::with_capacity(cf_sorted.len());
    for (k, v) in cf_sorted {
        let kl = k.trim().to_ascii_lowercase();
        if kl.is_empty() {
            continue;
        }
        let vt = v.trim().to_string();
        if let Some(prev) = seen_cf.get(&kl) {
            if prev != &vt {
                let err = if is_privileged_setting_key(&kl) {
                    format!("Permission denied: conflicting duplicate privileged setting key `{kl}` requires administrator role.")
                } else if locked_keys_lc.contains(&kl) {
                    format!("Permission denied: conflicting duplicate setting `{kl}` is locked by administrator policy.")
                } else {
                    format!("Validation error: conflicting duplicate setting key `{kl}`.")
                };
                return deny_save_settings(
                    state,
                    actor,
                    &kl,
                    &format!("Conflicting case-variant custom_fields key `{kl}`"),
                    err,
                )
                .await;
            }
        } else {
            seen_cf.insert(kl, vt);
        }
    }

    let incoming_wt =
        custom_field_ci(&payload.settings.custom_fields, "webhook_targets_json").unwrap_or("");
    let baseline_wt = custom_field_ci(&baseline_cf, "webhook_targets_json").unwrap_or("");
    let mut protected_target_ids = locked_webhook_target_ids(db_rows);
    for rules_raw in [
        custom_field_ci(&baseline_cf, "webhook_rules_json"),
        custom_field_ci(&payload.settings.custom_fields, "webhook_rules_json"),
    ]
    .into_iter()
    .flatten()
    {
        protected_target_ids.extend(rule_referenced_webhook_target_ids(rules_raw));
    }
    for row in db_rows {
        if row.key.trim().eq_ignore_ascii_case("webhook_rules_json") {
            protected_target_ids.extend(rule_referenced_webhook_target_ids(&row.value_text));
        }
    }

    for (k, v) in &payload.settings.custom_fields {
        let (key, v_trim) = (k.trim(), v.trim());
        if is_privileged_setting_key(key) {
            let is_masked_sensitive = v_trim == "********"
                && db_rows
                    .iter()
                    .any(|r| r.is_sensitive && r.key.trim().eq_ignore_ascii_case(key));
            if !is_masked_sensitive
                && (key != key.to_ascii_lowercase().as_str()
                    || v_trim != custom_field_ci(&baseline_cf, key).unwrap_or(""))
            {
                let d = format!("Non-admin attempted to modify privileged setting `{key}`");
                return deny_save_settings(state, actor, key, &d, priv_err(key)).await;
            }
        } else if !v_trim.is_empty()
            && v_trim != "********"
            && webhook_target_secret_requires_admin(
                baseline_wt,
                incoming_wt,
                &protected_target_ids,
                key,
            )
        {
            let d = format!("Non-admin attempted to modify privileged webhook target key `{key}`");
            return deny_save_settings(state, actor, key, &d, priv_err(key)).await;
        }
    }

    for (k, cur_v) in &baseline_cf {
        let (key, cur_trim) = (k.trim(), cur_v.trim());
        if !is_privileged_setting_key(key) || cur_trim.is_empty() || is_secret_store_key(key) {
            continue;
        }
        let in_runtime_cf = custom_field_ci(&current_settings.custom_fields, key).is_some();
        if DEDICATED_RUNTIME_KEYS.contains(&key.to_ascii_lowercase().as_str()) && !in_runtime_cf {
            continue;
        }
        let is_sensitive_row = db_rows
            .iter()
            .any(|r| r.is_sensitive && r.key.trim().eq_ignore_ascii_case(key));
        let retained = payload.settings.custom_fields.iter().any(|(pk, pv)| {
            pk.trim().eq_ignore_ascii_case(key)
                && (pv.trim() == cur_trim || (is_sensitive_row && pv.trim() == "********"))
        });
        if !retained {
            let d = format!("Non-admin attempted to delete privileged setting `{key}`");
            return deny_save_settings(state, actor, key, &d, priv_err(key)).await;
        }
    }

    if incoming_wt != baseline_wt || !incoming_wt.is_empty() {
        match webhook_targets_mutates_privileged_opt_in(
            baseline_wt,
            incoming_wt,
            &protected_target_ids,
        ) {
            Ok(true) => {
                return deny_save_settings(
                    state,
                    actor,
                    "webhook_targets_json",
                    "Non-admin attempted to enable or modify allow_private_network/allow_insecure_http in webhook_targets_json",
                    "Permission denied: administrator role is required to enable allow_private_network or allow_insecure_http on webhook targets."
                        .into(),
                )
                .await;
            }
            Err(val_err) => {
                return deny_save_settings(
                    state,
                    actor,
                    "webhook_targets_json",
                    &format!("Non-admin submitted invalid webhook_targets_json: {val_err}"),
                    val_err,
                )
                .await;
            }
            Ok(false) => {}
        }
    }

    let locked_sf_ids = crate::commands::salesforce_types::locked_salesforce_instance_ids(db_rows);
    let sensitive_sf_keys = crate::hydration::sensitive_keys_from_db_rows(db_rows);
    let no_sens = HashSet::new();
    let before_sf_eff =
        crate::commands::settings_store_guard::effective_values_for_diff(&baseline_cf, db_rows);
    let after_sf_eff =
        crate::commands::settings_store_guard::effective_values_for_diff(&seen_cf, db_rows);
    if crate::commands::salesforce_types::salesforce_mutates_locked_instances(
        &baseline_cf,
        &seen_cf,
        &locked_sf_ids,
        &sensitive_sf_keys,
    ) || crate::commands::salesforce_types::salesforce_mutates_locked_instances(
        &before_sf_eff,
        &after_sf_eff,
        &locked_sf_ids,
        &no_sens,
    ) {
        return deny_save_settings(
            state,
            actor,
            "salesforce_instances_json",
            "Non-admin attempted to modify a Salesforce instance with administrator-locked credentials",
            "Permission denied: administrator role is required to modify Salesforce instances with locked credentials."
                .into(),
        )
        .await;
    }

    if let Some(ref incoming_secrets) = payload.secrets {
        for (k, v) in incoming_secrets {
            let (key, v_trim) = (k.trim(), v.trim());
            if !v_trim.is_empty()
                && v_trim != "********"
                && (is_privileged_setting_key(key)
                    || webhook_target_secret_requires_admin(
                        baseline_wt,
                        incoming_wt,
                        &protected_target_ids,
                        key,
                    ))
            {
                let d = format!("Non-admin attempted to modify privileged secret `{key}`");
                return deny_save_settings(state, actor, key, &d, priv_err(key)).await;
            }
        }
    }

    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        let key = row.key.trim();
        if key.is_empty() {
            continue;
        }
        let canonical = key.to_ascii_lowercase();
        let locked_val = row.value_text.trim();
        let secret_aliases = secret_key_aliases(key);
        let policy_aliases = policy_key_aliases(key);

        if payload
            .secrets
            .as_ref()
            .is_some_and(|s| has_non_masked_key_override(s, key, &secret_aliases))
        {
            let d = format!("Non-admin attempted to overwrite locked secret `{key}`");
            return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
        }
        if key.eq_ignore_ascii_case("soclens_timezone") {
            let tz = payload.preferences.timezone.trim();
            let allowed = if row.is_sensitive {
                tz == "********" || (current_prefs.timezone.trim().is_empty() && tz.is_empty())
            } else {
                tz == locked_val || tz == current_prefs.timezone.trim()
            };
            if !allowed {
                let d = format!("Non-admin attempted to overwrite locked setting `{key}`");
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
        }
        if key.eq_ignore_ascii_case("soclens_analyst_id") {
            let allowed = if row.is_sensitive {
                new_manual == "********" || (cur_manual.is_empty() && new_manual.is_empty())
            } else {
                new_manual == locked_val || new_manual == cur_manual
            };
            if !allowed {
                let d = format!("Non-admin attempted to overwrite locked setting `{key}`");
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
        }
        if is_secret_store_key(&canonical) {
            if has_non_masked_key_override(&payload.settings.custom_fields, key, &secret_aliases) {
                let d = format!("Non-admin attempted to smuggle locked secret `{key}`");
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
            continue;
        }
        if canonical == "verify_ssl" {
            let expected_insecure =
                crate::commands::rbac::negate_tls_bool_str(locked_val) == "true";
            if payload.settings.allow_insecure_certs != expected_insecure
                && payload.settings.allow_insecure_certs != current_settings.allow_insecure_certs
            {
                let d = format!("Non-admin attempted to overwrite locked setting `{key}`");
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
        }
        let dedicated_pairs = dedicated_alias_values(
            &current_settings,
            &payload.settings,
            &canonical,
            &policy_aliases,
        );
        if row.is_sensitive {
            for (cur_s, new_s) in &dedicated_pairs {
                let allowed = new_s == "********" || (cur_s.is_empty() && new_s.is_empty());
                if !allowed {
                    let d = format!("Non-admin attempted to overwrite locked sensitive `{key}`");
                    return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
                }
            }
            if has_non_masked_key_override(&payload.settings.custom_fields, key, &policy_aliases) {
                let d = format!(
                    "Non-admin attempted to shadow locked sensitive `{key}` via custom_fields"
                );
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
            let cur_cf_opt = custom_field_ci(&current_settings.custom_fields, key);
            let new_cf_opt = custom_field_ci(&payload.settings.custom_fields, key);
            // Require `"********"` when sensitive custom field is populated (zero exact-match oracle).
            let is_violation = if cur_cf_opt.is_some_and(|s| !s.is_empty()) {
                new_cf_opt != Some("********")
            } else {
                new_cf_opt.is_some_and(|v| !v.is_empty() && v != "********")
            };
            if is_violation {
                let d = format!(
                    "Non-admin attempted to modify or clear locked sensitive `{key}` via custom_fields"
                );
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
            continue;
        }

        for (cur_s, new_s) in &dedicated_pairs {
            if new_s != cur_s && new_s != locked_val {
                let d = format!("Non-admin attempted to overwrite locked setting `{key}`");
                return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
            }
        }
        let cur_val = setting_value_in_connector_settings(&current_settings, key);
        let new_val = setting_value_in_connector_settings(&payload.settings, key);
        let (cur_str, new_str) = (
            cur_val.as_deref().unwrap_or(""),
            new_val.as_deref().unwrap_or(""),
        );
        if new_str != cur_str && new_str != locked_val {
            let d = format!("Non-admin attempted to overwrite locked setting `{key}`");
            return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
        }
        let cf_override = payload.settings.custom_fields.iter().any(|(k, v)| {
            let kt = k.trim();
            let v_trim = v.trim();
            let is_exact = kt.eq_ignore_ascii_case(key);
            let is_alias = policy_aliases.iter().any(|a| kt.eq_ignore_ascii_case(a));
            if !is_exact && !is_alias {
                return false;
            }
            let cur_alias_cf = custom_field_ci(&current_settings.custom_fields, kt).unwrap_or("");
            (is_exact && kt != canonical.as_str())
                || (is_alias && kt != kt.to_ascii_lowercase().as_str())
                || (v_trim != locked_val && v_trim != cur_alias_cf)
        });
        if cf_override {
            let d = format!("Non-admin attempted to override locked `{key}` via custom_fields");
            return deny_save_settings(state, actor, key, &d, lock_err(key)).await;
        }
    }

    Ok((identity.analyst_id, false))
}
