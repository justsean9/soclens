use crate::state::{apply_profile_to_runtime, load_local_preferences, AppState};
use soclens_core::settings_specs::{
    sanitize_effective_settings_with_sensitive, SanitizedSettingItem, SETTING_SPECS,
};
use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings, UiBranding};
use soclens_secrets::legacy_settings::load_original_settings_store;
use soclens_secrets::local_vault::load_encrypted_secrets;
use soclens_storage::admin_crypto::is_pam_reference;
use soclens_storage::admin_settings_repo::{
    load_effective_admin_policy_rows_with_key, AdminControlledSettingRow,
};
use soclens_storage::{audit_repo, v3_migration, DbPool, StorageEngine};
use std::collections::{HashMap, HashSet};

/// Canonical mapping between internal `secrets` runtime keys and `SETTING_SPECS` keys.
pub const SECRET_KEY_PAIRS: &[(&str, &str)] = &[
    ("splunk_token", "splunk_token"),
    ("splunk_password", "splunk_password"),
    ("s1_api_token", "s1_token"),
    ("rf_api_token", "rf_token"),
    ("rf_sandbox_token", "rf_sandbox_token"),
    ("rf_llm_api_key", "rf_llm_api_key"),
    ("gemini_api_key", "gemini_api_key"),
    ("anthropic_api_key", "anthropic_api_key"),
    ("ms_copilot_client_secret", "ms_copilot_client_secret"),
    ("ms_copilot_bearer_token", "ms_copilot_bearer_token"),
    (
        "ms_copilot_directline_secret",
        "ms_copilot_directline_secret",
    ),
    ("ms_copilot_token_endpoint", "ms_copilot_token_endpoint"),
    ("virustotal_api_key", "virustotal_api_key"),
    ("abuseipdb_api_key", "abuseipdb_api_key"),
    ("greynoise_api_key", "greynoise_api_key"),
    ("urlscan_api_key", "urlscan_api_key"),
    ("alienvault_otx_api_key", "alienvault_otx_api_key"),
    ("pulsedive_api_key", "pulsedive_api_key"),
    ("vault_token", "vault_token"),
    ("onepassword_token", "onepassword_token"),
    ("bitwarden_token", "bitwarden_token"),
    ("tss_access_token", "tss_access_token"),
    ("akeyless_token", "akeyless_token"),
    (
        "checkpoint_email_client_secret",
        "checkpoint_email_client_secret",
    ),
    ("knowbe4_phisher_api_token", "knowbe4_phisher_api_token"),
    ("knowbe4_kmsat_api_token", "knowbe4_kmsat_api_token"),
    ("abusech_auth_key", "abusech_auth_key"),
    ("servicenow_password", "servicenow_password"),
    ("servicenow_client_secret", "servicenow_client_secret"),
    ("xmatters_api_key", "xmatters_api_key"),
    ("xmatters_api_secret", "xmatters_api_secret"),
    ("xmatters_password", "xmatters_password"),
    ("xmatters_flow_trigger_url", "xmatters_flow_trigger_url"),
    ("slack_bot_token", "slack_bot_token"),
    ("slack_webhook_url", "slack_webhook_url"),
    ("wazuh_manager_password", "wazuh_manager_password"),
    ("wazuh_indexer_password", "wazuh_indexer_password"),
    ("elastic_api_key", "elastic_api_key"),
    ("elastic_password", "elastic_password"),
    ("opensearch_password", "opensearch_password"),
    ("opensearch_api_token", "opensearch_api_token"),
    ("misp_api_key", "misp_api_key"),
    ("opencti_api_token", "opencti_api_token"),
    ("dfir_iris_api_key", "dfir_iris_api_key"),
    ("jira_api_token", "jira_api_token"),
    ("okta_api_token", "okta_api_token"),
    ("cloudflare_api_token", "cloudflare_api_token"),
    ("github_token", "github_token"),
    ("crowdstrike_client_secret", "crowdstrike_client_secret"),
    ("ms_defender_client_secret", "ms_defender_client_secret"),
    ("ms_sentinel_client_secret", "ms_sentinel_client_secret"),
    ("cortex_xdr_api_key", "cortex_xdr_api_key"),
    ("wiz_client_secret", "wiz_client_secret"),
    ("tenable_access_key", "tenable_access_key"),
    ("tenable_secret_key", "tenable_secret_key"),
    ("proofpoint_tap_secret", "proofpoint_tap_secret"),
    ("grafana_api_token", "grafana_api_token"),
    ("grafana_password", "grafana_password"),
    ("teams_webhook_url", "teams_webhook_url"),
    ("teams_graph_access_token", "teams_graph_access_token"),
    ("salesforce_client_secret", "salesforce_client_secret"),
    ("salesforce_password", "salesforce_password"),
    ("salesforce_security_token", "salesforce_security_token"),
    ("salesforce_refresh_token", "salesforce_refresh_token"),
    ("salesforce_access_token", "salesforce_access_token"),
];

fn is_valid_dynamic_slug(slug: &str) -> bool {
    if slug.is_empty() || slug.len() > 32 {
        return false;
    }
    let bytes = slug.as_bytes();
    (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Return `true` when `key` is a dynamic per-target Webhook secret key
/// (`webhook_target_<slug>_{auth_token,password,signing_secret,url}`).
pub fn is_webhook_target_secret_key(key: &str) -> bool {
    let trimmed = key.trim().to_ascii_lowercase();
    let Some(rest) = trimmed.strip_prefix("webhook_target_") else {
        return false;
    };
    let slug = rest
        .strip_suffix("_auth_token")
        .or_else(|| rest.strip_suffix("_password"))
        .or_else(|| rest.strip_suffix("_signing_secret"))
        .or_else(|| rest.strip_suffix("_url"));
    slug.is_some_and(is_valid_dynamic_slug)
}

/// Return `true` when `key` is a dynamic per-target Slack or Teams notification secret key.
pub fn is_notification_target_secret_key(key: &str) -> bool {
    let trimmed = key.trim();
    if let Some(rest) = trimmed.strip_prefix("slack_target_") {
        let slug = rest
            .strip_suffix("_webhook_url")
            .or_else(|| rest.strip_suffix("_bot_token"));
        return slug.is_some_and(is_valid_dynamic_slug);
    }
    if let Some(rest) = trimmed.strip_prefix("teams_target_") {
        let slug = rest
            .strip_suffix("_webhook_url")
            .or_else(|| rest.strip_suffix("_graph_token"));
        return slug.is_some_and(is_valid_dynamic_slug);
    }
    false
}

/// Return `true` when `key` is a dynamic per-instance Grafana secret key
/// (`grafana_instance_<slug>_api_token` or `grafana_instance_<slug>_password`).
pub fn is_grafana_instance_secret_key(key: &str) -> bool {
    let trimmed = key.trim();
    let Some(rest) = trimmed.strip_prefix("grafana_instance_") else {
        return false;
    };
    let slug = rest
        .strip_suffix("_api_token")
        .or_else(|| rest.strip_suffix("_password"));
    slug.is_some_and(is_valid_dynamic_slug)
}

/// Return `true` when `key` is a dynamic per-instance Salesforce secret key
/// (`salesforce_instance_<slug>_(client_secret|password|security_token|refresh_token|access_token)`).
pub fn is_salesforce_instance_secret_key(key: &str) -> bool {
    let trimmed = key.trim();
    let Some(rest) = trimmed.strip_prefix("salesforce_instance_") else {
        return false;
    };
    let slug = rest
        .strip_suffix("_client_secret")
        .or_else(|| rest.strip_suffix("_security_token"))
        .or_else(|| rest.strip_suffix("_refresh_token"))
        .or_else(|| rest.strip_suffix("_access_token"))
        .or_else(|| rest.strip_suffix("_password"));
    slug.is_some_and(is_valid_dynamic_slug)
}

/// Return `true` when `key` is a dynamic per-instance or per-target secret key.
pub fn is_dynamic_secret_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    is_grafana_instance_secret_key(&lower)
        || is_salesforce_instance_secret_key(&lower)
        || is_notification_target_secret_key(&lower)
        || is_webhook_target_secret_key(&lower)
}

#[derive(Debug, Clone, Default)]
pub struct EffectiveProfileView {
    pub values: HashMap<String, String>,
    pub sources: HashMap<String, String>,
    pub locked_keys: HashSet<String>,
    pub sensitive_keys: HashSet<String>,
    pub db_controlled_keys: HashSet<String>,
    pub updated_by: HashMap<String, String>,
}

/// Merge local profile settings (`settings.json`), DB-controlled admin settings
/// (`public.admin_controlled_settings`), and local vault/PAM secrets without clobbering.
///
/// Precedence:
/// 1. `db_admin` with `locked_for_analysts == true` (always wins over local file/vault)
/// 2. Local `settings_file` non-empty values (override unlocked `db_admin` entries)
/// 3. Unlocked `db_admin` non-empty values
/// 4. Local encrypted `vault` / `pam` secrets for secret keys absent from the above
pub fn build_effective_profile(
    local_profile: &HashMap<String, String>,
    db_admin_rows: &[AdminControlledSettingRow],
    vault_secrets: &HashMap<String, String>,
    existing_secret_sources: &HashMap<String, String>,
) -> EffectiveProfileView {
    let mut view = EffectiveProfileView::default();

    let direct_db_non_empty: HashSet<String> = db_admin_rows
        .iter()
        .filter(|r| !r.value_text.trim().is_empty())
        .map(|r| r.key.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    let direct_locked_keys: HashSet<String> = db_admin_rows
        .iter()
        .filter(|r| r.locked_for_analysts)
        .map(|r| r.key.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();

    // 1. Seed with unlocked DB admin rows first so local overrides can win on unlocked keys.
    for row in db_admin_rows {
        let key = row.key.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let aliases = crate::commands::rbac::policy_key_aliases(&key);
        view.db_controlled_keys.insert(key.clone());
        for alias in &aliases {
            view.db_controlled_keys.insert(alias.to_ascii_lowercase());
        }
        if row.is_sensitive {
            view.sensitive_keys.insert(key.clone());
            for alias in &aliases {
                view.sensitive_keys.insert(alias.to_ascii_lowercase());
            }
            if is_salesforce_named_subfield_key(&key) {
                view.sensitive_keys
                    .insert("salesforce_instances_json".to_string());
            }
        }
        if row.locked_for_analysts {
            for alias in &aliases {
                view.locked_keys.insert(alias.to_ascii_lowercase());
            }
            view.locked_keys.insert(key.clone());
        }
        if !row.updated_by.trim().is_empty() {
            let updated_by = row.updated_by.trim().to_string();
            for alias in &aliases {
                view.updated_by
                    .entry(alias.to_ascii_lowercase())
                    .or_insert_with(|| updated_by.clone());
            }
            view.updated_by.insert(key.clone(), updated_by);
        }
        let val = row.value_text.trim();
        if !val.is_empty() {
            let src = if is_pam_reference(val) {
                "pam_ref"
            } else {
                "db_admin"
            };
            view.values.insert(key.clone(), val.to_string());
            view.sources.insert(key.clone(), src.to_string());
            for alias in aliases {
                let alias_lc = alias.to_ascii_lowercase();
                if alias_lc != key && !direct_db_non_empty.contains(&alias_lc) {
                    view.values.insert(alias_lc.clone(), val.to_string());
                    view.sources.insert(alias_lc, src.to_string());
                }
            }
        }
    }

    // 2. Overlay local profile values for keys that are NOT locked by db_admin
    // (including locked rows whose administrator-enforced value is intentionally empty).
    let mut local_entries: Vec<(&String, &String)> = local_profile.iter().collect();
    local_entries.sort_by_key(|(a, _)| *a);
    let direct_local_non_empty: HashSet<String> = local_entries
        .iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .map(|(k, _)| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    for (k, v) in local_entries {
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }
        if view.locked_keys.contains(&key) {
            continue;
        }
        view.values.insert(key.clone(), val.to_string());
        let src = if is_pam_reference(val) {
            "pam_ref"
        } else {
            "settings_file"
        };
        view.sources.insert(key.clone(), src.to_string());
        for alias in crate::commands::rbac::policy_key_aliases(&key) {
            let alias_lc = alias.to_ascii_lowercase();
            if alias_lc != key
                && !view.locked_keys.contains(&alias_lc)
                && !direct_local_non_empty.contains(&alias_lc)
            {
                view.values.insert(alias_lc.clone(), val.to_string());
                view.sources.insert(alias_lc, src.to_string());
            }
        }
    }

    // 3. Re-assert locked db_admin values (including locked empty values) so local files
    // can never clobber or fill administrator-locked org config.
    for row in db_admin_rows {
        if !row.locked_for_analysts {
            continue;
        }
        let key = row.key.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let aliases = crate::commands::rbac::policy_key_aliases(&key);
        let val = row.value_text.trim();
        if val.is_empty() {
            for alias in aliases {
                let alias_lc = alias.to_ascii_lowercase();
                view.values.remove(&alias_lc);
                view.sources.remove(&alias_lc);
            }
            view.values.remove(&key);
            view.sources.insert(key, "db_admin".to_string());
        } else {
            let src = if is_pam_reference(val) {
                "pam_ref"
            } else {
                "db_admin"
            };
            view.values.insert(key.clone(), val.to_string());
            view.sources.insert(key.clone(), src.to_string());
            for alias in aliases {
                let alias_lc = alias.to_ascii_lowercase();
                if alias_lc != key && !direct_locked_keys.contains(&alias_lc) {
                    view.values.insert(alias_lc.clone(), val.to_string());
                    view.sources.insert(alias_lc, src.to_string());
                }
            }
        }
    }

    // 4. Fill any secret keys present only in local encrypted vault / PAM,
    // respecting administrator-locked keys (even when locked empty).
    for (spec_key, runtime_key) in SECRET_KEY_PAIRS {
        if view.locked_keys.contains(*spec_key) || view.values.contains_key(*spec_key) {
            continue;
        }
        let maybe_val = [*runtime_key, *spec_key]
            .into_iter()
            .chain(crate::commands::rbac::secret_key_aliases(spec_key))
            .find_map(|k| {
                vault_secrets
                    .get(k)
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
            });
        if let Some(val) = maybe_val {
            view.values.insert((*spec_key).to_string(), val.to_string());
            let src = existing_secret_sources
                .get(*spec_key)
                .or_else(|| existing_secret_sources.get(*runtime_key))
                .or_else(|| {
                    crate::commands::rbac::secret_key_aliases(spec_key)
                        .into_iter()
                        .find_map(|alias| existing_secret_sources.get(alias))
                })
                .cloned()
                .unwrap_or_else(|| "vault".to_string());
            view.sources.insert((*spec_key).to_string(), src);
        }
    }
    // Also fill dynamic per-instance/target secret keys from vault/PAM, respecting locks.
    for (k, v) in vault_secrets {
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty()
            || !is_dynamic_secret_key(&key)
            || view.locked_keys.contains(&key)
            || view.values.contains_key(&key)
        {
            continue;
        }
        view.values.insert(key.clone(), val.to_string());
        let src = existing_secret_sources
            .get(&key)
            .or_else(|| existing_secret_sources.get(k.trim()))
            .cloned()
            .unwrap_or_else(|| "vault".to_string());
        view.sources.insert(key, src);
    }

    view
}

/// Produce sanitized setting items combining `SETTING_SPECS`, `db_admin`, local profile, and vault.
pub fn build_sanitized_settings(
    local_profile: &HashMap<String, String>,
    db_admin_rows: &[AdminControlledSettingRow],
    vault_secrets: &HashMap<String, String>,
    existing_secret_sources: &HashMap<String, String>,
) -> Vec<SanitizedSettingItem> {
    let eff = build_effective_profile(
        local_profile,
        db_admin_rows,
        vault_secrets,
        existing_secret_sources,
    );
    sanitize_effective_settings_with_sensitive(
        &eff.values,
        &eff.sources,
        &eff.locked_keys,
        &eff.db_controlled_keys,
        &eff.updated_by,
        &eff.sensitive_keys,
    )
}

/// Compute canonical secret key names & their sources for `BootstrapState` (never returns values).
pub fn summarize_configured_secrets(
    secrets: &HashMap<String, String>,
    secret_sources: &HashMap<String, String>,
) -> (Vec<String>, HashMap<String, String>) {
    let mut keys = Vec::new();
    let mut sources = HashMap::new();
    for (spec_key, runtime_key) in SECRET_KEY_PAIRS {
        let present = secrets
            .get(*runtime_key)
            .or_else(|| secrets.get(*spec_key))
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        if present {
            keys.push((*spec_key).to_string());
            let src = secret_sources
                .get(*spec_key)
                .or_else(|| secret_sources.get(*runtime_key))
                .cloned()
                .unwrap_or_else(|| "vault".to_string());
            sources.insert((*spec_key).to_string(), src);
        }
    }
    // Also surface `db_dsn` if present in secret_sources (masked, never value)
    if let Some(src) = secret_sources.get("db_dsn") {
        if !keys.iter().any(|k| k == "db_dsn") {
            keys.push("db_dsn".to_string());
            sources.insert("db_dsn".to_string(), src.clone());
        }
    }
    // Also surface dynamic per-instance/target secret keys (masked, never raw values).
    for (k, v) in secrets {
        let key = k.trim().to_ascii_lowercase();
        if !v.trim().is_empty()
            && is_dynamic_secret_key(&key)
            && !keys.iter().any(|existing| existing == &key)
        {
            let src = secret_sources
                .get(&key)
                .or_else(|| secret_sources.get(k.trim()))
                .cloned()
                .unwrap_or_else(|| "vault".to_string());
            sources.insert(key.clone(), src);
            keys.push(key);
        }
    }
    for (k, src) in secret_sources {
        let key = k.trim().to_ascii_lowercase();
        if is_dynamic_secret_key(&key) && !keys.iter().any(|existing| existing == &key) {
            sources.insert(key.clone(), src.clone());
            keys.push(key);
        }
    }
    keys.sort();
    (keys, sources)
}

/// Extract the `secret_sources` map from an `EffectiveProfileView`.
pub fn extract_secret_sources_from_view(view: &EffectiveProfileView) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for spec in SETTING_SPECS {
        if spec.secret {
            let has_val = view
                .values
                .get(spec.key)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
                || crate::commands::rbac::secret_key_aliases(spec.key)
                    .into_iter()
                    .any(|alias| {
                        view.values
                            .get(alias)
                            .map(|v| !v.trim().is_empty())
                            .unwrap_or(false)
                    });
            if has_val {
                if let Some(src) = view.sources.get(spec.key).cloned().or_else(|| {
                    crate::commands::rbac::secret_key_aliases(spec.key)
                        .into_iter()
                        .find_map(|alias| view.sources.get(alias).cloned())
                }) {
                    out.insert(spec.key.to_string(), src);
                }
            }
        }
    }
    for extra in ["db_dsn", "llm_api_key"] {
        if view
            .values
            .get(extra)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
        {
            if let Some(src) = view.sources.get(extra) {
                out.entry(extra.to_string()).or_insert_with(|| src.clone());
            }
        }
    }
    for (spec_key, runtime_key) in SECRET_KEY_PAIRS {
        if runtime_key != spec_key {
            if let Some(src) = out.get(*spec_key).cloned() {
                out.entry((*runtime_key).to_string()).or_insert(src);
            }
        }
    }
    for (k, src) in &view.sources {
        if is_dynamic_secret_key(k)
            && view
                .values
                .get(k)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
        {
            out.insert(k.clone(), src.clone());
        }
    }
    out
}

/// Ensure configured Splunk ES tenant fields from `admin_controlled_settings` / profile
/// are reflected in `AIPolicyConfig::env_tenant_fields`.
pub fn merge_tenant_fields_into_policy(
    effective_values: &HashMap<String, String>,
    policy: &mut AIPolicyConfig,
) {
    let mut candidates = Vec::new();
    if let Some(primary) = effective_values.get("splunk_es_tenant_field") {
        let p = primary.trim();
        if !p.is_empty() {
            candidates.push(p.to_string());
        }
    }
    if let Some(aliases) = effective_values.get("splunk_es_tenant_aliases") {
        for part in aliases.split(',') {
            let p = part.trim();
            if !p.is_empty() {
                candidates.push(p.to_string());
            }
        }
    }
    for field in candidates.into_iter().rev() {
        if !policy
            .env_tenant_fields
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&field))
        {
            policy.env_tenant_fields.insert(0, field);
        }
    }
    for (key, target) in [
        (
            "auto_checkpoint_email_learning_enabled",
            &mut policy.auto_checkpoint_email_learning_enabled,
        ),
        (
            "auto_knowbe4_learning_enabled",
            &mut policy.auto_knowbe4_learning_enabled,
        ),
        (
            "auto_servicenow_learning_enabled",
            &mut policy.auto_servicenow_learning_enabled,
        ),
        (
            "auto_xmatters_learning_enabled",
            &mut policy.auto_xmatters_learning_enabled,
        ),
        (
            "auto_slack_learning_enabled",
            &mut policy.auto_slack_learning_enabled,
        ),
        (
            "auto_grafana_learning_enabled",
            &mut policy.auto_grafana_learning_enabled,
        ),
        (
            "auto_salesforce_learning_enabled",
            &mut policy.auto_salesforce_learning_enabled,
        ),
    ] {
        if let Some(val) = effective_values.get(key) {
            *target = val.trim().eq_ignore_ascii_case("true") || val.trim() == "1";
        }
    }
}

/// Apply effective merged settings (`db_admin` + local profile + vault) into runtime state
/// without clobbering hydrated DB values.
#[allow(clippy::too_many_arguments)]
pub fn apply_effective_to_runtime(
    local_profile: &HashMap<String, String>,
    db_admin_rows: &[AdminControlledSettingRow],
    cleared_keys: &[String],
    settings: &mut ConnectorSettings,
    secrets: &mut HashMap<String, String>,
    secret_sources: &mut HashMap<String, String>,
    prefs: &mut AppPreferences,
    policy: &mut AIPolicyConfig,
) -> EffectiveProfileView {
    let empty_vault = HashMap::new();
    let eff = build_effective_profile(local_profile, db_admin_rows, &empty_vault, secret_sources);

    // Never allow local clear_keys to clear keys currently supplied/locked by db_admin!
    let safe_cleared: Vec<String> = cleared_keys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|clean| {
            !clean.is_empty()
                && !eff.values.contains_key(clean)
                && !eff.locked_keys.contains(clean)
                && !crate::commands::rbac::secret_key_aliases(clean)
                    .into_iter()
                    .any(|alias| {
                        let alias_lc = alias.to_ascii_lowercase();
                        eff.values.contains_key(&alias_lc) || eff.locked_keys.contains(&alias_lc)
                    })
        })
        .collect();

    if !eff.values.is_empty() || !safe_cleared.is_empty() || !eff.locked_keys.is_empty() {
        apply_profile_to_runtime(&eff.values, &safe_cleared, settings, secrets, prefs);
    }

    // Scrub any runtime/vault secrets, sources, and custom fields for administrator-locked keys
    // (and aliases) whose effective value is empty (intentionally cleared or undecryptable).
    for locked_key in &eff.locked_keys {
        let mut keys_to_check = vec![locked_key.clone()];
        for alias in crate::commands::rbac::policy_key_aliases(locked_key) {
            let alias_lc = alias.to_ascii_lowercase();
            if !keys_to_check.contains(&alias_lc) {
                keys_to_check.push(alias_lc);
            }
        }
        let has_effective_value = keys_to_check
            .iter()
            .any(|k| eff.values.get(k).is_some_and(|v| !v.trim().is_empty()));
        if !has_effective_value {
            for k in &keys_to_check {
                secrets.retain(|sk, _| !sk.trim().eq_ignore_ascii_case(k));
                secret_sources.retain(|sk, _| !sk.trim().eq_ignore_ascii_case(k));
                settings
                    .custom_fields
                    .retain(|ck, _| !ck.trim().eq_ignore_ascii_case(k));
            }
        }
    }

    // Update secret_sources for all secrets currently active in runtime.
    let view_sources = extract_secret_sources_from_view(&eff);
    for (k, src) in view_sources {
        secret_sources.insert(k, src);
    }
    for k in &safe_cleared {
        secret_sources.retain(|sk, _| !sk.trim().eq_ignore_ascii_case(k));
        for alias in crate::commands::rbac::secret_key_aliases(k) {
            secret_sources.retain(|sk, _| !sk.trim().eq_ignore_ascii_case(alias));
        }
    }

    merge_tenant_fields_into_policy(&eff.values, policy);
    for (key, target) in [
        (
            "auto_checkpoint_email_learning_enabled",
            &mut policy.auto_checkpoint_email_learning_enabled,
        ),
        (
            "auto_knowbe4_learning_enabled",
            &mut policy.auto_knowbe4_learning_enabled,
        ),
        (
            "auto_servicenow_learning_enabled",
            &mut policy.auto_servicenow_learning_enabled,
        ),
        (
            "auto_xmatters_learning_enabled",
            &mut policy.auto_xmatters_learning_enabled,
        ),
        (
            "auto_slack_learning_enabled",
            &mut policy.auto_slack_learning_enabled,
        ),
        (
            "auto_grafana_learning_enabled",
            &mut policy.auto_grafana_learning_enabled,
        ),
        (
            "auto_salesforce_learning_enabled",
            &mut policy.auto_salesforce_learning_enabled,
        ),
    ] {
        if eff.locked_keys.contains(key)
            && eff
                .values
                .get(key)
                .map(|v| v.trim().is_empty())
                .unwrap_or(true)
        {
            *target = false;
        }
    }
    eff
}

fn is_salesforce_named_subfield_key(kl: &str) -> bool {
    matches!(
        kl,
        "salesforce_name"
            | "salesforce_api_url"
            | "salesforce_login_url"
            | "salesforce_web_base_url"
            | "salesforce_api_version"
            | "salesforce_auth_mode"
            | "salesforce_client_id"
            | "salesforce_username"
            | "salesforce_enabled"
    )
}

/// Collect lowercase DB-controlled sensitive keys (plus policy aliases) from `db_admin_rows`.
pub fn sensitive_keys_from_db_rows(db_rows: &[AdminControlledSettingRow]) -> HashSet<String> {
    let mut keys = HashSet::new();
    for row in db_rows.iter().filter(|r| r.is_sensitive) {
        let kl = row.key.trim().to_ascii_lowercase();
        if !kl.is_empty() {
            for alias in crate::commands::rbac::policy_key_aliases(&kl) {
                keys.insert(alias.to_ascii_lowercase());
            }
            if is_salesforce_named_subfield_key(&kl) {
                keys.insert("salesforce_instances_json".to_string());
            }
            keys.insert(kl);
        }
    }
    keys
}

/// Mask (`"********"` for IPC bootstrap) or strip (`strip_for_kv = true` for unencrypted KV persistence)
/// all `is_secret_store_key`, dedicated struct shadows, and `is_sensitive` DB-controlled fields.
pub fn redact_connector_settings_with_db_rows(
    settings: &mut ConnectorSettings,
    prefs: Option<&mut AppPreferences>,
    db_rows: &[AdminControlledSettingRow],
    strip_for_kv: bool,
) {
    let sensitive_keys = sensitive_keys_from_db_rows(db_rows);
    settings.custom_fields.retain(|k, _| {
        !crate::commands::rbac::is_secret_store_key(k)
            && (!strip_for_kv || !crate::commands::rbac::is_dedicated_struct_or_pref_key(k))
    });
    if strip_for_kv {
        settings
            .custom_fields
            .retain(|k, _| !sensitive_keys.contains(&k.trim().to_ascii_lowercase()));
    } else {
        for (k, v) in &mut settings.custom_fields {
            if sensitive_keys.contains(&k.trim().to_ascii_lowercase()) && !v.trim().is_empty() {
                *v = "********".to_string();
            }
        }
    }

    let apply_mask = |key: &str, slot: &mut String| {
        if sensitive_keys.contains(key) && !slot.trim().is_empty() {
            if strip_for_kv {
                slot.clear();
            } else {
                *slot = "********".to_string();
            }
        }
    };
    apply_mask("splunk_host", &mut settings.splunk_base_url);
    apply_mask("ca_bundle", &mut settings.splunk_ca_bundle);
    apply_mask("splunk_ca_bundle", &mut settings.splunk_ca_bundle);
    apply_mask("s1_console_url", &mut settings.s1_base_url);
    apply_mask("rf_base_url", &mut settings.rf_base_url);
    apply_mask("rf_llm_provider", &mut settings.llm_provider);
    apply_mask("rf_llm_model", &mut settings.llm_model);
    apply_mask("rf_llm_base_url", &mut settings.llm_base_url);
    apply_mask("ms_copilot_auth_mode", &mut settings.copilot_transport);
    apply_mask("ms_copilot_tenant_id", &mut settings.copilot_tenant_id);
    apply_mask("ms_copilot_client_id", &mut settings.copilot_client_id);
    apply_mask("secret_provider", &mut settings.pam_provider);
    for url_key in [
        "vault_url",
        "onepassword_url",
        "bitwarden_url",
        "tss_url",
        "akeyless_url",
    ] {
        apply_mask(url_key, &mut settings.pam_url);
    }

    if let Some(p) = prefs {
        if sensitive_keys.contains("soclens_timezone") && !p.timezone.trim().is_empty() {
            if strip_for_kv {
                p.timezone = "America/New_York".to_string();
            } else {
                p.timezone = "********".to_string();
            }
        }
        if sensitive_keys.contains("soclens_analyst_id")
            && p.manual_analyst_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        {
            if strip_for_kv {
                p.manual_analyst_id = None;
            } else {
                p.manual_analyst_id = Some("********".to_string());
            }
        }
    }
}

/// Scrub stale memory-only `pam_secrets` entries whenever DB/effective rows resolve a locked
/// or DB-controlled setting to empty, undecryptable, or a non-`pam://` literal value.
pub fn scrub_stale_pam_secrets_from_effective(
    state: &AppState,
    db_admin_rows: &[AdminControlledSettingRow],
    eff: &EffectiveProfileView,
) {
    for locked_key in &eff.locked_keys {
        if eff.sources.get(locked_key).map(String::as_str) != Some("pam_ref") {
            state.remove_pam_secret_key(locked_key);
        }
    }
    for row in db_admin_rows {
        let key = row.key.trim();
        if !key.is_empty() && !is_pam_reference(row.value_text.trim()) {
            state.remove_pam_secret_key(key);
        }
    }
}

async fn load_kv<T: serde::de::DeserializeOwned>(storage: &StorageEngine, key: &str) -> Option<T> {
    let raw = audit_repo::get_kv_setting(&storage.pool, key)
        .await
        .ok()??;
    serde_json::from_str(&raw).ok()
}

/// Re-hydrate all settings, secrets, policies, branding, and v3 data from storage + local store.
pub async fn rehydrate_state_from_storage(
    state: &AppState,
    storage: &StorageEngine,
    profile_override: Option<&str>,
    reload_local_file: bool,
) -> Result<(), String> {
    v3_migration::sync_v3_public_tables_into_v4(&storage.pool).await;

    if reload_local_file {
        let loaded = load_original_settings_store(None);
        if let Ok(mut guard) = state.settings_store.lock() {
            *guard = loaded.store;
        }
        if let Ok(mut es) = state.encryption_summary.lock() {
            *es = loaded.encryption_summary;
        }
        if let Some(pass) = state.vault_master_key_for_read() {
            if let Ok(vault_map) = load_encrypted_secrets(
                &state.workspace_dir.join("vault.enc.json"),
                &pass,
                "ws_default",
            ) {
                if let Ok(mut sec) = state.secrets.lock() {
                    for (k, v) in vault_map {
                        if !v.trim().is_empty() {
                            sec.entry(k).or_insert(v);
                        }
                    }
                }
            }
        }
    }

    let (active_profile, local_profile) = {
        let store = state.settings_store.lock().map_err(|e| e.to_string())?;
        let target = profile_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&store.active_profile)
            .to_string();
        let map = store.profiles.get(&target).cloned().unwrap_or_default();
        (target, map)
    };

    let admin_key = state.admin_key_clone();
    let db_rows = load_effective_admin_policy_rows_with_key(
        &storage.pool,
        Some(&active_profile),
        admin_key.as_ref(),
    )
    .await
    .map_err(|e| format!("Failed to rehydrate administrator policy settings: {e}"))?;

    let kv_policy: Option<AIPolicyConfig> = load_kv(storage, "ai_policy").await;
    let kv_branding: Option<UiBranding> = load_kv(storage, "ui_branding").await;
    let is_shared = matches!(storage.pool, DbPool::Postgres(_)) || state.is_shared_db_mode();
    let kv_prefs: Option<AppPreferences> = if is_shared {
        load_local_preferences(&state.workspace_dir)
    } else {
        load_local_preferences(&state.workspace_dir).or(load_kv(storage, "app_preferences").await)
    };

    if let Some(b) = kv_branding {
        if let Ok(mut guard) = state.branding.lock() {
            *guard = b;
        }
    }
    if let Some(p) = kv_policy {
        state.kill_switch.set_engaged(p.kill_switch_engaged);
        if let Ok(mut guard) = state.policy.lock() {
            *guard = p;
        }
    }
    if let Some(pr) = kv_prefs {
        if let Ok(mut guard) = state.preferences.lock() {
            *guard = pr;
        }
    }

    if let Ok(mut guard) = state.db_admin_rows.lock() {
        *guard = db_rows.clone();
    }

    let eff_opt = if let (Ok(mut s), Ok(mut sec), Ok(mut src), Ok(mut pr), Ok(mut pol)) = (
        state.settings.lock(),
        state.secrets.lock(),
        state.secret_sources.lock(),
        state.preferences.lock(),
        state.policy.lock(),
    ) {
        Some(apply_effective_to_runtime(
            &local_profile,
            &db_rows,
            &[],
            &mut s,
            &mut sec,
            &mut src,
            &mut pr,
            &mut pol,
        ))
    } else {
        None
    };
    if let Some(eff) = eff_opt {
        scrub_stale_pam_secrets_from_effective(state, &db_rows, &eff);
    }

    state.invalidate_es_schema_cache();
    Ok(())
}
