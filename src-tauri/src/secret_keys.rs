//! Canonical mapping between internal `secrets` runtime keys and `SETTING_SPECS` keys,
//! locked-row runtime overlay, and locked-empty runtime field scrubbing helpers.

use crate::commands::rbac::secret_key_aliases;
use crate::pam_auto::has_pam_ref_prefix;
use crate::state_persistence::lookup_ci;
use soclens_core::settings_specs::is_secret_setting_key;
use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings};
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use std::collections::HashMap;

pub(crate) fn clear_locked_empty_runtime_field(
    locked_key: &str,
    settings: &mut ConnectorSettings,
    prefs: &mut AppPreferences,
) {
    let trimmed = locked_key.trim();
    settings
        .custom_fields
        .retain(|k, _| !k.trim().eq_ignore_ascii_case(trimmed));
    match trimmed.to_ascii_lowercase().as_str() {
        "splunk_host" => settings.splunk_base_url.clear(),
        "splunk_verify_ssl" => settings.splunk_verify_ssl = true,
        "ca_bundle" => settings.splunk_ca_bundle.clear(),
        "s1_console_url" => settings.s1_base_url.clear(),
        "s1_verify_ssl" => settings.s1_verify_ssl = true,
        "rf_base_url" => settings.rf_base_url.clear(),
        "rf_llm_provider" => settings.llm_provider.clear(),
        "rf_llm_model" => settings.llm_model.clear(),
        "rf_llm_base_url" => settings.llm_base_url.clear(),
        "ms_copilot_auth_mode" => settings.copilot_transport.clear(),
        "ms_copilot_tenant_id" => settings.copilot_tenant_id.clear(),
        "ms_copilot_client_id" => settings.copilot_client_id.clear(),
        "secret_provider" => settings.pam_provider.clear(),
        "vault_url" | "onepassword_url" | "bitwarden_url" | "tss_url" | "akeyless_url" => {
            settings.pam_url.clear();
        }
        "soclens_timezone" => prefs.timezone = AppPreferences::default().timezone,
        "soclens_analyst_id" => prefs.manual_analyst_id = None,
        _ => {}
    }
}

fn pam_url_key_matches_provider(url_key: &str, pam_provider: &str) -> bool {
    match pam_provider.trim().to_ascii_lowercase().as_str() {
        "hashicorp_vault" => url_key == "vault_url",
        "onepassword_connect" | "one_password_connect" => url_key == "onepassword_url",
        "bitwarden" => url_key == "bitwarden_url",
        "secret_server" | "delinea_secret_server" => url_key == "tss_url",
        "akeyless" => url_key == "akeyless_url",
        "" => true,
        _ => true,
    }
}

pub(crate) fn canonical_secret_spec_key(key: &str) -> String {
    let trim_lc = key.trim().to_ascii_lowercase();
    match trim_lc.as_str() {
        "llm_api_key" | "rf_llm_api_key" => "rf_llm_api_key".to_string(),
        _ => SECRET_KEY_PAIRS
            .iter()
            .find(|(spec, runtime)| *spec == trim_lc || *runtime == trim_lc)
            .map(|(spec, _)| (*spec).to_string())
            .unwrap_or(trim_lc),
    }
}

fn scrub_secret_and_aliases(
    key_lc: &str,
    secrets: &mut HashMap<String, String>,
    secret_sources: &mut HashMap<String, String>,
) {
    secrets.retain(|k, _| !k.trim().eq_ignore_ascii_case(key_lc));
    secret_sources.retain(|k, _| !k.trim().eq_ignore_ascii_case(key_lc));
    for alias in secret_key_aliases(key_lc) {
        secrets.retain(|k, _| !k.trim().eq_ignore_ascii_case(alias));
        secret_sources.retain(|k, _| !k.trim().eq_ignore_ascii_case(alias));
    }
}

/// Overlay locked `admin_controlled_settings` rows onto runtime state after `save_settings`.
pub(crate) fn overlay_locked_admin_rows_on_runtime(
    db_rows: &[AdminControlledSettingRow],
    settings: &mut ConnectorSettings,
    secrets: &mut HashMap<String, String>,
    secret_sources: &mut HashMap<String, String>,
    prefs: &mut AppPreferences,
    policy: &mut AIPolicyConfig,
) {
    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        if row.key.trim().eq_ignore_ascii_case("secret_provider") {
            let val = row.value_text.trim();
            if val.is_empty() || val.eq_ignore_ascii_case("none") {
                settings.pam_provider.clear();
            } else {
                settings.pam_provider = val.to_string();
            }
        }
    }

    let mut locked_values: HashMap<String, String> = HashMap::new();
    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        let raw_trim = row.key.trim();
        let key_lc = canonical_secret_spec_key(raw_trim);
        if key_lc.is_empty() {
            continue;
        }
        let val = row.value_text.trim();
        settings.custom_fields.retain(|k, _| {
            !k.trim().eq_ignore_ascii_case(&key_lc) && !k.trim().eq_ignore_ascii_case(raw_trim)
        });

        if val.is_empty() {
            scrub_secret_and_aliases(&key_lc, secrets, secret_sources);
            if matches!(
                key_lc.as_str(),
                "vault_url" | "onepassword_url" | "bitwarden_url" | "tss_url" | "akeyless_url"
            ) {
                if pam_url_key_matches_provider(&key_lc, &settings.pam_provider) {
                    settings.pam_url.clear();
                }
            } else {
                clear_locked_empty_runtime_field(&key_lc, settings, prefs);
            }
            continue;
        }

        if row.is_sensitive || is_secret_setting_key(&key_lc) {
            scrub_secret_and_aliases(&key_lc, secrets, secret_sources);
            if has_pam_ref_prefix(val) {
                secret_sources.insert(key_lc, "pam_ref".to_string());
            } else {
                let mut runtime_keys: Vec<&str> = SECRET_KEY_PAIRS
                    .iter()
                    .filter(|(spec, _)| *spec == key_lc)
                    .map(|(_, runtime)| *runtime)
                    .collect();
                if key_lc == "rf_llm_api_key" && !runtime_keys.contains(&"llm_api_key") {
                    runtime_keys.push("llm_api_key");
                }
                if runtime_keys.is_empty() {
                    secrets.insert(key_lc.clone(), val.to_string());
                } else {
                    for rk in runtime_keys {
                        secrets.insert(rk.to_string(), val.to_string());
                    }
                }
                secret_sources.insert(key_lc, "db_admin".to_string());
            }
            continue;
        }

        locked_values.insert(key_lc.clone(), val.to_string());
        match key_lc.as_str() {
            "splunk_host" => settings.splunk_base_url = val.to_string(),
            "splunk_verify_ssl" => {
                settings.splunk_verify_ssl = !val.eq_ignore_ascii_case("false") && val != "0";
            }
            "ca_bundle" => settings.splunk_ca_bundle = val.to_string(),
            "s1_console_url" => settings.s1_base_url = val.to_string(),
            "s1_verify_ssl" => {
                settings.s1_verify_ssl = val.eq_ignore_ascii_case("true") || val == "1";
            }
            "rf_base_url" => settings.rf_base_url = val.to_string(),
            "rf_llm_provider" => settings.llm_provider = val.to_string(),
            "rf_llm_model" => settings.llm_model = val.to_string(),
            "rf_llm_base_url" => settings.llm_base_url = val.to_string(),
            "ms_copilot_auth_mode" => settings.copilot_transport = val.to_string(),
            "ms_copilot_tenant_id" => settings.copilot_tenant_id = val.to_string(),
            "ms_copilot_client_id" => settings.copilot_client_id = val.to_string(),
            "secret_provider" | "db_dsn" | "postgres_url" => {}
            "vault_url" | "onepassword_url" | "bitwarden_url" | "tss_url" | "akeyless_url" => {
                if pam_url_key_matches_provider(&key_lc, &settings.pam_provider) {
                    settings.pam_url = val.to_string();
                }
            }
            "soclens_timezone" => prefs.timezone = val.to_string(),
            "soclens_analyst_id" => prefs.manual_analyst_id = Some(val.to_string()),
            _ => {
                settings.custom_fields.insert(key_lc, val.to_string());
            }
        }
    }

    crate::hydration::merge_tenant_fields_into_policy(&locked_values, policy);
}

/// Compute canonical secret key names & their sources for `BootstrapState` (never returns values).
pub fn summarize_configured_secrets(
    secrets: &HashMap<String, String>,
    secret_sources: &HashMap<String, String>,
) -> (Vec<String>, HashMap<String, String>) {
    let mut keys = Vec::new();
    let mut sources = HashMap::new();
    for (spec_key, runtime_key) in SECRET_KEY_PAIRS {
        let present = lookup_ci(secrets, runtime_key)
            .or_else(|| lookup_ci(secrets, spec_key))
            .or_else(|| {
                secret_key_aliases(spec_key)
                    .into_iter()
                    .find_map(|alias| lookup_ci(secrets, alias))
            })
            .is_some();
        if present {
            keys.push((*spec_key).to_string());
            let src = lookup_ci(secret_sources, spec_key)
                .or_else(|| lookup_ci(secret_sources, runtime_key))
                .or_else(|| {
                    secret_key_aliases(spec_key)
                        .into_iter()
                        .find_map(|alias| lookup_ci(secret_sources, alias))
                })
                .unwrap_or("vault")
                .to_string();
            sources.insert((*spec_key).to_string(), src);
        }
    }
    if let Some(src) = lookup_ci(secret_sources, "db_dsn") {
        if !keys.iter().any(|k| k == "db_dsn") {
            keys.push("db_dsn".to_string());
            sources.insert("db_dsn".to_string(), src.to_string());
        }
    }
    keys.sort();
    (keys, sources)
}

fn scrub_pam_key_targets(
    key: &str,
    pam_secrets: &mut HashMap<String, zeroize::Zeroizing<String>>,
    secret_sources: &mut HashMap<String, String>,
) {
    let mut targets = vec![key.trim().to_ascii_lowercase()];
    for alias in secret_key_aliases(key) {
        targets.push(alias.to_ascii_lowercase());
    }
    pam_secrets.retain(|pk, _| !targets.iter().any(|t| pk.trim().eq_ignore_ascii_case(t)));
    secret_sources
        .retain(|sk, v| !(v == "pam" && targets.iter().any(|t| sk.trim().eq_ignore_ascii_case(t))));
}

pub(crate) fn scrub_pam_maps_for_effective(
    eff: &crate::hydration::EffectiveProfileView,
    pam_secrets: &mut HashMap<String, zeroize::Zeroizing<String>>,
    secret_sources: &mut HashMap<String, String>,
) {
    for lk in &eff.locked_keys {
        let is_pam_ref = eff
            .values
            .iter()
            .find(|(vk, _)| vk.eq_ignore_ascii_case(lk))
            .is_some_and(|(_, v)| soclens_storage::admin_crypto::is_pam_reference(v));
        if !is_pam_ref {
            scrub_pam_key_targets(lk, pam_secrets, secret_sources);
        }
    }
    for (vk, vv) in &eff.values {
        if !soclens_storage::admin_crypto::is_pam_reference(vv.trim()) {
            scrub_pam_key_targets(vk, pam_secrets, secret_sources);
        }
    }
}

pub(crate) fn scrub_pam_maps_for_saved_keys(
    keys: &[String],
    db_rows: &[AdminControlledSettingRow],
    pam_secrets: &mut HashMap<String, zeroize::Zeroizing<String>>,
    secret_sources: &mut HashMap<String, String>,
) {
    for key in keys {
        let mut candidates = vec![key.trim().to_ascii_lowercase()];
        candidates.extend(
            secret_key_aliases(key)
                .into_iter()
                .map(str::to_ascii_lowercase),
        );
        let locked_pam = db_rows.iter().any(|r| {
            r.locked_for_analysts
                && soclens_storage::admin_crypto::is_pam_reference(r.value_text.trim())
                && candidates
                    .iter()
                    .any(|c| r.key.trim().eq_ignore_ascii_case(c))
        });
        if !locked_pam {
            scrub_pam_key_targets(key, pam_secrets, secret_sources);
        }
    }
}

pub(crate) fn scrub_pam_maps_for_locked_rows(
    db_rows: &[AdminControlledSettingRow],
    pam_secrets: &mut HashMap<String, zeroize::Zeroizing<String>>,
    secret_sources: &mut HashMap<String, String>,
) {
    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        if !soclens_storage::admin_crypto::is_pam_reference(row.value_text.trim()) {
            scrub_pam_key_targets(&row.key, pam_secrets, secret_sources);
        }
    }
}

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
];

pub(crate) struct VaultUpdatePlan {
    pub(crate) updated_keys: Vec<String>,
    pub(crate) candidate: HashMap<String, String>,
    pub(crate) pass: zeroize::Zeroizing<String>,
    pub(crate) persist_passphrase: bool,
}

pub(crate) fn prepare_vault_update_plan(
    state: &crate::state::AppState,
    secrets_snapshot: &HashMap<String, String>,
    sources_snapshot: &HashMap<String, String>,
    new_secrets: Option<HashMap<String, String>>,
    vault_passphrase: Option<&str>,
) -> Result<Option<VaultUpdatePlan>, String> {
    let Some(new_secrets) = new_secrets else {
        return Ok(None);
    };
    let updates: Vec<(String, String)> = new_secrets
        .into_iter()
        .filter_map(|(k, v)| {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            (!key.is_empty() && !val.is_empty() && val != "********" && !has_pam_ref_prefix(&val))
                .then_some((key, val))
        })
        .collect();
    if updates.is_empty() {
        return Ok(None);
    }

    let vault_path = state.workspace_dir.join("vault.enc.json");
    let (pass, persist_passphrase, mut candidate) = if vault_path.is_file() {
        let (cand_pass, persist) = match vault_passphrase.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => (zeroize::Zeroizing::new(raw.to_string()), true),
            None => (
                state.vault_master_key_for_read().ok_or_else(|| {
                    "Existing vault is locked; provide your master passphrase to update secrets."
                        .to_string()
                })?,
                false,
            ),
        };
        let loaded = soclens_secrets::local_vault::load_encrypted_secrets(
            &vault_path,
            &cand_pass,
            "ws_default",
        )
        .map_err(|e| {
            format!(
                "Failed to unlock existing vault: {}",
                soclens_core::redaction::redact_secrets(&e.to_string())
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
        let (cand_pass, persist) = state.peek_vault_master_key_for_new_vault(vault_passphrase)?;
        let mut initial = HashMap::new();
        for (k, v) in secrets_snapshot {
            let key_lc = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key_lc.is_empty()
                || val.is_empty()
                || has_pam_ref_prefix(val)
                || crate::hydration::is_non_vault_secret_source(&key_lc, sources_snapshot)
            {
                continue;
            }
            initial.insert(key_lc, val.to_string());
        }
        (cand_pass, persist, initial)
    };

    let mut updated_keys = Vec::with_capacity(updates.len());
    for (key, val) in updates {
        candidate.retain(|ck, _| !ck.trim().eq_ignore_ascii_case(&key));
        for alias in secret_key_aliases(&key) {
            candidate.retain(|ck, _| !ck.trim().eq_ignore_ascii_case(alias));
        }
        updated_keys.push(key.clone());
        candidate.insert(key, val);
    }

    Ok(Some(VaultUpdatePlan {
        updated_keys,
        candidate,
        pass,
        persist_passphrase,
    }))
}

pub(crate) fn apply_vault_plan_to_runtime(
    plan: &VaultUpdatePlan,
    next_secrets: &mut HashMap<String, String>,
    next_sources: &mut HashMap<String, String>,
) {
    for k in &plan.updated_keys {
        if let Some(val) = plan.candidate.get(k) {
            scrub_secret_and_aliases(k, next_secrets, next_sources);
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
                next_secrets.insert(k.clone(), val.clone());
            } else {
                for rk in runtime_keys {
                    next_secrets.insert(rk.to_string(), val.clone());
                }
            }
            let src_key = spec_key_match.unwrap_or(k.as_str()).to_string();
            next_sources.insert(src_key, "vault".to_string());
        }
    }
}
