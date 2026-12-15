//! Origin-bound credential/settings projection, fail-closed alert routing,
//! and alert provenance stamping across multi-instance integrations.

use super::{
    canonical_multi_instance_integration_id, instances_json_setting_key,
    integration_instance_secret_key, validate_integration_instances_json,
    ResolvedIntegrationInstance, DEFAULT_INSTANCE_ID,
};
use crate::integrations::{
    integration_meta, is_integration_enabled, parse_bool_flag, INTEGRATION_REGISTRY,
};
use crate::models::{AlertQueueItem, ConnectorSettings};
use crate::settings_specs::{is_verify_ssl_setting_key, SETTING_SPECS};
use serde_json::Value;
use std::collections::HashMap;

fn lookup_ci<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    map.get(key).map(String::as_str).or_else(|| {
        map.iter()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    })
}

fn secret_aliases_for_integration(integration_id: &str) -> &'static [(&'static str, &'static str)] {
    match integration_id {
        "sentinelone" => &[("s1_api_token", "s1_token")],
        "recorded_future" => &[("rf_api_token", "rf_token")],
        _ => &[],
    }
}

fn is_secret_belonging_to_integration(integration_id: &str, key: &str) -> bool {
    let low = key.trim().to_ascii_lowercase();
    let inst_prefix = format!("{integration_id}_instance_");
    if low.starts_with(&inst_prefix) {
        return true;
    }
    if SETTING_SPECS
        .iter()
        .any(|s| s.category == integration_id && s.secret && s.key == low)
    {
        return true;
    }
    secret_aliases_for_integration(integration_id)
        .iter()
        .any(|(_, alias)| *alias == low)
}

pub(crate) fn has_configured_primary_instance(
    integration_id: &str,
    settings: &ConnectorSettings,
    secrets: Option<&HashMap<String, String>>,
) -> bool {
    let Some(meta) = integration_meta(integration_id) else {
        return false;
    };
    let has_sec = |k: &str| {
        secrets
            .and_then(|m| lookup_ci(m, k))
            .is_some_and(|v| !v.trim().is_empty())
    };
    match meta.id {
        "splunk" => {
            if !settings.splunk_base_url.trim().is_empty()
                || has_sec("splunk_token")
                || has_sec("splunk_password")
            {
                return true;
            }
        }
        "sentinelone" => {
            if !settings.s1_base_url.trim().is_empty()
                || has_sec("s1_token")
                || has_sec("s1_api_token")
            {
                return true;
            }
        }
        "recorded_future" => {
            let rf_url = settings.rf_base_url.trim();
            if (!rf_url.is_empty()
                && !rf_url.eq_ignore_ascii_case("https://api.recordedfuture.com"))
                || has_sec("rf_token")
                || has_sec("rf_api_token")
            {
                return true;
            }
        }
        _ => {}
    }
    let instances_key = instances_json_setting_key(meta.id);
    for spec in SETTING_SPECS.iter().filter(|s| s.category == meta.id) {
        if spec.key == meta.enabled_key
            || is_verify_ssl_setting_key(spec.key)
            || spec.value_type == "choice"
            || instances_key.as_deref() == Some(spec.key)
        {
            continue;
        }
        if spec.secret && has_sec(spec.key) {
            return true;
        }
        if let Some(raw) = lookup_ci(&settings.custom_fields, spec.key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed != spec.default_val {
                return true;
            }
        }
    }
    false
}

fn project_scoped_secrets(
    integration_id: &str,
    instance_id: &str,
    secrets: &HashMap<String, String>,
) -> HashMap<String, String> {
    // T-02: Start with ONLY global non-integration secrets; strip ALL secrets belonging to this integration.
    let mut scoped: HashMap<String, String> = secrets
        .iter()
        .filter(|(k, _)| !is_secret_belonging_to_integration(integration_id, k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let aliases = secret_aliases_for_integration(integration_id);
    for spec in SETTING_SPECS
        .iter()
        .filter(|s| s.category == integration_id && s.secret)
    {
        let value = if instance_id == DEFAULT_INSTANCE_ID {
            let alias = aliases
                .iter()
                .find(|(canon, _)| *canon == spec.key)
                .map(|(_, a)| *a);
            lookup_ci(secrets, spec.key)
                .or_else(|| alias.and_then(|a| lookup_ci(secrets, a)))
                .map(str::trim)
                .filter(|v| !v.is_empty())
        } else {
            let inst_key = integration_instance_secret_key(integration_id, instance_id, spec.key);
            lookup_ci(secrets, &inst_key)
                .map(str::trim)
                .filter(|v| !v.is_empty())
        };
        if let Some(val) = value {
            scoped.insert(spec.key.to_string(), val.to_string());
            if let Some((_, alias)) = aliases.iter().find(|(canon, _)| *canon == spec.key) {
                scoped.insert((*alias).to_string(), val.to_string());
            }
        }
    }
    scoped
}

fn project_instance_settings(
    integration_id: &str,
    base: &ConnectorSettings,
    overrides: Option<&HashMap<String, String>>,
) -> ConnectorSettings {
    let mut projected = base.clone();
    let instances_key = format!("{integration_id}_instances_json");
    projected
        .custom_fields
        .retain(|k, _| !k.trim().eq_ignore_ascii_case(&instances_key));

    let Some(overrides) = overrides else {
        if integration_id == "splunk" && projected.splunk_base_url.trim().is_empty() {
            if let Some(h) = lookup_ci(&projected.custom_fields, "splunk_host") {
                projected.splunk_base_url = h.trim().to_string();
            }
        } else if integration_id == "sentinelone" && projected.s1_base_url.trim().is_empty() {
            if let Some(u) = lookup_ci(&projected.custom_fields, "s1_console_url") {
                projected.s1_base_url = u.trim().to_string();
            }
        } else if integration_id == "recorded_future" && projected.rf_base_url.trim().is_empty() {
            if let Some(u) = lookup_ci(&projected.custom_fields, "rf_base_url") {
                projected.rf_base_url = u.trim().to_string();
            }
        }
        return projected;
    };

    // Named instance: strip primary integration settings first so primary endpoints/usernames cannot bleed across instances.
    let enabled_key = integration_meta(integration_id)
        .map(|m| m.enabled_key)
        .unwrap_or("");
    projected.custom_fields.retain(|k, _| {
        let low = k.trim().to_ascii_lowercase();
        if low == enabled_key {
            return true;
        }
        if is_verify_ssl_setting_key(&low)
            && (low.starts_with(&format!("{integration_id}_"))
                || SETTING_SPECS
                    .iter()
                    .any(|s| s.category == integration_id && s.key == low))
        {
            return false;
        }
        !SETTING_SPECS
            .iter()
            .any(|s| s.category == integration_id && s.key == low)
    });
    match integration_id {
        "splunk" => {
            projected.splunk_base_url.clear();
            projected.splunk_verify_ssl = true;
        }
        "sentinelone" => {
            projected.s1_base_url.clear();
            projected.s1_verify_ssl = true;
        }
        "recorded_future" => {
            projected.rf_base_url.clear();
        }
        _ => {}
    }

    for (k, v) in overrides {
        let low = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        projected.custom_fields.insert(low.clone(), val.clone());
        match low.as_str() {
            "splunk_host" => projected.splunk_base_url = val,
            "splunk_verify_ssl" => {
                projected.splunk_verify_ssl = parse_bool_flag(&val).unwrap_or(true);
            }
            "s1_console_url" => projected.s1_base_url = val,
            "s1_verify_ssl" => {
                projected.s1_verify_ssl = parse_bool_flag(&val).unwrap_or(true);
            }
            "rf_base_url" => projected.rf_base_url = val,
            _ => {}
        }
    }

    projected
}

/// Resolve `"default"` (when configured) plus all valid entries in `<integration>_instances_json`
/// into origin-isolated `(ConnectorSettings, HashMap<String, String>)` projections.
pub fn resolve_integration_instances(
    integration_id: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Vec<ResolvedIntegrationInstance> {
    let Some(canonical_id) = canonical_multi_instance_integration_id(integration_id) else {
        return Vec::new();
    };
    let integration_enabled = is_integration_enabled(canonical_id, settings, Some(secrets));
    let mut out = Vec::new();

    if has_configured_primary_instance(canonical_id, settings, Some(secrets)) {
        out.push(ResolvedIntegrationInstance {
            integration_id: canonical_id.to_string(),
            instance_id: DEFAULT_INSTANCE_ID.to_string(),
            instance_name: "Primary".to_string(),
            enabled: integration_enabled,
            settings: project_instance_settings(canonical_id, settings, None),
            secrets: project_scoped_secrets(canonical_id, DEFAULT_INSTANCE_ID, secrets),
        });
    }

    if let Some(key) = instances_json_setting_key(canonical_id) {
        if let Some(raw) = lookup_ci(&settings.custom_fields, &key) {
            if let Ok(metas) = validate_integration_instances_json(canonical_id, raw) {
                for meta in metas {
                    let scoped_secrets = project_scoped_secrets(canonical_id, &meta.id, secrets);
                    let projected_settings =
                        project_instance_settings(canonical_id, settings, Some(&meta.settings));
                    out.push(ResolvedIntegrationInstance {
                        integration_id: canonical_id.to_string(),
                        instance_id: meta.id,
                        instance_name: meta.name,
                        enabled: integration_enabled && meta.enabled,
                        settings: projected_settings,
                        secrets: scoped_secrets,
                    });
                }
            }
        }
    }

    out
}

/// Extract originating `instance_id` from `alert.instance_id` or `raw_json` provenance fields.
/// Only inspects `soclens_instance_id`, registered `<integration>_instance_id` keys, and
/// `instance_id` so unrelated vendor fields (e.g. `ec2_instance_id`) never misroute unscoped alerts.
pub fn alert_instance_id(alert: &AlertQueueItem) -> Option<String> {
    let direct = alert.instance_id.trim();
    if !direct.is_empty() {
        return Some(direct.to_ascii_lowercase());
    }
    let obj = alert.raw_json.as_object()?;
    if let Some(val) = obj.get("soclens_instance_id").and_then(Value::as_str) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_ascii_lowercase());
        }
    }
    for meta in INTEGRATION_REGISTRY {
        let k = format!("{}_instance_id", meta.id);
        if let Some(val) = obj.get(&k).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_ascii_lowercase());
            }
        }
    }
    if let Some(val) = obj.get("instance_id").and_then(Value::as_str) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_ascii_lowercase());
        }
    }
    None
}

fn instance_has_any_config(inst: &ResolvedIntegrationInstance) -> bool {
    if inst.instance_id == DEFAULT_INSTANCE_ID {
        return true;
    }
    let has_secret = SETTING_SPECS
        .iter()
        .filter(|s| s.category == inst.integration_id && s.secret)
        .any(|s| {
            inst.secrets
                .get(s.key)
                .is_some_and(|v| !v.trim().is_empty())
        });
    if has_secret {
        return true;
    }
    let enabled_key = integration_meta(&inst.integration_id)
        .map(|m| m.enabled_key)
        .unwrap_or("");
    let instances_key = format!("{}_instances_json", inst.integration_id);
    SETTING_SPECS
        .iter()
        .filter(|s| {
            s.category == inst.integration_id
                && !s.secret
                && s.key != enabled_key
                && s.key != instances_key
                && !is_verify_ssl_setting_key(s.key)
        })
        .any(|s| {
            inst.settings
                .custom_fields
                .get(s.key)
                .is_some_and(|v| !v.trim().is_empty() && v.trim() != s.default_val)
        })
}

/// Fail-closed resolver picking the exact `ResolvedIntegrationInstance` for an alert.
///
/// - When the alert specifies an `instance_id`: requires an exact match on an enabled, configured
///   instance and NEVER falls back to `"default"` or another instance (T-01).
/// - When the alert has no `instance_id` (unscoped pre-upgrade alert): routes to `"default"` if enabled &
///   configured, or the sole enabled configured instance, else fails closed on ambiguity.
pub fn pick_integration_instance_for_alert(
    integration_id: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    alert: &AlertQueueItem,
) -> Result<ResolvedIntegrationInstance, String> {
    let Some(canonical_id) = canonical_multi_instance_integration_id(integration_id) else {
        return Err(format!(
            "Integration '{}' is not a generic multi-instance integration.",
            integration_id.trim()
        ));
    };
    let label = integration_meta(canonical_id)
        .map(|m| m.label)
        .unwrap_or(canonical_id);
    let resolved = resolve_integration_instances(canonical_id, settings, secrets);

    if let Some(wanted_id) = alert_instance_id(alert) {
        if let Some(found) = resolved
            .into_iter()
            .find(|r| r.instance_id.eq_ignore_ascii_case(&wanted_id))
        {
            if found.enabled && instance_has_any_config(&found) {
                return Ok(found);
            }
        }
        return Err(format!(
            "{label} instance '{wanted_id}' is not configured, disabled, or lacks credentials (refusing cross-instance writeback)."
        ));
    }

    let enabled: Vec<ResolvedIntegrationInstance> = resolved
        .into_iter()
        .filter(|r| r.enabled && instance_has_any_config(r))
        .collect();
    if let Some(primary) = enabled
        .iter()
        .find(|r| r.instance_id == DEFAULT_INSTANCE_ID)
        .cloned()
    {
        return Ok(primary);
    }
    if enabled.len() == 1 {
        return Ok(enabled.into_iter().next().unwrap());
    }
    if enabled.is_empty() {
        return Err(format!(
            "{label} is disabled or has no configured instance (refusing writeback)."
        ));
    }
    let slugs: Vec<&str> = enabled.iter().map(|r| r.instance_id.as_str()).collect();
    Err(format!(
        "{label} has multiple enabled instances ({}) and alert has no instance_id (refusing ambiguous cross-instance writeback).",
        slugs.join(", ")
    ))
}

/// Stamp instance provenance onto an `AlertQueueItem`, namespacing `item.id` for non-default
/// instances while preserving `item.external_id`, and enriching `source_label`.
pub fn stamp_alert_instance_provenance(
    item: &mut AlertQueueItem,
    integration_id: &str,
    instance_id: &str,
    instance_name: &str,
) {
    let inst_id = {
        let t = instance_id.trim().to_ascii_lowercase();
        if t.is_empty() {
            DEFAULT_INSTANCE_ID.to_string()
        } else {
            t
        }
    };
    let inst_name = {
        let t = instance_name.trim();
        if t.is_empty() {
            if inst_id == DEFAULT_INSTANCE_ID {
                "Primary".to_string()
            } else {
                inst_id.clone()
            }
        } else {
            t.to_string()
        }
    };

    item.instance_id = inst_id.clone();
    item.instance_name = inst_name.clone();

    match &mut item.raw_json {
        Value::Object(map) => {
            map.insert("soclens_instance_id".into(), Value::String(inst_id.clone()));
            map.insert(
                "soclens_instance_name".into(),
                Value::String(inst_name.clone()),
            );
        }
        Value::Null => {
            item.raw_json = serde_json::json!({
                "soclens_instance_id": inst_id,
                "soclens_instance_name": inst_name,
            });
        }
        other => {
            let prev = std::mem::replace(other, Value::Null);
            item.raw_json = serde_json::json!({
                "raw": prev,
                "soclens_instance_id": inst_id,
                "soclens_instance_name": inst_name,
            });
        }
    }

    if inst_id != DEFAULT_INSTANCE_ID {
        let ext = item.external_id.trim();
        let slug_mid = format!("_{inst_id}_");
        if !ext.is_empty() {
            let suffix = format!("_{ext}");
            if let Some(prefix) = item.id.strip_suffix(&suffix) {
                if !prefix.ends_with(&format!("_{inst_id}")) && prefix != inst_id {
                    item.id = format!("{prefix}_{inst_id}_{ext}");
                }
            } else if item.id.trim().is_empty() {
                let norm_integ = integration_id.trim().to_ascii_lowercase();
                item.id = format!("{norm_integ}_{inst_id}_{ext}");
            } else if !item.id.contains(&slug_mid) {
                item.id = format!(
                    "{}_{inst_id}_{}",
                    integration_id.trim().to_ascii_lowercase(),
                    item.id
                );
            }
        } else if !item.id.trim().is_empty() && !item.id.contains(&slug_mid) {
            item.id = format!(
                "{}_{inst_id}_{}",
                integration_id.trim().to_ascii_lowercase(),
                item.id
            );
        }
    }

    if item.source_label.trim().is_empty() {
        item.source_label = item.source.default_display_label();
    }
    let should_enrich_label = inst_id != DEFAULT_INSTANCE_ID
        || (!instance_name.trim().is_empty()
            && !instance_name.trim().eq_ignore_ascii_case("primary"));
    if should_enrich_label {
        let suffix = format!(" · {inst_name}");
        if !item.source_label.ends_with(&suffix) {
            item.source_label.push_str(&suffix);
        }
    }
}
