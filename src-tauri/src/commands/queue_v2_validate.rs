use crate::hydration::{is_dynamic_secret_key, SECRET_KEY_PAIRS};
use serde_json::Value;
use soclens_connectors::generic_ingest::{
    validate_custom_auth_header as crate_validate_auth_header,
    validate_custom_auth_secret_key as crate_validate_secret_key,
};
use soclens_connectors::http_client::validate_public_https_url;
use soclens_connectors::provider::builtin_provider_descriptors;
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::SETTING_SPECS;
use soclens_core::CustomProviderConfig;
use std::collections::HashMap;

const RESERVED_PROVIDER_ALIASES: &[&str] = &[
    "splunk",
    "es",
    "sentinelone",
    "s1",
    "recordedfuture",
    "rf",
    "checkpoint",
    "checkpoint_email",
    "harmony_email",
    "avanan",
    "knowbe4",
    "phisher",
    "kb4",
    "demo",
    "snow",
    "service_now",
    "xm",
    "x_matters",
    "slack_web_api",
    "elastic",
    "opensearch",
    "iris",
    "jira",
    "gh",
    "github",
    "cf",
    "cs",
    "falcon",
    "defender",
    "mde",
    "ms_defender",
    "microsoft_defender_xdr",
    "sentinel",
    "microsoft_sentinel",
    "cortex",
    "tenable",
    "proofpoint",
    "tap",
    "grafana_alerting",
    "grafana_alerts",
    "grafana_loki",
    "grafana_prometheus",
    "grafana_mimir",
    "email",
    "eml",
    "generic",
    "custom",
];

fn is_reserved_provider_slug(raw: &str) -> bool {
    RESERVED_PROVIDER_ALIASES.contains(&raw)
        || builtin_provider_descriptors()
            .iter()
            .any(|desc| desc.id.eq_ignore_ascii_case(raw))
}

pub(crate) fn validate_custom_provider_slug(raw: &str) -> Result<String, String> {
    if raw.len() < 2 || raw.len() > 48 {
        return Err(
            "Validation error: custom provider id must be 2..=48 lowercase snake_case characters."
                .into(),
        );
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_lowercase() || bytes[bytes.len() - 1] == b'_' || raw.contains("__") {
        return Err(
            "Validation error: custom provider id must start with a-z and use lowercase snake_case."
                .into(),
        );
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(
            "Validation error: custom provider id may only contain lowercase a-z, 0-9, and '_'."
                .into(),
        );
    }
    if is_reserved_provider_slug(raw) {
        return Err(format!(
            "Validation error: provider id '{raw}' is reserved for a built-in connector."
        ));
    }
    Ok(raw.to_string())
}

pub(crate) fn validate_custom_auth_header(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 64 {
        return Err("Validation error: auth_header exceeds 64 characters.".into());
    }
    crate_validate_auth_header(trimmed).map_err(|e| format!("Validation error: {e}"))?;
    Ok(trimmed.to_string())
}

pub(crate) fn validate_custom_auth_secret_key(
    provider_id: &str,
    raw_key: &str,
) -> Result<String, String> {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let clean_pid = validate_custom_provider_slug(provider_id.trim())?;
    if trimmed.len() > 96
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(
            "Validation error: auth_secret_key must use lowercase a-z, 0-9, and '_' (<= 96 chars)."
                .into(),
        );
    }
    let is_builtin_secret = trimmed == "llm_api_key"
        || trimmed == "db_dsn"
        || is_dynamic_secret_key(trimmed)
        || SECRET_KEY_PAIRS
            .iter()
            .any(|(a, b)| *a == trimmed || *b == trimmed)
        || SETTING_SPECS.iter().any(|s| s.key == trimmed);
    if is_builtin_secret {
        return Err(format!(
            "Validation error: auth_secret_key '{trimmed}' cannot reference a built-in connector or setting key."
        ));
    }
    crate_validate_secret_key(&clean_pid, trimmed).map_err(|e| format!("Validation error: {e}"))?;
    Ok(trimmed.to_string())
}

pub(crate) fn resolve_custom_provider_secret(
    cfg: &CustomProviderConfig,
    secrets: &HashMap<String, String>,
) -> Result<Option<String>, String> {
    let valid_key = validate_custom_auth_secret_key(&cfg.id, &cfg.auth_secret_key)?;
    if valid_key.is_empty() {
        return Ok(None);
    }
    Ok(secrets.get(&valid_key).cloned())
}

pub(crate) fn validate_custom_poll_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > 2048 {
        return Err("Validation error: custom provider poll_url exceeds 2048 characters.".into());
    }
    validate_public_https_url(trimmed).map_err(|e| format!("Validation error: {e}"))?;
    Ok(())
}

fn clean_bounded(raw: &str, field: &str, max_len: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() > max_len {
        return Err(format!(
            "Validation error: '{field}' exceeds {max_len} characters."
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!(
            "Validation error: '{field}' cannot contain control characters."
        ));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn validate_custom_provider_config(
    cfg: &CustomProviderConfig,
) -> Result<CustomProviderConfig, String> {
    let id = validate_custom_provider_slug(&cfg.id)?;
    let display_name = clean_bounded(&cfg.display_name, "display_name", 80)?;
    if display_name.is_empty() {
        return Err("Validation error: display_name must be 1..=80 characters.".into());
    }
    let short_badge = clean_bounded(&cfg.short_badge, "short_badge", 16)?;
    let auth_header = validate_custom_auth_header(&cfg.auth_header)?;
    let auth_secret_key = validate_custom_auth_secret_key(&id, &cfg.auth_secret_key)?;
    validate_custom_poll_url(&cfg.poll_url)?;

    let fm = &cfg.field_map;
    let clean_fm = soclens_core::CustomProviderFieldMap {
        external_id: clean_bounded(&fm.external_id, "field_map.external_id", 256)?,
        title: clean_bounded(&fm.title, "field_map.title", 256)?,
        severity: clean_bounded(&fm.severity, "field_map.severity", 256)?,
        status: clean_bounded(&fm.status, "field_map.status", 256)?,
        tenant_id: clean_bounded(&fm.tenant_id, "field_map.tenant_id", 256)?,
        occurred_at: clean_bounded(&fm.occurred_at, "field_map.occurred_at", 256)?,
        sender: clean_bounded(&fm.sender, "field_map.sender", 256)?,
        recipients: clean_bounded(&fm.recipients, "field_map.recipients", 256)?,
        subject: clean_bounded(&fm.subject, "field_map.subject", 256)?,
        summary: clean_bounded(&fm.summary, "field_map.summary", 256)?,
        entities: clean_bounded(&fm.entities, "field_map.entities", 256)?,
    };

    Ok(CustomProviderConfig {
        id,
        display_name,
        short_badge,
        category: clean_bounded(&cfg.category, "category", 48)?.to_ascii_lowercase(),
        ui_card_type: clean_bounded(&cfg.ui_card_type, "ui_card_type", 48)?.to_ascii_lowercase(),
        accent_color: clean_bounded(&cfg.accent_color, "accent_color", 32)?.to_ascii_lowercase(),
        poll_url: cfg.poll_url.trim().to_string(),
        auth_header,
        auth_secret_key,
        items_path: clean_bounded(&cfg.items_path, "items_path", 256)?,
        field_map: clean_fm,
        default_disposition: clean_bounded(&cfg.default_disposition, "default_disposition", 48)?
            .to_ascii_lowercase(),
    })
}

pub(crate) fn is_destructive_action(action_id: &str, extra_params: Option<&Value>) -> bool {
    let norm = action_id.trim().to_ascii_lowercase();
    if matches!(norm.as_str(), "restore" | "close_threat_phishrip") {
        return true;
    }
    if extra_params
        .and_then(|v| v.get("run_phishrip"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return true;
    }
    builtin_provider_descriptors().iter().any(|desc| {
        desc.actions.iter().any(|act| {
            act.id.eq_ignore_ascii_case(&norm)
                && (act.risk_level.eq_ignore_ascii_case("destructive") || act.requires_confirmation)
        })
    })
}

pub(crate) fn has_destructive_confirmation(extra_params: Option<&Value>) -> bool {
    extra_params
        .and_then(|v| v.get("confirm_destructive"))
        .and_then(Value::as_bool)
        == Some(true)
}

pub(crate) fn validate_alert_note_text(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Validation error: note cannot be empty.".into());
    }
    if trimmed.chars().count() > 10_000 {
        return Err("Validation error: note exceeds 10,000 characters.".into());
    }
    for ch in trimmed.chars() {
        if ch == '\0' {
            return Err("Validation error: note must not contain NUL bytes.".into());
        }
        if ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t' {
            return Err("Validation error: note contains disallowed control characters.".into());
        }
        if matches!(
            ch,
            '\u{200B}'..='\u{200D}'
                | '\u{2060}'
                | '\u{FEFF}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{E0000}'..='\u{E007F}'
        ) {
            return Err(
                "Validation error: note contains disallowed invisible Unicode or BiDi characters."
                    .into(),
            );
        }
    }
    let clean = redact_secrets(trimmed);
    if clean.chars().count() > 10_000 {
        return Err("Validation error: note exceeds 10,000 characters.".into());
    }
    Ok(clean)
}
