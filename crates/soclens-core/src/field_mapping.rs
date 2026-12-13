use crate::redaction::redact_secrets;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const FIELD_TARGET_SECTIONS: &[&str] = &[
    "overview",
    "telemetry",
    "entities",
    "risk_mitre",
    "compliance",
    "custom_pinned",
    "hidden_internal",
];

pub const FIELD_SEMANTIC_TYPES: &[&str] = &[
    "plain",
    "badge",
    "ioc_ip",
    "ioc_domain",
    "ioc_user",
    "ioc_host",
    "ioc_hash",
    "ioc_url",
    "tenant",
    "query",
    "timestamp",
    "ticket_ref",
    "json_block",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderFieldMapping {
    pub id: String,
    pub provider_id: String,
    pub field_path: String,
    pub display_label: String,
    pub target_section: String,
    pub semantic_type: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub locked_for_analysts: bool,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub updated_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpsertProviderFieldMappingInput {
    #[serde(default, alias = "mappingId")]
    pub id: Option<String>,
    #[serde(alias = "providerId")]
    pub provider_id: String,
    #[serde(alias = "fieldPath")]
    pub field_path: String,
    #[serde(alias = "displayLabel")]
    pub display_label: String,
    #[serde(alias = "targetSection")]
    pub target_section: String,
    #[serde(alias = "semanticType")]
    pub semantic_type: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, alias = "lockedForAnalysts")]
    pub locked_for_analysts: bool,
}

fn has_forbidden_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{E0000}'..='\u{E007F}'
                    | '\u{200B}'
                    | '\u{200C}'
                    | '\u{200D}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{2060}'
                    | '\u{FEFF}'
            )
    })
}

pub fn validate_provider_id(raw: &str) -> Result<String, String> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean == "*" {
        return Ok(clean);
    }
    if clean.is_empty() || clean.len() > 64 {
        return Err("provider_id must be '*' or 1..=64 characters.".into());
    }
    if !clean
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err("provider_id may only contain [a-z0-9_-] or '*'.".into());
    }
    Ok(clean)
}

pub fn validate_field_path(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty() || clean.len() > 256 {
        return Err("field_path must be 1..=256 characters.".into());
    }
    if has_forbidden_chars(clean) {
        return Err("field_path contains control or invisible Unicode characters.".into());
    }
    if clean.starts_with('.') || clean.ends_with('.') || clean.contains("..") {
        return Err("field_path cannot have leading, trailing, or empty dot segments.".into());
    }
    for seg in clean.split('.') {
        if seg.is_empty() {
            return Err("field_path contains an empty segment.".into());
        }
        if matches!(seg, "__proto__" | "constructor" | "prototype") {
            return Err(format!("field_path segment '{seg}' is forbidden."));
        }
    }
    Ok(clean.to_string())
}

pub fn validate_display_label(raw: &str) -> Result<String, String> {
    let clean = redact_secrets(raw.trim());
    if clean.is_empty() || clean.len() > 80 {
        return Err("display_label must be 1..=80 characters.".into());
    }
    if has_forbidden_chars(&clean) {
        return Err("display_label contains control or invisible Unicode characters.".into());
    }
    Ok(clean)
}

pub fn validate_target_section(raw: &str) -> Result<String, String> {
    let clean = raw.trim().to_ascii_lowercase();
    if FIELD_TARGET_SECTIONS.contains(&clean.as_str()) {
        Ok(clean)
    } else {
        Err(format!("Unsupported target_section '{clean}'."))
    }
}

pub fn validate_semantic_type(raw: &str) -> Result<String, String> {
    let clean = raw.trim().to_ascii_lowercase();
    if FIELD_SEMANTIC_TYPES.contains(&clean.as_str()) {
        Ok(clean)
    } else {
        Err(format!("Unsupported semantic_type '{clean}'."))
    }
}

pub fn validate_and_normalize_field_mapping(
    input: &UpsertProviderFieldMappingInput,
    id: String,
    actor: &str,
    existing: Option<&ProviderFieldMapping>,
) -> Result<ProviderFieldMapping, String> {
    let provider_id = validate_provider_id(&input.provider_id)?;
    let field_path = validate_field_path(&input.field_path)?;
    let display_label = validate_display_label(&input.display_label)?;
    let target_section = validate_target_section(&input.target_section)?;
    let semantic_type = validate_semantic_type(&input.semantic_type)?;
    let desc_clean = redact_secrets(input.description.trim());
    if has_forbidden_chars(&desc_clean) {
        return Err("description contains control or invisible Unicode characters.".into());
    }
    let description: String = desc_clean.chars().take(240).collect();
    let now = Utc::now();
    let clean_actor = redact_secrets(actor.trim());

    Ok(ProviderFieldMapping {
        id,
        provider_id,
        field_path,
        display_label,
        target_section,
        semantic_type,
        description,
        locked_for_analysts: input.locked_for_analysts,
        created_by: existing
            .map(|e| e.created_by.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| clean_actor.clone()),
        updated_by: clean_actor,
        created_at: existing.map(|e| e.created_at).unwrap_or(now),
        updated_at: now,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_normalizes_field_mapping_and_redacts_secrets() {
        let input = UpsertProviderFieldMappingInput {
            id: None,
            provider_id: "Splunk_ES ".into(),
            field_path: "tenant_code".into(),
            display_label: "Tenant FI (Bearer secret_tok_abcdef1234567890)".into(),
            target_section: "Overview".into(),
            semantic_type: "Tenant".into(),
            description: "Client code".into(),
            locked_for_analysts: false,
        };
        let m = validate_and_normalize_field_mapping(&input, "fm_1".into(), "alice", None).unwrap();
        assert_eq!(m.provider_id, "splunk_es");
        assert_eq!(m.field_path, "tenant_code");
        assert_eq!(m.target_section, "overview");
        assert_eq!(m.semantic_type, "tenant");
        assert!(!m.display_label.contains("secret_tok_abcdef1234567890"));
    }

    #[test]
    fn rejects_prototype_pollution_bidi_and_invalid_enums() {
        for bad_path in [
            "__proto__.polluted",
            "a.constructor.b",
            "a..b",
            ".leading",
            "bad\u{202E}path",
        ] {
            let inp = UpsertProviderFieldMappingInput {
                id: None,
                provider_id: "splunk_es".into(),
                field_path: bad_path.into(),
                display_label: "Valid".into(),
                target_section: "overview".into(),
                semantic_type: "plain".into(),
                description: String::new(),
                locked_for_analysts: false,
            };
            assert!(
                validate_and_normalize_field_mapping(&inp, "fm_x".into(), "alice", None).is_err(),
                "Expected rejection for path {bad_path:?}"
            );
        }

        let bad_sec = UpsertProviderFieldMappingInput {
            id: None,
            provider_id: "*".into(),
            field_path: "custom.field".into(),
            display_label: "Custom".into(),
            target_section: "invalid_section".into(),
            semantic_type: "plain".into(),
            description: String::new(),
            locked_for_analysts: false,
        };
        assert!(
            validate_and_normalize_field_mapping(&bad_sec, "fm_y".into(), "alice", None).is_err()
        );
    }
}
