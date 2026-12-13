use crate::http_client::{
    encode_path_segment, validate_and_encode_path_segment, validate_external_ioc_target,
};
use crate::ConnectorError;
use serde::{Deserialize, Serialize};

mod client;
mod parsers;

pub use parsers::{
    append_rf_classic_note, build_rf_classic_update_payload,
    build_rf_classic_update_payload_with_assignee, build_rf_playbook_update_payload,
    build_rf_playbook_update_payload_with_assignee, is_rf_playbook_alert, map_rf_classic_status,
    map_rf_playbook_status, parse_rf_classic_review_note, parse_rf_playbook_alert,
    parse_rf_playbook_notes, parse_rf_v3_alert, validate_rf_classic_update_response,
    validate_rf_playbook_response,
};

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfEnrichment {
    pub entity: String,
    pub risk_score: i64,
    pub criticality: String,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct RecordedFutureConnector {
    pub base_url: String,
    pub api_token: String,
    pub verify_ssl: bool,
}

impl Default for RecordedFutureConnector {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            api_token: String::new(),
            verify_ssl: true,
        }
    }
}

pub(super) fn validate_rf_entity_lookup(
    entity_type: &str,
    value: &str,
) -> Result<(&'static str, String), ConnectorError> {
    let norm_type = match entity_type.trim().to_ascii_lowercase().as_str() {
        "ip" => "ip",
        "domain" => "domain",
        "hash" => "hash",
        "url" => "url",
        "vulnerability" => "vulnerability",
        other => {
            return Err(ConnectorError::GuardBlocked(format!(
                "Unsupported Recorded Future entity_type '{other}'."
            )));
        }
    };
    let trimmed_val = value.trim();
    if trimmed_val.is_empty() || trimmed_val.chars().any(char::is_control) {
        return Err(ConnectorError::GuardBlocked(
            "Recorded Future entity value cannot be empty or contain control characters.".into(),
        ));
    }
    validate_external_ioc_target(trimmed_val, Some(norm_type))?;
    let encoded_val = if norm_type == "url" {
        encode_path_segment(trimmed_val)
    } else {
        validate_and_encode_path_segment(trimmed_val)?
    };
    Ok((norm_type, encoded_val))
}
