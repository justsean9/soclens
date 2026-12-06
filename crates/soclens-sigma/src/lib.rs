//! Pure-Rust Sigma rule parser, modifier engine, pipeline mapper,
//! and multi-target converter (Splunk SPL, Splunk CIM `tstats`,
//! Splunk ES `savedsearches.conf`, and SentinelOne Deep Visibility S1QL).

pub mod ast;
pub mod cim_backend;
pub mod library;
pub mod modifiers;
pub mod parser;
pub mod pipelines;
pub mod s1ql_backend;
pub mod savedsearches;
pub mod splunk_backend;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use library::{list_starter_rules, scan_sigma_directory, SigmaLibraryEntry};
pub use parser::{
    parse_sigma_collection, parse_sigma_rule, MAX_CONDITION_DEPTH, MAX_SIGMA_YAML_BYTES,
};
pub use pipelines::SigmaConversionProfile;
pub use savedsearches::{export_directory_to_splunk, sanitize_bucket_name, BulkExportReport};

#[derive(Debug, Error)]
pub enum SigmaError {
    #[error("YAML parse error: {0}")]
    Yaml(#[from] yaml_rust2::ScanError),
    #[error("Invalid Sigma rule: {0}")]
    InvalidRule(String),
    #[error("Invalid condition expression: {0}")]
    InvalidCondition(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validate a Sigma/SPL/CIM/S1QL field identifier against strict ASCII identifier rules
/// (`^[A-Za-z0-9_.-]+$`, non-empty, <= 128 chars).
pub fn validate_field_identifier(field: &str) -> Result<&str, SigmaError> {
    let trimmed = field.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(SigmaError::InvalidRule(format!(
            "Invalid field identifier length: '{trimmed}'"
        )));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(SigmaError::InvalidRule(format!(
            "Invalid field identifier: '{trimmed}'"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(SigmaError::InvalidRule(format!(
            "Invalid field identifier '{trimmed}': only [A-Za-z0-9_.-] allowed."
        )));
    }
    Ok(trimmed)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaConversionOutput {
    pub title: String,
    pub rule_id: String,
    pub level: String,
    pub status: String,
    pub mitre_tags: Vec<String>,
    pub logsource_summary: String,
    pub spl: String,
    pub cim_tstats: String,
    pub savedsearch_stanza: String,
    pub s1ql: String,
    pub warnings: Vec<String>,
}

/// Convert a single Sigma YAML rule into all 4 targets (SPL, CIM tstats,
/// Splunk ES `savedsearches.conf`, and SentinelOne S1QL) using `profile`.
pub fn convert_sigma_yaml(
    yaml_text: &str,
    profile: &SigmaConversionProfile,
) -> Result<Vec<SigmaConversionOutput>, SigmaError> {
    let rules = parse_sigma_collection(yaml_text)?;
    let mut outputs = Vec::with_capacity(rules.len());
    for rule in &rules {
        let mut warnings = Vec::new();
        let spl = splunk_backend::render_spl(rule, profile, &mut warnings)?;
        let cim_tstats = cim_backend::render_cim_tstats(rule, profile, &mut warnings)?;
        let savedsearch_stanza = savedsearches::render_savedsearch_stanza(rule, profile, &spl);
        let s1ql = s1ql_backend::render_s1ql(rule, profile, &mut warnings)?;
        let logsource_summary = [
            rule.logsource.product.as_deref().unwrap_or(""),
            rule.logsource.service.as_deref().unwrap_or(""),
            rule.logsource.category.as_deref().unwrap_or(""),
        ]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(":");

        outputs.push(SigmaConversionOutput {
            title: rule.title.clone(),
            rule_id: rule.id.clone().unwrap_or_else(|| "local".into()),
            level: rule.level.clone().unwrap_or_else(|| "medium".into()),
            status: rule.status.clone().unwrap_or_else(|| "experimental".into()),
            mitre_tags: rule.mitre_tags(),
            logsource_summary,
            spl,
            cim_tstats,
            savedsearch_stanza,
            s1ql,
            warnings,
        });
    }
    Ok(outputs)
}
