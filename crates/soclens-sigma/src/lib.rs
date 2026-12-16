//! Pure-Rust Sigma rule parser, modifier engine, pipeline mapper,
//! and multi-dialect transpiler / converter:
//! - Splunk SPL (`Dialect::Spl`) & SOCLens profile-driven SPL
//! - Microsoft Sentinel / Defender KQL (`Dialect::Kql`)
//! - Grafana Loki LogQL (`Dialect::Logql`)
//! - SentinelOne Deep Visibility S1QL (`Dialect::S1ql`)
//! - Splunk CIM `tstats` & Splunk ES `savedsearches.conf`

pub mod ast;
pub mod backends;
pub mod cim_backend;
pub mod condition;
pub mod error;
pub mod library;
pub mod modifiers;
pub mod parser;
pub mod pipeline;
pub mod pipelines;
pub mod s1ql_backend;
pub mod savedsearches;
pub mod splunk_backend;

use serde::{Deserialize, Serialize};

pub use ast::{
    ConditionExpr, FieldMatch, SelectionDef, SigmaLogsource, SigmaModifier, SigmaRule, SigmaScalar,
};
pub use backends::logql::{
    validate_logql_stream_selector, MAX_LOGQL_LABEL_LEN, MAX_LOGQL_SELECTOR_BYTES,
    MAX_LOGQL_SELECTOR_MATCHERS,
};
pub use condition::{parse_condition, MAX_CONDITION_DEPTH, MAX_CONDITION_TOKENS};
pub use error::{SigmaError, TranspileWarning};
pub use library::{list_starter_rules, scan_sigma_directory, SigmaLibraryEntry};
pub use modifiers::validate_field_identifier;
pub use parser::{
    parse_sigma_collection, parse_sigma_rule, MAX_SIGMA_YAML_BYTES, MAX_YAML_NESTING_DEPTH,
    MAX_YAML_NODES,
};
pub use pipeline::{available_pipelines, Dialect, LogqlParser, TranspileOptions, TranspileOutput};
pub use pipelines::SigmaConversionProfile;
pub use savedsearches::{export_directory_to_splunk, sanitize_bucket_name, BulkExportReport};

/// Transpile a parsed `SigmaRule` into a single target dialect.
pub fn transpile_rule(
    rule: &SigmaRule,
    dialect: Dialect,
    options: &TranspileOptions,
) -> Result<TranspileOutput, SigmaError> {
    let mut warnings = Vec::new();
    let query = match dialect {
        Dialect::Spl => backends::spl::render_spl(rule, options, &mut warnings)?,
        Dialect::Kql => backends::kql::render_kql(rule, options, &mut warnings)?,
        Dialect::Logql => backends::logql::render_logql(rule, options, &mut warnings)?,
        Dialect::S1ql => backends::s1ql::render_s1ql(rule, options, &mut warnings)?,
    };
    Ok(TranspileOutput {
        dialect,
        query,
        warnings,
        rule_title: rule.title.clone(),
        rule_id: rule.id.clone(),
    })
}

/// Parse a Sigma YAML rule and transpile it into a single target dialect.
pub fn transpile_yaml(
    yaml: &str,
    dialect: Dialect,
    options: &TranspileOptions,
) -> Result<TranspileOutput, SigmaError> {
    let rule = parse_sigma_rule(yaml)?;
    transpile_rule(&rule, dialect, options)
}

/// Parse a Sigma YAML rule and transpile it into multiple target dialects.
pub fn transpile_yaml_all(
    yaml: &str,
    dialects: &[Dialect],
    options: &TranspileOptions,
) -> Result<Vec<TranspileOutput>, SigmaError> {
    let rule = parse_sigma_rule(yaml)?;
    let mut outputs = Vec::with_capacity(dialects.len());
    for &dialect in dialects {
        outputs.push(transpile_rule(&rule, dialect, options)?);
    }
    Ok(outputs)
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

/// Convert a parsed `SigmaRule` into all 4 targets (SPL, CIM tstats,
/// Splunk ES `savedsearches.conf`, and SentinelOne S1QL) using `profile`.
pub fn convert_sigma_rule(
    rule: &ast::SigmaRule,
    profile: &SigmaConversionProfile,
) -> Result<SigmaConversionOutput, SigmaError> {
    let mut warnings = Vec::new();
    let spl = splunk_backend::render_spl(rule, profile, &mut warnings)?;
    let cim_tstats = cim_backend::render_cim_tstats(rule, profile, &mut warnings)?;
    let savedsearch_stanza = savedsearches::render_savedsearch_stanza(rule, profile, &spl);
    let s1ql = s1ql_backend::render_s1ql(rule, profile, &mut warnings)?;

    Ok(SigmaConversionOutput {
        title: rule.title.clone(),
        rule_id: rule.id.clone().unwrap_or_else(|| "local".into()),
        level: rule.level.clone().unwrap_or_else(|| "medium".into()),
        status: rule.status.clone().unwrap_or_else(|| "experimental".into()),
        mitre_tags: rule.mitre_tags(),
        logsource_summary: rule.logsource_summary(),
        spl,
        cim_tstats,
        savedsearch_stanza,
        s1ql,
        warnings,
    })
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
        outputs.push(convert_sigma_rule(rule, profile)?);
    }
    Ok(outputs)
}
