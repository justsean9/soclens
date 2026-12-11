//! Standalone pure-Rust Sigma YAML parser and multi-dialect transpiler.
//!
//! Supports Sigma v1/v2 rule parsing with bounded YAML safety limits and
//! deterministic, injection-safe code generation for:
//! - Splunk SPL (`Dialect::Spl`)
//! - Microsoft Sentinel / Defender KQL (`Dialect::Kql`)
//! - Grafana Loki LogQL (`Dialect::Logql`)
//! - SentinelOne Deep Visibility S1QL (`Dialect::S1ql`)

pub mod ast;
pub mod backends;
pub mod condition;
pub mod error;
pub mod modifiers;
pub mod parser;
pub mod pipeline;

pub use ast::{
    ConditionExpr, FieldMatch, SelectionDef, SigmaLogsource, SigmaModifier, SigmaRule, SigmaScalar,
};
pub use backends::logql::{
    validate_logql_stream_selector, MAX_LOGQL_LABEL_LEN, MAX_LOGQL_SELECTOR_BYTES,
    MAX_LOGQL_SELECTOR_MATCHERS,
};
pub use condition::{parse_condition, MAX_CONDITION_DEPTH, MAX_CONDITION_TOKENS};
pub use error::{SigmaError, TranspileWarning};
pub use modifiers::validate_field_identifier;
pub use parser::{
    parse_sigma_collection, parse_sigma_rule, MAX_SIGMA_YAML_BYTES, MAX_YAML_NESTING_DEPTH,
    MAX_YAML_NODES,
};
pub use pipeline::{available_pipelines, Dialect, LogqlParser, TranspileOptions, TranspileOutput};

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
