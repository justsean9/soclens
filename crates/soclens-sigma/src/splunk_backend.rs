use crate::ast::{ConditionExpr, SigmaRule};
use crate::pipelines::{
    lookup_logsource_mapping, map_field_for_pipeline, resolve_index_clause, SigmaConversionProfile,
};
use crate::{validate_field_identifier, SigmaError};
use sigma_studio::Dialect;

pub use sigma_studio::backends::spl::escape_spl_str;

pub fn render_spl(
    rule: &SigmaRule,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    let index_clause = resolve_index_clause(&rule.logsource, profile);
    let mut prefix_parts = vec![index_clause];

    if let Some(st) = lookup_logsource_mapping(&rule.logsource, &profile.sourcetype_map) {
        if !st.is_empty() {
            prefix_parts.push(format!("sourcetype=\"{}\"", escape_spl_str(&st)));
        }
    }

    if profile.pipeline.eq_ignore_ascii_case("splunk_windows")
        || profile
            .pipeline
            .eq_ignore_ascii_case("splunk_windows_sysmon")
    {
        if let Some(cat) = rule.logsource.category.as_deref() {
            if let Some(ec_clause) = sysmon_eventcode_clause(cat, &profile.pipeline) {
                prefix_parts.push(ec_clause.into());
            }
        }
    }

    let options = profile.to_transpile_options(Dialect::Spl, None);
    let mut studio_warnings = Vec::new();
    let (use_where, body) =
        sigma_studio::backends::spl::render_spl_body(rule, &options, &mut studio_warnings)?;
    for w in studio_warnings {
        warnings.push(w.message);
    }

    let mut table_cols = Vec::with_capacity(profile.table_fields.len());
    for col in &profile.table_fields {
        let valid = validate_field_identifier(col)?;
        if !table_cols.iter().any(|c| c == valid) {
            table_cols.push(valid.to_string());
        }
    }
    if let Some(tf) = profile
        .tenant_field
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let valid_tf = validate_field_identifier(tf)?;
        if !table_cols.iter().any(|c| c == valid_tf) {
            table_cols.push(valid_tf.to_string());
        }
    }
    for f in &rule.fields {
        let mapped = map_field_for_pipeline(f, &profile.pipeline, &profile.field_map);
        let valid = validate_field_identifier(&mapped)?;
        if !table_cols.iter().any(|c| c == valid) {
            table_cols.push(valid.to_string());
        }
    }

    let prefix = prefix_parts.join(" ");
    let mut query = if use_where {
        format!("{prefix} | where {body}")
    } else {
        format!("{prefix} {body}")
    };
    if !table_cols.is_empty() {
        query.push_str(&format!(" | table {}", table_cols.join(", ")));
    }
    Ok(query)
}

pub fn render_condition_expr(
    expr: &ConditionExpr,
    rule: &SigmaRule,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    let options = profile.to_transpile_options(Dialect::Spl, None);
    let mut studio_warnings = Vec::new();
    let rendered = sigma_studio::backends::spl::render_expr(
        expr,
        rule,
        &options,
        false,
        &mut studio_warnings,
    )?;
    for w in studio_warnings {
        warnings.push(w.message);
    }
    Ok(rendered)
}

fn sysmon_eventcode_clause(category: &str, pipeline: &str) -> Option<&'static str> {
    let cat = category.trim().to_ascii_lowercase();
    let is_sysmon_only = pipeline.eq_ignore_ascii_case("splunk_windows_sysmon");
    match cat.as_str() {
        "process_creation" => {
            if is_sysmon_only {
                Some("EventCode=1")
            } else {
                Some("(EventCode=4688 OR EventCode=1)")
            }
        }
        "network_connection" => Some("EventCode=3"),
        "process_termination" => Some("EventCode=5"),
        "driver_load" => Some("EventCode=6"),
        "image_load" => Some("EventCode=7"),
        "create_remote_thread" => Some("EventCode=8"),
        "process_access" => Some("EventCode=10"),
        "file_event" => Some("EventCode=11"),
        "registry_event" | "registry_add" | "registry_delete" | "registry_set"
        | "registry_rename" => Some("(EventCode=12 OR EventCode=13 OR EventCode=14)"),
        "create_stream_hash" => Some("EventCode=15"),
        "pipe_created" => Some("(EventCode=17 OR EventCode=18)"),
        "wmi_event" => Some("(EventCode=19 OR EventCode=20 OR EventCode=21)"),
        "dns_query" => Some("EventCode=22"),
        "file_delete" => Some("(EventCode=23 OR EventCode=26)"),
        "process_tampering" => Some("EventCode=25"),
        _ => None,
    }
}
