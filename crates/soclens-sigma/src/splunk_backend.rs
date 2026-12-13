use crate::ast::{ConditionExpr, FieldMatch, SelectionDef, SigmaModifier, SigmaRule, SigmaScalar};
use crate::modifiers::{encode_base64_variants, expand_windash};
use crate::pipelines::{
    lookup_logsource_mapping, map_field_for_pipeline, resolve_index_clause, SigmaConversionProfile,
};
use crate::{validate_field_identifier, SigmaError};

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

    let body = render_condition_expr(&rule.condition, rule, profile, warnings)?;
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
    if table_cols.is_empty() {
        Ok(format!("{prefix} {body}"))
    } else {
        Ok(format!("{prefix} {body} | table {}", table_cols.join(", ")))
    }
}

pub fn render_condition_expr(
    expr: &ConditionExpr,
    rule: &SigmaRule,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    match expr {
        ConditionExpr::Identifier(name) => match rule.selections.get(name) {
            Some(sel) => render_selection(sel, profile, warnings),
            None => {
                warnings.push(format!("Unknown selection identifier '{name}'"));
                Ok("false()".into())
            }
        },
        ConditionExpr::Not(inner) => Ok(format!(
            "NOT ({})",
            render_condition_expr(inner, rule, profile, warnings)?
        )),
        ConditionExpr::And(l, r) => Ok(format!(
            "({} AND {})",
            render_condition_expr(l, rule, profile, warnings)?,
            render_condition_expr(r, rule, profile, warnings)?
        )),
        ConditionExpr::Or(l, r) => Ok(format!(
            "({} OR {})",
            render_condition_expr(l, rule, profile, warnings)?,
            render_condition_expr(r, rule, profile, warnings)?
        )),
        ConditionExpr::OneOf(pat) => render_quantifier(pat, false, rule, profile, warnings),
        ConditionExpr::AllOf(pat) => render_quantifier(pat, true, rule, profile, warnings),
        ConditionExpr::OneOfThem => render_quantifier("*", false, rule, profile, warnings),
        ConditionExpr::AllOfThem => render_quantifier("*", true, rule, profile, warnings),
    }
}

fn render_quantifier(
    pat: &str,
    all: bool,
    rule: &SigmaRule,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    let prefix = pat.trim_end_matches('*');
    let mut matched = Vec::new();
    for (k, sel) in &rule.selections {
        if pat == "*" || k.starts_with(prefix) {
            matched.push(render_selection(sel, profile, warnings)?);
        }
    }
    if matched.is_empty() {
        warnings.push(format!("Quantifier pattern '{pat}' matched no selections"));
        return Ok("false()".into());
    }
    let joiner = if all { " AND " } else { " OR " };
    Ok(format!("({})", matched.join(joiner)))
}

fn render_selection(
    sel: &SelectionDef,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    match sel {
        SelectionDef::Keywords(kws) => {
            let parts: Vec<String> = kws
                .iter()
                .map(|s| format!("\"*{}*\"", escape_spl_str(&scalar_to_string(s))))
                .collect();
            if parts.is_empty() {
                Ok("false()".into())
            } else if parts.len() == 1 {
                Ok(parts[0].clone())
            } else {
                Ok(format!("({})", parts.join(" OR ")))
            }
        }
        SelectionDef::Map(fields) => render_field_map(fields, profile, warnings),
        SelectionDef::MapList(maps) => {
            let mut parts = Vec::with_capacity(maps.len());
            for m in maps {
                parts.push(render_field_map(m, profile, warnings)?);
            }
            if parts.is_empty() {
                Ok("false()".into())
            } else if parts.len() == 1 {
                Ok(parts[0].clone())
            } else {
                Ok(format!("({})", parts.join(" OR ")))
            }
        }
    }
}

fn render_field_map(
    fields: &[FieldMatch],
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    let mut parts = Vec::with_capacity(fields.len());
    for fm in fields {
        parts.push(render_field_match(fm, profile, warnings)?);
    }
    if parts.is_empty() {
        Ok("true()".into())
    } else if parts.len() == 1 {
        Ok(parts[0].clone())
    } else {
        Ok(format!("({})", parts.join(" AND ")))
    }
}

fn render_field_match(
    fm: &FieldMatch,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    let raw_field = fm.field.as_deref().unwrap_or("_raw");
    let mapped = map_field_for_pipeline(raw_field, &profile.pipeline, &profile.field_map);
    let field = validate_field_identifier(&mapped)?;
    let is_all = fm.modifiers.contains(&SigmaModifier::All);
    let is_re = fm.modifiers.contains(&SigmaModifier::Re);
    let is_cidr = fm.modifiers.contains(&SigmaModifier::Cidr);
    let is_contains = fm.modifiers.contains(&SigmaModifier::Contains);
    let is_starts = fm.modifiers.contains(&SigmaModifier::StartsWith);
    let is_ends = fm.modifiers.contains(&SigmaModifier::EndsWith);
    let is_b64 = fm.modifiers.contains(&SigmaModifier::Base64);
    let is_b64off = fm.modifiers.contains(&SigmaModifier::Base64Offset);
    let is_windash = fm.modifiers.contains(&SigmaModifier::Windash);
    let is_exists = fm.modifiers.contains(&SigmaModifier::Exists);
    let cmp_op = if fm.modifiers.contains(&SigmaModifier::Gt) {
        Some(">")
    } else if fm.modifiers.contains(&SigmaModifier::Gte) {
        Some(">=")
    } else if fm.modifiers.contains(&SigmaModifier::Lt) {
        Some("<")
    } else if fm.modifiers.contains(&SigmaModifier::Lte) {
        Some("<=")
    } else {
        None
    };

    if is_exists {
        let want = matches!(fm.values.first(), Some(SigmaScalar::Bool(true)));
        return Ok(if want {
            format!("isnotnull({field})")
        } else {
            format!("isnull({field})")
        });
    }

    let mut terms = Vec::new();
    for val in &fm.values {
        if matches!(val, SigmaScalar::Null) {
            terms.push(format!("isnull({field})"));
            continue;
        }
        let s = scalar_to_string(val);
        if is_cidr {
            terms.push(format!("cidrmatch(\"{}\", {field})", escape_spl_str(&s)));
            continue;
        }
        if is_re {
            terms.push(format!("regex {field}=\"{}\"", escape_spl_str(&s)));
            continue;
        }
        if let Some(op) = cmp_op {
            match val {
                SigmaScalar::Int(i) => terms.push(format!("{field}{op}{i}")),
                SigmaScalar::Float(f) => terms.push(format!("{field}{op}{f}")),
                _ => terms.push(format!("{field}{op}\"{}\"", escape_spl_str(&s))),
            }
            continue;
        }

        let mut expanded = if is_windash {
            expand_windash(&s)
        } else {
            vec![s]
        };
        if is_b64 || is_b64off {
            expanded = expanded
                .into_iter()
                .flat_map(|item| encode_base64_variants(&item, is_b64off))
                .collect();
        }

        for item in expanded {
            let escaped = escape_spl_str(&item);
            let pattern = if is_contains || (is_b64 || is_b64off) {
                format!("*{escaped}*")
            } else if is_starts {
                format!("{escaped}*")
            } else if is_ends {
                format!("*{escaped}")
            } else {
                escaped
            };
            terms.push(format!("{field}=\"{pattern}\""));
        }
    }

    if terms.is_empty() {
        warnings.push(format!("Empty match values for field '{field}'"));
        return Ok("true()".into());
    }
    if terms.len() == 1 {
        return Ok(terms[0].clone());
    }
    let joiner = if is_all { " AND " } else { " OR " };
    Ok(format!("({})", terms.join(joiner)))
}

fn scalar_to_string(s: &SigmaScalar) -> String {
    match s {
        SigmaScalar::Str(v) => v.clone(),
        SigmaScalar::Int(i) => i.to_string(),
        SigmaScalar::Float(f) => f.to_string(),
        SigmaScalar::Bool(b) => b.to_string(),
        SigmaScalar::Null => String::new(),
    }
}

pub fn escape_spl_str(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('`', "")
        .replace(['\r', '\n'], " ")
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
