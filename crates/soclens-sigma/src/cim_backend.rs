use crate::ast::{ConditionExpr, FieldMatch, SelectionDef, SigmaModifier, SigmaRule, SigmaScalar};
use crate::modifiers::{encode_base64_variants, expand_windash, wildcard_matches};
use crate::pipelines::{map_field_for_pipeline, SigmaConversionProfile};
use crate::splunk_backend::{escape_spl_str, render_condition_expr};
use crate::{validate_field_identifier, SigmaError};

pub fn render_cim_tstats(
    rule: &SigmaRule,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    let cat = rule
        .logsource
        .category
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let svc = rule
        .logsource
        .service
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    let (datamodel, by_fields) = match cat.as_str() {
        "network_connection" | "firewall" => (
            "Network_Traffic.All_Traffic",
            vec![
                "All_Traffic.src_ip",
                "All_Traffic.dest_ip",
                "All_Traffic.dest_port",
                "All_Traffic.app",
            ],
        ),
        "dns_query" | "dns" => (
            "Network_Resolution.DNS",
            vec!["DNS.src", "DNS.query", "DNS.answer"],
        ),
        "file_event" | "file_change" | "file_delete" => (
            "Endpoint.Filesystem",
            vec!["Filesystem.dest", "Filesystem.user", "Filesystem.file_path"],
        ),
        "registry_event" | "registry_add" | "registry_delete" | "registry_set"
        | "registry_rename" => (
            "Endpoint.Registry",
            vec![
                "Registry.dest",
                "Registry.user",
                "Registry.registry_path",
                "Registry.registry_value_data",
            ],
        ),
        _ if svc == "auditd" => (
            "Endpoint.Filesystem",
            vec!["Filesystem.dest", "Filesystem.user", "Filesystem.file_path"],
        ),
        _ if svc == "cloudtrail" => (
            "Change.All_Changes",
            vec![
                "All_Changes.user",
                "All_Changes.object_category",
                "All_Changes.command",
            ],
        ),
        _ => (
            "Endpoint.Processes",
            vec![
                "Processes.dest",
                "Processes.user",
                "Processes.parent_process",
                "Processes.process",
            ],
        ),
    };

    validate_field_identifier(datamodel)?;
    let mut cim_profile = profile.clone();
    cim_profile.pipeline = format!("splunk_cim:{datamodel}");

    let mut conjuncts = Vec::new();
    flatten_and_conjuncts(&rule.condition, &mut conjuncts);

    let mut native_clauses = Vec::new();
    let mut post_where_clauses = Vec::new();
    let mut extra_by_fields = Vec::new();

    for expr in conjuncts {
        if expr_requires_post_where(expr, rule) {
            let clause =
                render_eval_expr(expr, rule, &cim_profile, warnings, &mut extra_by_fields)?;
            post_where_clauses.push(clause);
        } else {
            native_clauses.push(render_condition_expr(expr, rule, &cim_profile, warnings)?);
        }
    }

    let mut by_vec: Vec<String> = Vec::with_capacity(by_fields.len() + extra_by_fields.len() + 1);
    for f in by_fields {
        let valid = validate_field_identifier(f)?;
        if !by_vec.iter().any(|x| x == valid) {
            by_vec.push(valid.to_string());
        }
    }
    for f in extra_by_fields {
        let valid = validate_field_identifier(&f)?;
        if !by_vec.iter().any(|x| x == valid) {
            by_vec.push(valid.to_string());
        }
    }
    if let Some(tf) = profile
        .tenant_field
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let valid = validate_field_identifier(tf)?;
        if !by_vec.iter().any(|x| x == valid) {
            by_vec.push(valid.to_string());
        }
    }

    let mut query = format!(
        "| tstats `summariesonly` count min(_time) as firstTime max(_time) as lastTime from datamodel={datamodel}"
    );
    if !native_clauses.is_empty() {
        let where_clause = if native_clauses.len() == 1 {
            native_clauses[0].clone()
        } else {
            format!("({})", native_clauses.join(" AND "))
        };
        query.push_str(&format!(" where {where_clause}"));
    }
    query.push_str(&format!(" by {}", by_vec.join(", ")));
    if !post_where_clauses.is_empty() {
        let post_clause = if post_where_clauses.len() == 1 {
            post_where_clauses[0].clone()
        } else {
            format!("({})", post_where_clauses.join(" AND "))
        };
        query.push_str(&format!(" | where {post_clause}"));
    }
    Ok(query)
}

fn flatten_and_conjuncts<'a>(expr: &'a ConditionExpr, out: &mut Vec<&'a ConditionExpr>) {
    match expr {
        ConditionExpr::And { left, right } => {
            flatten_and_conjuncts(left, out);
            flatten_and_conjuncts(right, out);
        }
        other => out.push(other),
    }
}

fn fm_requires_post_where(fm: &FieldMatch) -> bool {
    fm.modifiers.iter().any(|m| {
        matches!(
            m,
            SigmaModifier::Re | SigmaModifier::Cidr | SigmaModifier::Exists
        )
    }) || fm.values.iter().any(|v| matches!(v, SigmaScalar::Null))
}

fn sel_requires_post_where(sel: &SelectionDef) -> bool {
    match sel {
        SelectionDef::Keywords(_) => false,
        SelectionDef::Map(fields) => fields.iter().any(fm_requires_post_where),
        SelectionDef::MapList(maps) => maps.iter().any(|m| m.iter().any(fm_requires_post_where)),
    }
}

fn expr_requires_post_where(expr: &ConditionExpr, rule: &SigmaRule) -> bool {
    match expr {
        ConditionExpr::Identifier { name } => rule
            .selections
            .get(name)
            .is_some_and(sel_requires_post_where),
        ConditionExpr::Not { expr: inner } => expr_requires_post_where(inner, rule),
        ConditionExpr::And { left, right } | ConditionExpr::Or { left, right } => {
            expr_requires_post_where(left, rule) || expr_requires_post_where(right, rule)
        }
        ConditionExpr::OneOf { pattern } | ConditionExpr::AllOf { pattern } => rule
            .selections
            .iter()
            .any(|(k, s)| wildcard_matches(pattern, k) && sel_requires_post_where(s)),
        ConditionExpr::OneOfThem | ConditionExpr::AllOfThem => {
            rule.selections.values().any(sel_requires_post_where)
        }
    }
}

fn eval_field_ref(field: &str) -> String {
    if field.contains('.') {
        format!("'{field}'")
    } else {
        field.to_string()
    }
}

fn escape_spl_like_literal(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '%' => out.push_str("\\%"),
            '_' => out.push_str("\\_"),
            '"' => out.push_str("\\\""),
            '`' => {}
            '\r' | '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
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

fn render_eval_expr(
    expr: &ConditionExpr,
    rule: &SigmaRule,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
    by_fields: &mut Vec<String>,
) -> Result<String, SigmaError> {
    match expr {
        ConditionExpr::Identifier { name } => match rule.selections.get(name) {
            Some(sel) => render_eval_sel(sel, profile, warnings, by_fields),
            None => {
                warnings.push(format!("Unknown selection identifier '{name}'"));
                Ok("false()".into())
            }
        },
        ConditionExpr::Not { expr: inner } => Ok(format!(
            "NOT ({})",
            render_eval_expr(inner, rule, profile, warnings, by_fields)?
        )),
        ConditionExpr::And { left, right } => Ok(format!(
            "({} AND {})",
            render_eval_expr(left, rule, profile, warnings, by_fields)?,
            render_eval_expr(right, rule, profile, warnings, by_fields)?
        )),
        ConditionExpr::Or { left, right } => Ok(format!(
            "({} OR {})",
            render_eval_expr(left, rule, profile, warnings, by_fields)?,
            render_eval_expr(right, rule, profile, warnings, by_fields)?
        )),
        ConditionExpr::OneOf { pattern } | ConditionExpr::AllOf { pattern } => {
            let mut matched = Vec::new();
            for (k, sel) in &rule.selections {
                if wildcard_matches(pattern, k) {
                    matched.push(render_eval_sel(sel, profile, warnings, by_fields)?);
                }
            }
            if matched.is_empty() {
                return Ok("false()".into());
            }
            let joiner = if matches!(expr, ConditionExpr::AllOf { .. }) {
                " AND "
            } else {
                " OR "
            };
            Ok(format!("({})", matched.join(joiner)))
        }
        ConditionExpr::OneOfThem | ConditionExpr::AllOfThem => {
            let mut matched = Vec::new();
            for sel in rule.selections.values() {
                matched.push(render_eval_sel(sel, profile, warnings, by_fields)?);
            }
            if matched.is_empty() {
                return Ok("false()".into());
            }
            let joiner = if matches!(expr, ConditionExpr::AllOfThem) {
                " AND "
            } else {
                " OR "
            };
            Ok(format!("({})", matched.join(joiner)))
        }
    }
}

fn render_eval_sel(
    sel: &SelectionDef,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
    by_fields: &mut Vec<String>,
) -> Result<String, SigmaError> {
    match sel {
        SelectionDef::Keywords(kws) => {
            let parts: Vec<String> = kws
                .iter()
                .map(|s| {
                    format!(
                        "like(_raw, \"%{}%\")",
                        escape_spl_like_literal(&scalar_to_string(s))
                    )
                })
                .collect();
            if parts.is_empty() {
                Ok("false()".into())
            } else if parts.len() == 1 {
                Ok(parts[0].clone())
            } else {
                Ok(format!("({})", parts.join(" OR ")))
            }
        }
        SelectionDef::Map(fields) => render_eval_map(fields, profile, warnings, by_fields),
        SelectionDef::MapList(maps) => {
            let mut parts = Vec::with_capacity(maps.len());
            for m in maps {
                parts.push(render_eval_map(m, profile, warnings, by_fields)?);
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

fn render_eval_map(
    fields: &[FieldMatch],
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
    by_fields: &mut Vec<String>,
) -> Result<String, SigmaError> {
    let mut parts = Vec::with_capacity(fields.len());
    for fm in fields {
        parts.push(render_eval_fm(fm, profile, warnings, by_fields)?);
    }
    if parts.is_empty() {
        Ok("true()".into())
    } else if parts.len() == 1 {
        Ok(parts[0].clone())
    } else {
        Ok(format!("({})", parts.join(" AND ")))
    }
}

fn render_eval_fm(
    fm: &FieldMatch,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
    by_fields: &mut Vec<String>,
) -> Result<String, SigmaError> {
    let raw_field = fm.field.as_deref().unwrap_or("_raw");
    let mapped = map_field_for_pipeline(raw_field, &profile.pipeline, &profile.field_map);
    let field = validate_field_identifier(&mapped)?;
    if field != "_raw" && !by_fields.iter().any(|f| f == field) {
        by_fields.push(field.to_string());
    }
    let fref = eval_field_ref(field);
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
            format!("isnotnull({fref})")
        } else {
            format!("isnull({fref})")
        });
    }

    let mut terms = Vec::new();
    for val in &fm.values {
        if matches!(val, SigmaScalar::Null) {
            terms.push(format!("isnull({fref})"));
            continue;
        }
        let s = scalar_to_string(val);
        if is_cidr {
            terms.push(format!("cidrmatch(\"{}\", {fref})", escape_spl_str(&s)));
            continue;
        }
        if is_re {
            terms.push(format!("match({fref}, \"{}\")", escape_spl_str(&s)));
            continue;
        }
        if let Some(op) = cmp_op {
            match val {
                SigmaScalar::Int(i) => terms.push(format!("{fref}{op}{i}")),
                SigmaScalar::Float(f) => terms.push(format!("{fref}{op}{f}")),
                _ => terms.push(format!("{fref}{op}\"{}\"", escape_spl_str(&s))),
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
            if is_contains || is_b64 || is_b64off {
                terms.push(format!(
                    "like({fref}, \"%{}%\")",
                    escape_spl_like_literal(&item)
                ));
            } else if is_starts {
                terms.push(format!(
                    "like({fref}, \"{}%\")",
                    escape_spl_like_literal(&item)
                ));
            } else if is_ends {
                terms.push(format!(
                    "like({fref}, \"%{}\")",
                    escape_spl_like_literal(&item)
                ));
            } else {
                terms.push(format!("{fref}=\"{}\"", escape_spl_str(&item)));
            }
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

#[cfg(test)]
mod tests {
    use super::escape_spl_like_literal;

    #[test]
    fn escape_spl_like_literal_single_escapes_wildcards_and_backslashes() {
        assert_eq!(
            escape_spl_like_literal(r#"foo%bar_baz\qux"quote"#),
            r#"foo\%bar\_baz\\qux\"quote"#
        );
    }
}
