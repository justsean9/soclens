use crate::ast::{ConditionExpr, FieldMatch, SelectionDef, SigmaModifier, SigmaRule, SigmaScalar};
use crate::backends::{
    check_unknown_modifiers, expand_string_modifiers, matching_selections, numeric_op,
    require_number, warn_if_non_re2_regex,
};
use crate::error::{SigmaError, TranspileWarning};
use crate::modifiers::{validate_cidr, validate_field_identifier};
use crate::pipeline::{map_field, resolve_kql_table, Dialect, TranspileOptions};

/// Escape a string literal for inclusion inside KQL double quotes `"..."`.
pub fn escape_kql_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            '\0' => {}
            c => out.push(c),
        }
    }
    out
}

/// Render a `SigmaRule` as a deterministic, injection-safe Microsoft Sentinel / Defender KQL query.
pub fn render_kql(
    rule: &SigmaRule,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    let table = resolve_kql_table(&rule.logsource, options, warnings)?;
    let predicate = render_expr(&rule.condition, rule, options, warnings)?;
    Ok(format!(
        "{table}
| where {predicate}"
    ))
}

fn render_expr(
    expr: &ConditionExpr,
    rule: &SigmaRule,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    match expr {
        ConditionExpr::Identifier { name } => match rule.selections.get(name) {
            Some(sel) => render_selection(sel, options, warnings),
            None => {
                warnings.push(TranspileWarning::new(
                    "unknown_selection",
                    Some(name.clone()),
                    format!("Condition references undefined selection '{name}'"),
                ));
                Ok("false".into())
            }
        },
        ConditionExpr::Not { expr } => Ok(format!(
            "not ({})",
            render_expr(expr, rule, options, warnings)?
        )),
        ConditionExpr::And { left, right } => Ok(format!(
            "({} and {})",
            render_expr(left, rule, options, warnings)?,
            render_expr(right, rule, options, warnings)?
        )),
        ConditionExpr::Or { left, right } => Ok(format!(
            "({} or {})",
            render_expr(left, rule, options, warnings)?,
            render_expr(right, rule, options, warnings)?
        )),
        ConditionExpr::OneOf { pattern } => {
            render_quantifier(pattern, false, rule, options, warnings)
        }
        ConditionExpr::AllOf { pattern } => {
            render_quantifier(pattern, true, rule, options, warnings)
        }
        ConditionExpr::OneOfThem => render_quantifier("*", false, rule, options, warnings),
        ConditionExpr::AllOfThem => render_quantifier("*", true, rule, options, warnings),
    }
}

fn render_quantifier(
    pattern: &str,
    all: bool,
    rule: &SigmaRule,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    let matched = matching_selections(rule, pattern);
    if matched.is_empty() {
        warnings.push(TranspileWarning::new(
            "empty_quantifier",
            None,
            format!("Quantifier pattern '{pattern}' matched no selections"),
        ));
        return Ok("false".into());
    }
    let mut parts = Vec::with_capacity(matched.len());
    for (_, sel) in matched {
        parts.push(render_selection(sel, options, warnings)?);
    }
    if parts.len() == 1 {
        Ok(parts.remove(0))
    } else {
        let joiner = if all { " and " } else { " or " };
        Ok(format!("({})", parts.join(joiner)))
    }
}

fn render_selection(
    sel: &SelectionDef,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    match sel {
        SelectionDef::Keywords(kws) => {
            let parts: Vec<String> = kws
                .iter()
                .map(|s| format!("* has \"{}\"", escape_kql_str(&s.as_lossy_string())))
                .collect();
            if parts.is_empty() {
                warnings.push(TranspileWarning::new(
                    "empty_selection",
                    None,
                    "Empty keyword selection",
                ));
                Ok("false".into())
            } else if parts.len() == 1 {
                Ok(parts[0].clone())
            } else {
                Ok(format!("({})", parts.join(" or ")))
            }
        }
        SelectionDef::Map(fields) => render_field_map(fields, options, warnings),
        SelectionDef::MapList(maps) => {
            let mut parts = Vec::with_capacity(maps.len());
            for m in maps {
                parts.push(render_field_map(m, options, warnings)?);
            }
            if parts.is_empty() {
                Ok("false".into())
            } else if parts.len() == 1 {
                Ok(parts.remove(0))
            } else {
                Ok(format!("({})", parts.join(" or ")))
            }
        }
    }
}

fn render_field_map(
    fields: &[FieldMatch],
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    let mut parts = Vec::with_capacity(fields.len());
    for fm in fields {
        parts.push(render_field_match(fm, options, warnings)?);
    }
    if parts.is_empty() {
        Ok("true".into())
    } else if parts.len() == 1 {
        Ok(parts.remove(0))
    } else {
        Ok(format!("({})", parts.join(" and ")))
    }
}

fn render_field_match(
    fm: &FieldMatch,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    let raw_field = fm.field.as_deref().unwrap_or("*");
    let mapped = map_field(raw_field, Dialect::Kql, options);
    let field = if mapped == "*" {
        "*"
    } else {
        validate_field_identifier(&mapped)?
    };
    check_unknown_modifiers(fm, field, warnings);

    let is_all = fm.modifiers.contains(&SigmaModifier::All);
    let is_re = fm.modifiers.contains(&SigmaModifier::Re);
    let is_cidr = fm.modifiers.contains(&SigmaModifier::Cidr);
    let is_contains = fm.modifiers.contains(&SigmaModifier::Contains);
    let is_starts = fm.modifiers.contains(&SigmaModifier::StartsWith);
    let is_ends = fm.modifiers.contains(&SigmaModifier::EndsWith);
    let is_b64 = fm.modifiers.contains(&SigmaModifier::Base64)
        || fm.modifiers.contains(&SigmaModifier::Base64Offset);
    let is_cased = fm.modifiers.contains(&SigmaModifier::CaseSensitive);
    let is_ci = fm.modifiers.contains(&SigmaModifier::CaseInsensitive);
    let is_exists = fm.modifiers.contains(&SigmaModifier::Exists);
    let num_op = numeric_op(&fm.modifiers);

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
        if let Some(op) = num_op {
            let num = require_number(field, val)?;
            terms.push(format!("{field} {} {num}", op.symbol()));
            continue;
        }
        let s = val.as_lossy_string();
        if is_cidr {
            let is_v4 = validate_cidr(field, &s)?;
            let func = if is_v4 {
                "ipv4_is_in_range"
            } else {
                "ipv6_is_in_range"
            };
            terms.push(format!("{func}({field}, \"{}\")", escape_kql_str(s.trim())));
            continue;
        }
        if is_re {
            warn_if_non_re2_regex(field, &s, warnings);
            let pat = if is_ci && !s.starts_with("(?i)") {
                format!("(?i){s}")
            } else {
                s
            };
            terms.push(format!(
                "{field} matches regex \"{}\"",
                escape_kql_str(&pat)
            ));
            continue;
        }

        let expanded = expand_string_modifiers(&s, &fm.modifiers);
        for item in expanded {
            let esc = escape_kql_str(&item);
            let expr = if is_b64 {
                format!("{field} contains_cs \"{esc}\"")
            } else if is_contains {
                let op = if is_cased { "contains_cs" } else { "contains" };
                format!("{field} {op} \"{esc}\"")
            } else if is_starts {
                let op = if is_cased {
                    "startswith_cs"
                } else {
                    "startswith"
                };
                format!("{field} {op} \"{esc}\"")
            } else if is_ends {
                let op = if is_cased { "endswith_cs" } else { "endswith" };
                format!("{field} {op} \"{esc}\"")
            } else if is_cased {
                format!("{field} == \"{esc}\"")
            } else {
                format!("{field} =~ \"{esc}\"")
            };
            terms.push(expr);
        }
    }

    if terms.is_empty() {
        warnings.push(TranspileWarning::new(
            "empty_values",
            Some(field.to_string()),
            format!("Field '{field}' has no match values"),
        ));
        return Ok("true".into());
    }
    if terms.len() == 1 {
        return Ok(terms.remove(0));
    }
    let joiner = if is_all { " and " } else { " or " };
    Ok(format!("({})", terms.join(joiner)))
}
