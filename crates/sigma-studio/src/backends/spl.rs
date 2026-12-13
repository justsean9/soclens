use crate::ast::{ConditionExpr, FieldMatch, SelectionDef, SigmaModifier, SigmaRule, SigmaScalar};
use crate::backends::{
    check_unknown_modifiers, expand_string_modifiers, matching_selections, numeric_op,
    require_number, warn_if_non_re2_regex,
};
use crate::error::{SigmaError, TranspileWarning};
use crate::modifiers::{validate_cidr, validate_field_identifier};
use crate::pipeline::{map_field, resolve_spl_index, Dialect, TranspileOptions};

/// Escape a string literal for inclusion inside SPL double quotes `"..."`.
/// Neutralizes quotes, backslashes, Splunk backtick macros, NULs, and newlines.
pub fn escape_spl_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '`' | '\0' => {}
            '\r' | '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Render only the SPL body `(use_where, body_expr)` without index/sourcetype/table clauses.
pub fn render_spl_body(
    rule: &SigmaRule,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<(bool, String), SigmaError> {
    let use_where = rule_requires_where(rule);
    let body = render_expr(&rule.condition, rule, options, use_where, warnings)?;
    Ok((use_where, body))
}

/// Render a `SigmaRule` as a deterministic, injection-safe Splunk SPL query.
pub fn render_spl(
    rule: &SigmaRule,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    let index_clause = resolve_spl_index(&rule.logsource, options);
    let mut prefix_parts = vec![index_clause];

    if let Some(st) = options
        .sourcetype
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        prefix_parts.push(format!("sourcetype=\"{}\"", escape_spl_str(st)));
    }

    let (use_where, body) = render_spl_body(rule, options, warnings)?;

    let prefix = prefix_parts.join(" ");
    let mut query = if use_where {
        format!("{prefix} | where {body}")
    } else {
        format!("{prefix} {body}")
    };

    if options.include_table_fields && !rule.fields.is_empty() {
        let mut cols = Vec::with_capacity(rule.fields.len());
        for f in &rule.fields {
            let mapped = map_field(f, Dialect::Spl, options);
            let valid = validate_field_identifier(&mapped)?;
            if !cols.iter().any(|c| c == valid) {
                cols.push(valid.to_string());
            }
        }
        if !cols.is_empty() {
            query.push_str(&format!(" | table {}", cols.join(", ")));
        }
    }

    Ok(query)
}

fn rule_requires_where(rule: &SigmaRule) -> bool {
    rule.selections.values().any(selection_requires_where)
}

fn selection_requires_where(sel: &SelectionDef) -> bool {
    match sel {
        SelectionDef::Keywords(_) => false,
        SelectionDef::Map(fields) => fields.iter().any(fm_requires_where),
        SelectionDef::MapList(maps) => maps.iter().any(|m| m.iter().any(fm_requires_where)),
    }
}

fn fm_requires_where(fm: &FieldMatch) -> bool {
    fm.modifiers.contains(&SigmaModifier::Re)
        || fm.modifiers.contains(&SigmaModifier::CaseSensitive)
}

pub fn render_expr(
    expr: &ConditionExpr,
    rule: &SigmaRule,
    options: &TranspileOptions,
    in_where: bool,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    match expr {
        ConditionExpr::Identifier { name } => match rule.selections.get(name) {
            Some(sel) => render_selection(sel, options, in_where, warnings),
            None => {
                warnings.push(TranspileWarning::new(
                    "unknown_selection",
                    Some(name.clone()),
                    format!("Condition references undefined selection '{name}'"),
                ));
                Ok(if in_where {
                    "false()".into()
                } else {
                    "(NOT * AND *)".into()
                })
            }
        },
        ConditionExpr::Not { expr } => Ok(format!(
            "NOT ({})",
            render_expr(expr, rule, options, in_where, warnings)?
        )),
        ConditionExpr::And { left, right } => Ok(format!(
            "({} AND {})",
            render_expr(left, rule, options, in_where, warnings)?,
            render_expr(right, rule, options, in_where, warnings)?
        )),
        ConditionExpr::Or { left, right } => Ok(format!(
            "({} OR {})",
            render_expr(left, rule, options, in_where, warnings)?,
            render_expr(right, rule, options, in_where, warnings)?
        )),
        ConditionExpr::OneOf { pattern } => {
            render_quantifier(pattern, false, rule, options, in_where, warnings)
        }
        ConditionExpr::AllOf { pattern } => {
            render_quantifier(pattern, true, rule, options, in_where, warnings)
        }
        ConditionExpr::OneOfThem => {
            render_quantifier("*", false, rule, options, in_where, warnings)
        }
        ConditionExpr::AllOfThem => render_quantifier("*", true, rule, options, in_where, warnings),
    }
}

fn render_quantifier(
    pattern: &str,
    all: bool,
    rule: &SigmaRule,
    options: &TranspileOptions,
    in_where: bool,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    let matched = matching_selections(rule, pattern);
    if matched.is_empty() {
        warnings.push(TranspileWarning::new(
            "empty_quantifier",
            None,
            format!("Quantifier pattern '{pattern}' matched no selections"),
        ));
        return Ok(if in_where {
            "false()".into()
        } else {
            "(NOT * AND *)".into()
        });
    }
    let mut parts = Vec::with_capacity(matched.len());
    for (_, sel) in matched {
        parts.push(render_selection(sel, options, in_where, warnings)?);
    }
    if parts.len() == 1 {
        Ok(parts.remove(0))
    } else {
        let joiner = if all { " AND " } else { " OR " };
        Ok(format!("({})", parts.join(joiner)))
    }
}

fn render_selection(
    sel: &SelectionDef,
    options: &TranspileOptions,
    in_where: bool,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    match sel {
        SelectionDef::Keywords(kws) => {
            let parts: Vec<String> = kws
                .iter()
                .map(|s| {
                    let raw = s.as_lossy_string();
                    if in_where {
                        let pat = format!("(?i){}", regex::escape(&raw));
                        format!("match(_raw, \"{}\")", escape_spl_str(&pat))
                    } else {
                        format!("\"*{}*\"", escape_spl_str(&raw))
                    }
                })
                .collect();
            if parts.is_empty() {
                warnings.push(TranspileWarning::new(
                    "empty_selection",
                    None,
                    "Empty keyword selection",
                ));
                Ok(if in_where {
                    "false()".into()
                } else {
                    "(NOT * AND *)".into()
                })
            } else if parts.len() == 1 {
                Ok(parts[0].clone())
            } else {
                Ok(format!("({})", parts.join(" OR ")))
            }
        }
        SelectionDef::Map(fields) => render_field_map(fields, options, in_where, warnings),
        SelectionDef::MapList(maps) => {
            let mut parts = Vec::with_capacity(maps.len());
            for m in maps {
                parts.push(render_field_map(m, options, in_where, warnings)?);
            }
            if parts.is_empty() {
                Ok(if in_where {
                    "false()".into()
                } else {
                    "(NOT * AND *)".into()
                })
            } else if parts.len() == 1 {
                Ok(parts.remove(0))
            } else {
                Ok(format!("({})", parts.join(" OR ")))
            }
        }
    }
}

fn render_field_map(
    fields: &[FieldMatch],
    options: &TranspileOptions,
    in_where: bool,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    let mut parts = Vec::with_capacity(fields.len());
    for fm in fields {
        parts.push(render_field_match(fm, options, in_where, warnings)?);
    }
    if parts.is_empty() {
        Ok(if in_where {
            "true()".into()
        } else {
            "*".into()
        })
    } else if parts.len() == 1 {
        Ok(parts.remove(0))
    } else {
        Ok(format!("({})", parts.join(" AND ")))
    }
}

fn render_field_match(
    fm: &FieldMatch,
    options: &TranspileOptions,
    in_where: bool,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    let raw_field = fm.field.as_deref().unwrap_or("_raw");
    let mapped = map_field(raw_field, Dialect::Spl, options);
    let field = validate_field_identifier(&mapped)?;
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
        return Ok(match (in_where, want) {
            (true, true) => format!("isnotnull({field})"),
            (true, false) => format!("isnull({field})"),
            (false, true) => format!("{field}=*"),
            (false, false) => format!("NOT {field}=*"),
        });
    }

    let mut terms = Vec::new();
    for val in &fm.values {
        if matches!(val, SigmaScalar::Null) {
            terms.push(if in_where {
                format!("isnull({field})")
            } else {
                format!("NOT {field}=*")
            });
            continue;
        }
        if let Some(op) = num_op {
            let num = require_number(field, val)?;
            let sym = op.symbol();
            terms.push(if in_where {
                format!("tonumber({field}){sym}{num}")
            } else {
                format!("{field}{sym}{num}")
            });
            continue;
        }
        let s = val.as_lossy_string();
        if is_cidr {
            validate_cidr(field, &s)?;
            let esc = escape_spl_str(s.trim());
            terms.push(if in_where {
                format!("cidrmatch(\"{esc}\", {field})")
            } else {
                format!("{field}=\"{esc}\"")
            });
            continue;
        }
        if is_re {
            warn_if_non_re2_regex(field, &s, warnings);
            let pat = if is_ci && !s.starts_with("(?i)") {
                format!("(?i){s}")
            } else {
                s
            };
            terms.push(format!("match({field}, \"{}\")", escape_spl_str(&pat)));
            continue;
        }

        let expanded = expand_string_modifiers(&s, &fm.modifiers);
        for item in expanded {
            if in_where {
                if is_contains || is_starts || is_ends || is_b64 {
                    let esc_re = regex::escape(&item);
                    let prefix = if is_cased || is_b64 { "" } else { "(?i)" };
                    let pat = if is_contains || is_b64 {
                        format!("{prefix}{esc_re}")
                    } else if is_starts {
                        format!("{prefix}^{esc_re}")
                    } else {
                        format!("{prefix}{esc_re}$")
                    };
                    terms.push(format!("match({field}, \"{}\")", escape_spl_str(&pat)));
                } else if is_cased {
                    terms.push(format!("{field}==\"{}\"", escape_spl_str(&item)));
                } else {
                    terms.push(format!(
                        "lower({field})==\"{}\"",
                        escape_spl_str(&item.to_lowercase())
                    ));
                }
            } else {
                let escaped = escape_spl_str(&item);
                let pattern = if is_contains || is_b64 {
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
    }

    if terms.is_empty() {
        warnings.push(TranspileWarning::new(
            "empty_values",
            Some(field.to_string()),
            format!("Field '{field}' has no match values"),
        ));
        return Ok(if in_where {
            "true()".into()
        } else {
            "*".into()
        });
    }
    if terms.len() == 1 {
        return Ok(terms.remove(0));
    }
    let joiner = if is_all { " AND " } else { " OR " };
    Ok(format!("({})", terms.join(joiner)))
}
