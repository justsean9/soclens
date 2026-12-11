use crate::ast::{ConditionExpr, FieldMatch, SelectionDef, SigmaModifier, SigmaRule, SigmaScalar};
use crate::modifiers::{encode_base64_variants, expand_windash};
use crate::pipelines::{map_field_for_pipeline, SigmaConversionProfile};
use crate::{validate_field_identifier, SigmaError};

pub fn render_s1ql(
    rule: &SigmaRule,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    let mut s1_profile = profile.clone();
    s1_profile.pipeline = "sentinelone_dv".into();
    render_expr(&rule.condition, rule, &s1_profile, warnings)
}

pub fn escape_s1ql_str(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\r', '\n'], " ")
}

fn render_expr(
    expr: &ConditionExpr,
    rule: &SigmaRule,
    profile: &SigmaConversionProfile,
    warnings: &mut Vec<String>,
) -> Result<String, SigmaError> {
    match expr {
        ConditionExpr::Identifier(name) => match rule.selections.get(name) {
            Some(sel) => render_sel(sel, profile),
            None => {
                warnings.push(format!("Missing selection '{name}' in S1QL output"));
                Ok("false".into())
            }
        },
        ConditionExpr::Not(inner) => Ok(format!(
            "NOT ({})",
            render_expr(inner, rule, profile, warnings)?
        )),
        ConditionExpr::And(l, r) => Ok(format!(
            "({} AND {})",
            render_expr(l, rule, profile, warnings)?,
            render_expr(r, rule, profile, warnings)?
        )),
        ConditionExpr::Or(l, r) => Ok(format!(
            "({} OR {})",
            render_expr(l, rule, profile, warnings)?,
            render_expr(r, rule, profile, warnings)?
        )),
        ConditionExpr::OneOf(pat) | ConditionExpr::AllOf(pat) => {
            let prefix = pat.trim_end_matches('*');
            let mut parts = Vec::new();
            for (k, s) in &rule.selections {
                if pat == "*" || k.starts_with(prefix) {
                    parts.push(render_sel(s, profile)?);
                }
            }
            if parts.is_empty() {
                return Ok("false".into());
            }
            let joiner = if matches!(expr, ConditionExpr::AllOf(_)) {
                " AND "
            } else {
                " OR "
            };
            Ok(format!("({})", parts.join(joiner)))
        }
        ConditionExpr::OneOfThem | ConditionExpr::AllOfThem => {
            let mut parts = Vec::with_capacity(rule.selections.len());
            for s in rule.selections.values() {
                parts.push(render_sel(s, profile)?);
            }
            if parts.is_empty() {
                return Ok("false".into());
            }
            let joiner = if matches!(expr, ConditionExpr::AllOfThem) {
                " AND "
            } else {
                " OR "
            };
            Ok(format!("({})", parts.join(joiner)))
        }
    }
}

fn render_sel(sel: &SelectionDef, profile: &SigmaConversionProfile) -> Result<String, SigmaError> {
    match sel {
        SelectionDef::Keywords(kws) => {
            let parts: Vec<String> = kws
                .iter()
                .map(|v| {
                    format!(
                        "event.raw contains cis \"{}\"",
                        escape_s1ql_str(&scalar_str(v))
                    )
                })
                .collect();
            if parts.is_empty() {
                Ok("false".into())
            } else {
                Ok(format!("({})", parts.join(" OR ")))
            }
        }
        SelectionDef::Map(fields) => {
            let mut parts = Vec::with_capacity(fields.len());
            for f in fields {
                parts.push(render_fm(f, profile)?);
            }
            if parts.is_empty() {
                Ok("true".into())
            } else if parts.len() == 1 {
                Ok(parts[0].clone())
            } else {
                Ok(format!("({})", parts.join(" AND ")))
            }
        }
        SelectionDef::MapList(maps) => {
            let mut parts = Vec::with_capacity(maps.len());
            for m in maps {
                let mut inner = Vec::with_capacity(m.len());
                for f in m {
                    inner.push(render_fm(f, profile)?);
                }
                parts.push(format!("({})", inner.join(" AND ")));
            }
            if parts.is_empty() {
                Ok("false".into())
            } else {
                Ok(format!("({})", parts.join(" OR ")))
            }
        }
    }
}

fn render_fm(fm: &FieldMatch, profile: &SigmaConversionProfile) -> Result<String, SigmaError> {
    let mapped = map_field_for_pipeline(
        fm.field.as_deref().unwrap_or("event.raw"),
        "sentinelone_dv",
        &profile.field_map,
    );
    let field = validate_field_identifier(&mapped)?;
    let is_contains = fm.modifiers.contains(&SigmaModifier::Contains);
    let is_starts = fm.modifiers.contains(&SigmaModifier::StartsWith);
    let is_ends = fm.modifiers.contains(&SigmaModifier::EndsWith);
    let is_re = fm.modifiers.contains(&SigmaModifier::Re);
    let is_cidr = fm.modifiers.contains(&SigmaModifier::Cidr);
    let is_b64 = fm.modifiers.contains(&SigmaModifier::Base64);
    let is_b64off = fm.modifiers.contains(&SigmaModifier::Base64Offset);
    let is_windash = fm.modifiers.contains(&SigmaModifier::Windash);
    let is_exists = fm.modifiers.contains(&SigmaModifier::Exists);
    let is_all = fm.modifiers.contains(&SigmaModifier::All);
    let is_ci = fm.modifiers.contains(&SigmaModifier::CaseInsensitive);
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
            format!("{field} exists")
        } else {
            format!("NOT ({field} exists)")
        });
    }

    let mut terms = Vec::new();
    for v in &fm.values {
        if matches!(v, SigmaScalar::Null) {
            terms.push(format!("NOT ({field} exists)"));
            continue;
        }
        let raw = scalar_str(v);
        if is_re {
            terms.push(format!("{field} matches \"{}\"", escape_s1ql_str(&raw)));
            continue;
        }
        if is_cidr {
            terms.push(format!("{field} in cidr (\"{}\")", escape_s1ql_str(&raw)));
            continue;
        }
        if let Some(op) = cmp_op {
            match v {
                SigmaScalar::Int(i) => terms.push(format!("{field} {op} {i}")),
                SigmaScalar::Float(f) => terms.push(format!("{field} {op} {f}")),
                _ => terms.push(format!("{field} {op} \"{}\"", escape_s1ql_str(&raw))),
            }
            continue;
        }

        let mut expanded = if is_windash {
            expand_windash(&raw)
        } else {
            vec![raw]
        };
        if is_b64 || is_b64off {
            expanded = expanded
                .into_iter()
                .flat_map(|item| encode_base64_variants(&item, is_b64off))
                .collect();
        }

        for item in expanded {
            let s = escape_s1ql_str(&item);
            if is_b64 || is_b64off {
                if is_ci {
                    terms.push(format!("{field} contains cis \"{s}\""));
                } else {
                    terms.push(format!("{field} contains \"{s}\""));
                }
            } else if is_contains {
                terms.push(format!("{field} contains cis \"{s}\""));
            } else if is_starts {
                terms.push(format!("{field} startswith cis \"{s}\""));
            } else if is_ends {
                terms.push(format!("{field} endswith cis \"{s}\""));
            } else {
                terms.push(format!("{field} = \"{s}\""));
            }
        }
    }

    if terms.is_empty() {
        Ok("true".into())
    } else if terms.len() == 1 {
        Ok(terms[0].clone())
    } else {
        let joiner = if is_all { " AND " } else { " OR " };
        Ok(format!("({})", terms.join(joiner)))
    }
}

fn scalar_str(s: &SigmaScalar) -> String {
    match s {
        SigmaScalar::Str(v) => v.clone(),
        SigmaScalar::Int(i) => i.to_string(),
        SigmaScalar::Float(f) => f.to_string(),
        SigmaScalar::Bool(b) => b.to_string(),
        SigmaScalar::Null => String::new(),
    }
}
