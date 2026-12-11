use crate::ast::{ConditionExpr, FieldMatch, SelectionDef, SigmaModifier, SigmaRule, SigmaScalar};
use crate::backends::{
    check_unknown_modifiers, expand_string_modifiers, matching_selections, numeric_op,
    require_number, warn_if_non_re2_regex,
};
use crate::error::{SigmaError, TranspileWarning};
use crate::modifiers::{validate_cidr, validate_field_identifier};
use crate::pipeline::{map_field, Dialect, LogqlParser, TranspileOptions};

/// Escape a string literal for inclusion inside LogQL double quotes `"..."`.
pub fn escape_logql_str(input: &str) -> String {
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

/// Normalize a validated field identifier into a valid Loki label name (`[a-zA-Z_][a-zA-Z0-9_]*`).
fn normalize_loki_label(field: &str) -> String {
    let mut out = String::with_capacity(field.len() + 1);
    for (idx, ch) in field.chars().enumerate() {
        if idx == 0 && ch.is_ascii_digit() {
            out.push('_');
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "_field".into()
    } else {
        out
    }
}

fn resolve_stream_selector(
    rule: &SigmaRule,
    options: &TranspileOptions,
) -> Result<String, SigmaError> {
    if let Some(custom) = options
        .logql_stream_selector
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !custom.starts_with('{')
            || !custom.ends_with('}')
            || custom.contains('|')
            || custom.contains('\n')
            || custom.contains('\r')
        {
            return Err(SigmaError::InvalidValue {
                field: "logql_stream_selector".into(),
                message:
                    "Stream selector must be a single `{...}` matcher without pipes or newlines"
                        .into(),
            });
        }
        return Ok(custom.to_string());
    }
    let mut matchers = Vec::new();
    if let Some(p) = rule.logsource.product.as_deref().filter(|s| !s.is_empty()) {
        matchers.push(format!("product=\"{}\"", escape_logql_str(p)));
    }
    if let Some(s) = rule.logsource.service.as_deref().filter(|s| !s.is_empty()) {
        matchers.push(format!("service=\"{}\"", escape_logql_str(s)));
    }
    if let Some(c) = rule.logsource.category.as_deref().filter(|s| !s.is_empty()) {
        matchers.push(format!("category=\"{}\"", escape_logql_str(c)));
    }
    if matchers.is_empty() {
        Ok("{job=~\".+\"}".into())
    } else {
        Ok(format!("{{{}}}", matchers.join(", ")))
    }
}

/// Render a `SigmaRule` as a deterministic, injection-safe Grafana Loki LogQL query.
/// Uses De Morgan pushdown so `not (...)` compiles into valid LogQL `!=` / `!~` label filters.
pub fn render_logql(
    rule: &SigmaRule,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    let selector = resolve_stream_selector(rule, options)?;
    let parser_stage = match options.logql_parser {
        LogqlParser::Json => Some("json"),
        LogqlParser::Logfmt => Some("logfmt"),
        LogqlParser::None => None,
    };

    let predicate = render_expr(&rule.condition, false, rule, options, warnings)?;
    match parser_stage {
        Some(stage) => Ok(format!("{selector} | {stage} | {predicate}")),
        None => Ok(format!("{selector} | {predicate}")),
    }
}

fn render_expr(
    expr: &ConditionExpr,
    negated: bool,
    rule: &SigmaRule,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    match expr {
        ConditionExpr::Identifier { name } => match rule.selections.get(name) {
            Some(sel) => render_selection(sel, negated, options, warnings),
            None => {
                warnings.push(TranspileWarning::new(
                    "unknown_selection",
                    Some(name.clone()),
                    format!("Condition references undefined selection '{name}'"),
                ));
                Ok(if negated {
                    "__error__=\"\"".into()
                } else {
                    "__error__=\"__sigma_unknown_selection__\"".into()
                })
            }
        },
        ConditionExpr::Not { expr } => render_expr(expr, !negated, rule, options, warnings),
        ConditionExpr::And { left, right } => {
            let joiner = if negated { " or " } else { " and " };
            Ok(format!(
                "({}{joiner}{})",
                render_expr(left, negated, rule, options, warnings)?,
                render_expr(right, negated, rule, options, warnings)?
            ))
        }
        ConditionExpr::Or { left, right } => {
            let joiner = if negated { " and " } else { " or " };
            Ok(format!(
                "({}{joiner}{})",
                render_expr(left, negated, rule, options, warnings)?,
                render_expr(right, negated, rule, options, warnings)?
            ))
        }
        ConditionExpr::OneOf { pattern } => {
            render_quantifier(pattern, false, negated, rule, options, warnings)
        }
        ConditionExpr::AllOf { pattern } => {
            render_quantifier(pattern, true, negated, rule, options, warnings)
        }
        ConditionExpr::OneOfThem => render_quantifier("*", false, negated, rule, options, warnings),
        ConditionExpr::AllOfThem => render_quantifier("*", true, negated, rule, options, warnings),
    }
}

fn render_quantifier(
    pattern: &str,
    all: bool,
    negated: bool,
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
        return Ok("__error__=\"__sigma_empty_quantifier__\"".into());
    }
    let mut parts = Vec::with_capacity(matched.len());
    for (_, sel) in matched {
        parts.push(render_selection(sel, negated, options, warnings)?);
    }
    if parts.len() == 1 {
        Ok(parts.remove(0))
    } else {
        let effective_and = all ^ negated;
        let joiner = if effective_and { " and " } else { " or " };
        Ok(format!("({})", parts.join(joiner)))
    }
}

fn render_selection(
    sel: &SelectionDef,
    negated: bool,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    match sel {
        SelectionDef::Keywords(kws) => {
            warnings.push(TranspileWarning::new(
                "lossy_translation",
                Some("line".into()),
                "Unfielded keyword selection mapped to extracted 'line' label regex in LogQL",
            ));
            let op = if negated { "!~" } else { "=~" };
            let parts: Vec<String> = kws
                .iter()
                .map(|s| {
                    let pat = format!("(?i).*{}.*", regex::escape(&s.as_lossy_string()));
                    format!("line {op} \"{}\"", escape_logql_str(&pat))
                })
                .collect();
            if parts.is_empty() {
                Ok("__error__=\"__sigma_empty_keywords__\"".into())
            } else if parts.len() == 1 {
                Ok(parts[0].clone())
            } else {
                let joiner = if negated { " and " } else { " or " };
                Ok(format!("({})", parts.join(joiner)))
            }
        }
        SelectionDef::Map(fields) => render_field_map(fields, negated, options, warnings),
        SelectionDef::MapList(maps) => {
            let mut parts = Vec::with_capacity(maps.len());
            for m in maps {
                parts.push(render_field_map(m, negated, options, warnings)?);
            }
            if parts.is_empty() {
                Ok("__error__=\"__sigma_empty_maplist__\"".into())
            } else if parts.len() == 1 {
                Ok(parts.remove(0))
            } else {
                let joiner = if negated { " and " } else { " or " };
                Ok(format!("({})", parts.join(joiner)))
            }
        }
    }
}

fn render_field_map(
    fields: &[FieldMatch],
    negated: bool,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    let mut parts = Vec::with_capacity(fields.len());
    for fm in fields {
        parts.push(render_field_match(fm, negated, options, warnings)?);
    }
    if parts.is_empty() {
        Ok("__error__=\"\"".into())
    } else if parts.len() == 1 {
        Ok(parts.remove(0))
    } else {
        let joiner = if negated { " or " } else { " and " };
        Ok(format!("({})", parts.join(joiner)))
    }
}

fn render_field_match(
    fm: &FieldMatch,
    negated: bool,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    let raw_field = fm.field.as_deref().unwrap_or("line");
    let mapped = map_field(raw_field, Dialect::Logql, options);
    let validated = validate_field_identifier(&mapped)?;
    let field = normalize_loki_label(validated);
    check_unknown_modifiers(fm, &field, warnings);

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
        let want = matches!(fm.values.first(), Some(SigmaScalar::Bool(true))) ^ negated;
        return Ok(if want {
            format!("{field} != \"\"")
        } else {
            format!("{field} == \"\"")
        });
    }

    let mut terms = Vec::new();
    for val in &fm.values {
        if matches!(val, SigmaScalar::Null) {
            let op = if negated { "!=" } else { "==" };
            terms.push(format!("{field} {op} \"\""));
            continue;
        }
        if let Some(op) = num_op {
            let num = require_number(&field, val)?;
            let eff_op = if negated { op.negate() } else { op };
            terms.push(format!("{field} {} {num}", eff_op.symbol()));
            continue;
        }
        let s = val.as_lossy_string();
        if is_cidr {
            validate_cidr(&field, &s)?;
            let op = if negated { "!=" } else { "==" };
            terms.push(format!(
                "{field} {op} ip(\"{}\")",
                escape_logql_str(s.trim())
            ));
            continue;
        }
        if is_re {
            warn_if_non_re2_regex(&field, &s, warnings);
            let pat = if is_ci && !s.starts_with("(?i)") {
                format!("(?i){s}")
            } else {
                s
            };
            let op = if negated { "!~" } else { "=~" };
            terms.push(format!("{field} {op} \"{}\"", escape_logql_str(&pat)));
            continue;
        }

        let expanded = expand_string_modifiers(&s, &fm.modifiers);
        for item in expanded {
            if is_contains || is_starts || is_ends || is_b64 {
                let esc_re = regex::escape(&item);
                let prefix = if is_cased || is_b64 { "" } else { "(?i)" };
                let pat = if is_contains || is_b64 {
                    format!("{prefix}.*{esc_re}.*")
                } else if is_starts {
                    format!("{prefix}{esc_re}.*")
                } else {
                    format!("{prefix}.*{esc_re}")
                };
                let op = if negated { "!~" } else { "=~" };
                terms.push(format!("{field} {op} \"{}\"", escape_logql_str(&pat)));
            } else if is_cased {
                let op = if negated { "!=" } else { "=" };
                terms.push(format!("{field} {op} \"{}\"", escape_logql_str(&item)));
            } else {
                let pat = format!("(?i)^{}$", regex::escape(&item));
                let op = if negated { "!~" } else { "=~" };
                terms.push(format!("{field} {op} \"{}\"", escape_logql_str(&pat)));
            }
        }
    }

    if terms.is_empty() {
        warnings.push(TranspileWarning::new(
            "empty_values",
            Some(field),
            "Field has no match values",
        ));
        return Ok("__error__=\"\"".into());
    }
    if terms.len() == 1 {
        return Ok(terms.remove(0));
    }
    let effective_and = is_all ^ negated;
    let joiner = if effective_and { " and " } else { " or " };
    Ok(format!("({})", terms.join(joiner)))
}
