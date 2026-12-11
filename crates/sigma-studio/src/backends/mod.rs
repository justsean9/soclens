pub mod kql;
pub mod logql;
pub mod logql_selector;
pub mod s1ql;
pub mod spl;

use crate::ast::{FieldMatch, SelectionDef, SigmaModifier, SigmaRule, SigmaScalar};
use crate::error::{SigmaError, TranspileWarning};
use crate::modifiers::{encode_base64_variants, expand_windash, wildcard_matches};

/// Numeric comparison operator parsed from Sigma modifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumericOp {
    Gt,
    Gte,
    Lt,
    Lte,
}

impl NumericOp {
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Gt => ">",
            Self::Gte => ">=",
            Self::Lt => "<",
            Self::Lte => "<=",
        }
    }

    pub const fn negate(self) -> Self {
        match self {
            Self::Gt => Self::Lte,
            Self::Gte => Self::Lt,
            Self::Lt => Self::Gte,
            Self::Lte => Self::Gt,
        }
    }
}

/// Inspect modifiers on a `FieldMatch`, returning extracted numeric comparison
/// (if any) and warning on any unknown modifiers.
pub fn check_unknown_modifiers(fm: &FieldMatch, field: &str, warnings: &mut Vec<TranspileWarning>) {
    for m in &fm.modifiers {
        if let SigmaModifier::Unknown(name) = m {
            warnings.push(TranspileWarning::new(
                "unknown_modifier",
                Some(field.to_string()),
                format!("Unrecognized Sigma modifier '|{name}' ignored"),
            ));
        }
    }
}

/// Return the numeric comparison modifier if present.
pub fn numeric_op(modifiers: &[SigmaModifier]) -> Option<NumericOp> {
    if modifiers.contains(&SigmaModifier::Gt) {
        Some(NumericOp::Gt)
    } else if modifiers.contains(&SigmaModifier::Gte) {
        Some(NumericOp::Gte)
    } else if modifiers.contains(&SigmaModifier::Lt) {
        Some(NumericOp::Lt)
    } else if modifiers.contains(&SigmaModifier::Lte) {
        Some(NumericOp::Lte)
    } else {
        None
    }
}

/// Parse a numeric literal from a `SigmaScalar` for numeric comparisons.
pub fn require_number(field: &str, scalar: &SigmaScalar) -> Result<String, SigmaError> {
    match scalar {
        SigmaScalar::Int(i) => Ok(i.to_string()),
        SigmaScalar::Float(f) if f.is_finite() => Ok(f.to_string()),
        SigmaScalar::Str(s) => {
            let trimmed = s.trim();
            if let Ok(i) = trimmed.parse::<i64>() {
                Ok(i.to_string())
            } else if let Ok(f) = trimmed.parse::<f64>() {
                if f.is_finite() {
                    Ok(f.to_string())
                } else {
                    Err(SigmaError::InvalidValue {
                        field: field.to_string(),
                        message: format!("Non-finite numeric value '{trimmed}'"),
                    })
                }
            } else {
                Err(SigmaError::InvalidValue {
                    field: field.to_string(),
                    message: format!("Expected numeric value for comparison, got '{trimmed}'"),
                })
            }
        }
        _ => Err(SigmaError::InvalidValue {
            field: field.to_string(),
            message: "Expected numeric value for comparison modifier".into(),
        }),
    }
}

/// Expand string values for `windash`, `base64`, and `base64offset` modifiers.
pub fn expand_string_modifiers(raw: &str, modifiers: &[SigmaModifier]) -> Vec<String> {
    let is_windash = modifiers.contains(&SigmaModifier::Windash);
    let is_b64 = modifiers.contains(&SigmaModifier::Base64);
    let is_b64off = modifiers.contains(&SigmaModifier::Base64Offset);

    let mut expanded = if is_windash {
        expand_windash(raw)
    } else {
        vec![raw.to_string()]
    };
    if is_b64 || is_b64off {
        expanded = expanded
            .into_iter()
            .flat_map(|item| encode_base64_variants(&item, is_b64off))
            .collect();
    }
    expanded
}

/// Collect selections matching a Sigma quantifier pattern (`1 of sel*`, `all of them`, etc.).
pub fn matching_selections<'a>(
    rule: &'a SigmaRule,
    pattern: &str,
) -> Vec<(&'a str, &'a SelectionDef)> {
    rule.selections
        .iter()
        .filter(|(name, _)| pattern == "*" || wildcard_matches(pattern, name))
        .map(|(k, v)| (k.as_str(), v))
        .collect()
}

/// Validate regex syntax with Rust's `regex` engine; if it fails (e.g. PCRE lookahead),
/// emit a structured warning rather than panicking.
pub fn warn_if_non_re2_regex(field: &str, pattern: &str, warnings: &mut Vec<TranspileWarning>) {
    if let Err(err) = regex::Regex::new(pattern) {
        warnings.push(TranspileWarning::new(
            "regex_compatibility",
            Some(field.to_string()),
            format!("Regex pattern may not be RE2-compatible: {err}"),
        ));
    }
}
