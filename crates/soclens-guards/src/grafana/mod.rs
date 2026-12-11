//! String-literal-aware read-only guardrails and bounds for LogQL, PromQL,
//! Grafana org IDs, Unix timestamps, and multi-instance slugs.

mod regex_guard;
mod scanner;

pub use regex_guard::is_wildcard_regex;

use crate::GuardError;
use regex_guard::validate_regex_matcher;
use scanner::{parse_selector_matchers, scan_query_structure, LabelMatcher};

pub const MAX_LOGQL_LEN: usize = 4096;
pub const MAX_PROMQL_LEN: usize = 4096;
pub const MAX_LOKI_RANGE_SECS: i64 = 7 * 86_400;
pub const MAX_LOKI_LIMIT: usize = 500;
pub const DEFAULT_LOKI_LIMIT: usize = 100;
pub const MAX_PROM_RANGE_SECS: i64 = 30 * 86_400;
pub const MAX_PROM_POINTS: u64 = 1000;
pub const MAX_UNIX_SECS: i64 = 4_102_444_800; // 2100-01-01T00:00:00Z
const MAX_SLUG_LEN: usize = 32;
const MAX_ORG_ID_LEN: usize = 16;

fn guard(msg: impl Into<String>) -> GuardError {
    GuardError::QueryBlocked(msg.into())
}

pub(super) fn is_forbidden_invisible_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

fn check_query_chars(trimmed: &str, max_len: usize, kind: &str) -> Result<(), GuardError> {
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(guard(format!(
            "{kind} query must be between 1 and {max_len} characters."
        )));
    }
    for ch in trimmed.chars() {
        if ch == '\0'
            || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
            || is_forbidden_invisible_char(ch)
        {
            return Err(guard(format!(
                "{kind} query contains forbidden control or invisible characters."
            )));
        }
    }
    Ok(())
}

/// Validate a positive bounded Unix timestamp in seconds (`1..=4_102_444_800`).
pub fn validate_unix_secs(ts: i64, label: &str) -> Result<i64, GuardError> {
    if ts <= 0 || ts > MAX_UNIX_SECS {
        return Err(guard(format!(
            "{label} Unix timestamp must be between 1 and {MAX_UNIX_SECS}."
        )));
    }
    Ok(ts)
}

/// Validate a Grafana instance slug (`[a-z0-9][a-z0-9_-]{0,31}`).
pub fn validate_instance_slug(raw: &str) -> Result<String, GuardError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_SLUG_LEN {
        return Err(guard(
            "Grafana instance ID must be 1..=32 lowercase alphanumeric, '-', or '_' characters.",
        ));
    }
    let bytes = s.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(guard(
            "Grafana instance ID must start with a lowercase letter/digit and contain only [a-z0-9_-].",
        ));
    }
    Ok(s.to_string())
}

/// Validate an optional Grafana Org ID (empty -> `None`, otherwise positive integer digits only).
pub fn validate_org_id(raw: &str) -> Result<Option<String>, GuardError> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() > MAX_ORG_ID_LEN || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(guard(
            "Grafana org_id must contain ASCII digits only (1..=16 digits).",
        ));
    }
    let parsed: u64 = s
        .parse()
        .map_err(|_| guard("Grafana org_id must be a valid positive integer."))?;
    if parsed == 0 {
        return Err(guard("Grafana org_id must be >= 1."));
    }
    Ok(Some(s.to_string()))
}

fn is_concrete_positive_matcher(m: &LabelMatcher) -> bool {
    match m.op.as_str() {
        "=" => !m.value.trim().is_empty(),
        "=~" => !is_wildcard_regex(&m.value),
        _ => false,
    }
}

/// Validate a read-only LogQL query: enforces length, character safety, balanced delimiters,
/// and requires at least one stream selector where every selector has at least one concrete
/// positive non-wildcard label matcher.
pub fn validate_readonly_logql(expr: &str) -> Result<String, GuardError> {
    let trimmed = expr.trim();
    check_query_chars(trimmed, MAX_LOGQL_LEN, "LogQL")?;
    let scan = scan_query_structure(trimmed, "LogQL")?;
    if !scan.has_code {
        return Err(guard("LogQL query contains no executable expression."));
    }
    if scan.selectors.is_empty() {
        return Err(guard(
            "LogQL query must contain a '{...}' stream selector with at least one concrete label matcher.",
        ));
    }
    for span in &scan.selectors {
        let matchers = parse_selector_matchers(&span.body, "LogQL")?;
        if matchers.is_empty() {
            return Err(guard("LogQL empty stream selector '{}' is blocked."));
        }
        for m in &matchers {
            if matches!(m.op.as_str(), "=~" | "!~") {
                validate_regex_matcher(&m.value, "LogQL")?;
            }
        }
        if !matchers.iter().any(is_concrete_positive_matcher) {
            return Err(guard(
                "LogQL stream selector requires at least one concrete positive non-wildcard label matcher.",
            ));
        }
    }
    for pat in &scan.pipeline_regexes {
        validate_regex_matcher(pat, "LogQL")?;
    }
    Ok(trimmed.to_string())
}

/// Validate a read-only PromQL query: enforces length, character safety, balanced delimiters,
/// and blocks empty `{}` selectors, catch-all/negated `__name__` matchers without a concrete
/// positive matcher, and unbounded bare selectors.
pub fn validate_readonly_promql(expr: &str) -> Result<String, GuardError> {
    let trimmed = expr.trim();
    check_query_chars(trimmed, MAX_PROMQL_LEN, "PromQL")?;
    let scan = scan_query_structure(trimmed, "PromQL")?;
    if !scan.has_code {
        return Err(guard("PromQL query contains no executable expression."));
    }
    for span in &scan.selectors {
        let matchers = parse_selector_matchers(&span.body, "PromQL")?;
        if matchers.is_empty() {
            return Err(guard("PromQL empty selector '{}' is blocked."));
        }
        for m in &matchers {
            if matches!(m.op.as_str(), "=~" | "!~") {
                validate_regex_matcher(&m.value, "PromQL")?;
            }
        }
        let has_concrete_positive = matchers.iter().any(is_concrete_positive_matcher);
        for m in &matchers {
            if m.name == "__name__" {
                let blocked = match m.op.as_str() {
                    "=~" => is_wildcard_regex(&m.value),
                    "=" => m.value.trim().is_empty(),
                    "!=" | "!~" => m.value.trim().is_empty() || !has_concrete_positive,
                    _ => true,
                };
                if blocked {
                    return Err(guard(
                        "PromQL catch-all or unbounded '__name__' matcher is blocked; specify a concrete metric name or positive label matcher.",
                    ));
                }
            }
        }
        if !span.preceded_by_metric && !has_concrete_positive {
            return Err(guard(
                "PromQL bare selector requires a metric name or at least one concrete positive label matcher.",
            ));
        }
    }
    Ok(trimmed.to_string())
}

/// Validate Loki nanosecond time range (max 7 days) and clamp limit to `1..=500` (0 -> 100).
pub fn validate_loki_window(
    start_ns: i64,
    end_ns: i64,
    limit: usize,
) -> Result<(i64, i64, usize), GuardError> {
    let max_ts_ns = MAX_UNIX_SECS
        .checked_mul(1_000_000_000)
        .ok_or_else(|| guard("Loki timestamp bound overflow."))?;
    if start_ns <= 0
        || end_ns <= 0
        || start_ns > max_ts_ns
        || end_ns > max_ts_ns
        || end_ns <= start_ns
    {
        return Err(guard(
            "Loki time window requires positive bounded timestamps with end_ns > start_ns.",
        ));
    }
    let max_span_ns = MAX_LOKI_RANGE_SECS
        .checked_mul(1_000_000_000)
        .ok_or_else(|| guard("Loki window overflow."))?;
    let span_ns = end_ns
        .checked_sub(start_ns)
        .ok_or_else(|| guard("Loki time window arithmetic overflow."))?;
    if span_ns > max_span_ns {
        return Err(guard(
            "Loki query range exceeds maximum allowed 7-day (604800s) window.",
        ));
    }
    let clamped = if limit == 0 {
        DEFAULT_LOKI_LIMIT
    } else {
        limit.clamp(1, MAX_LOKI_LIMIT)
    };
    Ok((start_ns, end_ns, clamped))
}

/// Validate Prometheus range query window (max 30 days) and step (must be > 0 and <= 1000 points).
pub fn validate_prom_range_window(
    start_secs: i64,
    end_secs: i64,
    step_secs: i64,
) -> Result<(i64, i64, u64), GuardError> {
    validate_unix_secs(start_secs, "Prometheus start_secs")?;
    validate_unix_secs(end_secs, "Prometheus end_secs")?;
    if end_secs <= start_secs {
        return Err(guard(
            "Prometheus time window requires end_secs > start_secs.",
        ));
    }
    let span = end_secs
        .checked_sub(start_secs)
        .ok_or_else(|| guard("Prometheus time window overflow."))?;
    if span > MAX_PROM_RANGE_SECS {
        return Err(guard(
            "Prometheus range query exceeds maximum allowed 30-day window.",
        ));
    }
    if step_secs <= 0 {
        return Err(guard(
            "Prometheus range query step_secs must be greater than 0.",
        ));
    }
    let step_u64 = step_secs as u64;
    let points = (span as u64) / step_u64;
    if points > MAX_PROM_POINTS {
        return Err(guard(format!(
            "Prometheus range query exceeds maximum {MAX_PROM_POINTS} data points (increase step_secs)."
        )));
    }
    Ok((start_secs, end_secs, step_u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logql_and_promql_guards_allow_valid_and_block_unbounded_queries() {
        assert!(validate_readonly_logql(r#"{job="auth", env="prod"} |= "failed""#).is_ok());
        assert!(validate_readonly_logql("{}").is_err());
        assert!(validate_readonly_logql(r#"{job=~".*"}"#).is_err());
        assert!(validate_readonly_logql(r#"{job!="dev"}"#).is_err());
        assert!(validate_readonly_logql("count_over_time(no_selector[5m])").is_err());

        assert!(validate_readonly_promql(r#"rate(http_requests_total{job="api"}[5m])"#).is_ok());
        assert!(validate_readonly_promql("up").is_ok());
        assert!(validate_readonly_promql("{}").is_err());
        assert!(validate_readonly_promql(r#"{__name__=~".+"}"#).is_err());
        assert!(validate_readonly_promql(r#"{job!="dev"}"#).is_err());
    }

    #[test]
    fn validates_loki_and_prom_windows_and_identifiers() {
        let start = 1_700_000_000i64;
        assert_eq!(
            validate_loki_window(start * 1_000_000_000, (start + 3600) * 1_000_000_000, 0)
                .unwrap()
                .2,
            DEFAULT_LOKI_LIMIT
        );
        assert!(validate_loki_window(
            start * 1_000_000_000,
            (start + MAX_LOKI_RANGE_SECS + 1) * 1_000_000_000,
            100
        )
        .is_err());
        assert!(validate_prom_range_window(start, start + 3600, 60).is_ok());
        assert!(validate_prom_range_window(start, start + 3600, 1).is_err());
        assert!(validate_instance_slug("prod-eu_1").is_ok());
        assert!(validate_instance_slug("../bad").is_err());
        assert_eq!(validate_org_id("").unwrap(), None);
        assert_eq!(validate_org_id("7").unwrap().as_deref(), Some("7"));
        assert!(validate_org_id("0").is_err());
    }
}
