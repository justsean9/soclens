//! String-literal-aware read-only guardrails and bounds for LogQL, PromQL,
//! Grafana org IDs, Unix timestamps, and multi-instance slugs.

use crate::ConnectorError;
use regex::RegexBuilder;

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
const REGEX_PROBE_SIZE_LIMIT: usize = 64 * 1024;

const PROMQL_KEYWORDS: &[&str] = &[
    "or",
    "and",
    "unless",
    "by",
    "without",
    "on",
    "ignoring",
    "group_left",
    "group_right",
    "offset",
    "bool",
    "atan2",
    "inf",
    "nan",
    "sum",
    "min",
    "max",
    "avg",
    "group",
    "stddev",
    "stdvar",
    "count",
    "count_values",
    "bottomk",
    "topk",
    "quantile",
    "limitk",
    "limit_ratio",
];

const WILDCARD_PROBE_SENTINELS: &[&str] =
    &["alpha-1", "z_99", "0000", "x/y:z", "Q7.test", "svc-prod-01"];

fn guard(msg: impl Into<String>) -> ConnectorError {
    ConnectorError::GuardBlocked(msg.into())
}

fn is_forbidden_invisible_char(ch: char) -> bool {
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

fn check_query_chars(trimmed: &str, max_len: usize, kind: &str) -> Result<(), ConnectorError> {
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
pub fn validate_unix_secs(ts: i64, label: &str) -> Result<i64, ConnectorError> {
    if ts <= 0 || ts > MAX_UNIX_SECS {
        return Err(guard(format!(
            "{label} Unix timestamp must be between 1 and {MAX_UNIX_SECS}."
        )));
    }
    Ok(ts)
}

/// Validate a Grafana instance slug (`[a-z0-9][a-z0-9_-]{0,31}`).
pub fn validate_instance_slug(raw: &str) -> Result<String, ConnectorError> {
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
pub fn validate_org_id(raw: &str) -> Result<Option<String>, ConnectorError> {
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

#[derive(Debug, Clone)]
struct SelectorSpan {
    body: String,
    preceded_by_metric: bool,
}

#[derive(Debug, Clone)]
struct LabelMatcher {
    name: String,
    op: String,
    value: String,
}

#[derive(Debug, Clone)]
enum PrevTok {
    MetricIdent(String),
    Other,
}

fn is_valid_prom_metric_ident(ident: &str) -> bool {
    !ident.is_empty() && !PROMQL_KEYWORDS.contains(&ident.to_ascii_lowercase().as_str())
}

fn consume_quoted_string(
    input: &str,
    start: usize,
    quote: u8,
    kind: &str,
) -> Result<(String, usize), ConnectorError> {
    let b = input.as_bytes();
    let mut i = start;
    let mut out = String::new();
    while i < b.len() {
        if matches!(b[i], b'\n' | b'\r') {
            return Err(guard(format!("Unterminated {kind} string literal.")));
        }
        if b[i] == b'\\' {
            i += 1;
            if i >= b.len() || matches!(b[i], b'\n' | b'\r') {
                return Err(guard(format!("Unterminated escape in {kind} string.")));
            }
            let ch = input[i..].chars().next().unwrap_or('\\');
            match ch {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
            i += ch.len_utf8();
            continue;
        }
        if b[i] == quote {
            return Ok((out, i + 1));
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    Err(guard(format!("Unterminated {kind} string literal.")))
}

fn consume_backtick_string(
    input: &str,
    start: usize,
    kind: &str,
) -> Result<(String, usize), ConnectorError> {
    let Some(rel_end) = input[start..].find('`') else {
        return Err(guard(format!("Unterminated {kind} raw backtick literal.")));
    };
    let end = start + rel_end;
    Ok((input[start..end].to_string(), end + 1))
}

/// Scan a LogQL/PromQL query while respecting comments (`# ...`) and string literals,
/// checking balanced `{}`, `()`, `[]`, and extracting `{ ... }` selector spans with
/// accurate metric-identifier lookbehind.
fn scan_query_structure(
    input: &str,
    kind: &str,
) -> Result<(bool, Vec<SelectorSpan>), ConnectorError> {
    let b = input.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<(u8, usize, bool)> = Vec::new();
    let mut selectors: Vec<SelectorSpan> = Vec::new();
    let mut has_code_token = false;
    let mut prev_tok: Option<PrevTok> = None;

    while i < b.len() {
        let ch = input[i..].chars().next().unwrap_or(' ');
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if b[i] == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        has_code_token = true;
        if b[i] == b'"' || b[i] == b'\'' {
            let (_, next) = consume_quoted_string(input, i + 1, b[i], kind)?;
            prev_tok = Some(PrevTok::Other);
            i = next;
            continue;
        }
        if b[i] == b'`' {
            let (_, next) = consume_backtick_string(input, i + 1, kind)?;
            prev_tok = Some(PrevTok::Other);
            i = next;
            continue;
        }
        if b[i].is_ascii_alphabetic() || b[i] == b'_' || b[i] == b':' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b':') {
                i += 1;
            }
            prev_tok = Some(PrevTok::MetricIdent(input[start..i].to_string()));
            continue;
        }
        if b[i].is_ascii_digit() {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.' || b[i] == b'_') {
                i += 1;
            }
            prev_tok = Some(PrevTok::Other);
            continue;
        }
        match b[i] {
            b'{' => {
                let preceded = matches!(
                    prev_tok.as_ref(),
                    Some(PrevTok::MetricIdent(id)) if is_valid_prom_metric_ident(id)
                );
                stack.push((b'{', i + 1, preceded));
            }
            b'(' | b'[' => stack.push((b[i], i + 1, false)),
            b'}' | b')' | b']' => {
                let expected = match b[i] {
                    b'}' => b'{',
                    b')' => b'(',
                    _ => b'[',
                };
                let Some((open, start_idx, preceded)) = stack.pop() else {
                    return Err(guard(format!("Unbalanced '{ch}' in {kind} query.")));
                };
                if open != expected {
                    return Err(guard(format!("Mismatched delimiter '{ch}' in {kind}.")));
                }
                if open == b'{' {
                    selectors.push(SelectorSpan {
                        body: input[start_idx..i].to_string(),
                        preceded_by_metric: preceded,
                    });
                }
            }
            _ => {}
        }
        prev_tok = Some(PrevTok::Other);
        i += ch.len_utf8();
    }

    if let Some((open, _, _)) = stack.last() {
        return Err(guard(format!(
            "Unclosed '{}' in {kind} query.",
            *open as char
        )));
    }
    Ok((has_code_token, selectors))
}

fn parse_selector_matchers(body: &str, kind: &str) -> Result<Vec<LabelMatcher>, ConnectorError> {
    let b = body.as_bytes();
    let mut i = 0usize;
    let mut matchers = Vec::new();
    let skip_ws_and_comments = |idx: &mut usize| {
        while *idx < b.len() {
            if b[*idx].is_ascii_whitespace() {
                *idx += 1;
            } else if b[*idx] == b'#' {
                while *idx < b.len() && b[*idx] != b'\n' {
                    *idx += 1;
                }
            } else {
                break;
            }
        }
    };

    loop {
        skip_ws_and_comments(&mut i);
        if i >= b.len() {
            break;
        }
        let name_start = i;
        if !(b[i].is_ascii_alphabetic() || b[i] == b'_') {
            let snippet: String = body[i..].chars().take(16).collect();
            return Err(guard(format!(
                "Invalid label name in {kind} selector near '{snippet}'."
            )));
        }
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        let name = body[name_start..i].to_string();
        skip_ws_and_comments(&mut i);

        let op = if body[i..].starts_with("=~") {
            i += 2;
            "=~"
        } else if body[i..].starts_with("!~") {
            i += 2;
            "!~"
        } else if body[i..].starts_with("!=") {
            i += 2;
            "!="
        } else if body[i..].starts_with('=') {
            i += 1;
            "="
        } else {
            return Err(guard(format!(
                "Expected label matcher operator (=, !=, =~, !~) for '{name}' in {kind}."
            )));
        };

        skip_ws_and_comments(&mut i);
        if i >= b.len() {
            return Err(guard(format!(
                "Missing matcher value for label '{name}' in {kind}."
            )));
        }
        let (value, next) = match b[i] {
            b'"' | b'\'' => consume_quoted_string(body, i + 1, b[i], kind)?,
            b'`' => consume_backtick_string(body, i + 1, kind)?,
            _ => {
                return Err(guard(format!(
                    "Matcher value for label '{name}' in {kind} must be a quoted string."
                )));
            }
        };
        i = next;
        matchers.push(LabelMatcher {
            name,
            op: op.to_string(),
            value,
        });

        skip_ws_and_comments(&mut i);
        if i >= b.len() {
            break;
        }
        if b[i] == b',' {
            i += 1;
            continue;
        }
        return Err(guard(format!(
            "Expected ',' between label matchers in {kind} selector."
        )));
    }
    Ok(matchers)
}

fn split_top_level_alternation(pat: &str) -> Vec<&str> {
    let b = pat.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren_depth = 0usize;
    let mut in_class = false;
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 1;
            if i < b.len() {
                i += pat[i..].chars().next().map_or(1, char::len_utf8);
            }
            continue;
        }
        if in_class {
            if b[i] == b']' {
                in_class = false;
            }
            i += pat[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        match b[i] {
            b'[' => in_class = true,
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'|' if paren_depth == 0 => {
                parts.push(&pat[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += pat[i..].chars().next().map_or(1, char::len_utf8);
    }
    parts.push(&pat[start..]);
    parts
}

fn unwrap_outer_group(s: &str) -> Option<&str> {
    if !s.starts_with('(') || !s.ends_with(')') {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    let bytes = inner.as_bytes();
    let mut depth = 0i32;
    let mut j = 0usize;
    while j < bytes.len() {
        if bytes[j] == b'\\' {
            j += 1;
            if j < bytes.len() {
                j += inner[j..].chars().next().map_or(1, char::len_utf8);
            }
            continue;
        }
        if bytes[j] == b'(' {
            depth += 1;
        } else if bytes[j] == b')' {
            depth -= 1;
            if depth < 0 {
                return None;
            }
        }
        j += inner[j..].chars().next().map_or(1, char::len_utf8);
    }
    if depth != 0 {
        return None;
    }
    if let Some(rest) = inner.strip_prefix("?:") {
        return Some(rest);
    }
    if let Some(after_q) = inner.strip_prefix('?') {
        if let Some(colon) = after_q.find(':') {
            let flags = &after_q[..colon];
            if !flags.is_empty()
                && flags
                    .bytes()
                    .all(|c| matches!(c, b'i' | b'm' | b's' | b'U' | b'-'))
            {
                return Some(&after_q[colon + 1..]);
            }
        }
    }
    Some(inner)
}

fn strip_regex_wrappers(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        let prev = s;
        while s.starts_with("(?") {
            let Some(end) = s.find(')') else { break };
            let flags = &s[2..end];
            if !flags.is_empty()
                && flags
                    .bytes()
                    .all(|c| matches!(c, b'i' | b'm' | b's' | b'U' | b'-'))
            {
                s = &s[end + 1..];
            } else {
                break;
            }
        }
        for pfx in ["\\A", "^"] {
            if let Some(rest) = s.strip_prefix(pfx) {
                s = rest;
            }
        }
        for sfx in ["\\z", "\\Z"] {
            if let Some(rest) = s.strip_suffix(sfx) {
                s = rest;
            }
        }
        if let Some(rest) = s.strip_suffix('$') {
            if !rest.ends_with('\\') {
                s = rest;
            }
        }
        if let Some(inner) = unwrap_outer_group(s) {
            s = inner;
        }
        if s == prev {
            break;
        }
    }
    s
}

/// Returns `true` if a regex matcher value is empty, invalid/unsafe to compile,
/// or matches everything (catch-all wildcard).
pub(crate) fn is_wildcard_regex(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return true;
    }
    let unwrapped = strip_regex_wrappers(trimmed);
    if unwrapped.is_empty() {
        return true;
    }
    let branches = split_top_level_alternation(unwrapped);
    if branches.len() > 1 && branches.iter().any(|br| is_wildcard_regex(br)) {
        return true;
    }
    let norm = strip_regex_wrappers(unwrapped);
    if matches!(
        norm,
        "" | "."
            | ".*"
            | ".+"
            | ".*?"
            | ".+?"
            | ".{0,}"
            | ".{1,}"
            | ".*.*"
            | "[\\s\\S]*"
            | "[\\s\\S]+"
            | "[\\d\\D]*"
            | "[\\d\\D]+"
            | "[\\w\\W]*"
            | "[\\w\\W]+"
            | "[^]*"
            | "[^]+"
    ) {
        return true;
    }
    let anchored = format!("^(?:{trimmed})$");
    let Ok(re) = RegexBuilder::new(&anchored)
        .size_limit(REGEX_PROBE_SIZE_LIMIT)
        .dfa_size_limit(REGEX_PROBE_SIZE_LIMIT)
        .build()
    else {
        return true;
    };
    WILDCARD_PROBE_SENTINELS.iter().all(|s| re.is_match(s))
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
pub fn validate_readonly_logql(expr: &str) -> Result<String, ConnectorError> {
    let trimmed = expr.trim();
    check_query_chars(trimmed, MAX_LOGQL_LEN, "LogQL")?;
    let (has_code, selectors) = scan_query_structure(trimmed, "LogQL")?;
    if !has_code {
        return Err(guard("LogQL query contains no executable expression."));
    }
    if selectors.is_empty() {
        return Err(guard(
            "LogQL query must contain a '{...}' stream selector with at least one concrete label matcher.",
        ));
    }
    for span in &selectors {
        let matchers = parse_selector_matchers(&span.body, "LogQL")?;
        if matchers.is_empty() {
            return Err(guard("LogQL empty stream selector '{}' is blocked."));
        }
        if !matchers.iter().any(is_concrete_positive_matcher) {
            return Err(guard(
                "LogQL stream selector requires at least one concrete positive non-wildcard label matcher.",
            ));
        }
    }
    Ok(trimmed.to_string())
}

/// Validate a read-only PromQL query: enforces length, character safety, balanced delimiters,
/// and blocks empty `{}` selectors, catch-all/negated `__name__` matchers without a concrete
/// positive matcher, and unbounded bare selectors.
pub fn validate_readonly_promql(expr: &str) -> Result<String, ConnectorError> {
    let trimmed = expr.trim();
    check_query_chars(trimmed, MAX_PROMQL_LEN, "PromQL")?;
    let (has_code, selectors) = scan_query_structure(trimmed, "PromQL")?;
    if !has_code {
        return Err(guard("PromQL query contains no executable expression."));
    }
    for span in &selectors {
        let matchers = parse_selector_matchers(&span.body, "PromQL")?;
        if matchers.is_empty() {
            return Err(guard("PromQL empty selector '{}' is blocked."));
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
) -> Result<(i64, i64, usize), ConnectorError> {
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
) -> Result<(i64, i64, u64), ConnectorError> {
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
