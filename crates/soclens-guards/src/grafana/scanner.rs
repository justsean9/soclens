use crate::GuardError;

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

#[derive(Debug, Clone)]
pub(super) struct SelectorSpan {
    pub body: String,
    pub preceded_by_metric: bool,
}

#[derive(Debug, Clone)]
pub(super) struct ScanResult {
    pub has_code: bool,
    pub selectors: Vec<SelectorSpan>,
    pub pipeline_regexes: Vec<String>,
}

#[derive(Debug, Clone)]
pub(super) struct LabelMatcher {
    pub name: String,
    pub op: String,
    pub value: String,
}

#[derive(Debug, Clone)]
enum PrevTok {
    MetricIdent(String),
    Other,
}

fn guard(msg: impl Into<String>) -> GuardError {
    GuardError::QueryBlocked(msg.into())
}

fn is_valid_prom_metric_ident(ident: &str) -> bool {
    !ident.is_empty() && !PROMQL_KEYWORDS.contains(&ident.to_ascii_lowercase().as_str())
}

fn consume_quoted_string(
    input: &str,
    start: usize,
    quote: u8,
    kind: &str,
) -> Result<(String, usize), GuardError> {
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
) -> Result<(String, usize), GuardError> {
    let Some(rel_end) = input[start..].find('`') else {
        return Err(guard(format!("Unterminated {kind} raw backtick literal.")));
    };
    let end = start + rel_end;
    Ok((input[start..end].to_string(), end + 1))
}

/// Scan a LogQL/PromQL query while respecting comments (`# ...`) and string literals,
/// checking balanced `{}`, `()`, `[]`, and extracting `{ ... }` selector spans with
/// accurate metric-identifier lookbehind.
pub(super) fn scan_query_structure(input: &str, kind: &str) -> Result<ScanResult, GuardError> {
    let b = input.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<(u8, usize, bool)> = Vec::new();
    let mut selectors: Vec<SelectorSpan> = Vec::new();
    let mut pipeline_regexes: Vec<String> = Vec::new();
    let mut has_code_token = false;
    let mut prev_tok: Option<PrevTok> = None;
    let mut expect_pipeline_regex = false;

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
            let (val, next) = consume_quoted_string(input, i + 1, b[i], kind)?;
            if expect_pipeline_regex {
                pipeline_regexes.push(val);
                expect_pipeline_regex = false;
            }
            prev_tok = Some(PrevTok::Other);
            i = next;
            continue;
        }
        if b[i] == b'`' {
            let (val, next) = consume_backtick_string(input, i + 1, kind)?;
            if expect_pipeline_regex {
                pipeline_regexes.push(val);
                expect_pipeline_regex = false;
            }
            prev_tok = Some(PrevTok::Other);
            i = next;
            continue;
        }
        if kind == "LogQL"
            && !stack.iter().any(|(open, _, _)| *open == b'{')
            && i + 1 < b.len()
            && matches!((b[i], b[i + 1]), (b'|', b'~') | (b'!', b'~'))
        {
            expect_pipeline_regex = true;
            prev_tok = Some(PrevTok::Other);
            i += 2;
            continue;
        }
        expect_pipeline_regex = false;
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
    Ok(ScanResult {
        has_code: has_code_token,
        selectors,
        pipeline_regexes,
    })
}

pub(super) fn parse_selector_matchers(
    body: &str,
    kind: &str,
) -> Result<Vec<LabelMatcher>, GuardError> {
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
