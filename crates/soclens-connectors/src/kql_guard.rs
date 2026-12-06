//! String-literal-aware KQL tokenizer and read-only guardrail for Microsoft Sentinel.

use crate::ConnectorError;

const MAX_KQL_LEN: usize = 8192;
const BLOCKED_IDENT_OPS: &[&str] = &[
    "externaldata",
    "external_table",
    "http_request",
    "http_request_post",
    "sql_request",
    "cosmosdb_sql_request",
    "postgresql_request",
    "mysql_request",
];
const BOUND_OPS: &[&str] = &["take", "limit", "top", "summarize", "count"];

fn guard(msg: impl Into<String>) -> ConnectorError {
    ConnectorError::GuardBlocked(msg.into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    StringLit,
    Dot,
    Semi,
    Pipe,
    LParen,
    RParen,
    Eq,
    Other,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    line_start: bool,
}

fn consume_verbatim_string(b: &[u8], start: usize, quote: u8) -> Result<usize, ConnectorError> {
    let mut i = start;
    while i < b.len() {
        if matches!(b[i], b'\n' | b'\r') {
            return Err(guard("Unterminated KQL verbatim string literal."));
        }
        if b[i] == quote {
            if b.get(i + 1) == Some(&quote) {
                i += 2;
                continue;
            }
            return Ok(i + 1);
        }
        i += 1;
    }
    Err(guard("Unterminated KQL verbatim string literal."))
}

fn consume_escaped_string(input: &str, start: usize, quote: u8) -> Result<usize, ConnectorError> {
    let b = input.as_bytes();
    let mut i = start;
    while i < b.len() {
        if matches!(b[i], b'\n' | b'\r') {
            return Err(guard("Unterminated KQL string literal."));
        }
        if b[i] == b'\\' {
            i += 1;
            if i >= b.len() || matches!(b[i], b'\n' | b'\r') {
                return Err(guard("Unterminated escape sequence in KQL string literal."));
            }
            i += input[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if b[i] == quote {
            return Ok(i + 1);
        }
        i += input[i..].chars().next().map_or(1, char::len_utf8);
    }
    Err(guard("Unterminated KQL string literal."))
}

fn tokenize_kql(input: &str) -> Result<Vec<Tok>, ConnectorError> {
    let b = input.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut line_start = true;

    while i < b.len() {
        let ch = input[i..].chars().next().unwrap_or(' ');
        if ch == '\0' {
            return Err(guard("KQL query contains NUL control character."));
        }
        if matches!(ch, '\n' | '\r') {
            line_start = true;
            i += 1;
            continue;
        }
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if b.get(i..i + 2) == Some(b"//") {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b.get(i..i + 2) == Some(b"/*") {
            return Err(guard(
                "KQL block comments ('/* */') are not supported; use '//' line comments.",
            ));
        }
        if b.get(i..i + 3) == Some(b"```") || b.get(i..i + 3) == Some(b"~~~") {
            let delim = &input[i..i + 3];
            let Some(end) = input[i + 3..].find(delim) else {
                return Err(guard("Unterminated KQL multi-line string literal."));
            };
            tokens.push(Tok {
                kind: TokKind::StringLit,
                line_start,
            });
            line_start = false;
            i += 3 + end + 3;
            continue;
        }
        if matches!(b[i], b'h' | b'H') {
            if b.get(i + 1) == Some(&b'@') && matches!(b.get(i + 2), Some(b'"' | b'\'')) {
                let q = b[i + 2];
                i = consume_verbatim_string(b, i + 3, q)?;
                tokens.push(Tok {
                    kind: TokKind::StringLit,
                    line_start,
                });
                line_start = false;
                continue;
            }
            if matches!(b.get(i + 1), Some(b'"' | b'\'')) {
                let q = b[i + 1];
                i = consume_escaped_string(input, i + 2, q)?;
                tokens.push(Tok {
                    kind: TokKind::StringLit,
                    line_start,
                });
                line_start = false;
                continue;
            }
        }
        if b[i] == b'@' && matches!(b.get(i + 1), Some(b'"' | b'\'')) {
            let q = b[i + 1];
            i = consume_verbatim_string(b, i + 2, q)?;
            tokens.push(Tok {
                kind: TokKind::StringLit,
                line_start,
            });
            line_start = false;
            continue;
        }
        if matches!(b[i], b'"' | b'\'') {
            let q = b[i];
            i = consume_escaped_string(input, i + 1, q)?;
            tokens.push(Tok {
                kind: TokKind::StringLit,
                line_start,
            });
            line_start = false;
            continue;
        }
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            tokens.push(Tok {
                kind: TokKind::Ident(input[start..i].to_ascii_lowercase()),
                line_start,
            });
            line_start = false;
            continue;
        }
        let kind = match b[i] {
            b'.' => TokKind::Dot,
            b';' => TokKind::Semi,
            b'|' => TokKind::Pipe,
            b'(' => TokKind::LParen,
            b')' => TokKind::RParen,
            b'=' => TokKind::Eq,
            _ => TokKind::Other,
        };
        tokens.push(Tok { kind, line_start });
        line_start = false;
        i += ch.len_utf8();
    }
    Ok(tokens)
}

fn check_evaluate_plugin(tokens: &[Tok], eval_idx: usize) -> Result<(), ConnectorError> {
    let mut j = eval_idx + 1;
    while j < tokens.len() {
        let is_hint = matches!(&tokens[j].kind, TokKind::Ident(s) if s == "hint")
            && matches!(tokens.get(j + 1).map(|t| &t.kind), Some(TokKind::Dot));
        if !is_hint {
            break;
        }
        j += 2;
        if matches!(tokens.get(j).map(|t| &t.kind), Some(TokKind::Ident(_))) {
            j += 1;
        }
        if matches!(tokens.get(j).map(|t| &t.kind), Some(TokKind::Eq)) {
            j += 1;
            if j < tokens.len() {
                j += 1;
            }
        }
    }
    if let Some(Tok {
        kind: TokKind::Ident(plugin),
        ..
    }) = tokens.get(j)
    {
        if matches!(plugin.as_str(), "python" | "r") {
            return Err(guard(format!(
                "KQL operator 'evaluate {plugin}' is blocked."
            )));
        }
    }
    Ok(())
}

fn last_statement_has_bound(tokens: &[Tok]) -> bool {
    let end = tokens
        .iter()
        .rposition(|t| t.kind != TokKind::Semi)
        .map_or(0, |p| p + 1);
    let start = tokens[..end]
        .iter()
        .rposition(|t| t.kind == TokKind::Semi)
        .map_or(0, |p| p + 1);
    let stmt = &tokens[start..end];
    let mut depth = 0usize;
    for (idx, tok) in stmt.iter().enumerate() {
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Pipe if depth == 0 => {
                if let Some(Tok {
                    kind: TokKind::Ident(op),
                    ..
                }) = stmt.get(idx + 1)
                {
                    if BOUND_OPS.contains(&op.as_str()) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Validate that a KQL query is strictly read-only using a string-literal-aware tokenizer,
/// rejecting `.` management commands, external/script operators, and appending `| take 500`
/// when the final statement has no top-level bounding operator.
pub fn validate_readonly_kql(kql: &str) -> Result<String, ConnectorError> {
    let trimmed = kql.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_KQL_LEN {
        return Err(guard("KQL query must be 1..=8192 characters."));
    }
    let tokens = tokenize_kql(trimmed)?;
    if tokens.is_empty() || tokens.iter().all(|t| t.kind == TokKind::Semi) {
        return Err(guard("KQL query contains no executable statements."));
    }
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.kind == TokKind::Dot {
            let after_semi = idx > 0 && tokens[idx - 1].kind == TokKind::Semi;
            let line_cmd = tok.line_start
                && matches!(
                    tokens.get(idx + 1).map(|t| &t.kind),
                    Some(TokKind::Ident(_))
                );
            if idx == 0 || after_semi || line_cmd {
                return Err(guard(
                    "KQL management commands starting with '.' are blocked.",
                ));
            }
        }
        if let TokKind::Ident(ref ident) = tok.kind {
            if BLOCKED_IDENT_OPS.contains(&ident.as_str()) {
                return Err(guard(format!("KQL operator '{ident}' is blocked.")));
            }
            if ident == "evaluate" {
                check_evaluate_plugin(&tokens, idx)?;
            }
        }
    }
    if last_statement_has_bound(&tokens) {
        Ok(trimmed.into())
    } else {
        Ok(format!("{trimmed}\n| take 500"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kql_guard_handles_verbatim_multiline_and_subquery_bounds() {
        for blocked in [
            "SecurityAlert | where a == @'x''//y' | evaluate python(typeof(*), '1')",
            "SecurityAlert | where a == ~~~\nsafe\n~~~ | externaldata(x:string) ['https://a.example']",
            "SecurityAlert | where a == h\"x\\\"\" ; .drop table T",
            "SecurityAlert | where a == \"\\\\\"; .show tables",
            "SecurityAlert | where a == 'unterminated\n| take 1'",
            "SecurityAlert | where a == @\"unterminated",
            "SecurityAlert | where a == ```unterminated",
            "  // only a comment  ",
        ] {
            assert!(
                matches!(validate_readonly_kql(blocked), Err(ConnectorError::GuardBlocked(_))),
                "expected block for: {blocked}"
            );
        }
        for unbounded in [
            "SecurityAlert | where a == 1 // | take 1",
            "SecurityAlert | where a in (SigninLogs | take 5)",
            "let t = SecurityAlert | take 5; SecurityEvent",
            "SecurityAlert | where a == \"\\\"; .drop table Foo\"",
        ] {
            let out = validate_readonly_kql(unbounded).expect("should allow and bound");
            assert!(out.ends_with("\n| take 500"), "missing bound: {out}");
        }
        for bounded in [
            "SecurityAlert | summarize count() by AlertName",
            "SecurityAlert | count",
            "SecurityAlert | top 10 by TimeGenerated",
            "SecurityAlert | limit 25",
            "SecurityAlert | evaluate bag_unpack(Props) | extend r = 1 | take 5",
        ] {
            let out = validate_readonly_kql(bounded).expect("should allow bounded");
            assert_eq!(out, bounded);
        }
    }
}
