use super::logql::escape_logql_str;
use crate::error::SigmaError;

/// Maximum raw byte length accepted for a custom `logql_stream_selector`.
pub const MAX_LOGQL_SELECTOR_BYTES: usize = 4096;
/// Maximum number of label matchers permitted inside a single LogQL stream selector.
pub const MAX_LOGQL_SELECTOR_MATCHERS: usize = 64;
/// Maximum ASCII byte length of a single Loki stream label name.
pub const MAX_LOGQL_LABEL_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatcherOp {
    Eq,
    Neq,
    Re,
    Nre,
}

impl MatcherOp {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Neq => "!=",
            Self::Re => "=~",
            Self::Nre => "!~",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StreamMatcher {
    name: String,
    op: MatcherOp,
    value: String,
}

fn invalid_selector(message: impl Into<String>) -> SigmaError {
    SigmaError::InvalidValue {
        field: "logql_stream_selector".into(),
        message: message.into(),
    }
}

fn is_forbidden_invisible_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

fn validate_selector_char(ch: char, allow_newline: bool) -> Result<(), SigmaError> {
    if ch == '\0' {
        return Err(invalid_selector(
            "Stream selector must not contain NUL bytes",
        ));
    }
    if !allow_newline && matches!(ch, '\n' | '\r') {
        return Err(invalid_selector(
            "Stream selector must not contain raw newline characters",
        ));
    }
    if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
        return Err(invalid_selector(
            "Stream selector contains forbidden control characters",
        ));
    }
    if is_forbidden_invisible_char(ch) {
        return Err(invalid_selector(
            "Stream selector contains forbidden invisible or BiDi characters",
        ));
    }
    Ok(())
}

fn skip_hws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t') {
        *pos += 1;
    }
}

fn parse_label_name(s: &str, pos: &mut usize) -> Result<String, SigmaError> {
    let bytes = s.as_bytes();
    let start = *pos;
    let Some(&first) = bytes.get(start) else {
        return Err(invalid_selector("Expected Loki label name before EOF"));
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(invalid_selector(
            "Loki label name must start with an ASCII letter or '_'",
        ));
    }
    *pos += 1;
    while *pos < bytes.len() && (bytes[*pos].is_ascii_alphanumeric() || bytes[*pos] == b'_') {
        *pos += 1;
    }
    let name = &s[start..*pos];
    if name.len() > MAX_LOGQL_LABEL_LEN {
        return Err(invalid_selector(format!(
            "Loki label name exceeds maximum length of {MAX_LOGQL_LABEL_LEN} bytes"
        )));
    }
    Ok(name.to_string())
}

fn parse_matcher_op(s: &str, pos: &mut usize) -> Result<MatcherOp, SigmaError> {
    let rest = &s[*pos..];
    if rest.starts_with("=~") {
        *pos += 2;
        Ok(MatcherOp::Re)
    } else if rest.starts_with("!~") {
        *pos += 2;
        Ok(MatcherOp::Nre)
    } else if rest.starts_with("!=") {
        *pos += 2;
        Ok(MatcherOp::Neq)
    } else if rest.starts_with("==") {
        Err(invalid_selector(
            "Stream selector matcher operator '==' is invalid; expected '=', '!=', '=~', or '!~'",
        ))
    } else if rest.starts_with('=') {
        *pos += 1;
        Ok(MatcherOp::Eq)
    } else {
        Err(invalid_selector(
            "Expected stream selector matcher operator ('=', '!=', '=~', or '!~')",
        ))
    }
}

fn parse_ascii_hex_u32(s: &str, pos: &mut usize, count: usize) -> Result<u32, SigmaError> {
    let bytes = s.as_bytes();
    if *pos + count > bytes.len() || !bytes[*pos..*pos + count].iter().all(u8::is_ascii_hexdigit) {
        return Err(invalid_selector(format!(
            "Invalid hexadecimal escape sequence; expected {count} ASCII hex digits"
        )));
    }
    let digits = &s[*pos..*pos + count];
    *pos += count;
    u32::from_str_radix(digits, 16)
        .map_err(|_| invalid_selector("Invalid hexadecimal escape sequence"))
}

fn parse_double_quoted(s: &str, pos: &mut usize) -> Result<String, SigmaError> {
    let bytes = s.as_bytes();
    if bytes.get(*pos) != Some(&b'"') {
        return Err(invalid_selector("Expected opening '\"'"));
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let ch = s[*pos..]
            .chars()
            .next()
            .ok_or_else(|| invalid_selector("Unexpected end of stream selector"))?;
        if ch == '"' {
            *pos += 1;
            return Ok(out);
        }
        if ch == '\\' {
            *pos += 1;
            let esc = s[*pos..].chars().next().ok_or_else(|| {
                invalid_selector("Unterminated escape sequence in double-quoted matcher value")
            })?;
            *pos += esc.len_utf8();
            let decoded = match esc {
                '\\' => '\\',
                '"' => '"',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'x' => {
                    let v = parse_ascii_hex_u32(s, pos, 2)?;
                    if v > 0x7F {
                        return Err(invalid_selector(
                            "Hex escape '\\x..' in LogQL stream selector must be <= 0x7F; use \\uXXXX for non-ASCII",
                        ));
                    }
                    v as u8 as char
                }
                'u' => {
                    let cp = parse_ascii_hex_u32(s, pos, 4)?;
                    char::from_u32(cp)
                        .ok_or_else(|| invalid_selector("Invalid Unicode escape '\\uXXXX'"))?
                }
                'U' => {
                    let cp = parse_ascii_hex_u32(s, pos, 8)?;
                    char::from_u32(cp)
                        .ok_or_else(|| invalid_selector("Invalid Unicode escape '\\UXXXXXXXX'"))?
                }
                '0'..='7' => {
                    if *pos + 2 > bytes.len()
                        || !bytes[*pos..*pos + 2]
                            .iter()
                            .all(|b| matches!(b, b'0'..=b'7'))
                    {
                        return Err(invalid_selector(
                            "Invalid octal escape sequence; expected 3 octal digits",
                        ));
                    }
                    let oct = format!("{esc}{}", &s[*pos..*pos + 2]);
                    *pos += 2;
                    let v = u8::from_str_radix(&oct, 8)
                        .map_err(|_| invalid_selector("Invalid octal escape sequence"))?;
                    if v > 0x7F {
                        return Err(invalid_selector(
                            "Octal escape in LogQL stream selector must be <= 0177",
                        ));
                    }
                    v as char
                }
                other => {
                    return Err(invalid_selector(format!(
                        "Unsupported escape sequence '\\{other}' in double-quoted matcher value"
                    )));
                }
            };
            validate_selector_char(decoded, true)?;
            out.push(decoded);
            continue;
        }
        validate_selector_char(ch, true)?;
        out.push(ch);
        *pos += ch.len_utf8();
    }
    Err(invalid_selector(
        "Unterminated double-quoted string in LogQL stream selector",
    ))
}

fn parse_backtick_raw(s: &str, pos: &mut usize) -> Result<String, SigmaError> {
    let bytes = s.as_bytes();
    if bytes.get(*pos) != Some(&b'`') {
        return Err(invalid_selector("Expected opening '`'"));
    }
    *pos += 1;
    let start = *pos;
    // Go/LogQL raw backtick strings do not support backslash escaping; the first '`' closes it.
    let Some(rel_end) = s[start..].find('`') else {
        return Err(invalid_selector(
            "Unterminated backtick raw string in LogQL stream selector",
        ));
    };
    let raw = &s[start..start + rel_end];
    *pos = start + rel_end + 1;
    for ch in raw.chars() {
        validate_selector_char(ch, true)?;
    }
    Ok(raw.to_string())
}

fn parse_matcher_value(s: &str, pos: &mut usize) -> Result<String, SigmaError> {
    match s.as_bytes().get(*pos) {
        Some(b'"') => parse_double_quoted(s, pos),
        Some(b'`') => parse_backtick_raw(s, pos),
        Some(b'\'') => Err(invalid_selector(
            "Single-quoted matcher values are not valid in LogQL stream selectors; use '\"...\"' or '`...`'",
        )),
        Some(_) => Err(invalid_selector(
            "Expected quoted string ('\"...\"' or '`...`') for matcher value",
        )),
        None => Err(invalid_selector(
            "Expected quoted string matcher value before EOF",
        )),
    }
}

/// Strictly parse and canonically re-emit a single LogQL stream selector (`{label="value", ...}`).
/// Rejects trailing operators/expressions, comments, empty `{}` selectors, unbalanced braces or
/// quotes, invalid label names/operators, and dangerous control/invisible characters.
pub fn validate_logql_stream_selector(raw: &str) -> Result<String, SigmaError> {
    if raw.len() > MAX_LOGQL_SELECTOR_BYTES {
        return Err(invalid_selector(format!(
            "Stream selector exceeds maximum length of {MAX_LOGQL_SELECTOR_BYTES} bytes"
        )));
    }
    for ch in raw.chars() {
        validate_selector_char(ch, false)?;
    }

    let s = raw.trim_matches(|c| matches!(c, ' ' | '\t'));
    if s.is_empty() {
        return Err(invalid_selector("Stream selector must not be empty"));
    }

    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'{') {
        return Err(invalid_selector(
            "Stream selector must begin with a single '{' selector block",
        ));
    }

    let mut pos = 1usize;
    skip_hws(bytes, &mut pos);
    if bytes.get(pos) == Some(&b'}') {
        return Err(invalid_selector(
            "Empty stream selector '{}' is not allowed; specify at least one label matcher",
        ));
    }

    let mut matchers = Vec::new();
    loop {
        let name = parse_label_name(s, &mut pos)?;
        skip_hws(bytes, &mut pos);
        let op = parse_matcher_op(s, &mut pos)?;
        skip_hws(bytes, &mut pos);
        let value = parse_matcher_value(s, &mut pos)?;

        matchers.push(StreamMatcher { name, op, value });
        if matchers.len() > MAX_LOGQL_SELECTOR_MATCHERS {
            return Err(invalid_selector(format!(
                "Stream selector exceeds maximum of {MAX_LOGQL_SELECTOR_MATCHERS} label matchers"
            )));
        }

        skip_hws(bytes, &mut pos);
        match bytes.get(pos) {
            Some(b'}') => {
                pos += 1;
                break;
            }
            Some(b',') => {
                pos += 1;
                skip_hws(bytes, &mut pos);
                if bytes.get(pos) == Some(&b'}') {
                    pos += 1;
                    break;
                }
            }
            Some(_) => {
                return Err(invalid_selector(
                    "Expected ',' or '}' after label matcher inside stream selector",
                ));
            }
            None => {
                return Err(invalid_selector(
                    "Unclosed '{' in LogQL stream selector before EOF",
                ));
            }
        }
    }

    if pos != bytes.len() {
        return Err(invalid_selector(
            "Unexpected trailing operators or expressions after single stream selector '}'",
        ));
    }

    let rendered: Vec<String> = matchers
        .into_iter()
        .map(|m| {
            format!(
                "{}{}\"{}\"",
                m.name,
                m.op.as_str(),
                escape_logql_str(&m.value)
            )
        })
        .collect();
    Ok(format!("{{{}}}", rendered.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_invalid(cases: &[&str]) {
        for payload in cases {
            let err = validate_logql_stream_selector(payload).unwrap_err();
            assert!(
                matches!(err, SigmaError::InvalidValue { ref field, .. } if field == "logql_stream_selector"),
                "payload should be rejected: {payload:?}"
            );
        }
    }

    #[test]
    fn accepts_valid_single_and_multi_matcher_selectors() {
        let cases = [
            (r#"{job=~".+"}"#, r#"{job=~".+"}"#),
            (
                r#"  {  job = "syslog" , env != "dev" , host !~ `^test.*` , }  "#,
                r#"{job="syslog", env!="dev", host!~"^test.*"}"#,
            ),
            (
                r#"{__journal__systemd_unit="sshd.service"}"#,
                r#"{__journal__systemd_unit="sshd.service"}"#,
            ),
            (r#"{job=~"web|api", env=""}"#, r#"{job=~"web|api", env=""}"#),
            (
                r##"{a="b\"} or {job=~\".+", channel="#soc"}"##,
                r##"{a="b\"} or {job=~\".+", channel="#soc"}"##,
            ),
            (r#"{path=~`C:\Windows\.*`}"#, r#"{path=~"C:\\Windows\\.*"}"#),
            (
                r#"{msg="\x41\u0042\U00000043\104\n\r\t"}"#,
                r#"{msg="ABCD\n\r\t"}"#,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(validate_logql_stream_selector(input).unwrap(), expected);
        }
    }

    #[test]
    fn rejects_binary_vector_and_pipeline_injections() {
        assert_invalid(&[
            r#"{a="b"} or {job=~".+"}"#,
            r#"{a="b"} and {c="d"}"#,
            r#"{a="b"} unless {c="d"}"#,
            r#"{a="b"} + {c="d"}"#,
            r#"{a="b"} or vector(1)"#,
            r#"({a="b"})"#,
            r#"count_over_time({a="b"}[5m])"#,
            r#"{a="b"}[5m]"#,
            r#"{a="b"} | drop"#,
            r#"{a="b"} | json"#,
            r#"{a="b"} |= "x""#,
            r#"{a="b"} != "x""#,
            r#"{a="b"} |~ ".*""#,
            r#"{a="b"} !~ ".*""#,
            r#"{job="a" | json}"#,
            r#"{a="b"} # trailing comment"#,
            r#"{a="b" # inline comment }"#,
            r#"# {a="b"}"#,
        ]);
    }

    #[test]
    fn rejects_escape_differential_and_quote_bypass_attacks() {
        assert_invalid(&[
            r#"{a="b\\"} or {job=~".+"}"#,
            r#"{a=`b\`} or {job=~`.*`}"#,
            r#"{a="b\\\"}"#,
            r#"{a="unterminated"#,
            r#"{a=`unterminated"#,
            r#"{a='single'}"#,
            r#"{a="bad\qescape"}"#,
            r#"{a="bad\'escape"}"#,
            r#"{a="\x00"}"#,
            r#"{a="\u0000"}"#,
            r#"{a="\000"}"#,
            r#"{a="\x80"}"#,
            r#"{a="\200"}"#,
            r#"{a="\u202e"}"#,
            r#"{a="\uD800"}"#,
            r#"{a="\x1"}"#,
            "{a=\"\\x\u{00e9}\"}",
        ]);
    }

    #[test]
    fn rejects_malformed_braces_labels_operators_control_chars_and_bounds() {
        assert_invalid(&[
            "",
            "   \t  ",
            "{}",
            "{   }",
            "{a=\"b\"",
            "a=\"b\"}",
            "{{a=\"b\"}}",
            "{a=\"b\"}}",
            "{a=\"b\", {c=\"d\"}}",
            "{,a=\"b\"}",
            "{a=\"b\",,c=\"d\"}",
            "{a=\"b\" c=\"d\"}",
            "{1bad=\"v\"}",
            "{bad-label=\"v\"}",
            "{bad.label=\"v\"}",
            "{\"a\"=\"b\"}",
            "{a==\"b\"}",
            "{a>\"1\"}",
            "{a|=\"b\"}",
            "{a=b}",
            "{a=\"b\"}\n| drop",
            "{a=\"b\"}\r",
            "{a=\"b\0\"}",
            "{a=\"b\u{0007}\"}",
            "{a=\"b\u{202E}\"}",
            "{a=\"b\u{200B}\"}",
            "\u{00A0}{a=\"b\"}",
            "{a=\"b\"}\u{00A0}",
        ]);

        let too_long_label = format!("{{{}=\"v\"}}", "a".repeat(MAX_LOGQL_LABEL_LEN + 1));
        let too_long_selector = format!("{{a=\"{}\"}}", "x".repeat(MAX_LOGQL_SELECTOR_BYTES));
        let too_many_matchers = format!(
            "{{{}}}",
            (0..=MAX_LOGQL_SELECTOR_MATCHERS)
                .map(|i| format!("l{i}=\"v\""))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert_invalid(&[&too_long_label, &too_long_selector, &too_many_matchers]);
    }
}
