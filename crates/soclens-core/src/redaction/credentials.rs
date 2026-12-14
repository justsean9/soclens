use regex::{Captures, Regex};
use std::sync::LazyLock;

const DEFANGED_AUTHORITY_SEPS: &[&str] = &[
    "[:][//]", "[:](//)", "(:)[//]", "(:)(//)", "[://]", "(://)", "[:]//", "(:)//", ":[//]",
    ":(//)", "[:]/", "(:)/", "[:]\\", "(:)\\", "://",
];

pub(crate) fn is_forbidden_invisible_char(ch: char) -> bool {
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

fn is_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn has_valid_scheme_before(text: &str, colon_pos: usize) -> bool {
    let bytes = text.as_bytes();
    let mut start = colon_pos;
    while start > 0 && is_scheme_char(bytes[start - 1]) {
        start -= 1;
    }
    start < colon_pos && bytes[start].is_ascii_alphabetic()
}

fn is_protocol_relative_boundary(text: &str, pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    matches!(
        text[..pos].chars().next_back(),
        Some(c)
            if c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '=' | '(' | '[' | '<' | ',' | ';' | '&' | '?' | '#'
                )
    )
}

fn token_preceded_by_query(text: &str, pos: usize) -> bool {
    for c in text[..pos].chars().rev() {
        if c == '?' {
            return true;
        }
        if c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '{' | '}') {
            return false;
        }
    }
    false
}

fn match_authority_sep(text: &str, pos: usize) -> Option<usize> {
    let rest = &text[pos..];
    for sep in DEFANGED_AUTHORITY_SEPS {
        if rest.starts_with(sep) {
            return Some(sep.len());
        }
    }
    // Single-slash or single-backslash WHATWG special-scheme authority (`https:/u:p@host`, `https:\u:p@host`).
    if (rest.starts_with(":/") || rest.starts_with(":\\")) && has_valid_scheme_before(text, pos) {
        return Some(2);
    }
    // Protocol-relative authority (`//u:p@host`, `[//]u:p@host`, `(//)u:p@host`).
    if is_protocol_relative_boundary(text, pos) {
        if rest.starts_with("[//]") || rest.starts_with("(//)") {
            return Some(4);
        }
        if rest.starts_with("//") {
            return Some(2);
        }
    }
    None
}

fn rfind_at_marker(authority: &str) -> Option<(usize, usize)> {
    let bytes = authority.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == b'@' {
            if i >= 1
                && i + 2 <= bytes.len()
                && ((bytes[i - 1] == b'[' && bytes[i + 1] == b']')
                    || (bytes[i - 1] == b'(' && bytes[i + 1] == b')'))
            {
                return Some((i - 1, 3));
            }
            return Some((i, 1));
        }
        if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"%40" {
            return Some((i, 3));
        }
    }
    None
}

fn is_already_redacted_userinfo(userinfo: &str) -> bool {
    userinfo == "[REDACTED]"
        || userinfo.ends_with(":[REDACTED]")
        || userinfo.strip_suffix("[REDACTED]").is_some_and(|prefix| {
            prefix.len() >= 3
                && prefix.is_char_boundary(prefix.len() - 3)
                && prefix[prefix.len() - 3..].eq_ignore_ascii_case("%3A")
        })
}

/// Scrub userinfo (`user:pass@` or `token@`) following defanged, single-slash, protocol-relative,
/// or bare `://` authority separators anywhere in arbitrary text (including query/fragment values).
fn scrub_authority_userinfo(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut i = 0;

    while i < bytes.len() {
        if !matches!(bytes[i], b':' | b'[' | b'(' | b'/') {
            i += 1;
            continue;
        }
        let Some(sep_len) = match_authority_sep(input, i) else {
            i += 1;
            continue;
        };
        let mut after_start = i + sep_len;
        // Handle extra leading slashes/backslashes (e.g. WHATWG `https:///tok@host`).
        while after_start < bytes.len() && matches!(bytes[after_start], b'/' | b'\\') {
            after_start += 1;
        }
        let after = &input[after_start..];
        let in_query = token_preceded_by_query(input, i);
        let mut seen_colon = false;
        let mut auth_end = after.len();
        for (idx, c) in after.char_indices() {
            if c == ':' {
                seen_colon = true;
            }
            let hard_delim = c.is_whitespace()
                || matches!(
                    c,
                    '/' | '\\' | '?' | '#' | '"' | '\'' | '<' | '>' | '{' | '}'
                );
            let soft_delim = match c {
                ',' | ';' => !seen_colon,
                '&' => in_query || !seen_colon,
                _ => false,
            };
            if hard_delim || soft_delim {
                auth_end = idx;
                break;
            }
        }
        let authority = &after[..auth_end];
        if let Some((at_pos, at_len)) = rfind_at_marker(authority) {
            let userinfo = &authority[..at_pos];
            let host_part = &authority[at_pos + at_len..];
            if !userinfo.is_empty()
                && !host_part.is_empty()
                && !is_already_redacted_userinfo(userinfo)
            {
                out.push_str(&input[cursor..after_start]);
                out.push_str("[REDACTED]");
                out.push_str(&authority[at_pos..at_pos + at_len]);
                cursor = after_start + at_pos + at_len;
                i = cursor;
                continue;
            }
        }
        i = after_start;
    }

    if cursor == 0 {
        return input.to_string();
    }
    out.push_str(&input[cursor..]);
    out
}

// Pass 2a: supports `;`, `,`, and `=` (e.g. Base64) inside passwords while stopping at `&` query boundaries.
// Supports Unicode/IDN host labels and IDNA dots (U+3002, U+FF0E, U+FF61).
static COLON_AT_CRED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:[A-Za-z0-9._%+\-]+(?::|%3A|\[:\]|\(:\)))+)([^\s"'<>\{\}/\\?#&]+)(@|\[@\]|\(@\)|%40)((?:[\p{L}\p{N}\-]+(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})[\p{L}\p{N}.\-\[\]()\u{3002}\u{FF0E}\u{FF61}]*[\p{L}\p{N}]|localhost\b|\[[0-9a-fA-F:]+\]|[\p{L}\p{N}][\p{L}\p{N}\-]{1,62}))"#,
    )
    .unwrap()
});

// Pass 2b: supports `&` inside passwords while excluding `=` so query-adjacent `&contact=ops@example.com`
// is never consumed.
static COLON_AT_AMP_CRED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:[A-Za-z0-9._%+\-]+(?::|%3A|\[:\]|\(:\)))+)([^\s"'<>\{\}/\\?#=]+)(@|\[@\]|\(@\)|%40)((?:[\p{L}\p{N}\-]+(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})[\p{L}\p{N}.\-\[\]()\u{3002}\u{FF0E}\u{FF61}]*[\p{L}\p{N}]|localhost\b|\[[0-9a-fA-F:]+\]|[\p{L}\p{N}][\p{L}\p{N}\-]{1,62}))"#,
    )
    .unwrap()
});

fn replace_colon_at_match(caps: &Captures<'_>) -> String {
    let full = caps.get(0).map_or("", |m| m.as_str());
    let prefix_lc = caps[1].to_ascii_lowercase();
    let pass = &caps[2];
    let at = &caps[3];
    let host = &caps[4];
    let host_lc = host.to_ascii_lowercase();
    if pass == "[REDACTED]" || pass.eq_ignore_ascii_case("%2f%2f[REDACTED]") {
        return full.to_string();
    }
    // Preserve legitimate non-credential SOC identifiers (Teams channels, SOCLens assignee
    // tags, plain `mailto:` without password, and OCI image digests `@sha256:`).
    if prefix_lc == "19:" && (host_lc.starts_with("thread.") || host_lc == "unq.gbl.spaces") {
        return full.to_string();
    }
    if prefix_lc == "soclens:assignee:" || prefix_lc == "mailto:" {
        return full.to_string();
    }
    if matches!(host_lc.as_str(), "sha256" | "sha384" | "sha512") {
        return full.to_string();
    }
    format!("[REDACTED]{at}{host}")
}

fn scrub_colon_at_credentials(input: &str) -> String {
    let step1 = COLON_AT_CRED_RE.replace_all(input, replace_colon_at_match);
    COLON_AT_AMP_CRED_RE
        .replace_all(&step1, replace_colon_at_match)
        .into_owned()
}

/// Scrub defanged/single-slash/protocol-relative URL authority userinfo and colon-separated
/// `user:pass@host` credentials (including bare, path-prefixed, query-nested, IDN, and `;`/`,`/`&` forms).
pub(crate) fn redact_embedded_credentials(input: &str) -> String {
    let step1 = scrub_authority_userinfo(input);
    scrub_colon_at_credentials(&step1)
}
