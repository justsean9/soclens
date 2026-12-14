use regex::{Captures, Regex};
use std::sync::LazyLock;

const DEFANGED_AUTHORITY_SEPS: &[&str] = &[
    "[:][//]", "[:](//)", "(:)[//]", "(:)(//)", "[://]", "(://)", "[:]//", "(:)//", ":[//]",
    ":(//)", "[:]/", "(:)/", "[:]\\", "(:)\\", "://",
];

/// Returns `true` if `ch` is an invisible Unicode format/tag character, BiDi override, or
/// UTS #46 / IDNA-ignored default-ignorable character (`U+00AD`, `U+034F`, `U+061C`, etc.).
pub fn is_forbidden_invisible_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{1806}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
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

/// Returns `true` if `after_amp` starts with a query parameter assignment (`key=value`),
/// used to avoid consuming `&contact=ops@example.com` while still catching `tok&Secret@host`.
pub(crate) fn starts_with_query_param_key(after_amp: &str) -> bool {
    let bytes = after_amp.as_bytes();
    let mut i = 0;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-' | b'.'))
    {
        i += 1;
    }
    i > 0
        && bytes[0].is_ascii_alphabetic()
        && bytes.get(i) == Some(&b'=')
        && bytes
            .get(i + 1)
            .is_some_and(|&b| !matches!(b, b'@' | b'&' | b'=' | b' ' | b'\t' | b'\r' | b'\n'))
}

/// Returns `true` when `,` or `;` separates a dotted hostname URL from a trailing bare email
/// (e.g. `https://a.example,bob@example.com`) rather than appearing inside URL userinfo
/// (`https://tok;Secret@example.com/login` or `https://tok;Secret@example.com`).
pub(crate) fn is_host_list_email_boundary(before_delim: &str, after_delim: &str) -> bool {
    if !before_delim.contains('.') || before_delim.contains(':') {
        return false;
    }
    let tok_end = after_delim
        .char_indices()
        .find(|&(_, c)| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '{' | '}'))
        .map_or(after_delim.len(), |(idx, _)| idx);
    let tail = &after_delim[..tok_end];
    let Some((local, host)) = tail.split_once('@') else {
        return true;
    };
    !local.is_empty()
        && !local
            .chars()
            .any(|c| matches!(c, ':' | '/' | '\\' | '?' | '#'))
        && !host
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '?' | '#' | ':'))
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

fn is_single_safe_username(user: &str) -> bool {
    let lc = user.to_ascii_lowercase();
    !user.is_empty()
        && !user.contains(':')
        && !user.contains('@')
        && !lc.contains("%3a")
        && !lc.contains("%40")
        && !user.contains("[:]")
        && !user.contains("(:)")
}

pub(crate) fn is_already_redacted_userinfo(userinfo: &str) -> bool {
    if userinfo == "[REDACTED]" {
        return true;
    }
    if let Some(user) = userinfo.strip_suffix(":[REDACTED]") {
        return is_single_safe_username(user);
    }
    if let Some(prefix) = userinfo.strip_suffix("[REDACTED]") {
        if prefix.len() >= 3
            && prefix.is_char_boundary(prefix.len() - 3)
            && prefix[prefix.len() - 3..].eq_ignore_ascii_case("%3A")
        {
            return is_single_safe_username(&prefix[..prefix.len() - 3]);
        }
    }
    false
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
        let mut auth_end = after.len();
        for (idx, c) in after.char_indices() {
            let hard_delim = c.is_whitespace()
                || matches!(
                    c,
                    '/' | '\\' | '?' | '#' | '"' | '\'' | '<' | '>' | '{' | '}'
                );
            let soft_delim = match c {
                ',' | ';' => is_host_list_email_boundary(&after[..idx], &after[idx + 1..]),
                '&' => in_query && starts_with_query_param_key(&after[idx + 1..]),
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

// Pass 2a (greedy, excludes `&`): catches standard, `;`, `,`, `=`, `@`-in-password, Unicode user/IDN host,
// and IPv4-mapped IPv6 hosts.
static COLON_AT_CRED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:[\p{L}\p{N}._%+\-]+(?::|%3A|\[:\]|\(:\)))+)([^\s"'<>\{\}/\\?#&]+)(@|\[@\]|\(@\)|%40)((?:[\p{L}\p{N}\-]+(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})[\p{L}\p{N}.\-\[\]()\u{3002}\u{FF0E}\u{FF61}]*[\p{L}\p{N}]|localhost\b|\[[0-9a-fA-F:.]+\]|[\p{L}\p{N}][\p{L}\p{N}\-]{1,62}))"#,
    )
    .unwrap()
});

// Pass 2b (non-greedy, permits `&` and `=` together): catches `alice:Pass&Secret=@host` while
// never crossing query-adjacent `&contact=ops@example.com`.
static COLON_AT_AMP_CRED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:[\p{L}\p{N}._%+\-]+(?::|%3A|\[:\]|\(:\)))+)([^\s"'<>\{\}/\\?#]+?)(@|\[@\]|\(@\)|%40)((?:[\p{L}\p{N}\-]+(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})[\p{L}\p{N}.\-\[\]()\u{3002}\u{FF0E}\u{FF61}]*[\p{L}\p{N}]|localhost\b|\[[0-9a-fA-F:.]+\]|[\p{L}\p{N}][\p{L}\p{N}\-]{1,62}))"#,
    )
    .unwrap()
});

fn prefix_has_single_colon(prefix: &str) -> bool {
    let lc = prefix.to_ascii_lowercase();
    let count = prefix.matches(':').count() + lc.matches("%3a").count();
    count == 1
}

fn replace_colon_at_match(caps: &Captures<'_>, full_input: &str, check_query_amp: bool) -> String {
    let m = caps.get(0).unwrap();
    let full = m.as_str();
    let prefix = &caps[1];
    let prefix_lc = prefix.to_ascii_lowercase();
    let pass = &caps[2];
    let at = &caps[3];
    let host = &caps[4];
    let host_lc = host.to_ascii_lowercase();

    // Only treat `[REDACTED]` as already redacted when the prefix is a single username (`user:`),
    // never `alice:Secret987654:[REDACTED]`.
    if (pass == "[REDACTED]" && prefix_has_single_colon(prefix))
        || pass.eq_ignore_ascii_case("%2f%2f[REDACTED]")
    {
        return full.to_string();
    }

    // In Pass 2b, avoid crossing a separate query parameter `&contact=ops@example.com` after an
    // earlier colon in the same query string (e.g. `?time=12:30&contact=ops@example.com`), while
    // still redacting `alice:Pass&Secret=@evil.example` and non-query `alice:Pass&a=b@example.com`.
    if check_query_amp
        && pass.contains('&')
        && token_preceded_by_query(full_input, m.start())
        && pass
            .rsplit_once('&')
            .is_some_and(|(_, tail)| starts_with_query_param_key(tail))
    {
        return full.to_string();
    }

    let pass_lc = pass.to_ascii_lowercase();
    let pass_has_sep = pass.contains(':')
        || pass_lc.contains("%3a")
        || pass.contains("[:]")
        || pass.contains("(:)");

    // Preserve legitimate non-credential SOC identifiers (Teams channels, SOCLens assignee
    // tags, plain `mailto:` without password, and OCI image digests `@sha256:`), ONLY when
    // the local segment contains no embedded colon password separator.
    if !pass_has_sep {
        if prefix_lc == "19:" && (host_lc.starts_with("thread.") || host_lc == "unq.gbl.spaces") {
            return full.to_string();
        }
        if prefix_lc == "soclens:assignee:" || prefix_lc == "mailto:" {
            return full.to_string();
        }
        if matches!(host_lc.as_str(), "sha256" | "sha384" | "sha512") {
            return full.to_string();
        }
    }

    format!("[REDACTED]{at}{host}")
}

fn scrub_colon_at_credentials(input: &str) -> String {
    let step1 = COLON_AT_CRED_RE
        .replace_all(input, |caps: &Captures<'_>| {
            replace_colon_at_match(caps, input, false)
        })
        .into_owned();
    COLON_AT_AMP_CRED_RE
        .replace_all(&step1, |caps: &Captures<'_>| {
            replace_colon_at_match(caps, &step1, true)
        })
        .into_owned()
}

/// Scrub defanged/single-slash/protocol-relative URL authority userinfo and colon-separated
/// `user:pass@host` credentials (including bare, path-prefixed, query-nested, IDN, and `;`/`,`/`&`/`=` forms).
pub(crate) fn redact_embedded_credentials(input: &str) -> String {
    let step1 = scrub_authority_userinfo(input);
    scrub_colon_at_credentials(&step1)
}
