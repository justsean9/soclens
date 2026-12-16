use regex::{Captures, Regex};
use std::sync::LazyLock;

const DEFANGED_AUTHORITY_SEPS: &[&str] = &[
    "[:][//]", "[:](//)", "(:)[//]", "(:)(//)", "[://]", "(://)", "[:]//", "(:)//", ":[//]",
    ":(//)", "[:]/", "(:)/", "[:]\\", "(:)\\", "://",
];

/// Returns `true` if `ch` is an invisible Unicode format/tag character, BiDi override, or
/// UTS #46 / Unicode `Default_Ignorable_Code_Point` character (`U+00AD`, `U+034F`, `U+061C`,
/// `U+180F`, `U+200B..=U+200F`, `U+202A..=U+202E`, `U+2060..=U+206F`, `U+FE00..=U+FE0F`,
/// `U+E0000..=U+E0FFF`, etc.).
pub fn is_forbidden_invisible_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{1806}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFF8}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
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

pub fn is_protocol_relative_boundary(text: &str, pos: usize) -> bool {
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
        if c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>') {
            return false;
        }
    }
    false
}

/// Returns `true` if `after_amp` starts with a query parameter assignment (`key=value`)
/// whose value is NOT itself a URL authority+path/port (`a=1@evil.example/login`), avoiding
/// consuming `&contact=ops@example.com` while still catching `tok&Secret@host` and
/// `SecretToken987&a=1@evil.example/login`.
pub fn starts_with_query_param_key(after_amp: &str) -> bool {
    let bytes = after_amp.as_bytes();
    let mut i = 0;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-' | b'.'))
    {
        i += 1;
    }
    if !(i > 0
        && bytes[0].is_ascii_alphabetic()
        && bytes.get(i) == Some(&b'=')
        && bytes
            .get(i + 1)
            .is_some_and(|&b| !matches!(b, b'@' | b'&' | b'=' | b' ' | b'\t' | b'\r' | b'\n')))
    {
        return false;
    }
    let val_slice = &after_amp[i + 1..];
    let val_end = val_slice
        .char_indices()
        .find(|&(_, c)| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | '<' | '>'))
        .map_or(val_slice.len(), |(idx, _)| idx);
    let val = &val_slice[..val_end];
    if let Some((_, after_at)) = val.split_once('@') {
        if after_at
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':' | '?' | '#'))
        {
            return false;
        }
    }
    true
}

/// Returns `true` if `candidate` is a complete host (dotted DNS host with alphabetic TLD,
/// `localhost`, or IPv4/bracketed-IPv6 literal, optionally with numeric `:port`), without `@`.
/// Used to decide whether `&key=val` inside an outer query string terminates a nested URL's
/// host (`?u=https://other.example&contact=ops@example.com`) rather than splitting a bare
/// opaque token (`?next=https://tokSecret&a=1@evil.example`).
pub fn is_complete_authority_host_before_amp(candidate: &str) -> bool {
    if candidate.is_empty() || candidate.contains('@') {
        return false;
    }
    let host_only = if candidate.starts_with('[') {
        let Some(end) = candidate.find(']') else {
            return false;
        };
        let rest = &candidate[end + 1..];
        if !rest.is_empty()
            && !rest
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return false;
        }
        return candidate[1..end].parse::<std::net::Ipv6Addr>().is_ok();
    } else if let Some((h, port)) = candidate.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        candidate
    };
    if host_only.eq_ignore_ascii_case("localhost")
        || host_only.parse::<std::net::Ipv4Addr>().is_ok()
    {
        return true;
    }
    let bare = host_only.trim_end_matches('.');
    if bare.is_empty() || bare.starts_with('.') || bare.contains("..") {
        return false;
    }
    let Some((prefix, tld)) = bare.rsplit_once('.') else {
        return false;
    };
    if prefix.is_empty()
        || !(2..=24).contains(&tld.len())
        || !tld.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return false;
    }
    bare.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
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

pub(crate) fn is_single_safe_username(user: &str) -> bool {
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
/// or bare `://` authority separators anywhere in arbitrary text (including query/fragment values
/// and `{`/`}`-containing userinfo).
pub(crate) fn scrub_authority_userinfo(input: &str) -> String {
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
            let hard_delim =
                c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '"' | '\'' | '<' | '>');
            let query_amp_boundary = c == '&'
                && in_query
                && starts_with_query_param_key(&after[idx + 1..])
                && (after[..idx].contains('@')
                    || is_complete_authority_host_before_amp(&after[..idx]));
            if hard_delim || query_amp_boundary {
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

// Pass 2a (greedy, excludes `&`): catches standard, `;`, `,`, `=`, `{`, `}`, non-leading `\`,
// `@`-in-password, Unicode & RFC 3986 sub-delim (`!`, `$`, `~`, `*`, `(`, `)`, `|`, `^`, `` ` ``)
// usernames, IDN/`_`-prefixed hosts, and IPv4-mapped / percent-encoded IPv6 hosts.
static COLON_AT_CRED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:[\p{L}\p{N}._%+\-!$~*()|\^`]+(?::|%3A|\[:\]|\(:\)))+)([^\s"'<>/?#\\&][^\s"'<>/?#&]*)(@|\[@\]|\(@\)|%40)((?:[\p{L}\p{N}_\-]+(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})[\p{L}\p{N}_.\-\[\]()\u{3002}\u{FF0E}\u{FF61}]*[\p{L}\p{N}_]|localhost\b|\[[0-9a-fA-F:.]+\]|%5b[0-9a-fA-F:%3a.]+%5d|[\p{L}\p{N}_][\p{L}\p{N}_\-]{1,62}))"#,
    )
    .unwrap()
});

// Pass 2b (non-greedy, permits `&` and `=` together): catches `alice:Pass&Secret=@host` and
// `alice:Secret&a=1@host` while preserving numeric timestamps like `?time=12:30&contact=ops@example.com`.
static COLON_AT_AMP_CRED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:[\p{L}\p{N}._%+\-!$~*()|\^`]+(?::|%3A|\[:\]|\(:\)))+)([^\s"'<>/?#\\][^\s"'<>/?#]*?)(@|\[@\]|\(@\)|%40)((?:[\p{L}\p{N}_\-]+(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})[\p{L}\p{N}_.\-\[\]()\u{3002}\u{FF0E}\u{FF61}]*[\p{L}\p{N}_]|localhost\b|\[[0-9a-fA-F:.]+\]|%5b[0-9a-fA-F:%3a.]+%5d|[\p{L}\p{N}_][\p{L}\p{N}_\-]{1,62}))"#,
    )
    .unwrap()
});

// Pass 2c: catches empty-username PAT credentials (`:Secret987654@host`) at token/delimiter boundaries
// (including `&`, `)`, `]`, `|`, `^`, `` ` ``, `{`, `}`) without matching JSON (`"email":"user@host"`)
// or prose (`email: user@host`).
static EMPTY_USER_COLON_AT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(^|[\s"'=/?#&(\[<,;)\]|\^`{}])(:|%3A|\[:\]|\(:\))([^\s"'<>/?#\\][^\s"'<>/?#]*?)(@|\[@\]|\(@\)|%40)((?:[\p{L}\p{N}_\-]+(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})[\p{L}\p{N}_.\-\[\]()\u{3002}\u{FF0E}\u{FF61}]*[\p{L}\p{N}_]|localhost\b|\[[0-9a-fA-F:.]+\]|%5b[0-9a-fA-F:%3a.]+%5d|[\p{L}\p{N}_][\p{L}\p{N}_\-]{1,62}))"#,
    )
    .unwrap()
});

fn prefix_has_single_colon(prefix: &str) -> bool {
    let lc = prefix.to_ascii_lowercase();
    let count = prefix.matches(':').count() + lc.matches("%3a").count();
    count == 1
}

fn is_single_pct_encoded_scheme(prefix: &str) -> bool {
    let Some(scheme) = prefix
        .strip_suffix("%3A")
        .or_else(|| prefix.strip_suffix("%3a"))
    else {
        return false;
    };
    !scheme.is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Returns `true` ONLY for clearly numeric timestamp prefixes inside a query param (e.g.
/// `?time=12:30&contact=ops@example.com` or `?time=12:30&a=1&contact=ops@example.com`),
/// never for usernames/secrets (`alice:Secret&a=1@evil.example`).
fn is_safe_timestamp_before_amp(prefix: &str, before_first_amp: &str) -> bool {
    let Some(lead_num) = prefix.strip_suffix(':') else {
        return false;
    };
    !lead_num.is_empty()
        && lead_num.bytes().all(|b| b.is_ascii_digit())
        && !before_first_amp.is_empty()
        && before_first_amp
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b':' | b'.' | b'Z' | b'z' | b'+' | b'-'))
}

fn replace_colon_at_match(caps: &Captures<'_>, full_input: &str, check_query_amp: bool) -> String {
    let m = caps.get(0).unwrap();
    let full = m.as_str();
    let prefix = &caps[1];
    let prefix_lc = prefix.to_ascii_lowercase();
    let pass_cap = caps.get(2).unwrap();
    let pass = pass_cap.as_str();
    let at = &caps[3];
    let host = &caps[4];
    let host_lc = host.to_ascii_lowercase();

    // Only treat `[REDACTED]` as already redacted when the prefix is a single username (`user:`)
    // or a single percent-encoded scheme (`https%3A` + `%2f%2f[REDACTED]`), never suffix-spoofed
    // strings like `alice:Secret987654:[REDACTED]` or `alice:Secret987654:%2f%2f[REDACTED]`.
    if (pass == "[REDACTED]" && prefix_has_single_colon(prefix))
        || (pass.eq_ignore_ascii_case("%2f%2f[REDACTED]") && is_single_pct_encoded_scheme(prefix))
    {
        return full.to_string();
    }

    // In Pass 2b, only preserve numeric timestamps followed by one or more clean query params
    // ending in a bare email param (`?time=12:30&contact=ops@example.com` or
    // `?time=12:30&a=1&contact=ops@example.com`); inspect the full post-`&` suffix in `full_input`
    // so `@host/path` and `@host:port` are never skipped.
    if check_query_amp && pass.contains('&') && token_preceded_by_query(full_input, m.start()) {
        if let Some((first_seg, rest_segs)) = pass.split_once('&') {
            if is_safe_timestamp_before_amp(prefix, first_seg) {
                let mut all_params_safe = true;
                let mut offset_in_pass = first_seg.len() + 1;
                for seg in rest_segs.split('&') {
                    let abs_start = pass_cap.start() + offset_in_pass;
                    if !starts_with_query_param_key(&full_input[abs_start..]) {
                        all_params_safe = false;
                        break;
                    }
                    offset_in_pass += seg.len() + 1;
                }
                if all_params_safe {
                    return full.to_string();
                }
            }
        }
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

fn replace_empty_user_match(caps: &Captures<'_>) -> String {
    let full = caps.get(0).unwrap().as_str();
    let lead = &caps[1];
    let pass = &caps[3];
    let at = &caps[4];
    let host = &caps[5];
    if pass == "[REDACTED]" {
        return full.to_string();
    }
    format!("{lead}[REDACTED]{at}{host}")
}

fn scrub_colon_at_credentials(input: &str) -> String {
    let step1 = COLON_AT_CRED_RE
        .replace_all(input, |caps: &Captures<'_>| {
            replace_colon_at_match(caps, input, false)
        })
        .into_owned();
    let step2 = COLON_AT_AMP_CRED_RE
        .replace_all(&step1, |caps: &Captures<'_>| {
            replace_colon_at_match(caps, &step1, true)
        })
        .into_owned();
    EMPTY_USER_COLON_AT_RE
        .replace_all(&step2, replace_empty_user_match)
        .into_owned()
}

/// Scrub defanged/single-slash/protocol-relative URL authority userinfo and colon-separated
/// `user:pass@host` / `:pass@host` credentials (including bare, path-prefixed, query-nested,
/// IDN/`_`-prefixed, `{`/`}`/`|`/`^`/`` ` ``/`\`, RFC 3986 sub-delim, and `;`/`,`/`&`/`=` forms).
pub(crate) fn redact_embedded_credentials(input: &str) -> String {
    let step1 = scrub_authority_userinfo(input);
    scrub_colon_at_credentials(&step1)
}
