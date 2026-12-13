use crate::GuardError;
use regex::RegexBuilder;

const REGEX_PROBE_SIZE_LIMIT: usize = 64 * 1024;

/// Validate that a regex pattern compiles within strict NFA/DFA size bounds.
/// Fails closed on invalid regex syntax or oversized/high-complexity patterns.
pub(super) fn validate_regex_matcher(pattern: &str, kind: &str) -> Result<(), GuardError> {
    let anchored = format!("^(?:{pattern})$");
    RegexBuilder::new(&anchored)
        .size_limit(REGEX_PROBE_SIZE_LIMIT)
        .dfa_size_limit(REGEX_PROBE_SIZE_LIMIT)
        .build()
        .map(|_| ())
        .map_err(|_| {
            GuardError::QueryBlocked(format!(
                "{kind} regex matcher is invalid or exceeds complexity/size limits."
            ))
        })
}

const WILDCARD_PROBE_SENTINELS: &[&str] =
    &["alpha-1", "z_99", "0000", "x/y:z", "Q7.test", "svc-prod-01"];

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

const MAX_REGEX_GUARD_DEPTH: usize = 16;
const MAX_ALTERNATION_BRANCHES: usize = 64;

/// Returns `true` if a regex matcher value is empty, invalid/unsafe to compile,
/// exceeds recursion/alternation bounds, or matches everything (catch-all wildcard).
pub fn is_wildcard_regex(pattern: &str) -> bool {
    is_wildcard_regex_depth(pattern, 0)
}

fn is_wildcard_regex_depth(pattern: &str, depth: usize) -> bool {
    if depth > MAX_REGEX_GUARD_DEPTH {
        return true;
    }
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return true;
    }
    let unwrapped = strip_regex_wrappers(trimmed);
    if unwrapped.is_empty() {
        return true;
    }
    let branches = split_top_level_alternation(unwrapped);
    if branches.len() > MAX_ALTERNATION_BRANCHES {
        return true;
    }
    if branches.len() > 1
        && branches
            .iter()
            .any(|br| is_wildcard_regex_depth(br, depth + 1))
    {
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
    re.is_match("") || WILDCARD_PROBE_SENTINELS.iter().all(|s| re.is_match(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_excessive_recursion_depth_and_alternation_branches() {
        let mut nested = "alpha".to_string();
        for _ in 0..=MAX_REGEX_GUARD_DEPTH {
            nested = format!("({nested}|beta)");
        }
        assert!(
            is_wildcard_regex(&nested),
            "excessive depth must fail closed"
        );

        let many_branches = (0..=MAX_ALTERNATION_BRANCHES)
            .map(|i| format!("svc-{i}"))
            .collect::<Vec<_>>()
            .join("|");
        assert!(
            is_wildcard_regex(&many_branches),
            "excessive alternation branches must fail closed"
        );
        assert!(!is_wildcard_regex("svc-1|svc-2"));
    }
}
