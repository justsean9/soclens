pub(crate) mod credentials;
#[cfg(test)]
mod redaction_tests;
mod streaming;

pub use credentials::{
    is_complete_authority_host_before_amp, is_forbidden_invisible_char,
    is_protocol_relative_boundary, starts_with_query_param_key,
};
pub use streaming::StreamingSecretRedactor;

use regex::Regex;
use std::sync::LazyLock;

static SECRET_PATTERNS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (
            Regex::new(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            )
            .unwrap(),
            "[REDACTED_PRIVATE_KEY]",
        ),
        (
            Regex::new(
                r#"(?i)h(?:tt|xx)ps?(?:\[://\]|\(://\)|(?:\[:\]|\(:\)|:)(?:\[//\]|\(//\)|[/\\]*))(?:[^\s"'<>/\\?#]*@)?hooks(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})slack(?:-gov)?(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})com\.?(?::\d*)?[/\\]+(?:[^\s"'<>]*[/\\]+)?(?:services|workflows)(?:[/\\]|%2f)+[^\s"'<>]{12,}"#,
            )
            .unwrap(),
            "[REDACTED_SLACK_WEBHOOK]",
        ),
        (
            Regex::new(
                r#"(?i)https?%3a(?:%2f)*(?:[^\s"'<>&/%]*%40)?hooks\.slack(?:-gov)?\.com(?:\.?(?:%3a\d*)?)?(?:%2f)+(?:[^\s"'<>&]*%2f)?(?:services|workflows)(?:%2f)+[^\s"'<>&]{12,}"#,
            )
            .unwrap(),
            "[REDACTED_SLACK_WEBHOOK]",
        ),
        (
            Regex::new(
                r#"(?i)h(?:tt|xx)ps?(?:\[://\]|\(://\)|(?:\[:\]|\(:\)|:)(?:\[//\]|\(//\)|[/\\]*))(?:[^\s"'<>/\\?#]*@)?[A-Za-z0-9.\-\[\]()\u{3002}\u{FF0E}\u{FF61}]+\.?webhook(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})office(?:365)?(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})com\.?(?::\d*)?[/\\]+(?:[^\s"'<>]*[/\\]+)?webhookb2(?:[/\\]|%2f)+[^\s"'<>]+"#,
            )
            .unwrap(),
            "[REDACTED_TEAMS_WEBHOOK]",
        ),
        (
            Regex::new(
                r#"(?i)https?%3a(?:%2f)*(?:[^\s"'<>&/%]*%40)?[A-Za-z0-9.\-]+%2e?\.?webhook\.office(?:365)?\.com(?:\.?(?:%3a\d*)?)?(?:%2f)+(?:[^\s"'<>&]*%2f)?webhookb2(?:%2f)+[^\s"'<>&]+"#,
            )
            .unwrap(),
            "[REDACTED_TEAMS_WEBHOOK]",
        ),
        (
            Regex::new(
                r#"(?i)h(?:tt|xx)ps?(?:\[://\]|\(://\)|(?:\[:\]|\(:\)|:)(?:\[//\]|\(//\)|[/\\]*))(?:[^\s"'<>/\\?#]*@)?[A-Za-z0-9.\-\[\]()\u{3002}\u{FF0E}\u{FF61}]+\.?(?:logic(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})azure(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})com|api(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})powerplatform(?:\.|\[\.\]|\(\.\)|\u{3002}|\u{FF0E}|\u{FF61})com)\.?(?::\d*)?[/\\]+[^\s"'<>]*triggers(?:[/\\]|%2f)+[^\s"'<>]+"#,
            )
            .unwrap(),
            "[REDACTED_TEAMS_WEBHOOK]",
        ),
        (
            Regex::new(
                r#"(?i)https?%3a(?:%2f)*(?:[^\s"'<>&/%]*%40)?[A-Za-z0-9.\-]+\.(?:logic\.azure\.com|api\.powerplatform\.com)(?:\.?(?:%3a\d*)?)?(?:%2f)+[^\s"'<>&]*triggers(?:%2f)+[^\s"'<>&]+"#,
            )
            .unwrap(),
            "[REDACTED_TEAMS_WEBHOOK]",
        ),
        (
            Regex::new(
                r#"(?i)\b(x-apikeys\s*:\s*)?(?:access_?key\s*=\s*["']?[^;\s"'<>]{8,}["']?\s*;\s*secret_?key\s*=\s*["']?[^;\s"'<>]{8,}["']?|secret_?key\s*=\s*["']?[^;\s"'<>]{8,}["']?\s*;\s*access_?key\s*=\s*["']?[^;\s"'<>]{8,}["']?)"#,
            )
            .unwrap(),
            "${1}accessKey=[REDACTED]; secretKey=[REDACTED]",
        ),
        (
            Regex::new(
                r#"(?i)\b(x-apikeys\s*:\s*(?:access_?key|secret_?key)\s*=\s*)["']?[^;\s"'<>]{8,}["']?"#,
            )
            .unwrap(),
            "${1}[REDACTED]",
        ),
        (
            Regex::new(
                r"(?i)\b(authorization|proxy-authorization)\s*:\s*(basic|ssws|apikey)\s+[A-Za-z0-9+/=._\-]{8,}",
            )
            .unwrap(),
            "$1: $2 [REDACTED]",
        ),
        (
            Regex::new(r"(?i)\b(bearer|splunk|apitoken|ssws|apikey)\s+[A-Za-z0-9._\-+/=!]{16,}")
                .unwrap(),
            "$1 [REDACTED]",
        ),
        (
            Regex::new(
                r#"(?i)\b(x-rftoken|x-goog-api-key|x-api-key|x-apikey|x-apikeys|x-vault-token|auth-key|x-auth-token)\s*[:=]\s*["']?[A-Za-z0-9._\-+/=!]{12,}["']?"#,
            )
            .unwrap(),
            "$1: [REDACTED]",
        ),
        (
            Regex::new(
                r#"(?i)((?:[?&#;]|%3f|%26|%23|%3b)(?:api_?key|key|access_?token|refresh_?token|auth_?token|id_?token|token|sig|client_?secret|secret_?key|private_?key|password|passwd)(?:=|%3d))[^\s"'<>&#]{12,}"#,
            )
            .unwrap(),
            "$1[REDACTED]",
        ),
        (
            Regex::new(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
                .unwrap(),
            "[REDACTED_JWT]",
        ),
        (
            Regex::new(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}").unwrap(),
            "[REDACTED_API_KEY]",
        ),
        (
            Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b")
                .unwrap(),
            "[REDACTED_GITHUB_TOKEN]",
        ),
        (
            Regex::new(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b").unwrap(),
            "[REDACTED_SLACK_TOKEN]",
        ),
        (
            Regex::new(r"\bhv[sb]\.[A-Za-z0-9_\-]{16,}\b").unwrap(),
            "[REDACTED_VAULT_TOKEN]",
        ),
        (
            Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
            "[REDACTED_AWS_KEY]",
        ),
        (
            Regex::new(
                r#"(?i)\b(aws_secret_access_key|aws_session_token)\s*[:=]\s*["']?[A-Za-z0-9/+=]{20,}["']?"#,
            )
            .unwrap(),
            "$1=[REDACTED]",
        ),
        (
            Regex::new(r"\bAIza[0-9A-Za-z\-_]{30,}").unwrap(),
            "[REDACTED_GEMINI_KEY]",
        ),
        (
            Regex::new(r"\bAQ\.[A-Za-z0-9_\-]{20,}").unwrap(),
            "[REDACTED_GEMINI_KEY]",
        ),
        (
            Regex::new(r"\b00D[A-Za-z0-9]{12,15}![A-Za-z0-9._\-+/=]{12,}").unwrap(),
            "[REDACTED_SF_SESSION]",
        ),
        (
            Regex::new(
                r#"(?i)\b((?:https?|postgres(?:ql)?|rediss?|mysql|mariadb|mongodb(?:\+srv)?|amqps?|ftps?|socks5h?|ldaps?)://[^:@/\s"'<>\{\}\[\],]+:)([^\s/?#"<>]+)(@)"#,
            )
            .unwrap(),
            "${1}[REDACTED]${3}",
        ),
        (
            Regex::new(
                r#"(?i)("(?:api_?key|access_?token|refresh_?token|client_?secret|secret_?key|private_?key|password|passwd|auth_?token|vault_?token|bearer_?token|session_?token|security_?token)"\s*:\s*")([^"\r\n]{8,})(")"#,
            )
            .unwrap(),
            "${1}[REDACTED]${3}",
        ),
    ]
});

fn redact_patterns_and_creds(input: &str) -> String {
    let mut out = std::borrow::Cow::Borrowed(input);
    for (re, rep) in SECRET_PATTERNS.iter() {
        if let std::borrow::Cow::Owned(replaced) = re.replace_all(&out, *rep) {
            out = std::borrow::Cow::Owned(replaced);
        }
    }
    let url_redacted = crate::settings_specs::redact_urls_in_text(&out);
    credentials::redact_embedded_credentials(&url_redacted)
}

fn parsed_url_has_unredacted_userinfo(parsed: &url::Url) -> bool {
    if parsed.username().is_empty() && parsed.password().is_none() {
        return false;
    }
    let user = parsed.username();
    let pass = parsed.password();
    let redacted_user_only =
        (user == "[REDACTED]" || user.eq_ignore_ascii_case("%5BREDACTED%5D")) && pass.is_none();
    let redacted_user_pass = credentials::is_single_safe_username(user)
        && pass.is_some_and(|p| p == "[REDACTED]" || p.eq_ignore_ascii_case("%5BREDACTED%5D"));
    !(redacted_user_only || redacted_user_pass)
}

fn is_whatwg_token_delim(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>')
}

fn is_whatwg_special_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("http")
        || scheme.eq_ignore_ascii_case("https")
        || scheme.eq_ignore_ascii_case("ftp")
        || scheme.eq_ignore_ascii_case("ftps")
        || scheme.eq_ignore_ascii_case("ws")
        || scheme.eq_ignore_ascii_case("wss")
}

/// Probe URL-like spans through real WHATWG + UTS #46 `url::Url::parse` so non-ASCII IDNA
/// mappings (`ſ`->`s`, `K`->`k`, `ﬃ`->`ffi`, `𝐚`->`a`), dot-segments (`/./`, `/../`), backslashes,
/// empty ports, and WHATWG userinfo cannot evade `redact_secrets` in audit logs or LLM egress.
fn redact_whatwg_url_tokens(input: &str) -> String {
    redact_whatwg_url_tokens_depth(input, 0)
}

fn redact_whatwg_url_tokens_depth(input: &str, depth: u8) -> String {
    if depth >= 2 || !input.contains(':') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut search_pos = 0;

    while let Some(rel_colon) = input[search_pos..].find(':') {
        let colon_idx = search_pos + rel_colon;
        search_pos = colon_idx + 1;

        let mut scheme_start = colon_idx;
        while scheme_start > cursor {
            let b = bytes[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        let scheme = &input[scheme_start..colon_idx];
        if !scheme
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic())
        {
            continue;
        }
        if scheme_start > 0
            && input[..scheme_start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            continue;
        }

        let after_colon = &input[colon_idx + 1..];
        let has_slash_after_colon = after_colon.starts_with("//")
            || after_colon.starts_with('/')
            || after_colon.starts_with('\\');
        let has_non_delim_after_colon = after_colon
            .chars()
            .next()
            .is_some_and(|c| !is_whatwg_token_delim(c));
        if !(has_slash_after_colon
            || (is_whatwg_special_scheme(scheme) && has_non_delim_after_colon))
        {
            continue;
        }

        let in_query = input[..scheme_start]
            .rsplit(is_whatwg_token_delim)
            .next()
            .is_some_and(|prefix| prefix.contains('?') || prefix.contains('#'));
        let auth_body_offset = after_colon
            .find(|c: char| !matches!(c, '/' | '\\'))
            .map_or(input.len(), |rel| colon_idx + 1 + rel);
        let mut span_end = input.len();
        let mut seen_auth_end = false;
        for (rel_idx, c) in input[colon_idx + 1..].char_indices() {
            let abs_idx = colon_idx + 1 + rel_idx;
            if is_whatwg_token_delim(c) {
                span_end = abs_idx;
                break;
            }
            if !seen_auth_end && abs_idx >= auth_body_offset {
                if matches!(c, '/' | '\\' | '?' | '#') {
                    seen_auth_end = true;
                } else if c == '&' && in_query {
                    let before_amp = &input[auth_body_offset..abs_idx];
                    let after_amp = &input[abs_idx + 1..];
                    if starts_with_query_param_key(after_amp)
                        && (before_amp.contains('@')
                            || is_complete_authority_host_before_amp(before_amp))
                    {
                        span_end = abs_idx;
                        break;
                    }
                }
            }
        }
        let trimmed = input[scheme_start..span_end].trim_end_matches([')', ']', ',', ';']);
        if trimmed.is_empty() {
            continue;
        }

        let Ok(mut parsed) = url::Url::parse(trimmed) else {
            continue;
        };

        let mut changed = false;
        let mut replacement = String::new();
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let mut host_probe = parsed.clone();
            let _ = host_probe.set_username("");
            let _ = host_probe.set_password(None);
            let probe_redacted = redact_patterns_and_creds(host_probe.as_str());
            if probe_redacted != host_probe.as_str() {
                replacement = probe_redacted;
                changed = true;
            }
        }
        if !changed {
            if parsed_url_has_unredacted_userinfo(&parsed) {
                let _ = parsed.set_username("[REDACTED]");
                let _ = parsed.set_password(None);
                changed = true;
            }
            let norm_str = parsed
                .as_str()
                .replace("%5BREDACTED%5D", "[REDACTED]")
                .replace("%5bredacted%5d", "[REDACTED]");
            let norm_redacted = redact_patterns_and_creds(&norm_str);
            if norm_redacted != norm_str {
                changed = true;
            }
            replacement = norm_redacted;
        }

        if changed {
            if replacement.contains(':') {
                replacement = redact_whatwg_url_tokens_depth(&replacement, depth + 1);
            }
            out.push_str(&input[cursor..scheme_start]);
            out.push_str(&replacement);
            cursor = scheme_start + trimmed.len();
            search_pos = cursor;
        }
    }

    if cursor == 0 {
        return input.to_string();
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_secrets_direct(input: &str) -> String {
    let pass1 = redact_patterns_and_creds(input);
    redact_whatwg_url_tokens(&pass1)
}

fn needs_unicode_evasion_normalization(ch: char) -> bool {
    credentials::is_forbidden_invisible_char(ch)
        || matches!(ch, '\u{FF01}'..='\u{FF5E}' | '\u{3002}' | '\u{FF61}')
}

fn normalize_for_secret_probe(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if credentials::is_forbidden_invisible_char(ch) {
            continue;
        }
        match ch {
            '\u{FF01}'..='\u{FF5E}' => {
                if let Some(ascii) = char::from_u32((ch as u32) - 0xFEE0) {
                    out.push(ascii);
                }
            }
            '\u{3002}' | '\u{FF61}' => out.push('.'),
            _ => out.push(ch),
        }
    }
    out
}

/// Redact API keys, Bearer/Basic/SSWS/ApiKey/JWT tokens, Slack/Teams webhooks, Tenable X-ApiKeys,
/// private keys, JSON secret pairs, and embedded URI credentials (`user:pass@` and `token@`).
pub fn redact_secrets(input: &str) -> String {
    if input.chars().any(needs_unicode_evasion_normalization) {
        let normalized = normalize_for_secret_probe(input);
        let redacted_norm = redact_secrets_direct(&normalized);
        if redacted_norm != normalized {
            return redacted_norm;
        }
    }
    redact_secrets_direct(input)
}

pub(crate) fn is_credential_lead_token(word: &str) -> bool {
    let trimmed = word
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '{' | ',' | '(' | '['))
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.ends_with(':') || trimmed.ends_with('=') {
        return true;
    }
    if trimmed.ends_with(';')
        && (trimmed.starts_with("accesskey=")
            || trimmed.starts_with("access_key=")
            || trimmed.starts_with("secretkey=")
            || trimmed.starts_with("secret_key="))
    {
        return true;
    }
    let clean = trimmed.trim_end_matches([':', '=', '"', '\'']);
    matches!(
        clean,
        "bearer"
            | "basic"
            | "splunk"
            | "apitoken"
            | "ssws"
            | "authorization"
            | "proxy-authorization"
            | "x-vault-token"
            | "auth-key"
            | "x-apikey"
            | "x-apikeys"
            | "x-api-key"
            | "x-rftoken"
            | "x-goog-api-key"
            | "x-auth-token"
            | "api_key"
            | "apikey"
            | "access_key"
            | "accesskey"
            | "access_token"
            | "accesstoken"
            | "refresh_token"
            | "refreshtoken"
            | "client_secret"
            | "clientsecret"
            | "secret_key"
            | "secretkey"
            | "private_key"
            | "privatekey"
            | "password"
            | "passwd"
            | "auth_token"
            | "authtoken"
            | "vault_token"
            | "vaulttoken"
            | "bearer_token"
            | "bearertoken"
            | "session_token"
            | "sessiontoken"
            | "security_token"
            | "securitytoken"
            | "aws_secret_access_key"
            | "aws_session_token"
    )
}
