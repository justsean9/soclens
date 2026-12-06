use regex::Regex;
use std::sync::LazyLock;

const MIN_TAIL_BYTES: usize = 512;
const MAX_TOKEN_HOLD_BYTES: usize = 8 * 1024;
const MAX_PEM_HOLD_BYTES: usize = 32 * 1024;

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
                r"(?i)\b(authorization|proxy-authorization)\s*:\s*(basic)\s+[A-Za-z0-9+/=._\-]{8,}",
            )
            .unwrap(),
            "$1: $2 [REDACTED]",
        ),
        (
            Regex::new(r"(?i)\b(bearer|splunk|apitoken)\s+[A-Za-z0-9._\-+/=]{16,}").unwrap(),
            "$1 [REDACTED]",
        ),
        (
            Regex::new(
                r#"(?i)\b(x-rftoken|x-goog-api-key|x-api-key|x-apikey|x-vault-token|auth-key|x-auth-token)\s*[:=]\s*["']?[A-Za-z0-9._\-+/=]{12,}["']?"#,
            )
            .unwrap(),
            "$1: [REDACTED]",
        ),
        (
            Regex::new(r#"(?i)([?&](?:api_?key|key|access_?token|token)=)[^&\s"'<>]{12,}"#)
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
            Regex::new(
                r"(?i)\b((?:https?|postgres(?:ql)?|rediss?|mysql|mariadb|mongodb(?:\+srv)?|amqps?|ftps?|socks5h?|ldaps?)://[^:@/\s]+:)([^\s/?#]+)(@)",
            )
            .unwrap(),
            "${1}[REDACTED]${3}",
        ),
        (
            Regex::new(
                r#"(?i)("(?:api_?key|access_?token|refresh_?token|client_?secret|secret_?key|private_?key|password|passwd|auth_?token|vault_?token|bearer_?token|session_?token)"\s*:\s*")([^"\r\n]{8,})(")"#,
            )
            .unwrap(),
            "${1}[REDACTED]${3}",
        ),
    ]
});

/// Redact API keys, Bearer/Basic/JWT tokens, private keys, JSON secret pairs, and URI credentials.
pub fn redact_secrets(input: &str) -> String {
    let mut out = input.to_string();
    for (re, rep) in SECRET_PATTERNS.iter() {
        out = re.replace_all(&out, *rep).to_string();
    }
    out
}

fn is_credential_lead_token(word: &str) -> bool {
    let trimmed = word
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '{' | ',' | '(' | '['))
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.ends_with(':') || trimmed.ends_with('=') {
        return true;
    }
    let clean = trimmed.trim_end_matches([':', '=', '"', '\'']);
    matches!(
        clean,
        "bearer"
            | "basic"
            | "splunk"
            | "apitoken"
            | "authorization"
            | "proxy-authorization"
            | "x-vault-token"
            | "auth-key"
            | "x-apikey"
            | "x-api-key"
            | "x-rftoken"
            | "x-goog-api-key"
            | "x-auth-token"
            | "api_key"
            | "apikey"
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
            | "aws_secret_access_key"
            | "aws_session_token"
    )
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Find a safe UTF-8 emission boundary `<= max_split` that ends on whitespace and
/// does not split inside a credential header, scheme prefix, JSON/env secret key-value pair,
/// or private-key PEM header.
fn find_token_safe_split(text: &str, max_split: usize) -> usize {
    let mut split = floor_char_boundary(text, max_split);
    while split > 0 {
        let prefix = &text[..split];
        let Some(ws_pos) = prefix.rfind(|c: char| c.is_whitespace()) else {
            return 0;
        };
        let ws_end = ws_pos + prefix[ws_pos..].chars().next().map_or(1, char::len_utf8);
        let before_ws = &text[..ws_pos];
        let prev_word = before_ws
            .rsplit(|c: char| c.is_whitespace())
            .next()
            .unwrap_or("");
        let next_word = text[ws_end..].split_whitespace().next().unwrap_or("");
        let next_starts_delimiter = next_word.starts_with(':') || next_word.starts_with('=');
        if is_credential_lead_token(prev_word)
            || next_starts_delimiter
            || prev_word.contains("-----BEGIN")
        {
            split = ws_pos;
            continue;
        }
        return ws_end;
    }
    0
}

/// Locate completed and unclosed **private key** PEM blocks.
/// Non-private-key PEM blocks (such as certificates or public keys) are ignored so large
/// certificates stream through cleanly without stalling.
fn find_private_key_pem_blocks(text: &str) -> (Vec<(usize, usize)>, Option<usize>) {
    let mut completed = Vec::new();
    let mut search_from = 0;
    while let Some(rel) = text[search_from..].find("-----BEGIN ") {
        let start = search_from + rel;
        let rest = &text[start..];
        let after_begin = &rest[11..];

        let header_close = after_begin.find("-----");
        let newline_pos = after_begin.find('\n');
        match (header_close, newline_pos) {
            (Some(close_rel), _) if newline_pos.is_none_or(|nl| close_rel < nl) => {
                let header_label = &after_begin[..close_rel];
                let header_end = start + 11 + close_rel + 5;
                if !header_label.contains("PRIVATE KEY") {
                    search_from = header_end;
                    continue;
                }
                if let Some(end_rel) = rest[11 + close_rel + 5..].find("-----END ") {
                    let end_marker_start = start + 11 + close_rel + 5 + end_rel;
                    if let Some(end_close_rel) = text[end_marker_start + 9..].find("-----") {
                        let end = end_marker_start + 9 + end_close_rel + 5;
                        completed.push((start, end));
                        search_from = end;
                        continue;
                    }
                }
                return (completed, Some(start));
            }
            (_, Some(nl)) => {
                // Malformed line with newline before closing dashes: not a valid PEM header.
                search_from = start + 11 + nl + 1;
                continue;
            }
            _ => {
                // Header line still streaming: hold until we know whether it is a PRIVATE KEY.
                return (completed, Some(start));
            }
        }
    }
    (completed, None)
}

fn find_unclosed_private_key_pem_start(text: &str) -> Option<usize> {
    find_private_key_pem_blocks(text).1
}

/// Stateful streaming redactor that holds raw unemitted tail bytes in a token-aware
/// window (>= 512 bytes) and tracks private-key PEM block state so long JWTs, Entra tokens,
/// JSON/env secrets, and multi-line private keys cannot leak across arbitrary chunk boundaries.
pub struct StreamingSecretRedactor {
    raw_buffer: String,
    tail_bytes: usize,
    discarded_pem: bool,
    discarding_oversized_token: bool,
}

impl Default for StreamingSecretRedactor {
    fn default() -> Self {
        Self::new(MIN_TAIL_BYTES)
    }
}

impl StreamingSecretRedactor {
    pub fn new(tail_bytes: usize) -> Self {
        Self {
            raw_buffer: String::new(),
            tail_bytes: tail_bytes.max(MIN_TAIL_BYTES),
            discarded_pem: false,
            discarding_oversized_token: false,
        }
    }

    pub fn push(&mut self, chunk: &str) -> String {
        self.raw_buffer.push_str(chunk);

        if self.discarded_pem {
            if let Some(end_start) = self.raw_buffer.find("-----END ") {
                if let Some(rel_end) = self.raw_buffer[end_start + 9..].find("-----") {
                    let after = end_start + 9 + rel_end + 5;
                    self.raw_buffer = self.raw_buffer[after..].to_string();
                    self.discarded_pem = false;
                }
            }
            if self.discarded_pem {
                if self.raw_buffer.len() > 64 {
                    let keep = floor_char_boundary(&self.raw_buffer, self.raw_buffer.len() - 64);
                    self.raw_buffer = self.raw_buffer[keep..].to_string();
                }
                return String::new();
            }
        }

        if self.discarding_oversized_token {
            if let Some(ws_pos) = self.raw_buffer.find(|c: char| c.is_whitespace()) {
                self.raw_buffer = self.raw_buffer[ws_pos..].to_string();
                self.discarding_oversized_token = false;
            } else {
                self.raw_buffer.clear();
                return String::new();
            }
        }

        // Never emit across an unclosed private-key PEM block or split a completed private-key PEM block.
        let (completed_pems, unclosed_pem) = find_private_key_pem_blocks(&self.raw_buffer);
        if let Some(begin_pos) = unclosed_pem {
            let emit_prefix = if begin_pos > 0 {
                let mut safe_idx = find_token_safe_split(&self.raw_buffer, begin_pos);
                for &(pem_start, pem_end) in &completed_pems {
                    if pem_start < safe_idx && safe_idx < pem_end {
                        safe_idx = pem_end.min(begin_pos);
                        break;
                    }
                }
                if safe_idx > 0 {
                    let raw_out = self.raw_buffer[..safe_idx].to_string();
                    self.raw_buffer = self.raw_buffer[safe_idx..].to_string();
                    redact_secrets(&raw_out)
                } else {
                    String::new()
                }
            } else {
                String::new()
            };

            if self.raw_buffer.len() > MAX_PEM_HOLD_BYTES {
                let keep =
                    floor_char_boundary(&self.raw_buffer, self.raw_buffer.len().saturating_sub(64));
                self.raw_buffer = self.raw_buffer[keep..].to_string();
                self.discarded_pem = true;
                let mut combined = emit_prefix;
                combined.push_str("[REDACTED_PRIVATE_KEY]");
                return combined;
            }
            return emit_prefix;
        }

        if self.raw_buffer.len() <= self.tail_bytes {
            return String::new();
        }

        let target_split =
            floor_char_boundary(&self.raw_buffer, self.raw_buffer.len() - self.tail_bytes);
        let mut safe_split = find_token_safe_split(&self.raw_buffer, target_split);
        for &(pem_start, pem_end) in &completed_pems {
            if pem_start < safe_split && safe_split < pem_end {
                safe_split = pem_end;
                break;
            }
        }

        if safe_split > 0 && self.raw_buffer.len() - safe_split <= MAX_TOKEN_HOLD_BYTES {
            let raw_prefix = self.raw_buffer[..safe_split].to_string();
            self.raw_buffer = self.raw_buffer[safe_split..].to_string();
            return redact_secrets(&raw_prefix);
        }

        if self.raw_buffer.len() <= MAX_TOKEN_HOLD_BYTES {
            return String::new();
        }

        // Token exceeded MAX_TOKEN_HOLD_BYTES without whitespace: bound memory fail-closed.
        let redacted_all = redact_secrets(&self.raw_buffer);
        let lower = self.raw_buffer.to_ascii_lowercase();
        if redacted_all != self.raw_buffer
            || lower.contains("eyj")
            || lower.contains("bearer ")
            || lower.contains("basic ")
            || lower.contains("password")
            || lower.contains("secret")
            || lower.contains("token")
            || self.raw_buffer.contains("://")
        {
            self.raw_buffer.clear();
            self.discarding_oversized_token = true;
            return "[REDACTED]".to_string();
        }

        let raw_prefix = self.raw_buffer[..target_split].to_string();
        self.raw_buffer = self.raw_buffer[target_split..].to_string();
        redact_secrets(&raw_prefix)
    }

    pub fn finish(&mut self) -> String {
        if self.discarded_pem || self.discarding_oversized_token {
            self.raw_buffer.clear();
            self.discarded_pem = false;
            self.discarding_oversized_token = false;
            return String::new();
        }
        let mut out = redact_secrets(&self.raw_buffer);
        if let Some(begin_pos) = find_unclosed_private_key_pem_start(&out) {
            out.truncate(begin_pos);
            out.push_str("[REDACTED_PRIVATE_KEY]");
        }
        self.raw_buffer.clear();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_pem_pair(label: &str) -> (String, String) {
        let dashes = "-".repeat(5);
        (
            format!("{dashes}BEGIN {label}{dashes}"),
            format!("{dashes}END {label}{dashes}"),
        )
    }

    #[test]
    fn redacts_tokens_and_streaming_chunks() {
        let mut redactor = StreamingSecretRedactor::new(32);
        let mut collected = String::new();
        let tok = ["super_secret_", "token_1234567890abcd"].concat();
        let secret = format!("Authorization: Bearer {tok} and done");
        for chunk in secret.as_bytes().chunks(7) {
            let part = std::str::from_utf8(chunk).unwrap();
            collected.push_str(&redactor.push(part));
        }
        collected.push_str(&redactor.finish());
        assert!(!collected.contains(&tok));
        assert!(collected.contains("[REDACTED]"));
    }

    #[test]
    fn redacts_expanded_secret_formats_and_at_in_uri_password() {
        let jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFuYWx5c3QifQ",
            ["SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_", "adQssw5c"].concat()
        );
        let slack = ["xoxb-", "1234567890-1234567890123-abcdefghij"].concat();
        let vault = ["hvs.", "CAESIG1234567890abcdefghij"].concat();
        let gh_pat = ["github_pat_", "11AAAAAA0123456789abcdef_XYZ"].concat();
        let aws_temp = ["ASIA", "IOSFODNN7EXAMPLE"].concat();
        let basic_val = ["dXNlcjpz", "dXBlcnNlY3JldA=="].concat();
        let basic = format!("Authorization: Basic {basic_val}");
        let uri_pass_tail = "ssw0rd123";
        let uri_https = format!(
            "https://svc_user:P@{uri_pass_tail}@proxy.example.com:8080/api and bob@example.com"
        );
        let uri_redis = [
            "redis://default:",
            "SuperRedisSecret99",
            "@cache.example.com:6379",
        ]
        .concat();
        let json_secret = ["very_secret_", "oauth_value_12345"].concat();
        let json_pair = format!(r#"{{"client_secret": "{json_secret}"}}"#);
        let vt_val = ["vt_", "canary_1234567890"].concat();
        let ak_val = ["ak_", "canary_1234567890"].concat();
        let xk_val = ["xk_", "canary_1234567890"].concat();
        let headers = format!("X-Vault-Token: {vt_val}\nAuth-Key: {ak_val}\nx-apikey: {xk_val}");

        let combined = format!(
            "{jwt}\n{slack}\n{vault}\n{gh_pat}\n{aws_temp}\n{basic}\n{uri_https}\n{uri_redis}\n{json_pair}\n{headers}"
        );
        let redacted = redact_secrets(&combined);

        for canary in [
            "adQssw5c",
            "abcdefghij",
            "CAESIG1234567890",
            "11AAAAAA0123456789abcdef",
            "IOSFODNN7EXAMPLE",
            basic_val.as_str(),
            uri_pass_tail,
            "SuperRedisSecret99",
            json_secret.as_str(),
            vt_val.as_str(),
            ak_val.as_str(),
            xk_val.as_str(),
        ] {
            assert!(
                !redacted.contains(canary),
                "canary '{canary}' leaked in: {redacted}"
            );
        }
        assert!(
            redacted.contains("bob@example.com"),
            "trailing email must not be eaten by URI redaction: {redacted}"
        );
    }

    #[test]
    fn streaming_redactor_blocks_long_jwt_multiline_pem_and_spaced_key_values_on_one_byte_chunks() {
        let padding = "Prefix text before secret. ".repeat(30);
        let long_payload = "eyJ".to_string() + &"A".repeat(700);
        let long_sig = "B".repeat(400);
        let jwt = format!("eyJhbGciOiJSUzI1NiJ9.{long_payload}.{long_sig}");
        let (pem_begin, pem_end) = synthetic_pem_pair("RSA PRIVATE KEY");
        let pem_line = ["MIIEvgIBADAN", "BgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7\n"].concat();
        let pem_body = pem_line.repeat(25);
        let pem = format!("{pem_begin}\n{pem_body}{pem_end}");
        let long_json_pass = "P".repeat(600);
        let spaced_json = format!(r#"{{"password" : "{long_json_pass}"}}"#);
        let long_aws_tok = "Q".repeat(600);
        let spaced_env = format!("aws_session_token = {long_aws_tok}");
        let full = format!(
            "{padding}Authorization: Bearer {jwt}\n{pem}\n{spaced_json}\n{spaced_env}\nTrailing safe text."
        );

        let mut redactor = StreamingSecretRedactor::default();
        let mut emitted = String::new();
        for b in full.as_bytes() {
            let s = std::str::from_utf8(std::slice::from_ref(b)).unwrap();
            let piece = redactor.push(s);
            assert!(
                !piece.contains("MIIEvgIBADAN"),
                "PEM body leaked during streaming!"
            );
            assert!(
                !piece.contains(&"A".repeat(40)),
                "Long JWT leaked during streaming!"
            );
            assert!(
                !piece.contains(&"P".repeat(40)),
                "Spaced JSON password leaked during streaming!"
            );
            assert!(
                !piece.contains(&"Q".repeat(40)),
                "Spaced env token leaked during streaming!"
            );
            emitted.push_str(&piece);
        }
        emitted.push_str(&redactor.finish());
        assert!(!emitted.contains("MIIEvgIBADAN"));
        assert!(!emitted.contains(&"A".repeat(40)));
        assert!(!emitted.contains(&"B".repeat(40)));
        assert!(!emitted.contains(&"P".repeat(40)));
        assert!(!emitted.contains(&"Q".repeat(40)));
        assert!(emitted.contains("[REDACTED]"));
        assert!(emitted.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(emitted.contains("Trailing safe text."));
    }

    #[test]
    fn streaming_redactor_handles_truncated_pem_and_large_non_private_certificate() {
        let (pem_begin, _) = synthetic_pem_pair("PRIVATE KEY");
        let body_part = ["MIIEvQIBADAN", "BgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"].concat();
        let mut redactor = StreamingSecretRedactor::default();
        let mut out = String::new();
        out.push_str(&redactor.push(&format!("Header text\n{pem_begin}\n")));
        out.push_str(&redactor.push(&body_part));
        out.push_str(&redactor.finish());
        assert!(!out.contains("MIIEvQIBADAN"));
        assert!(out.contains("[REDACTED_PRIVATE_KEY]"));

        // Non-private-key PEM certificate > 32 KiB must NOT stall streaming or eat subsequent text.
        let (cert_begin, cert_end) = synthetic_pem_pair("CERTIFICATE");
        let cert_body = format!("{}\n", "C".repeat(64)).repeat(600);
        let cert_stream = format!("{cert_begin}\n{cert_body}{cert_end}\nAfterCertificateMarker");
        let mut cert_redactor = StreamingSecretRedactor::default();
        let mut cert_out = String::new();
        for chunk in cert_stream.as_bytes().chunks(512) {
            cert_out.push_str(&cert_redactor.push(std::str::from_utf8(chunk).unwrap()));
        }
        cert_out.push_str(&cert_redactor.finish());
        assert!(
            cert_out.contains("AfterCertificateMarker"),
            "large non-private-key certificate must not stall streaming"
        );
        assert!(!cert_out.contains("[REDACTED_PRIVATE_KEY]"));
    }
}
