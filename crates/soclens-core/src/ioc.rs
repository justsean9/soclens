use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::LazyLock;

static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b").unwrap()
});
static SHA256_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[0-9a-fA-F]{64}\b").unwrap());
static SHA1_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[0-9a-fA-F]{40}\b").unwrap());
static MD5_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[0-9a-fA-F]{32}\b").unwrap());
static CVE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bCVE-\d{4}-\d{4,7}\b").unwrap());
static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s"'<>]+"#).unwrap());
static ANY_SCHEME_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+"#).unwrap());
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b[a-zA-Z0-9._%+-]+@(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b",
    )
    .unwrap()
});
static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24})\b")
        .unwrap()
});

const NON_DOMAIN_TLDS: &[&str] = &[
    "exe", "dll", "ps1", "bat", "cmd", "sh", "py", "rs", "ts", "tsx", "js", "json", "jsonl", "log",
    "txt", "bin", "png", "jpg", "pdf", "zip", "csv", "yml", "yaml", "conf",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    Ipv4,
    Sha256,
    Sha1,
    Md5,
    Domain,
    Url,
    Cve,
    Email,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtractedIoc {
    pub value: String,
    pub kind: IocKind,
}

static HXXPS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)hxxps://").unwrap());
static HXXP_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)hxxp://").unwrap());

/// Refang common SOC defang notations (`hxxps://`, `[.]`, `(.)`, `[:]`, `(:)`, `[://]`, `(://)`, `[//]`, `(//)`, `[@]`, `(@)`).
pub fn refang_text(input: &str) -> String {
    let normalized = input
        .replace("[://]", "://")
        .replace("(://)", "://")
        .replace("[//]", "//")
        .replace("(//)", "//")
        .replace("[:]", ":")
        .replace("(:)", ":")
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[@]", "@")
        .replace("(@)", "@");
    let step1 = HXXPS_RE.replace_all(&normalized, "https://");
    HXXP_RE.replace_all(&step1, "http://").into_owned()
}

/// Defang a domain or URL safely for analyst notes & Slack/Discord sharing.
pub fn defang_indicator(input: &str) -> String {
    input
        .replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace('.', "[.]")
}

fn is_credentialed_token(raw_tok: &str) -> bool {
    // Check `[REDACTED` BEFORE trimming outer brackets so `[REDACTED]@host` never loses its leading `[`.
    if raw_tok.to_ascii_uppercase().contains("[REDACTED") {
        return true;
    }
    let tok = raw_tok.trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';'
        )
    });
    if tok.is_empty() {
        return false;
    }
    if let Some((_, after_sep)) = tok.split_once("://") {
        let auth_end = after_sep
            .find(['/', '\\', '?', '#'])
            .unwrap_or(after_sep.len());
        let authority = &after_sep[..auth_end];
        if authority.contains('@') || authority.to_ascii_lowercase().contains("%40") {
            return true;
        }
        return crate::redaction::redact_secrets(tok) != tok;
    }
    let lc = tok.to_ascii_lowercase();
    let at_pos = tok.rfind('@').or_else(|| lc.rfind("%40"));
    if let Some(pos) = at_pos {
        let before_at = &tok[..pos];
        let before_lc = before_at.to_ascii_lowercase();
        if before_at
            .chars()
            .any(|c| matches!(c, ':' | '/' | '\\' | '@'))
            || before_lc.contains("%3a")
            || before_lc.contains("%2f")
            || before_lc.contains("%5c")
            || before_lc.contains("%40")
        {
            return true;
        }
    }
    crate::redaction::redact_secrets(tok) != tok
}

fn is_in_spans(spans: &[(usize, usize)], start: usize, end: usize) -> bool {
    spans.iter().any(|&(s, e)| start >= s && end <= e)
}

fn collect_excluded_cred_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut in_tok = false;
    let mut start = 0;
    for (idx, c) in text.char_indices() {
        if c.is_whitespace() {
            if in_tok {
                if is_credentialed_token(&text[start..idx]) {
                    spans.push((start, idx));
                }
                in_tok = false;
            }
        } else if !in_tok {
            start = idx;
            in_tok = true;
        }
    }
    if in_tok && is_credentialed_token(&text[start..]) {
        spans.push((start, text.len()));
    }
    spans
}

/// Extract unique, classified IOCs from arbitrary text (redacting secrets first so hex API keys,
/// Bearer tokens, Vault tokens, and embedded credentials can never be extracted as standalone IOCs).
pub fn extract_iocs(raw: &str) -> Vec<ExtractedIoc> {
    let refanged = refang_text(raw);
    let text = crate::redaction::redact_secrets(&refanged);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut url_spans: Vec<(usize, usize)> = Vec::new();
    let mut non_http_url_spans: Vec<(usize, usize)> = Vec::new();
    let mut email_spans: Vec<(usize, usize)> = Vec::new();
    let excluded_cred_spans = collect_excluded_cred_spans(&text);

    for m in ANY_SCHEME_URL_RE.find_iter(&text) {
        let s = m.as_str();
        let is_http = s
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            || s.get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
        url_spans.push((m.start(), m.end()));
        if !is_http {
            non_http_url_spans.push((m.start(), m.end()));
        }
    }

    for m in URL_RE.find_iter(&text) {
        url_spans.push((m.start(), m.end()));
        if is_in_spans(&non_http_url_spans, m.start(), m.end())
            || is_in_spans(&excluded_cred_spans, m.start(), m.end())
        {
            continue;
        }
        let v = m
            .as_str()
            .trim_end_matches([',', '.', ';', ')'])
            .to_string();
        if seen.insert(("url", v.clone())) {
            out.push(ExtractedIoc {
                value: v,
                kind: IocKind::Url,
            });
        }
    }
    for m in EMAIL_RE.find_iter(&text) {
        if is_in_spans(&url_spans, m.start(), m.end())
            || is_in_spans(&excluded_cred_spans, m.start(), m.end())
        {
            continue;
        }
        // Never peel a password off `user:pass@host` or path-prefixed credential strings.
        if m.start() > 0 {
            let prev = text.as_bytes()[m.start() - 1];
            if matches!(prev, b':' | b'/' | b'\\' | b'@') {
                continue;
            }
        }
        let v = m.as_str().to_lowercase();
        if let Some((_, tld)) = v.rsplit_once('.') {
            if NON_DOMAIN_TLDS.contains(&tld) {
                continue;
            }
        }
        email_spans.push((m.start(), m.end()));
        if seen.insert(("email", v.clone())) {
            out.push(ExtractedIoc {
                value: v,
                kind: IocKind::Email,
            });
        }
    }
    for m in SHA256_RE.find_iter(&text) {
        if is_in_spans(&non_http_url_spans, m.start(), m.end())
            || is_in_spans(&excluded_cred_spans, m.start(), m.end())
        {
            continue;
        }
        let v = m.as_str().to_lowercase();
        if seen.insert(("hash", v.clone())) {
            out.push(ExtractedIoc {
                value: v,
                kind: IocKind::Sha256,
            });
        }
    }
    for m in SHA1_RE.find_iter(&text) {
        if is_in_spans(&non_http_url_spans, m.start(), m.end())
            || is_in_spans(&excluded_cred_spans, m.start(), m.end())
        {
            continue;
        }
        let v = m.as_str().to_lowercase();
        if seen.insert(("hash", v.clone())) {
            out.push(ExtractedIoc {
                value: v,
                kind: IocKind::Sha1,
            });
        }
    }
    for m in MD5_RE.find_iter(&text) {
        if is_in_spans(&non_http_url_spans, m.start(), m.end())
            || is_in_spans(&excluded_cred_spans, m.start(), m.end())
        {
            continue;
        }
        let v = m.as_str().to_lowercase();
        if seen.insert(("hash", v.clone())) {
            out.push(ExtractedIoc {
                value: v,
                kind: IocKind::Md5,
            });
        }
    }
    for m in CVE_RE.find_iter(&text) {
        if is_in_spans(&non_http_url_spans, m.start(), m.end())
            || is_in_spans(&excluded_cred_spans, m.start(), m.end())
        {
            continue;
        }
        let v = m.as_str().to_uppercase();
        if seen.insert(("cve", v.clone())) {
            out.push(ExtractedIoc {
                value: v,
                kind: IocKind::Cve,
            });
        }
    }
    for m in IPV4_RE.find_iter(&text) {
        if is_in_spans(&non_http_url_spans, m.start(), m.end())
            || is_in_spans(&excluded_cred_spans, m.start(), m.end())
        {
            continue;
        }
        let v = m.as_str().to_string();
        if seen.insert(("ip", v.clone())) {
            out.push(ExtractedIoc {
                value: v,
                kind: IocKind::Ipv4,
            });
        }
    }
    for m in DOMAIN_RE.find_iter(&text) {
        if is_in_spans(&email_spans, m.start(), m.end())
            || is_in_spans(&non_http_url_spans, m.start(), m.end())
            || is_in_spans(&excluded_cred_spans, m.start(), m.end())
        {
            continue;
        }
        let v = m.as_str().to_lowercase();
        if let Some((_, tld)) = v.rsplit_once('.') {
            if NON_DOMAIN_TLDS.contains(&tld) {
                continue;
            }
        }
        if seen.insert(("domain", v.clone())) {
            out.push(ExtractedIoc {
                value: v,
                kind: IocKind::Domain,
            });
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_refangs_iocs() {
        let sample =
            "Beacon to hxxps://bad[.]example/c2 from 203.0.113.42 via cmd.exe (CVE-2024-12345)";
        let iocs = extract_iocs(sample);
        assert!(iocs
            .iter()
            .any(|i| i.kind == IocKind::Url && i.value == "https://bad.example/c2"));
        assert!(iocs
            .iter()
            .any(|i| i.kind == IocKind::Ipv4 && i.value == "203.0.113.42"));
        assert!(iocs
            .iter()
            .any(|i| i.kind == IocKind::Cve && i.value == "CVE-2024-12345"));
        assert!(!iocs.iter().any(|i| i.value == "cmd.exe"));
    }

    #[test]
    fn extracts_emails_without_double_extracting_email_domain() {
        let sample = "Reported phish from Billing[@]Lookalike-Acme[.]example to ap-team@acme.example; link visited login-verify.example";
        let iocs = extract_iocs(sample);
        assert!(iocs
            .iter()
            .any(|i| i.kind == IocKind::Email && i.value == "billing@lookalike-acme.example"));
        assert!(iocs
            .iter()
            .any(|i| i.kind == IocKind::Email && i.value == "ap-team@acme.example"));
        assert!(iocs
            .iter()
            .any(|i| i.kind == IocKind::Domain && i.value == "login-verify.example"));
        assert!(!iocs
            .iter()
            .any(|i| i.kind == IocKind::Domain && i.value == "lookalike-acme.example"));
        assert!(!iocs
            .iter()
            .any(|i| i.kind == IocKind::Domain && i.value == "acme.example"));
    }

    #[test]
    fn extract_iocs_handles_multibyte_unicode_whitespace_without_panicking() {
        for ws in ['\u{00A0}', '\u{2002}', '\u{2003}', '\u{3000}'] {
            let valid = format!("Alert{ws}user@example.com{ws}done");
            let iocs = extract_iocs(&valid);
            assert!(
                iocs.iter()
                    .any(|i| i.kind == IocKind::Email && i.value == "user@example.com"),
                "expected valid email extracted after U+{:04X}",
                ws as u32
            );

            let cred_pw = "MultiByteCred987654";
            let cred = format!("Alert{ws}alice:{cred_pw}@example.com");
            let cred_iocs = extract_iocs(&cred);
            assert!(
                !cred_iocs.iter().any(|i| i.value.contains(cred_pw)),
                "must never extract password from colon-credential after U+{:04X}: {cred_iocs:?}",
                ws as u32
            );
        }

        assert_eq!(
            refang_text("hxxps(:)(//)phish(.)example/login?u=a(@)b(.)example"),
            "https://phish.example/login?u=a@b.example"
        );

        // Percent-encoded and punctuation-delimited path/protocol-relative credentials must
        // never be peeled off as standalone emails.
        let cred_pw = "PctOrPathCred987654";
        for bad in [
            format!("Alert //alice!{cred_pw}@example.com"),
            format!("Alert foo/bar!{cred_pw}@example.com"),
            format!("Alert alice%3A{cred_pw}@example.com"),
            format!("Alert https%3A%2F%2Falice%3A{cred_pw}@example.com"),
            format!("Alert alice:{cred_pw}.example@host.example"),
            format!("{}://alice:{cred_pw}.example@host.example/login", "https"),
            format!("Alert alice:{cred_pw}.example@1.1.1.1"),
            format!("Alert alice:{cred_pw}.example!@host.example"),
            format!("Alert alice:{cred_pw}.example@b\u{00FC}cher.example"),
            format!("Alert alice:{cred_pw}.example%40host.example"),
            format!("Alert alice:{cred_pw}.example@localhost"),
            format!("alice:{cred_pw}@internal.example"),
            format!("alice:{cred_pw}@1.1.1.1"),
            format!(":{cred_pw}@internal.example/0123456789abcdef0123456789abcdef"),
            "[REDACTED]@internal.example".to_string(),
            "([REDACTED]@10.0.0.5)".to_string(),
            "ftp://internal.example/redirect?u=https://internal.example/admin".to_string(),
            "postgres://db.example/app?sslrootcert=https://internal.example/ca".to_string(),
        ] {
            let iocs = extract_iocs(&bad);
            assert!(
                iocs.is_empty(),
                "must extract zero IOCs from credentialed/non-HTTP token `{bad}`: {iocs:?}"
            );
        }
        // Normal URL with email in query string is NOT excluded.
        let benign = extract_iocs("https://example.com/login?email=bob@example.com");
        assert!(benign.iter().any(|i| i.kind == IocKind::Url
            && i.value == "https://example.com/login?email=bob@example.com"));

        // M-1: Hex passwords/API keys, Bearer hex tokens, and Vault tokens must never be
        // extracted as standalone MD5/SHA256/Domain IOCs.
        let hex32 = "0123456789abcdef0123456789abcdef";
        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let vault_tok = ["hvs.", "CAESIG1234567890abcdefgh"].concat();
        for (idx, secret_sample) in [
            format!("{}://alice:{hex32}@internal.example/api", "https"),
            format!("https://api.example.com/v1?api_key={hex64}"),
            format!("Authorization: Bearer {hex64}"),
            format!("VAULT_TOKEN={vault_tok}"),
        ]
        .into_iter()
        .enumerate()
        {
            let extracted = extract_iocs(&secret_sample);
            assert!(
                extracted.is_empty(),
                "must never extract IOCs from secret-bearing sample #{idx}: count={}",
                extracted.len()
            );
        }
    }
}
