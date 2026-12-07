use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

const SAFE_DOMAIN_SUFFIXES: &[&str] = &[
    ".example",
    ".example.com",
    ".example.org",
    ".example.net",
    ".example.test",
    ".test",
    ".local",
    ".invalid",
    ".internal",
    ".localhost",
    ".corp",
    ".contoso.com",
    ".fabrikam.com",
    ".acme.com",
];

const ALLOWED_TEST_DOMAINS: &[&str] = &[
    "localhost",
    "example.com",
    "example.org",
    "example.net",
    "example.test",
    "acme.com",
    "contoso.com",
    "fabrikam.com",
    "evil.com",
    "test.com",
    "demo.com",
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "crates.io",
    "docs.rs",
    "rust-lang.org",
    "login.microsoftonline.com",
    "graph.microsoft.com",
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.recordedfuture.com",
    "api.akeyless.io",
    "www.virustotal.com",
    "api.abuseipdb.com",
    "internetdb.shodan.io",
];

const SAFE_TEST_PLACEHOLDER_USERS: &[&str] =
    &["alice", "bob", "user", "analyst", "example", "test", "demo"];

const FORBIDDEN_FILENAMES: &[&str] = &[
    "apikey.key",
    ".settings.key",
    ".soclens_settings.key",
    "settings.json",
    ".env",
    "brands.csv",
    "watchlist.csv",
];

const ALLOWED_ENV_TEMPLATES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

const FORBIDDEN_SUFFIXES: &[&str] = &[
    ".key", ".pem", ".p12", ".pfx", ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3",
];

static SECRET_RULES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        (
            "OpenAI / Anthropic API key",
            Regex::new(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}").unwrap(),
        ),
        (
            "GitHub personal/app token",
            Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{22,})\b").unwrap(),
        ),
        (
            "AWS access key",
            Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
        ),
        (
            "Google / Gemini API key",
            Regex::new(r"\bAIza[0-9A-Za-z\-_]{30,}").unwrap(),
        ),
        (
            "Slack API token",
            Regex::new(r"\bxox[baprs]-[A-Za-z0-9\-]{12,}\b").unwrap(),
        ),
        (
            "HashiCorp Vault token",
            Regex::new(r"\bhv[sb]\.[A-Za-z0-9_\-]{18,}\b").unwrap(),
        ),
        (
            "Private key header",
            Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").unwrap(),
        ),
    ]
});

static URI_CRED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:https?|postgres(?:ql)?|rediss?|mysql|mariadb|mongodb(?:\+srv)?|amqps?|ftps?)://[^:@/\s]+:([^@\s/]{4,})@([A-Za-z0-9.\-\[\]:]+)",
    )
    .unwrap()
});

const URI_DOC_PLACEHOLDER_PASSWORDS: &[&str] = &[
    "pass",
    "password",
    "secret",
    "demo-pass",
    "changeme",
    "redacted",
    "example",
];

fn is_rfc2606_doc_host(raw_host: &str) -> bool {
    let host = raw_host
        .split(':')
        .next()
        .unwrap_or(raw_host)
        .to_ascii_lowercase();
    matches!(
        host.as_str(),
        "example.com" | "example.org" | "example.net" | "example.test"
    ) || host.ends_with(".example")
        || host.ends_with(".example.com")
        || host.ends_with(".example.org")
        || host.ends_with(".example.net")
        || host.ends_with(".example.test")
}

static HOST_USER_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:/home/|/Users/|(?i)C:\\Users\\)([A-Za-z0-9._-]+)[/\\]").unwrap()
});

static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|edu|gov|mil|int|io|ai|co|dev|app|cloud|info|biz|me|us|uk|ca|de|fr|au|jp|nl|se|ch|xyz|tech|online|site|security|lan))\b").unwrap()
});

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct LeakFinding {
    pub path: String,
    pub rule: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    Tracked,
    Staged,
}

fn is_forbidden_filename(rel: &str) -> Option<String> {
    let name = Path::new(rel).file_name().and_then(|s| s.to_str())?;
    let lower_name = name.to_lowercase();
    let is_forbidden_env = lower_name == ".env"
        || (lower_name.starts_with(".env.")
            && !ALLOWED_ENV_TEMPLATES.contains(&lower_name.as_str()));
    if is_forbidden_env
        || FORBIDDEN_FILENAMES.contains(&lower_name.as_str())
        || FORBIDDEN_SUFFIXES.iter().any(|s| lower_name.ends_with(s))
    {
        return Some(name.to_string());
    }
    None
}

fn line_number_at(content: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(content.len());
    content.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

pub fn scan_repository(repo_root: &Path, mode: ScanMode) -> Result<Vec<LeakFinding>, String> {
    let args = match mode {
        ScanMode::Tracked => vec![
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ],
        ScanMode::Staged => vec![
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMR",
            "-z",
        ],
    };

    let output = Command::new("git")
        .args(args)
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed to invoke git: {e}"))?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).to_string());
    }

    let denylist = load_denylist(repo_root);
    let mut findings = Vec::new();

    for raw_path in output.stdout.split(|&b| b == 0) {
        if raw_path.is_empty() {
            continue;
        }
        let rel = String::from_utf8_lossy(raw_path).to_string();
        if let Some(name) = is_forbidden_filename(&rel) {
            findings.push(LeakFinding {
                path: rel.clone(),
                rule: "forbidden_sensitive_file".into(),
                detail: format!("Sensitive runtime file '{name}' must not be committed."),
            });
            continue;
        }

        let full_path = repo_root.join(&rel);
        if !full_path.is_file() {
            continue;
        }
        let Ok(bytes) = std::fs::read(&full_path) else {
            continue;
        };
        if bytes.contains(&0) {
            continue;
        }
        let content = String::from_utf8_lossy(&bytes);
        scan_text_content(&rel, &content, &denylist, &mut findings);
    }

    Ok(findings)
}

/// Scan files and added lines within a git diff range (e.g. `origin/main...HEAD`).
pub fn scan_diff_range(repo_root: &Path, diff_range: &str) -> Result<Vec<LeakFinding>, String> {
    let range = diff_range.trim();
    if range.is_empty()
        || range.starts_with('-')
        || range.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Invalid git diff range specification.".into());
    }

    let names_out = Command::new("git")
        .args([
            "diff",
            "--name-only",
            "--diff-filter=ACMR",
            "-z",
            range,
            "--",
        ])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed to invoke git diff --name-only: {e}"))?;
    if !names_out.status.success() {
        return Err(String::from_utf8_lossy(&names_out.stderr).to_string());
    }

    let patch_out = Command::new("git")
        .args(["diff", "--unified=0", "--no-color", range, "--"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed to invoke git diff: {e}"))?;
    if !patch_out.status.success() {
        return Err(String::from_utf8_lossy(&patch_out.stderr).to_string());
    }

    let denylist = load_denylist(repo_root);
    let mut findings = Vec::new();
    let mut seen: HashSet<LeakFinding> = HashSet::new();
    let mut push_unique = |f: LeakFinding| {
        if seen.insert(f.clone()) {
            findings.push(f);
        }
    };

    for raw_path in names_out.stdout.split(|&b| b == 0) {
        if raw_path.is_empty() {
            continue;
        }
        let rel = String::from_utf8_lossy(raw_path).to_string();
        if let Some(name) = is_forbidden_filename(&rel) {
            push_unique(LeakFinding {
                path: rel,
                rule: "forbidden_sensitive_file".into(),
                detail: format!("Sensitive runtime file '{name}' must not be committed."),
            });
        }
    }

    let patch_text = String::from_utf8_lossy(&patch_out.stdout);
    let mut current_file: Option<String> = None;
    let mut added_buf = String::new();
    let flush = |file_opt: &Option<String>,
                 buf: &mut String,
                 denylist: &[String],
                 out: &mut Vec<LeakFinding>,
                 seen_set: &mut HashSet<LeakFinding>| {
        if let Some(ref rel) = file_opt {
            if !buf.is_empty() {
                let mut local = Vec::new();
                scan_text_content(rel, buf, denylist, &mut local);
                for f in local {
                    if seen_set.insert(f.clone()) {
                        out.push(f);
                    }
                }
            }
        }
        buf.clear();
    };

    for line in patch_text.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            flush(
                &current_file,
                &mut added_buf,
                &denylist,
                &mut findings,
                &mut seen,
            );
            current_file = Some(rest.to_string());
        } else if line.starts_with("+++ /dev/null") {
            flush(
                &current_file,
                &mut added_buf,
                &denylist,
                &mut findings,
                &mut seen,
            );
            current_file = None;
        } else if let Some(added) = line.strip_prefix('+') {
            if !line.starts_with("+++") {
                added_buf.push_str(added);
                added_buf.push('\n');
            }
        }
    }
    flush(
        &current_file,
        &mut added_buf,
        &denylist,
        &mut findings,
        &mut seen,
    );

    Ok(findings)
}

fn check_test_domains(rel_path: &str, test_slice: &str, findings: &mut Vec<LeakFinding>) {
    let allowed: HashSet<&str> = ALLOWED_TEST_DOMAINS.iter().copied().collect();
    for cap in DOMAIN_RE.captures_iter(test_slice) {
        let dom = cap[1].to_lowercase();
        if SAFE_DOMAIN_SUFFIXES.iter().any(|s| dom.ends_with(s)) || allowed.contains(dom.as_str()) {
            continue;
        }
        if dom.ends_with(".rs")
            || dom.ends_with(".ts")
            || dom.ends_with(".tsx")
            || dom.ends_with(".json")
        {
            continue;
        }
        findings.push(LeakFinding {
            path: rel_path.to_string(),
            rule: "non_rfc2606_test_domain".into(),
            detail: format!("Test file domain '{dom}' is not RFC 2606 or allowlisted."),
        });
    }
}

pub fn scan_text_content(
    rel_path: &str,
    content: &str,
    denylist: &[String],
    findings: &mut Vec<LeakFinding>,
) {
    let is_scanner_self = rel_path.ends_with("leak_scanner.rs")
        || rel_path.ends_with("redaction.rs")
        || rel_path.ends_with("architecture.rs");

    let is_test_file = rel_path.contains("/tests/")
        || rel_path.contains("/test/")
        || rel_path.ends_with("_tests.rs")
        || rel_path.ends_with(".test.ts")
        || rel_path.ends_with(".test.tsx");
    let rust_cfg_test_offset = if rel_path.ends_with(".rs") {
        content.find("#[cfg(test)]")
    } else {
        None
    };

    if !is_scanner_self {
        for (rule_name, re) in SECRET_RULES.iter() {
            if let Some(m) = re.find(content) {
                let line_no = line_number_at(content, m.start());
                findings.push(LeakFinding {
                    path: rel_path.to_string(),
                    rule: (*rule_name).to_string(),
                    detail: format!("Matched secret pattern at line {line_no} (content redacted)."),
                });
            }
        }
        for cap in URI_CRED_RE.captures_iter(content) {
            let m = cap.get(0).unwrap();
            let pass = cap[1].to_ascii_lowercase();
            let host = &cap[2];
            let in_test_ctx =
                is_test_file || rust_cfg_test_offset.is_some_and(|off| m.start() >= off);
            let is_placeholder_pass = URI_DOC_PLACEHOLDER_PASSWORDS.contains(&pass.as_str())
                || pass.contains('{')
                || pass.contains('}')
                || pass.contains('<')
                || pass.contains('>');
            if is_rfc2606_doc_host(host) && (in_test_ctx || is_placeholder_pass) {
                continue;
            }
            let line_no = line_number_at(content, m.start());
            findings.push(LeakFinding {
                path: rel_path.to_string(),
                rule: "URI embedded credentials".into(),
                detail: format!("Matched secret pattern at line {line_no} (content redacted)."),
            });
            break;
        }
    }

    if !is_scanner_self {
        for cap in HOST_USER_PATH_RE.captures_iter(content) {
            let user = cap[1].to_ascii_lowercase();
            if is_test_file && SAFE_TEST_PLACEHOLDER_USERS.contains(&user.as_str()) {
                continue;
            }
            let m = cap.get(0).unwrap();
            let line_no = line_number_at(content, m.start());
            findings.push(LeakFinding {
                path: rel_path.to_string(),
                rule: "hardcoded_host_user_path".into(),
                detail: format!("Hardcoded local host user path detected at line {line_no}."),
            });
            break;
        }
    }

    let lower = content.to_lowercase();
    for term in denylist {
        if !term.is_empty() && lower.contains(&term.to_lowercase()) {
            findings.push(LeakFinding {
                path: rel_path.to_string(),
                rule: "denylist_term".into(),
                detail: "Matched configured leak denylist term".into(),
            });
        }
    }

    if !is_scanner_self {
        if is_test_file {
            check_test_domains(rel_path, content, findings);
        } else if rel_path.ends_with(".rs") {
            if let Some(cfg_idx) = content.find("#[cfg(test)]") {
                check_test_domains(rel_path, &content[cfg_idx..], findings);
            }
        }
    }
}

fn load_denylist(repo_root: &Path) -> Vec<String> {
    let mut terms = Vec::new();
    if let Ok(env_terms) = std::env::var("SOCLENS_LEAK_DENYLIST") {
        for part in env_terms.split(',') {
            let t = part.trim();
            if !t.is_empty() {
                terms.push(t.to_string());
            }
        }
    }
    let local_file = repo_root.join(".soclens_leak_denylist.txt");
    if let Ok(txt) = std::fs::read_to_string(local_file) {
        for line in txt.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                terms.push(t.to_string());
            }
        }
    }
    let user_denylist = std::env::var("SOCLENS_LEAK_DENYLIST_FILE")
        .ok()
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| std::path::PathBuf::from(h).join(".config/soclens/leak_denylist.txt"))
        });
    if let Some(p) = user_denylist {
        if let Ok(txt) = std::fs::read_to_string(p) {
            for line in txt.lines() {
                let t = line.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    terms.push(t.to_string());
                }
            }
        }
    }
    terms
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_leaked_key_and_allows_rfc2606_domain() {
        let mut findings = Vec::new();
        let fake_key = ["sk-proj-", "abcdefghijklmnopqrstuvwxyz1234"].concat();
        scan_text_content("crates/demo/src/lib.rs", &fake_key, &[], &mut findings);
        assert_eq!(findings.len(), 1);
        assert!(
            !findings[0].detail.contains("sk-proj"),
            "detail must never print secret prefixes: {}",
            findings[0].detail
        );

        let mut clean = Vec::new();
        scan_text_content(
            "crates/demo/tests/sample.rs",
            "let host = \"alpha.example\"; let p = dir.path();",
            &[],
            &mut clean,
        );
        assert!(clean.is_empty());

        let mut flagged = Vec::new();
        scan_text_content(
            "crates/demo/tests/sample.rs",
            "let host = \"portal.unlistedcorp.net\";",
            &[],
            &mut flagged,
        );
        assert_eq!(flagged.len(), 1);
        assert_eq!(flagged[0].rule, "non_rfc2606_test_domain");
    }

    #[test]
    fn flags_github_pat_uri_creds_host_paths_inline_test_domains_and_forbidden_files() {
        let gh_pat = ["github_pat_", "11AAAAAA0123456789abcdef_XYZ"].concat();
        let mut f1 = Vec::new();
        scan_text_content("crates/demo/src/lib.rs", &gh_pat, &[], &mut f1);
        assert_eq!(f1.len(), 1);
        assert!(!f1[0].detail.contains("github_pat"));

        let uri_cred = [
            "postgres://admin:",
            "Sup3rSecr3t@",
            "db.example.com:5432/soc",
        ]
        .concat();
        let mut f2 = Vec::new();
        scan_text_content("crates/demo/src/lib.rs", &uri_cred, &[], &mut f2);
        assert_eq!(f2.len(), 1);
        assert!(!f2[0].detail.contains("Sup3rSecr3t"));

        let host_unix = ["/home/", "developer/work/soclens"].concat();
        let mut f3 = Vec::new();
        scan_text_content("scripts/run.mjs", &host_unix, &[], &mut f3);
        assert!(f3.iter().any(|f| f.rule == "hardcoded_host_user_path"));

        let host_win = ["C:\\Users\\", "jdoe\\AppData"].concat();
        let mut f4 = Vec::new();
        scan_text_content("scripts/run.mjs", &host_win, &[], &mut f4);
        assert!(f4.iter().any(|f| f.rule == "hardcoded_host_user_path"));

        let inline_test =
            "fn prod() {}\n#[cfg(test)]\nmod tests { const D: &str = \"secret.realcorp.net\"; }";
        let mut f5 = Vec::new();
        scan_text_content("crates/demo/src/mod.rs", inline_test, &[], &mut f5);
        assert!(f5.iter().any(|f| f.rule == "non_rfc2606_test_domain"));

        assert!(is_forbidden_filename("certs/server.pem").is_some());
        assert!(is_forbidden_filename("certs/client.p12").is_some());
        assert!(is_forbidden_filename("certs/bundle.pfx").is_some());
        assert!(is_forbidden_filename(".env.production").is_some());
        assert!(is_forbidden_filename(".env.example").is_none());
    }

    #[test]
    fn rejects_invalid_diff_range_flags() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(scan_diff_range(dir.path(), "--exec=evil").is_err());
        assert!(scan_diff_range(dir.path(), "").is_err());
    }
}
