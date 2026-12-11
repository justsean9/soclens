//! Secret scrubbing and stderr-only forensic audit logging for `soclens-mcp`.

use chrono::Utc;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use std::io::Write;
use zeroize::Zeroizing;

/// Redacts both known credential patterns (`soclens_core::redaction::redact_secrets`)
/// and any exact configured datasource secret values (including URL-encoded forms).
#[derive(Clone, Default)]
pub struct SecretScrubber {
    literals: Vec<Zeroizing<String>>,
}

impl std::fmt::Debug for SecretScrubber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretScrubber")
            .field("secret_count", &self.literals.len())
            .finish()
    }
}

impl SecretScrubber {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a raw secret value to be scrubbed from all logs, errors, and tool outputs.
    pub fn register_secret(&mut self, secret: &str) {
        let trimmed = secret.trim();
        if trimmed.len() < 4 {
            return;
        }
        if !self.literals.iter().any(|s| s.as_str() == trimmed) {
            self.literals.push(Zeroizing::new(trimmed.to_string()));
        }
        let encoded = utf8_percent_encode(trimmed, NON_ALPHANUMERIC).to_string();
        if encoded != trimmed && !self.literals.iter().any(|s| s.as_str() == encoded) {
            self.literals.push(Zeroizing::new(encoded));
        }
        // Sort longest-first so shorter substring secrets cannot cause partial redaction.
        self.literals.sort_by_key(|a| std::cmp::Reverse(a.len()));
    }

    /// Scrub all registered secret literals and known credential patterns from `input`.
    pub fn scrub(&self, input: &str) -> String {
        let mut out = redact_secrets(input);
        for secret in &self.literals {
            if !secret.is_empty() && out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), "[REDACTED]");
            }
        }
        out
    }

    /// Recursively scrub all string values inside a JSON value.
    pub fn scrub_json(&self, value: &mut Value) {
        match value {
            Value::String(s) => {
                *s = self.scrub(s);
            }
            Value::Array(items) => {
                for item in items {
                    self.scrub_json(item);
                }
            }
            Value::Object(map) => {
                for val in map.values_mut() {
                    self.scrub_json(val);
                }
            }
            _ => {}
        }
    }
}

/// Emit a single redacted JSON audit record to `stderr` (never `stdout`).
pub fn audit_stderr(event: &str, mut fields: Value, scrubber: &SecretScrubber) {
    scrubber.scrub_json(&mut fields);
    let record = json!({
        "ts": Utc::now().to_rfc3339(),
        "component": "soclens-mcp",
        "event": event,
        "details": fields,
    });
    let line = scrubber.scrub(&record.to_string());
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{line}");
    let _ = stderr.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_registered_secrets_and_patterns() {
        let mut scrubber = SecretScrubber::new();
        let raw_secret = ["my-super-", "secret-token-9988"].concat();
        scrubber.register_secret(&raw_secret);
        let jwt_prefix = ["eyJ", "hbGciOiJIUzI1NiJ9"].concat();
        let fake_jwt = format!("{jwt_prefix}.e30.abc123def456");
        let msg = format!("Authorization: Bearer {fake_jwt} raw={raw_secret}");
        let clean = scrubber.scrub(&msg);
        assert!(!clean.contains(&raw_secret));
        assert!(!clean.contains(&jwt_prefix));
        assert!(clean.contains("[REDACTED]"));
    }

    #[test]
    fn scrubs_nested_json_strings() {
        let mut scrubber = SecretScrubber::new();
        scrubber.register_secret("splunk-pass-4242");
        let mut val = json!({"nested": [{"err": "failed with splunk-pass-4242"}]});
        scrubber.scrub_json(&mut val);
        assert_eq!(val["nested"][0]["err"], "failed with [REDACTED]");
    }

    #[test]
    fn scrubs_overlapping_secrets_longest_first() {
        let mut scrubber = SecretScrubber::new();
        scrubber.register_secret("tok1");
        scrubber.register_secret("tok1-longer-secret-9999");
        let clean = scrubber.scrub("val=tok1-longer-secret-9999");
        assert_eq!(clean, "val=[REDACTED]");
    }
}
