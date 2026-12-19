use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use std::collections::HashMap;

pub const MAX_HYDRATED_TEXT_BYTES: usize = 4_096;
const MAX_PRE_REDACTION_BYTES: usize = MAX_HYDRATED_TEXT_BYTES * 4;
pub const MAX_TOKEN_KEY_LEN: usize = 128;
pub const MAX_RAW_JSON_BYTES: usize = 262_144;
pub const MAX_RAW_JSON_KEYS: usize = 128;
pub const MAX_MULTI_VALUE_ITEMS: usize = 16;

pub const RAW_RULE_TITLE_KEY: &str = "_soclens_raw_rule_title";
pub const RAW_RULE_DESCRIPTION_KEY: &str = "_soclens_raw_rule_description";

/// Strict allowlist of telemetry keys that may be opportunistically extracted from `_raw`
/// JSON when absent from outer finding attributes and nested `fields`/`additional_fields`.
/// Identity, tenant, status, disposition, and ownership fields are intentionally excluded
/// to prevent `_raw` spoofing (Threat T-03).
pub const ALLOWED_RAW_TELEMETRY_KEYS: &[&str] = &[
    "host",
    "src",
    "src_ip",
    "dest",
    "dest_ip",
    "user",
    "process",
    "process_name",
    "image",
    "parent_process",
    "parentimage",
    "commandline",
    "command_line",
    "service_account",
    "change_ticket",
    "mitre_technique_id",
    "events",
    "payload",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenFieldMap {
    exact: HashMap<String, String>,
    lower: HashMap<String, String>,
}

impl TokenFieldMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_if_missing(&mut self, key: &str, value: String) {
        let clean_key = key.trim();
        let clean_val = value.trim();
        if clean_key.is_empty() || clean_val.is_empty() {
            return;
        }
        let val_owned = if clean_val.len() == value.len() {
            value
        } else {
            clean_val.to_string()
        };
        let lower_key = clean_key.to_ascii_lowercase();
        self.exact
            .entry(clean_key.to_string())
            .or_insert_with(|| val_owned.clone());
        self.lower.entry(lower_key).or_insert(val_owned);
    }

    /// Exact-match-first lookup with ASCII case-insensitive fallback, plus
    /// leading `result.` prefix stripping (for Splunk alert-action `$result.<field>$` tokens).
    pub fn get(&self, key: &str) -> Option<&str> {
        if let Some(v) = self.exact.get(key) {
            return Some(v.as_str());
        }
        let lower_key = key.to_ascii_lowercase();
        if let Some(v) = self.lower.get(&lower_key) {
            return Some(v.as_str());
        }
        if key.len() > 7 && key.as_bytes()[..7].eq_ignore_ascii_case(b"result.") {
            let stripped = &key[7..];
            if let Some(v) = self.exact.get(stripped) {
                return Some(v.as_str());
            }
            if let Some(v) = self.lower.get(&stripped.to_ascii_lowercase()) {
                return Some(v.as_str());
            }
        }
        None
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydratedText {
    pub text: String,
    pub changed: bool,
    pub raw_template: Option<String>,
}

fn format_scalar_value(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(arr) => {
            let mut parts: Vec<String> = Vec::new();
            for item in arr.iter().take(MAX_MULTI_VALUE_ITEMS) {
                match item {
                    Value::String(s) => {
                        let t = s.trim();
                        if !t.is_empty() {
                            parts.push(t.to_string());
                        }
                    }
                    Value::Number(n) => parts.push(n.to_string()),
                    Value::Bool(b) => parts.push(b.to_string()),
                    _ => {}
                }
            }
            (!parts.is_empty()).then(|| parts.join(", "))
        }
        Value::Null | Value::Object(_) => None,
    }
}

fn is_container_meta_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("_raw")
        || key.eq_ignore_ascii_case("fields")
        || key.eq_ignore_ascii_case("additional_fields")
        || key.eq_ignore_ascii_case(RAW_RULE_TITLE_KEY)
        || key.eq_ignore_ascii_case(RAW_RULE_DESCRIPTION_KEY)
}

fn ingest_object_fields(obj: &serde_json::Map<String, Value>, map: &mut TokenFieldMap) {
    for (k, v) in obj {
        if is_container_meta_key(k) {
            continue;
        }
        if let Some(formatted) = format_scalar_value(v) {
            map.insert_if_missing(k, formatted);
        }
    }
}

fn ingest_allowlisted_raw_fields(row: &Value, map: &mut TokenFieldMap) {
    let Some(raw_str) = row.get("_raw").and_then(Value::as_str) else {
        return;
    };
    let trimmed = raw_str.trim();
    if !trimmed.starts_with('{') || trimmed.len() > MAX_RAW_JSON_BYTES {
        return;
    }
    let Ok(Value::Object(raw_map)) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    for (k, v) in raw_map.iter().take(MAX_RAW_JSON_KEYS) {
        if !ALLOWED_RAW_TELEMETRY_KEYS
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(k))
        {
            continue;
        }
        if map.get(k).is_some() {
            continue;
        }
        if let Some(formatted) = format_scalar_value(v) {
            map.insert_if_missing(k, formatted);
        }
    }
}

/// Build a deterministic lookup map from top-level attributes, nested `fields`,
/// nested `additional_fields`, and strictly allowlisted telemetry keys from `_raw` JSON.
/// Top-level fields always win over nested containers, and `_raw` can never supply or
/// overwrite tenant, identity, status, disposition, or ownership fields.
pub fn build_token_field_map(row: &Value) -> TokenFieldMap {
    let mut map = TokenFieldMap::new();
    let Some(obj) = row.as_object() else {
        return map;
    };
    ingest_object_fields(obj, &mut map);
    if let Some(Value::Object(nested)) = obj.get("fields") {
        ingest_object_fields(nested, &mut map);
    }
    if let Some(Value::Object(nested)) = obj.get("additional_fields") {
        ingest_object_fields(nested, &mut map);
    }
    ingest_allowlisted_raw_fields(row, &mut map);
    map
}

#[inline]
fn is_token_key_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[inline]
fn is_token_key_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

fn push_bounded(out: &mut String, text: &str, max_bytes: usize) -> bool {
    let rem = max_bytes.saturating_sub(out.len());
    if text.len() <= rem {
        out.push_str(text);
        return out.len() >= max_bytes;
    }
    let mut cut = 0;
    for (idx, ch) in text.char_indices() {
        let end = idx + ch.len_utf8();
        if end > rem {
            break;
        }
        cut = end;
    }
    out.push_str(&text[..cut]);
    true
}

/// Single-pass O(n) deterministic `$token$` expander with strict identifier charset,
/// zero recursive re-expansion, preserved `$unknown$`/malformed tokens, and a hard
/// byte cap (`MAX_HYDRATED_TEXT_BYTES`).
pub fn hydrate_tokens(template: &str, fields: &TokenFieldMap) -> String {
    hydrate_tokens_with_limit(template, fields, MAX_HYDRATED_TEXT_BYTES)
}

/// Single-pass O(n) `$token$` expander bounded to `max_bytes` UTF-8 bytes.
pub fn hydrate_tokens_with_limit(
    template: &str,
    fields: &TokenFieldMap,
    max_bytes: usize,
) -> String {
    if max_bytes == 0 || template.is_empty() {
        return String::new();
    }
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len().min(max_bytes));
    let mut i = 0;

    while i < bytes.len() && out.len() < max_bytes {
        if bytes[i] != b'$' {
            let next_dollar = bytes[i..]
                .iter()
                .position(|&b| b == b'$')
                .map(|rel| i + rel)
                .unwrap_or(bytes.len());
            if push_bounded(&mut out, &template[i..next_dollar], max_bytes) {
                break;
            }
            i = next_dollar;
            continue;
        }

        let key_start = i + 1;
        if key_start < bytes.len() && is_token_key_start(bytes[key_start]) {
            let mut j = key_start + 1;
            let key_limit = (key_start + MAX_TOKEN_KEY_LEN).min(bytes.len());
            while j < key_limit && is_token_key_cont(bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'$' {
                let key = &template[key_start..j];
                let replacement = fields.get(key).unwrap_or(&template[i..=j]);
                if push_bounded(&mut out, replacement, max_bytes) {
                    break;
                }
                i = j + 1;
                continue;
            }
            // No closing '$' after valid identifier chars; none of bytes[i+1..j] is '$'.
            if push_bounded(&mut out, &template[i..j], max_bytes) {
                break;
            }
            i = j;
            continue;
        }

        if push_bounded(&mut out, "$", max_bytes) {
            break;
        }
        i += 1;
    }

    out
}

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut cut = 0;
    for (idx, ch) in text.char_indices() {
        let end = idx + ch.len_utf8();
        if end > max_bytes {
            break;
        }
        cut = end;
    }
    &text[..cut]
}

fn redact_and_cap_text(raw: &str, max_bytes: usize) -> String {
    let window = truncate_utf8_bytes(raw, MAX_PRE_REDACTION_BYTES);
    let redacted = redact_secrets(window);
    if redacted.len() <= max_bytes {
        return redacted;
    }
    let truncated = truncate_utf8_bytes(&redacted, max_bytes);
    let post = redact_secrets(truncated);
    if post.len() <= max_bytes {
        post
    } else {
        truncate_utf8_bytes(&post, max_bytes).to_string()
    }
}

/// Hydrate a Splunk ES finding title/description in a single pass, redacting secrets
/// before UTF-8 safe capping to `MAX_HYDRATED_TEXT_BYTES` so secrets straddling byte 4,096
/// cannot leak partial prefixes. Returns `raw_template = Some(capped_redacted_raw)`
/// strictly when token hydration changed the text.
pub fn expand_finding_text(template: &str, fields: &TokenFieldMap) -> HydratedText {
    let template_window = truncate_utf8_bytes(template, MAX_PRE_REDACTION_BYTES);
    let hydrated_wide = hydrate_tokens_with_limit(template, fields, MAX_PRE_REDACTION_BYTES);
    let changed = hydrated_wide != template_window;
    let text = redact_and_cap_text(&hydrated_wide, MAX_HYDRATED_TEXT_BYTES);
    let raw_template = changed.then(|| redact_and_cap_text(template, MAX_HYDRATED_TEXT_BYTES));
    HydratedText {
        text,
        changed,
        raw_template,
    }
}

#[cfg(test)]
#[path = "hydrate_tests.rs"]
mod tests;
