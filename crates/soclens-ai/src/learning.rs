use soclens_core::SocLearningEntry;
use std::collections::BTreeSet;

const SPECULATIVE_PREFIXES: &[&str] = &[
    "verification check:",
    "if unapproved",
    "cross-reference",
    "recommend ",
    "consider checking",
];

/// Strip speculative analyst recommendations so learned SOC knowledge remains
/// pure, concise, factual operational context.
pub fn strip_speculative_recommendations(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|line| {
            let low = line.to_lowercase();
            !SPECULATIVE_PREFIXES.iter().any(|p| low.starts_with(p))
        })
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_string()
}

pub fn extract_tenant_from_json(
    obj: &serde_json::Value,
    configured_fields: &[String],
) -> (String, String, String) {
    if let Some(map) = obj.as_object() {
        for field in configured_fields {
            if let Some(val) = map
                .get(field)
                .or_else(|| {
                    map.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(field))
                        .map(|(_, v)| v)
                })
                .and_then(|v| v.as_str())
            {
                let cleaned = val.trim();
                if !cleaned.is_empty() {
                    return (cleaned.to_string(), field.clone(), "tenant".into());
                }
            }
        }
    }
    ("global".into(), String::new(), "global".into())
}

pub fn detect_unmapped_fields(keys: &[String], configured_fields: &[String]) -> Vec<String> {
    let configured: BTreeSet<String> = configured_fields.iter().map(|s| s.to_lowercase()).collect();
    let hints = [
        "tenant", "customer", "client", "org", "site", "account", "bunit",
    ];
    keys.iter()
        .filter(|k| {
            let low = k.to_lowercase();
            !configured.contains(&low) && hints.iter().any(|h| low.contains(h))
        })
        .cloned()
        .collect()
}

const DURABLE_SIGNAL_CUES: &[&str] = &[
    "false positive",
    "benign",
    "authorized",
    "approved",
    "scheduled",
    "maintenance",
    "change ticket",
    "chg0",
    "scanner",
    "baseline",
    "runbook",
    "escalation",
    "always escalate",
    "allowlist",
    "expected",
    "backup",
    "service account",
    "domain controller",
    "confirmed",
    "probe",
    "ttp",
    "mitre",
    "playbook",
    "whitelist",
    "legitimate",
    "rotated",
];

fn has_mitre_cue(low: &str) -> bool {
    let bytes = low.as_bytes();
    for i in 0..bytes.len().saturating_sub(4) {
        if bytes[i] == b't'
            && bytes[i + 1] == b'1'
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
            && bytes[i + 4].is_ascii_digit()
        {
            return true;
        }
    }
    false
}

/// Return `true` when a chat turn is ephemeral Q&A, slash-command output, greeting/filler,
/// or offline boilerplate that must NOT pollute institutional SOC Knowledge.
fn is_ephemeral_chat_noise(question: &str, answer: &str) -> bool {
    let q_trim = question.trim();
    if q_trim.starts_with('/') {
        return true;
    }
    let q_no_mention = if q_trim.starts_with('@') {
        q_trim
            .split_once(char::is_whitespace)
            .map(|(_, rest)| rest.trim())
            .unwrap_or("")
    } else {
        q_trim
    };
    if q_no_mention.starts_with('/') {
        return true;
    }
    let q_low = q_no_mention.to_ascii_lowercase();
    if matches!(
        q_low.as_str(),
        "" | "hi" | "hello" | "hey" | "test" | "testing" | "ping" | "ok" | "thanks" | "thank you"
    ) || q_low.starts_with("what model")
        || q_low.starts_with("any ideas")
    {
        return true;
    }
    let a_trim = answer.trim();
    if a_trim.contains("[Local Offline Assistant")
        || a_trim.contains("### `/` Cybersecurity Skills")
        || a_trim.contains("Configure OpenAI, Anthropic, Gemini")
        || a_trim.starts_with("Error:")
        || a_trim.starts_with("Permission denied:")
    {
        return true;
    }
    let a_low = a_trim.to_ascii_lowercase();
    let has_signal =
        DURABLE_SIGNAL_CUES.iter().any(|cue| a_low.contains(cue)) || has_mitre_cue(&a_low);
    !has_signal
}

/// Return `true` when an existing unapproved knowledge entry is diagnostic or chat noise.
pub fn is_noisy_learning_entry(entry: &SocLearningEntry) -> bool {
    let t_low = entry.title.trim().to_ascii_lowercase();
    if t_low.starts_with("unmapped grouping fields") {
        return true;
    }
    if entry.lesson.trim().len() < 16 {
        return true;
    }
    if entry.source.eq_ignore_ascii_case("chat") {
        return is_ephemeral_chat_noise(&entry.title, &entry.lesson);
    }
    false
}

/// Combine Salesforce Account name/number/ID and Case custom fields to extract the
/// active tenant tuple `(tenant_id, tenant_field, tenant_scope)` alongside any unmapped
/// tenant-like keys for analyst review.
pub fn discover_salesforce_tenant_and_unmapped_fields(
    account_name: Option<&str>,
    account_id: Option<&str>,
    account_number: Option<&str>,
    extra_fields: &serde_json::Map<String, serde_json::Value>,
    configured_fields: &[String],
) -> (String, String, String, Vec<String>) {
    let mut combined = extra_fields.clone();
    let mut key_set: BTreeSet<String> = extra_fields.keys().cloned().collect();

    if let Some(acct) = account_name.map(str::trim).filter(|s| !s.is_empty()) {
        for alias in ["account", "client", "customer", "tenant", "org"] {
            key_set.insert(alias.to_string());
            if configured_fields
                .iter()
                .any(|f| f.eq_ignore_ascii_case(alias))
                && !combined.contains_key(alias)
            {
                combined.insert(
                    alias.to_string(),
                    serde_json::Value::String(acct.to_string()),
                );
            }
        }
        if !combined.contains_key("account") {
            combined.insert(
                "account".to_string(),
                serde_json::Value::String(acct.to_string()),
            );
        }
    }
    if let Some(aid) = account_id.map(str::trim).filter(|s| !s.is_empty()) {
        key_set.insert("account_id".to_string());
        if configured_fields
            .iter()
            .any(|f| f.eq_ignore_ascii_case("account_id"))
            && !combined.contains_key("account_id")
        {
            combined.insert(
                "account_id".to_string(),
                serde_json::Value::String(aid.to_string()),
            );
        }
    }
    if let Some(anum) = account_number.map(str::trim).filter(|s| !s.is_empty()) {
        key_set.insert("account_number".to_string());
        if configured_fields
            .iter()
            .any(|f| f.eq_ignore_ascii_case("account_number"))
            && !combined.contains_key("account_number")
        {
            combined.insert(
                "account_number".to_string(),
                serde_json::Value::String(anum.to_string()),
            );
        }
    }

    let (tenant_id, tenant_field, tenant_scope) =
        extract_tenant_from_json(&serde_json::Value::Object(combined), configured_fields);
    let keys: Vec<String> = key_set.into_iter().collect();
    let unmapped = detect_unmapped_fields(&keys, configured_fields);
    (tenant_id, tenant_field, tenant_scope, unmapped)
}

/// Combine Grafana organization name, alert/dashboard folder title, and alert/metric
/// label keys to extract the active tenant tuple `(tenant_id, tenant_field, tenant_scope)`
/// alongside any unmapped tenant-like label keys for analyst review.
pub fn discover_grafana_tenant_and_unmapped_labels(
    org_name: Option<&str>,
    folder_title: Option<&str>,
    labels: &serde_json::Map<String, serde_json::Value>,
    configured_fields: &[String],
) -> (String, String, String, Vec<String>) {
    let mut combined = labels.clone();
    let mut key_set: BTreeSet<String> = labels.keys().cloned().collect();

    if let Some(org) = org_name.map(str::trim).filter(|s| !s.is_empty()) {
        let has_org = combined
            .get("org")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !has_org {
            combined.insert(
                "org".to_string(),
                serde_json::Value::String(org.to_string()),
            );
        }
        key_set.insert("org".to_string());
        for alias in ["org_name", "grafana_org"] {
            if configured_fields
                .iter()
                .any(|f| f.eq_ignore_ascii_case(alias))
                && !combined.contains_key(alias)
            {
                combined.insert(
                    alias.to_string(),
                    serde_json::Value::String(org.to_string()),
                );
            }
        }
    }

    if let Some(folder) = folder_title.map(str::trim).filter(|s| !s.is_empty()) {
        let has_folder = combined
            .get("folder")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !has_folder {
            combined.insert(
                "folder".to_string(),
                serde_json::Value::String(folder.to_string()),
            );
        }
        key_set.insert("folder".to_string());
        for alias in ["folder_title", "grafana_folder"] {
            if configured_fields
                .iter()
                .any(|f| f.eq_ignore_ascii_case(alias))
                && !combined.contains_key(alias)
            {
                combined.insert(
                    alias.to_string(),
                    serde_json::Value::String(folder.to_string()),
                );
            }
        }
    }

    let (tenant_id, tenant_field, tenant_scope) =
        extract_tenant_from_json(&serde_json::Value::Object(combined), configured_fields);
    let keys: Vec<String> = key_set.into_iter().collect();
    let unmapped = detect_unmapped_fields(&keys, configured_fields);
    (tenant_id, tenant_field, tenant_scope, unmapped)
}
