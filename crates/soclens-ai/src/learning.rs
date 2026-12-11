use crate::prompt_safety::{contains_prompt_injection, is_invisible_or_unsafe_control};
use chrono::Utc;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AIPolicyConfig, SocLearningEntry};
use soclens_storage::{knowledge_repo, StorageEngine, StorageError};
use std::collections::BTreeSet;
use uuid::Uuid;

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

pub async fn record_chat_turn_learning(
    storage: &StorageEngine,
    policy: &AIPolicyConfig,
    tenant_id: &str,
    question: &str,
    answer: &str,
) -> Result<Option<SocLearningEntry>, StorageError> {
    let raw_question = redact_secrets(question.trim());
    let raw_answer = redact_secrets(answer.trim());
    // Scan raw multi-line question/answer BEFORE strip_speculative_recommendations flattens
    // line breaks so `\nsystem:` / `\ndeveloper:` role-spoofing lines cannot be hidden.
    if contains_prompt_injection(&raw_question) || contains_prompt_injection(&raw_answer) {
        return Ok(None);
    }
    let clean_question = raw_question;
    let clean_answer = redact_secrets(&strip_speculative_recommendations(answer));
    if clean_answer.len() < 24 {
        return Ok(None);
    }
    if contains_prompt_injection(&clean_answer) {
        return Ok(None);
    }
    let status = if policy.learning_mode.eq_ignore_ascii_case("auto") {
        "approved"
    } else {
        "pending"
    };
    let scope = if tenant_id.is_empty() || tenant_id == "global" {
        "global"
    } else {
        "tenant"
    };
    let entry = SocLearningEntry {
        id: format!("learn_{}", Uuid::new_v4().simple()),
        tenant_id: if scope == "global" {
            "global".into()
        } else {
            tenant_id.to_string()
        },
        tenant_field: if scope == "global" {
            String::new()
        } else {
            "tenant".into()
        },
        tenant_scope: scope.into(),
        category: "chat_takeaway".into(),
        title: clean_question.chars().take(72).collect(),
        lesson: clean_answer.chars().take(360).collect(),
        status: status.into(),
        source: "chat".into(),
        tags: vec!["conversational".into()],
        created_at: Utc::now(),
    };
    knowledge_repo::upsert_learning(&storage.pool, &entry).await?;
    storage.emit_sync("knowledge_updated", "knowledge", &entry.id, "default");
    Ok(Some(entry))
}

pub fn can_run_background_env_scan(platform: &str, policy: &AIPolicyConfig) -> bool {
    if policy.kill_switch_engaged {
        return false;
    }
    match platform.trim().to_ascii_lowercase().as_str() {
        "splunk" | "splunk_es" => policy.auto_splunk_learning_enabled,
        "sentinelone" | "sentinel_one" => policy.auto_s1_learning_enabled,
        "recorded_future" => policy.auto_rf_learning_enabled,
        "checkpoint_email" | "checkpoint_harmony_email" => {
            policy.auto_checkpoint_email_learning_enabled
        }
        "knowbe4" | "knowbe4_phisher" => policy.auto_knowbe4_learning_enabled,
        "servicenow" | "service_now" | "snow" => policy.auto_servicenow_learning_enabled,
        "xmatters" | "x_matters" | "xm" => policy.auto_xmatters_learning_enabled,
        "slack" | "slack_web_api" => policy.auto_slack_learning_enabled,
        "grafana" | "grafana_alerting" | "grafana_alerts" | "grafana_loki"
        | "grafana_prometheus" | "grafana_mimir" | "loki" | "prometheus" => {
            policy.auto_grafana_learning_enabled
        }
        "salesforce" | "salesforce_service_cloud" | "sf" => policy.auto_salesforce_learning_enabled,
        _ => false,
    }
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

fn is_forbidden_multiline_learning_char(c: char) -> bool {
    is_invisible_or_unsafe_control(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

fn is_forbidden_singleline_learning_char(c: char) -> bool {
    c.is_control() || is_invisible_or_unsafe_control(c)
}

/// Record a false-positive / recurring closure takeaway from a closed Salesforce Case
/// when `auto_salesforce_learning_enabled` is active and the Global AI Kill Switch is off.
pub async fn record_salesforce_fp_case_closure_learning(
    storage: &StorageEngine,
    policy: &AIPolicyConfig,
    case: &soclens_connectors::salesforce::SalesforceCase,
    resolution_note: &str,
) -> Result<Option<SocLearningEntry>, StorageError> {
    if !can_run_background_env_scan("salesforce", policy) {
        return Ok(None);
    }
    if case
        .subject
        .chars()
        .any(is_forbidden_multiline_learning_char)
        || case
            .reason
            .chars()
            .any(is_forbidden_multiline_learning_char)
        || case
            .description
            .chars()
            .any(is_forbidden_multiline_learning_char)
        || case
            .case_type
            .chars()
            .any(is_forbidden_singleline_learning_char)
        || resolution_note
            .chars()
            .any(is_forbidden_multiline_learning_char)
        || case
            .account_name
            .chars()
            .any(is_forbidden_singleline_learning_char)
        || case
            .account_id
            .chars()
            .any(is_forbidden_singleline_learning_char)
    {
        return Ok(None);
    }
    let clean_subject = redact_secrets(case.subject.trim());
    let raw_reason = redact_secrets(case.reason.trim());
    let raw_desc = redact_secrets(case.description.trim());
    let raw_note = redact_secrets(resolution_note.trim());
    // Scan raw multi-line fields BEFORE strip_speculative_recommendations flattens newlines so
    // `\nsystem:` / `\ndeveloper:` role-spoofing lines cannot evade line-start detection.
    if contains_prompt_injection(&clean_subject)
        || contains_prompt_injection(&raw_reason)
        || contains_prompt_injection(&raw_desc)
        || contains_prompt_injection(&case.case_type)
        || contains_prompt_injection(&raw_note)
        || contains_prompt_injection(&case.account_name)
    {
        return Ok(None);
    }
    let clean_body = redact_secrets(&strip_speculative_recommendations(&format!(
        "{raw_reason} {raw_desc} {raw_note}"
    )));
    if clean_body.len() < 24 {
        return Ok(None);
    }
    if contains_prompt_injection(&clean_body) {
        return Ok(None);
    }
    let (mut tenant_id, mut tenant_field, mut tenant_scope, _) =
        discover_salesforce_tenant_and_unmapped_fields(
            (!case.account_name.trim().is_empty()).then_some(case.account_name.as_str()),
            (!case.account_id.trim().is_empty()).then_some(case.account_id.as_str()),
            None,
            &serde_json::Map::new(),
            &policy.env_tenant_fields,
        );
    let trimmed_acct_name = case.account_name.trim();
    let trimmed_acct_id = case.account_id.trim();
    if (tenant_scope == "global" || tenant_id.eq_ignore_ascii_case("global"))
        && !trimmed_acct_name.is_empty()
        && !trimmed_acct_name.eq_ignore_ascii_case("global")
    {
        tenant_id = trimmed_acct_name.to_string();
        tenant_field = "account_name".to_string();
        tenant_scope = "tenant".to_string();
    } else if (tenant_scope == "global" || tenant_id.eq_ignore_ascii_case("global"))
        && !trimmed_acct_id.is_empty()
        && !trimmed_acct_id.eq_ignore_ascii_case("global")
    {
        tenant_id = trimmed_acct_id.to_string();
        tenant_field = "account_id".to_string();
        tenant_scope = "tenant".to_string();
    }
    if tenant_scope != "global" {
        let scrubbed_tid = redact_secrets(tenant_id.trim())
            .chars()
            .filter(|c| !is_forbidden_singleline_learning_char(*c))
            .take(128)
            .collect::<String>();
        let clean_tid = scrubbed_tid.trim().to_string();
        if contains_prompt_injection(&clean_tid) || clean_tid.is_empty() {
            return Ok(None);
        }
        tenant_id = clean_tid;
    }
    let status = if policy.learning_mode.eq_ignore_ascii_case("auto") {
        "approved"
    } else {
        "pending"
    };
    let title_src = if clean_subject.is_empty() {
        let safe_num: String = case
            .case_number
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(32)
            .collect();
        if safe_num.is_empty() {
            "Salesforce Case".to_string()
        } else {
            format!("Salesforce Case {safe_num}")
        }
    } else {
        clean_subject
    };
    let entry = SocLearningEntry {
        id: format!("learn_{}", Uuid::new_v4().simple()),
        tenant_id,
        tenant_field,
        tenant_scope,
        category: "salesforce_fp_case".into(),
        title: title_src.chars().take(72).collect(),
        lesson: clean_body.chars().take(360).collect(),
        status: status.into(),
        source: "salesforce".into(),
        tags: vec!["salesforce".into(), "false_positive".into()],
        created_at: Utc::now(),
    };
    knowledge_repo::upsert_learning(&storage.pool, &entry).await?;
    storage.emit_sync("knowledge_updated", "knowledge", &entry.id, "default");
    Ok(Some(entry))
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
