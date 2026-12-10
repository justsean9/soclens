use crate::prompt_safety::contains_prompt_injection;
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
            if let Some(val) = map.get(field).and_then(|v| v.as_str()) {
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
    let clean_question = redact_secrets(question.trim());
    let clean_answer = redact_secrets(&strip_speculative_recommendations(answer));
    if clean_answer.len() < 24 {
        return Ok(None);
    }
    // Never auto-approve or persist untrusted content containing prompt-injection signals.
    if contains_prompt_injection(&clean_question) || contains_prompt_injection(&clean_answer) {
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
        _ => false,
    }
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
