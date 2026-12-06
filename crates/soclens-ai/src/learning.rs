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
        _ => false,
    }
}
