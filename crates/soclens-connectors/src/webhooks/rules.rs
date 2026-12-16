//! Policy-gated opt-in notification routing rules with Emergency AI Kill Switch enforcement
//! and bounded in-memory deduplication / cooldown throttling.

use super::models::{validate_webhook_target_slug, NotificationContext};
use crate::ConnectorError;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use std::collections::{HashMap, HashSet};

pub const MAX_NOTIFICATION_RULES: usize = 32;
pub const MAX_COOLDOWN_SECS: u64 = 86_400;
pub const MAX_COOLDOWN_ENTRIES: usize = 2_000;

fn default_cooldown_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NotificationRule {
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// Opt-in policy rule: disabled by default until an admin explicitly enables it.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub target_ids: Vec<String>,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub tenants: Vec<String>,
    #[serde(default)]
    pub min_severity: String,
    #[serde(default)]
    pub verdicts: Vec<String>,
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u64,
}

impl Default for NotificationRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: false,
            target_ids: Vec::new(),
            sources: Vec::new(),
            tenants: Vec::new(),
            min_severity: "high".into(),
            verdicts: Vec::new(),
            cooldown_secs: default_cooldown_secs(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleMatchDecision {
    pub rule_id: String,
    pub target_ids: Vec<String>,
    pub suppressed_reason: Option<String>,
}

pub fn severity_rank(raw: &str) -> u8 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "p1" => 5,
        "high" | "p2" => 4,
        "medium" | "moderate" | "p3" => 3,
        "low" | "p4" => 2,
        "info" | "informational" | "minimal" | "p5" => 1,
        _ => 0,
    }
}

pub fn validate_notification_rules_json(
    raw: &str,
) -> Result<Vec<NotificationRule>, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() > 64 * 1024 {
        return Err(ConnectorError::GuardBlocked(
            "webhook_rules_json exceeds 64 KiB cap.".into(),
        ));
    }
    let rules: Vec<NotificationRule> = serde_json::from_str(trimmed).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!("Invalid webhook_rules_json: {e}")))
    })?;
    if rules.len() > MAX_NOTIFICATION_RULES {
        return Err(ConnectorError::GuardBlocked(format!(
            "Too many notification rules (max {MAX_NOTIFICATION_RULES})."
        )));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(rules.len());
    for mut r in rules {
        r.id = validate_webhook_target_slug(&r.id)?;
        if !seen.insert(r.id.clone()) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Duplicate notification rule id '{}'.",
                r.id
            )));
        }
        if r.name.trim().is_empty() {
            r.name = r.id.clone();
        } else {
            r.name = r.name.trim().chars().take(120).collect();
        }
        if !r.min_severity.trim().is_empty() && severity_rank(&r.min_severity) == 0 {
            return Err(ConnectorError::GuardBlocked(format!(
                "Unsupported notification rule min_severity '{}' in rule '{}'.",
                redact_secrets(r.min_severity.trim()),
                r.id
            )));
        }
        let mut clean_targets = Vec::new();
        for tid in &r.target_ids {
            let slug = validate_webhook_target_slug(tid)?;
            if !clean_targets.contains(&slug) {
                clean_targets.push(slug);
            }
        }
        r.target_ids = clean_targets;
        r.cooldown_secs = r.cooldown_secs.min(MAX_COOLDOWN_SECS);
        out.push(r);
    }
    Ok(out)
}

/// Evaluates notification rules with deduplication and cooldown throttling.
#[derive(Debug, Default)]
pub struct NotificationCooldownTracker {
    last_sent: HashMap<(String, String), DateTime<Utc>>,
}

impl NotificationCooldownTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluate `rules` against `ctx` at timestamp `now`.
    /// When `kill_switch_active == true`, every matching rule is suppressed fail-closed.
    pub fn evaluate_at(
        &mut self,
        rules: &[NotificationRule],
        ctx: &NotificationContext,
        kill_switch_active: bool,
        now: DateTime<Utc>,
    ) -> Vec<RuleMatchDecision> {
        let mut decisions = Vec::new();
        let dedup_key = if !ctx.event_key.trim().is_empty() {
            ctx.event_key.trim().to_ascii_lowercase()
        } else {
            format!(
                "{}|{}|{}",
                ctx.source.trim().to_ascii_lowercase(),
                ctx.tenant.trim().to_ascii_lowercase(),
                ctx.title.trim().to_ascii_lowercase()
            )
        };

        for rule in rules {
            if !rule.enabled || rule.target_ids.is_empty() {
                continue;
            }
            if !rule_matches_context(rule, ctx) {
                continue;
            }
            if kill_switch_active {
                decisions.push(RuleMatchDecision {
                    rule_id: rule.id.clone(),
                    target_ids: Vec::new(),
                    suppressed_reason: Some("kill_switch_active".into()),
                });
                continue;
            }
            let key = (rule.id.clone(), dedup_key.clone());
            if rule.cooldown_secs > 0 {
                if let Some(prev) = self.last_sent.get(&key) {
                    if now.signed_duration_since(*prev)
                        < Duration::seconds(rule.cooldown_secs as i64)
                    {
                        decisions.push(RuleMatchDecision {
                            rule_id: rule.id.clone(),
                            target_ids: Vec::new(),
                            suppressed_reason: Some("cooldown_throttled".into()),
                        });
                        continue;
                    }
                }
            }
            if self.last_sent.len() >= MAX_COOLDOWN_ENTRIES {
                let cutoff = now - Duration::seconds(MAX_COOLDOWN_SECS as i64);
                self.last_sent.retain(|_, ts| *ts >= cutoff);
                if self.last_sent.len() >= MAX_COOLDOWN_ENTRIES {
                    self.last_sent.clear();
                }
            }
            self.last_sent.insert(key, now);
            decisions.push(RuleMatchDecision {
                rule_id: rule.id.clone(),
                target_ids: rule.target_ids.clone(),
                suppressed_reason: None,
            });
        }
        decisions
    }
}

fn matches_filter(allowed: &[String], actual: &str) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let norm = actual.trim();
    allowed
        .iter()
        .any(|a| a.trim() == "*" || a.trim().eq_ignore_ascii_case(norm))
}

fn rule_matches_context(rule: &NotificationRule, ctx: &NotificationContext) -> bool {
    if !matches_filter(&rule.sources, &ctx.source) {
        return false;
    }
    if !matches_filter(&rule.tenants, &ctx.tenant) {
        return false;
    }
    if !rule.min_severity.trim().is_empty() {
        let required = severity_rank(&rule.min_severity);
        if required == 0 || severity_rank(&ctx.severity) < required {
            return false;
        }
    }
    if !rule.verdicts.is_empty() {
        let v = ctx.verdict.as_deref().unwrap_or("");
        if !matches_filter(&rule.verdicts, v) {
            return false;
        }
    }
    true
}
