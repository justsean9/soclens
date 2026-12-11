//! Opt-in, off-by-default policy-gated alert notification routing rules with cooldown/dedup.

use crate::slack::validate_target_slug;
use crate::target_json_guard::{
    de_null_string, looks_like_inline_notification_secret, parse_notification_json_array,
    MAX_ROUTING_RULES,
};
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use std::collections::{HashMap, HashSet};

/// An opt-in alert routing rule targeting a configured Slack or Microsoft Teams target.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NotificationRoutingRule {
    #[serde(default, deserialize_with = "de_null_string")]
    pub id: String,
    #[serde(default, deserialize_with = "de_null_string")]
    pub name: String,
    /// Rules are strictly opt-in and off by default.
    #[serde(default)]
    pub enabled: bool,
    /// Platform: "slack" or "teams".
    #[serde(default, deserialize_with = "de_null_string")]
    pub platform: String,
    /// Target slug ("default" or named target id).
    #[serde(default, deserialize_with = "de_null_string")]
    pub target_id: String,
    /// Optional allowlists (empty = match any).
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub tenants: Vec<String>,
    #[serde(default)]
    pub severities: Vec<String>,
    #[serde(default)]
    pub verdicts: Vec<String>,
    /// Cooldown / dedup window in seconds (default 300s when 0).
    #[serde(default)]
    pub cooldown_secs: u64,
}

/// Alert attributes evaluated against policy-gated notification routing rules.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingAlertContext {
    pub alert_id: String,
    pub fingerprint: String,
    pub source: String,
    pub tenant: String,
    pub severity: String,
    pub verdict: String,
}

/// Result of evaluating a routing rule against an alert context.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatchedNotificationRoute {
    pub rule_id: String,
    pub rule_name: String,
    pub platform: String,
    pub target_id: String,
    pub dedup_key: String,
    pub suppressed_by_cooldown: bool,
}

fn sanitize_routing_filters(values: &[String], label: &str) -> Result<Vec<String>, ConnectorError> {
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        if v.chars().any(char::is_control) || looks_like_inline_notification_secret(v) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Routing rule {label} filter contains forbidden control or secret data."
            )));
        }
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

/// Parse `notification_routing_rules_json` safely with strict schema, slug, secret, and bound checks.
pub fn parse_routing_rules_json(raw: &str) -> Result<Vec<NotificationRoutingRule>, ConnectorError> {
    let Some(items) =
        parse_notification_json_array(raw, "notification_routing_rules_json", MAX_ROUTING_RULES)?
    else {
        return Ok(Vec::new());
    };
    let mut seen = HashSet::with_capacity(items.len());
    let mut parsed = Vec::with_capacity(items.len());
    for val in items {
        let mut rule: NotificationRoutingRule = serde_json::from_value(val).map_err(|e| {
            ConnectorError::GuardBlocked(redact_secrets(&format!(
                "Invalid notification_routing_rules_json rule: {e}"
            )))
        })?;
        rule.id = validate_target_slug(&rule.id)?;
        if !seen.insert(rule.id.clone()) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Duplicate notification routing rule id '{}'.",
                rule.id
            )));
        }
        if rule.name.chars().any(char::is_control)
            || looks_like_inline_notification_secret(&rule.name)
        {
            return Err(ConnectorError::GuardBlocked(
                "Notification routing rule name contains forbidden control or secret data.".into(),
            ));
        }
        rule.name = redact_secrets(rule.name.trim());
        if rule.name.is_empty() {
            rule.name = rule.id.clone();
        }
        let plat = rule.platform.trim().to_ascii_lowercase();
        if !matches!(plat.as_str(), "slack" | "teams") {
            return Err(ConnectorError::GuardBlocked(format!(
                "Unsupported notification routing platform '{}'; expected 'slack' or 'teams'.",
                redact_secrets(rule.platform.trim())
            )));
        }
        rule.platform = plat;
        let tid = rule.target_id.trim();
        rule.target_id = if tid.is_empty() || tid.eq_ignore_ascii_case("default") {
            "default".to_string()
        } else {
            validate_target_slug(tid)?
        };
        rule.sources = sanitize_routing_filters(&rule.sources, "sources")?;
        rule.tenants = sanitize_routing_filters(&rule.tenants, "tenants")?;
        rule.severities = sanitize_routing_filters(&rule.severities, "severities")?;
        rule.verdicts = sanitize_routing_filters(&rule.verdicts, "verdicts")?;
        parsed.push(rule);
    }
    Ok(parsed)
}

fn matches_filter(allowed: &[String], actual: &str) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let norm = actual.trim();
    allowed
        .iter()
        .any(|item| item.trim().eq_ignore_ascii_case(norm))
}

/// In-memory cooldown & deduplication tracker for policy-gated alert notifications.
#[derive(Debug, Default)]
pub struct NotificationCooldownTracker {
    last_sent_epoch_secs: HashMap<String, i64>,
}

impl NotificationCooldownTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if the notification is allowed (not in cooldown) and records `now_epoch_secs`.
    pub fn check_and_record(
        &mut self,
        dedup_key: &str,
        cooldown_secs: u64,
        now_epoch_secs: i64,
    ) -> bool {
        let effective_cd = if cooldown_secs == 0 {
            300
        } else {
            cooldown_secs.min(i64::MAX as u64) as i64
        };
        if let Some(&prev) = self.last_sent_epoch_secs.get(dedup_key) {
            if now_epoch_secs.saturating_sub(prev) < effective_cd {
                return false;
            }
        }
        // Bound map size to prevent unbounded memory growth.
        if self.last_sent_epoch_secs.len() >= 2048 {
            self.last_sent_epoch_secs
                .retain(|_, ts| now_epoch_secs.saturating_sub(*ts) < 86_400);
        }
        self.last_sent_epoch_secs
            .insert(dedup_key.to_string(), now_epoch_secs);
        true
    }
}

/// Evaluate routing rules against an alert. Returns an empty list when `kill_switch_engaged` is true.
pub fn evaluate_routing_rules(
    rules: &[NotificationRoutingRule],
    ctx: &RoutingAlertContext,
    kill_switch_engaged: bool,
    tracker: &mut NotificationCooldownTracker,
    now_epoch_secs: i64,
) -> Vec<MatchedNotificationRoute> {
    if kill_switch_engaged {
        return Vec::new();
    }
    let fp = if !ctx.fingerprint.trim().is_empty() {
        ctx.fingerprint.trim()
    } else {
        ctx.alert_id.trim()
    };
    let mut matched = Vec::new();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        if !matches_filter(&rule.sources, &ctx.source)
            || !matches_filter(&rule.tenants, &ctx.tenant)
            || !matches_filter(&rule.severities, &ctx.severity)
            || !matches_filter(&rule.verdicts, &ctx.verdict)
        {
            continue;
        }
        let plat = rule.platform.trim().to_ascii_lowercase();
        let target = if rule.target_id.trim().is_empty() {
            "default".to_string()
        } else {
            rule.target_id.trim().to_ascii_lowercase()
        };
        let dedup_key = format!("{}:{plat}:{target}:{fp}", rule.id.trim());
        let allowed = tracker.check_and_record(&dedup_key, rule.cooldown_secs, now_epoch_secs);
        matched.push(MatchedNotificationRoute {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            platform: plat,
            target_id: target,
            dedup_key,
            suppressed_by_cooldown: !allowed,
        });
    }
    matched
}
