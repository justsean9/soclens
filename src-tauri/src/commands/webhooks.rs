//! Tauri v2 IPC commands for Outbound Webhooks, xMatters Flow/REST notifications,
//! policy-gated routing rules, and read-only xMatters recipient hydration.

pub use crate::commands::webhooks_store::{
    list_notification_rules_inner, list_webhook_targets_inner, save_notification_rules_inner,
    save_webhook_targets_inner,
};

use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::build_xmatters_connector;
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::state::AppState;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_connectors::webhooks::{
    resolve_webhook_targets, validate_notification_rules_json, NotificationContext,
    NotificationCooldownTracker, NotificationRule, RuleMatchDecision, WebhookDeliveryResult,
    WebhookDispatcher, WebhookTargetConfig, DEFAULT_TIMEOUT_SECS,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::BootstrapState;
use soclens_storage::audit_repo;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use tauri::State;

fn global_cooldown_tracker() -> &'static Mutex<NotificationCooldownTracker> {
    static TRACKER: OnceLock<Mutex<NotificationCooldownTracker>> = OnceLock::new();
    TRACKER.get_or_init(|| Mutex::new(NotificationCooldownTracker::new()))
}

fn default_true() -> bool {
    true
}

fn default_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_retries() -> u8 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookTargetSummary {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub url: String,
    pub method: String,
    pub auth_mode: String,
    pub auth_header_name: String,
    pub username: String,
    pub signature_header: String,
    pub custom_headers: Vec<(String, String)>,
    pub payload_template: Option<String>,
    pub default_recipients: String,
    pub allow_private_network: bool,
    pub allow_insecure_http: bool,
    pub timeout_secs: u64,
    pub max_retries: u8,
    pub enabled: bool,
    pub has_auth_token: bool,
    pub has_password: bool,
    pub has_signing_secret: bool,
    pub has_signed_url: bool,
    pub secret_source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WebhookTargetInput {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub url: String,
    pub method: String,
    pub auth_mode: String,
    pub auth_header_name: String,
    pub username: String,
    pub signature_header: String,
    pub custom_headers: Vec<(String, String)>,
    pub payload_template: Option<String>,
    pub default_recipients: String,
    pub allow_private_network: bool,
    pub allow_insecure_http: bool,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_retries")]
    pub max_retries: u8,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WebhookTargetSecretInput {
    pub auth_token: Option<String>,
    pub password: Option<String>,
    pub signing_secret: Option<String>,
    pub signed_url: Option<String>,
    pub clear_auth_token: bool,
    pub clear_password: bool,
    pub clear_signing_secret: bool,
    pub clear_signed_url: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleEvaluationReport {
    pub kill_switch_active: bool,
    pub decisions: Vec<RuleMatchDecision>,
    pub deliveries: Vec<WebhookDeliveryResult>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XMattersRecipientItem {
    pub id: String,
    pub target_name: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XMattersRecipientsResult {
    pub ok: bool,
    pub recipients: Vec<XMattersRecipientItem>,
    pub message: String,
}

fn resolve_target_by_id(state: &AppState, target_id: &str) -> Result<WebhookTargetConfig, String> {
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    if !connector_not_disabled(&settings, "webhooks_enabled") {
        return Err("Outbound webhooks are disabled in Settings.".into());
    }
    let secrets = state.effective_secrets_snapshot()?;
    let wanted = target_id.trim();
    resolve_webhook_targets(&settings, &secrets)
        .into_iter()
        .find(|t| t.id.eq_ignore_ascii_case(wanted))
        .ok_or_else(|| {
            format!(
                "Webhook target '{}' is not configured.",
                redact_secrets(wanted)
            )
        })
}

#[tauri::command]
pub async fn list_webhook_targets(
    state: State<'_, AppState>,
) -> Result<Vec<WebhookTargetSummary>, String> {
    list_webhook_targets_inner(&state)
}

#[tauri::command]
pub async fn save_webhook_targets(
    state: State<'_, AppState>,
    profile: String,
    targets: Vec<WebhookTargetInput>,
    target_secrets: Option<HashMap<String, WebhookTargetSecretInput>>,
) -> Result<BootstrapState, String> {
    save_webhook_targets_inner(&state, profile, targets, target_secrets, true).await
}

#[tauri::command]
pub async fn list_notification_rules(
    state: State<'_, AppState>,
) -> Result<Vec<NotificationRule>, String> {
    list_notification_rules_inner(&state)
}

#[tauri::command]
pub async fn save_notification_rules(
    state: State<'_, AppState>,
    profile: String,
    rules: Vec<NotificationRule>,
) -> Result<Vec<NotificationRule>, String> {
    save_notification_rules_inner(&state, profile, rules, true).await
}

pub async fn test_webhook_target_with_transport(
    state: &AppState,
    target_id: String,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<WebhookDeliveryResult, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let target = resolve_target_by_id(state, &target_id)?;
    let dispatcher = if tx_override.is_some() {
        WebhookDispatcher::with_retry_delay_ms(0)
    } else {
        WebhookDispatcher::new()
    };
    let res = match tx_override {
        Some(tx) => dispatcher.send_test_with(tx, &target, &actor).await,
        None => {
            let tx = dispatcher.transport_for(&target);
            dispatcher.send_test_with(&tx, &target, &actor).await
        }
    };
    match res {
        Ok(report) => {
            let _ = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    &actor,
                    "webhook_test_sent",
                    &target.id,
                    "ok",
                    &format!("status={} signed={}", report.status_code, report.signed),
                ),
            )
            .await;
            Ok(report)
        }
        Err(err) => {
            let msg = redact_secrets(&err.to_string());
            let _ = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(&actor, "webhook_test_sent", &target.id, "error", &msg),
            )
            .await;
            Err(msg)
        }
    }
}

#[tauri::command]
pub async fn test_webhook_target(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<WebhookDeliveryResult, String> {
    test_webhook_target_with_transport(&state, target_id, None).await
}

pub async fn send_webhook_notification_with_transport(
    state: &AppState,
    target_id: String,
    mut context: NotificationContext,
    confirmed: Option<bool>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<WebhookDeliveryResult, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let clean_target = target_id.trim().to_string();
    if confirmed != Some(true) {
        let msg = "Confirmation required: outbound webhook notification dispatch requires explicit analyst confirmation.".to_string();
        let _ = audit_repo::append_audit_log(
            &state.storage.pool,
            &redacted_audit_log(
                &actor,
                "webhook_notification_sent",
                &clean_target,
                "denied",
                &msg,
            ),
        )
        .await;
        return Err(msg);
    }
    if context.title.trim().is_empty() && context.summary.trim().is_empty() {
        return Err("Validation error: notification title or summary cannot be empty.".into());
    }
    context.analyst = actor.clone();
    let target = resolve_target_by_id(state, &clean_target)?;
    let dispatcher = if tx_override.is_some() {
        WebhookDispatcher::with_retry_delay_ms(0)
    } else {
        WebhookDispatcher::new()
    };
    let res = match tx_override {
        Some(tx) => dispatcher.send_with(tx, &target, &context).await,
        None => dispatcher.send(&target, &context).await,
    };
    match res {
        Ok(report) => {
            let _ = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    &actor,
                    "webhook_notification_sent",
                    &target.id,
                    "ok",
                    &format!(
                        "event_key={} status={} attempts={} signed={}",
                        context.event_key, report.status_code, report.attempts, report.signed
                    ),
                ),
            )
            .await;
            Ok(report)
        }
        Err(err) => {
            let msg = redact_secrets(&err.to_string());
            let _ = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    &actor,
                    "webhook_notification_sent",
                    &target.id,
                    "error",
                    &msg,
                ),
            )
            .await;
            Err(msg)
        }
    }
}

#[tauri::command]
pub async fn send_webhook_notification(
    state: State<'_, AppState>,
    target_id: String,
    context: NotificationContext,
    confirmed: Option<bool>,
) -> Result<WebhookDeliveryResult, String> {
    send_webhook_notification_with_transport(&state, target_id, context, confirmed, None).await
}

pub async fn evaluate_notification_rules_with_transport(
    state: &AppState,
    context: NotificationContext,
    tracker: &Mutex<NotificationCooldownTracker>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<RuleEvaluationReport, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    if !connector_not_disabled(&settings, "webhooks_enabled") {
        return Ok(RuleEvaluationReport::default());
    }
    let kill_switch_active = state.kill_switch.is_engaged();
    let raw_rules = settings
        .custom_fields
        .get("webhook_rules_json")
        .map(String::as_str)
        .unwrap_or("");
    let rules = validate_notification_rules_json(raw_rules).unwrap_or_default();
    let decisions = {
        let mut guard = tracker.lock().map_err(|e| e.to_string())?;
        guard.evaluate_at(&rules, &context, kill_switch_active, Utc::now())
    };

    let secrets = state.effective_secrets_snapshot()?;
    let targets = resolve_webhook_targets(&settings, &secrets);
    let dispatcher = if tx_override.is_some() {
        WebhookDispatcher::with_retry_delay_ms(0)
    } else {
        WebhookDispatcher::new()
    };
    let mut deliveries = Vec::new();
    for dec in &decisions {
        if let Some(ref reason) = dec.suppressed_reason {
            let _ = audit_repo::append_audit_log(
                &state.storage.pool,
                &redacted_audit_log(
                    &actor,
                    "notification_rule_suppressed",
                    &dec.rule_id,
                    "suppressed",
                    &format!("reason={reason} event_key={}", context.event_key),
                ),
            )
            .await;
            continue;
        }
        for tid in &dec.target_ids {
            let Some(target) = targets.iter().find(|t| t.id.eq_ignore_ascii_case(tid)) else {
                continue;
            };
            let res = match tx_override {
                Some(tx) => dispatcher.send_with(tx, target, &context).await,
                None => dispatcher.send(target, &context).await,
            };
            match res {
                Ok(rep) => {
                    let _ = audit_repo::append_audit_log(
                        &state.storage.pool,
                        &redacted_audit_log(
                            &actor,
                            "notification_rule_dispatched",
                            &format!("{}:{}", dec.rule_id, target.id),
                            "ok",
                            &format!("event_key={} status={}", context.event_key, rep.status_code),
                        ),
                    )
                    .await;
                    deliveries.push(rep);
                }
                Err(err) => {
                    let msg = redact_secrets(&err.to_string());
                    let _ = audit_repo::append_audit_log(
                        &state.storage.pool,
                        &redacted_audit_log(
                            &actor,
                            "notification_rule_dispatched",
                            &format!("{}:{}", dec.rule_id, target.id),
                            "error",
                            &msg,
                        ),
                    )
                    .await;
                    deliveries.push(WebhookDeliveryResult {
                        ok: false,
                        target_id: target.id.clone(),
                        target_name: target.name.clone(),
                        detail: msg,
                        ..WebhookDeliveryResult::default()
                    });
                }
            }
        }
    }

    Ok(RuleEvaluationReport {
        kill_switch_active,
        decisions,
        deliveries,
    })
}

#[tauri::command]
pub async fn evaluate_notification_rules(
    state: State<'_, AppState>,
    context: NotificationContext,
) -> Result<RuleEvaluationReport, String> {
    evaluate_notification_rules_with_transport(&state, context, global_cooldown_tracker(), None)
        .await
}

pub async fn list_xmatters_recipients_with_transport(
    state: &AppState,
    query: Option<String>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<XMattersRecipientsResult, String> {
    let _ = resolve_verified_identity(state)?;
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_xmatters_connector(&settings, &secrets);
    if !conn.config.has_credentials() || !connector_not_disabled(&settings, "xmatters_enabled") {
        return Ok(XMattersRecipientsResult {
            ok: false,
            recipients: Vec::new(),
            message: "xMatters REST credentials are not configured or connector is disabled."
                .into(),
        });
    }
    let q = query.unwrap_or_default();
    let groups = match tx_override {
        Some(tx) => conn.search_groups_with(tx, &q, 20).await,
        None => conn.search_groups(&q, 20).await,
    }
    .unwrap_or_default();
    let people = match tx_override {
        Some(tx) => conn.search_people_with(tx, &q, 20).await,
        None => conn.search_people(&q, 20).await,
    }
    .unwrap_or_default();
    let mut recipients = Vec::new();
    for g in groups {
        recipients.push(XMattersRecipientItem {
            id: g.id,
            target_name: redact_secrets(&g.target_name),
            kind: "GROUP".into(),
            detail: redact_secrets(&g.site_name),
        });
    }
    for p in people {
        let name = format!("{} {}", p.first_name.trim(), p.last_name.trim())
            .trim()
            .to_string();
        recipients.push(XMattersRecipientItem {
            id: p.id,
            target_name: redact_secrets(&p.target_name),
            kind: "PERSON".into(),
            detail: redact_secrets(if name.is_empty() { &p.email } else { &name }),
        });
    }
    Ok(XMattersRecipientsResult {
        ok: true,
        message: format!("Loaded {} xMatters recipient(s).", recipients.len()),
        recipients,
    })
}

#[tauri::command]
pub async fn list_xmatters_recipients(
    state: State<'_, AppState>,
    query: Option<String>,
) -> Result<XMattersRecipientsResult, String> {
    list_xmatters_recipients_with_transport(&state, query, None).await
}
