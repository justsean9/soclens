//! Tauri v2 IPC commands for Outbound Webhooks, xMatters Flow/REST notifications,
//! policy-gated routing rules, and read-only xMatters recipient hydration.

pub use crate::commands::webhooks_store::{
    list_notification_rules_inner, list_webhook_targets_inner, save_notification_rules_inner,
    save_webhook_targets_inner,
};

use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::build_xmatters_connector;
use crate::commands::rbac::redacted_audit_log;
use crate::commands::trio_actions::resolve_verified_actor;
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
use std::sync::Mutex;
use tauri::State;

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
    let settings = state.snapshot()?.settings.clone();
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
) -> Result<Vec<WebhookTargetSummary>, crate::ipc_error::IpcError> {
    list_webhook_targets_inner(&state).map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn save_webhook_targets(
    state: State<'_, AppState>,
    profile: String,
    targets: Vec<WebhookTargetInput>,
    target_secrets: Option<HashMap<String, WebhookTargetSecretInput>>,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    save_webhook_targets_inner(&state, profile, targets, target_secrets, true)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn list_notification_rules(
    state: State<'_, AppState>,
) -> Result<Vec<NotificationRule>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    list_notification_rules_inner(&state).map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn save_notification_rules(
    state: State<'_, AppState>,
    profile: String,
    rules: Vec<NotificationRule>,
) -> Result<Vec<NotificationRule>, crate::ipc_error::IpcError> {
    save_notification_rules_inner(&state, profile, rules, true)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn test_webhook_target_with_transport(
    state: &AppState,
    target_id: String,
    confirmed: Option<bool>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<WebhookDeliveryResult, String> {
    let clean_target = target_id.trim().to_string();
    let actor = resolve_verified_actor(state, "webhook_test_sent", &clean_target).await?;
    if confirmed != Some(true) {
        let msg = "Confirmation required: sending a live webhook test requires explicit analyst confirmation.".to_string();
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(&actor, "webhook_test_sent", &clean_target, "denied", &msg),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(msg);
    }
    let target = match resolve_target_by_id(state, &clean_target) {
        Ok(t) => t,
        Err(msg) => {
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(&actor, "webhook_test_sent", &clean_target, "denied", &msg),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(msg);
        }
    };
    let dispatcher = if tx_override.is_some() {
        WebhookDispatcher::with_retry_delay_ms(0)
    } else {
        WebhookDispatcher::new()
    };
    let res = match tx_override {
        Some(tx) => dispatcher.send_test_with(tx, &target, &actor).await,
        None => dispatcher.send_test(&target, &actor).await,
    };
    match res {
        Ok(report) => {
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "webhook_test_sent",
                    &target.id,
                    "ok",
                    &format!("status={} signed={}", report.status_code, report.signed),
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            Ok(report)
        }
        Err(err) => {
            let msg = redact_secrets(&err.to_string());
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(&actor, "webhook_test_sent", &target.id, "error", &msg),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            Err(msg)
        }
    }
}

#[tauri::command]
pub async fn test_webhook_target(
    state: State<'_, AppState>,
    target_id: String,
    confirmed: Option<bool>,
) -> Result<WebhookDeliveryResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    test_webhook_target_with_transport(&state, target_id, confirmed, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn send_webhook_notification_with_transport(
    state: &AppState,
    target_id: String,
    mut context: NotificationContext,
    confirmed: Option<bool>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<WebhookDeliveryResult, String> {
    let clean_target = target_id.trim().to_string();
    let actor = resolve_verified_actor(state, "webhook_notification_sent", &clean_target).await?;
    if confirmed != Some(true) {
        let msg = "Confirmation required: outbound webhook notification dispatch requires explicit analyst confirmation.".to_string();
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "webhook_notification_sent",
                &clean_target,
                "denied",
                &msg,
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(msg);
    }
    if context.title.trim().is_empty() && context.summary.trim().is_empty() {
        let msg = "Validation error: notification title or summary cannot be empty.".to_string();
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "webhook_notification_sent",
                &clean_target,
                "denied",
                &msg,
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(msg);
    }
    context.analyst = actor.clone();
    let target = match resolve_target_by_id(state, &clean_target) {
        Ok(t) => t,
        Err(msg) => {
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "webhook_notification_sent",
                    &clean_target,
                    "denied",
                    &msg,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(msg);
        }
    };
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
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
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
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            Ok(report)
        }
        Err(err) => {
            let msg = redact_secrets(&err.to_string());
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "webhook_notification_sent",
                    &target.id,
                    "error",
                    &msg,
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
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
) -> Result<WebhookDeliveryResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    send_webhook_notification_with_transport(&state, target_id, context, confirmed, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn evaluate_notification_rules_with_transport(
    state: &AppState,
    mut context: NotificationContext,
    confirmed: Option<bool>,
    tracker: &Mutex<NotificationCooldownTracker>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<RuleEvaluationReport, String> {
    let event_target = if context.event_key.trim().is_empty() {
        "notification_rules"
    } else {
        context.event_key.trim()
    }
    .to_string();
    let actor = resolve_verified_actor(state, "notification_rule_evaluated", &event_target).await?;
    if confirmed != Some(true) {
        let msg = "Confirmation required: evaluating and dispatching notification rules requires explicit analyst confirmation.".to_string();
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "notification_rule_evaluated",
                &event_target,
                "denied",
                &msg,
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(msg);
    }
    context.analyst = actor.clone();
    let settings = state.snapshot()?.settings.clone();
    if !connector_not_disabled(&settings, "webhooks_enabled") {
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "notification_rule_evaluated",
                &event_target,
                "denied",
                "Outbound webhooks are disabled in Settings.",
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Ok(RuleEvaluationReport::default());
    }
    let kill_switch_active = state.kill_switch.is_engaged();
    let raw_rules = settings
        .custom_fields
        .get("webhook_rules_json")
        .map(String::as_str)
        .unwrap_or("");
    let rules = if raw_rules.trim().is_empty() {
        Vec::new()
    } else {
        match validate_notification_rules_json(raw_rules) {
            Ok(parsed) => parsed,
            Err(err) => {
                let msg =
                    redact_secrets(&format!("Invalid webhook_rules_json configuration: {err}"));
                if let Err(err) = audit_repo::append_audit_log(
                    &state.pool(),
                    &redacted_audit_log(
                        &actor,
                        "notification_rule_evaluated",
                        &event_target,
                        "error",
                        &msg,
                    ),
                )
                .await
                {
                    eprintln!("[soclens] Forensic audit write failed: {err}");
                }
                return Err(format!("Validation error: {msg}"));
            }
        }
    };
    let decisions = {
        let mut guard = tracker.lock().map_err(|e| e.to_string())?;
        guard.evaluate_at(&rules, &context, kill_switch_active, Utc::now())
    };
    if decisions.is_empty() {
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "notification_rule_evaluated",
                &event_target,
                "ok",
                "Evaluated notification rules: 0 rules matched",
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
    }

    let secrets = state.effective_secrets_snapshot()?;
    let targets = resolve_webhook_targets(&settings, &secrets);
    let dispatcher = if tx_override.is_some() {
        WebhookDispatcher::with_retry_delay_ms(0)
    } else {
        WebhookDispatcher::new()
    };
    let mut deliveries = Vec::new();
    let mut dispatch_jobs: Vec<(String, WebhookTargetConfig)> = Vec::new();
    for dec in &decisions {
        if let Some(ref reason) = dec.suppressed_reason {
            if let Err(e) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "notification_rule_suppressed",
                    &dec.rule_id,
                    "suppressed",
                    &format!("reason={reason} event_key={}", context.event_key),
                ),
            )
            .await
            {
                eprintln!("[soclens] Failed to append notification_rule_suppressed audit: {e}");
            }
            continue;
        }
        for tid in &dec.target_ids {
            let Some(target) = targets.iter().find(|t| t.id.eq_ignore_ascii_case(tid)) else {
                if let Err(e) = audit_repo::append_audit_log(
                    &state.pool(),
                    &redacted_audit_log(
                        &actor,
                        "notification_rule_dispatched",
                        &format!("{}:{}", dec.rule_id, tid),
                        "denied",
                        &format!(
                            "Configured rule target '{}' was not found or is invalid",
                            redact_secrets(tid)
                        ),
                    ),
                )
                .await
                {
                    eprintln!("[soclens] Failed to append notification_rule_dispatched audit: {e}");
                }
                continue;
            };
            dispatch_jobs.push((dec.rule_id.clone(), target.clone()));
        }
    }

    let dispatch_results: Vec<(
        String,
        WebhookTargetConfig,
        Result<WebhookDeliveryResult, soclens_connectors::ConnectorError>,
    )> = if let Some(tx) = tx_override {
        let mut out = Vec::with_capacity(dispatch_jobs.len());
        for (rule_id, target) in dispatch_jobs {
            let res = dispatcher.send_with(tx, &target, &context).await;
            out.push((rule_id, target, res));
        }
        out
    } else {
        let mut set = tokio::task::JoinSet::new();
        for (idx, (rule_id, target)) in dispatch_jobs.into_iter().enumerate() {
            let d = dispatcher.clone();
            let ctx = context.clone();
            set.spawn(async move {
                let res = d.send(&target, &ctx).await;
                (idx, rule_id, target, res)
            });
        }
        let mut collected = Vec::with_capacity(set.len());
        while let Some(joined) = set.join_next().await {
            if let Ok(item) = joined {
                collected.push(item);
            }
        }
        collected.sort_by_key(|(idx, _, _, _)| *idx);
        collected
            .into_iter()
            .map(|(_, rule_id, target, res)| (rule_id, target, res))
            .collect()
    };

    for (rule_id, target, res) in dispatch_results {
        match res {
            Ok(rep) => {
                if let Err(e) = audit_repo::append_audit_log(
                    &state.pool(),
                    &redacted_audit_log(
                        &actor,
                        "notification_rule_dispatched",
                        &format!("{}:{}", rule_id, target.id),
                        "ok",
                        &format!("event_key={} status={}", context.event_key, rep.status_code),
                    ),
                )
                .await
                {
                    eprintln!("[soclens] Failed to append notification_rule_dispatched audit: {e}");
                }
                deliveries.push(rep);
            }
            Err(err) => {
                let msg = redact_secrets(&err.to_string());
                if let Err(e) = audit_repo::append_audit_log(
                    &state.pool(),
                    &redacted_audit_log(
                        &actor,
                        "notification_rule_dispatched",
                        &format!("{}:{}", rule_id, target.id),
                        "error",
                        &msg,
                    ),
                )
                .await
                {
                    eprintln!("[soclens] Failed to append notification_rule_dispatched audit: {e}");
                }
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
    confirmed: Option<bool>,
) -> Result<RuleEvaluationReport, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    evaluate_notification_rules_with_transport(
        &state,
        context,
        confirmed,
        &state.webhook_cooldowns,
        None,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn list_xmatters_recipients_with_transport(
    state: &AppState,
    query: Option<String>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<XMattersRecipientsResult, String> {
    let q = query.unwrap_or_default();
    let target_query = if q.trim().is_empty() {
        "xmatters_recipients"
    } else {
        q.trim()
    };
    let actor = resolve_verified_actor(state, "xmatters_recipients_listed", target_query).await?;
    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_xmatters_connector(&settings, &secrets);
    if !conn.config.has_credentials() || !connector_not_disabled(&settings, "xmatters_enabled") {
        let msg =
            "xMatters REST credentials are not configured or connector is disabled.".to_string();
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "xmatters_recipients_listed",
                target_query,
                "denied",
                &msg,
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Ok(XMattersRecipientsResult {
            ok: false,
            recipients: Vec::new(),
            message: msg,
        });
    }
    let (groups_res, people_res) = tokio::join!(
        async {
            match tx_override {
                Some(tx) => conn.search_groups_with(tx, &q, 20).await,
                None => conn.search_groups(&q, 20).await,
            }
        },
        async {
            match tx_override {
                Some(tx) => conn.search_people_with(tx, &q, 20).await,
                None => conn.search_people(&q, 20).await,
            }
        }
    );
    let groups_err = groups_res
        .as_ref()
        .err()
        .map(|e| redact_secrets(&e.to_string()));
    let people_err = people_res
        .as_ref()
        .err()
        .map(|e| redact_secrets(&e.to_string()));
    if groups_err.is_some() && people_err.is_some() {
        let detail = format!(
            "groups_err={} people_err={}",
            groups_err.as_deref().unwrap_or(""),
            people_err.as_deref().unwrap_or("")
        );
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "xmatters_recipients_listed",
                target_query,
                "error",
                &detail,
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Ok(XMattersRecipientsResult {
            ok: false,
            recipients: Vec::new(),
            message: format!("xMatters recipient lookup failed: {detail}"),
        });
    }
    let groups = groups_res.unwrap_or_default();
    let people = people_res.unwrap_or_default();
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
    let status = if groups_err.is_some() || people_err.is_some() {
        "partial"
    } else {
        "ok"
    };
    let msg = format!("Loaded {} xMatters recipient(s).", recipients.len());
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "xmatters_recipients_listed",
            target_query,
            status,
            &msg,
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(XMattersRecipientsResult {
        ok: true,
        message: msg,
        recipients,
    })
}

#[tauri::command]
pub async fn list_xmatters_recipients(
    state: State<'_, AppState>,
    query: Option<String>,
) -> Result<XMattersRecipientsResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    list_xmatters_recipients_with_transport(&state, query, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
