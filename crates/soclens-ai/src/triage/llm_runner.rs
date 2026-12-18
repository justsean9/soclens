use super::deterministic::{analyze_alert_deterministic, sanitize_llm_triage_assessment};
use super::prompts::{build_refine_note_prompts, build_triage_llm_prompts_with_static};
use crate::providers::routing::{
    extract_json_object, is_reasoning_model, load_admin_task_routing, resolve_routing_config,
    resolve_task_model_with_routing, AiTaskKind,
};
use crate::providers::{
    resolve_llm_api_key, stream_llm_completion_with_routing, LlmStreamRequest, StreamDelta,
    ToolLoopPolicy,
};
use crate::triage_rules::{build_draft_note, collect_defanged_iocs};
use crate::AiError;
use soclens_core::redaction::{redact_secrets, StreamingSecretRedactor};
use soclens_core::{
    AIPolicyConfig, AiTaskRoutingConfig, AiTriageAssessment, AlertQueueItem, ConnectorSettings,
    SocLearningEntry,
};
use soclens_storage::{entity_repo, knowledge_repo, queue_repo, StorageEngine, StorageError};
use std::collections::HashMap;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Default)]
pub struct TriageLlmConfig {
    pub settings: ConnectorSettings,
    pub secrets: HashMap<String, String>,
}

fn check_triage_cancelled(
    kill_switch: Option<&crate::orchestrator::KillSwitchController>,
    cancel_token: Option<&CancellationToken>,
) -> Result<(), AiError> {
    if let Some(tok) = cancel_token {
        if tok.is_cancelled() {
            if kill_switch.is_some_and(|ks| ks.is_engaged()) {
                return Err(AiError::KillSwitchEngaged);
            }
            return Err(AiError::Cancelled);
        }
        if kill_switch.is_some_and(|ks| ks.is_engaged()) {
            return Err(AiError::KillSwitchEngaged);
        }
    }
    Ok(())
}

/// Run structured AI triage on a queue alert (LLM-assisted when configured & kill-switch OFF,
/// deterministic evidence + tenant-isolated knowledge analyzer offline/fallback), then persist.
pub async fn run_alert_triage(
    storage: &StorageEngine,
    llm_cfg: &TriageLlmConfig,
    ai_policy: &AIPolicyConfig,
    alert_id: &str,
    force: bool,
) -> Result<AlertQueueItem, AiError> {
    run_alert_triage_with_cancel(storage, llm_cfg, ai_policy, alert_id, force, None, None).await
}

pub async fn run_alert_triage_with_kill_switch(
    storage: &StorageEngine,
    llm_cfg: &TriageLlmConfig,
    ai_policy: &AIPolicyConfig,
    alert_id: &str,
    force: bool,
    kill_switch: Option<&crate::orchestrator::KillSwitchController>,
) -> Result<AlertQueueItem, AiError> {
    run_alert_triage_with_cancel(
        storage,
        llm_cfg,
        ai_policy,
        alert_id,
        force,
        kill_switch,
        None,
    )
    .await
}

pub async fn run_alert_triage_with_cancel(
    storage: &StorageEngine,
    llm_cfg: &TriageLlmConfig,
    ai_policy: &AIPolicyConfig,
    alert_id: &str,
    force: bool,
    kill_switch: Option<&crate::orchestrator::KillSwitchController>,
    cancel_token: Option<&CancellationToken>,
) -> Result<AlertQueueItem, AiError> {
    check_triage_cancelled(kill_switch, cancel_token)?;
    let alert = queue_repo::get_queue_item(&storage.pool, alert_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Queue alert `{alert_id}` not found.")))?;
    if !force
        && alert
            .ai_triage
            .as_ref()
            .is_some_and(|t| t.status == "ready")
    {
        return Ok(alert);
    }

    let _ = entity_repo::ingest_alert_entities(&storage.pool, &alert).await;
    let learnings = knowledge_repo::query_relevant_learnings(
        &storage.pool,
        Some(&alert.tenant_id),
        Some("approved"),
    )
    .await
    .unwrap_or_default();
    let statics = soclens_storage::static_context_repo::list_static_context(
        &storage.pool,
        Some(&alert.tenant_id),
        None,
        None,
        100,
    )
    .await
    .unwrap_or_default();
    let open_suggestions = soclens_storage::static_context_repo::list_entity_suggestions(
        &storage.pool,
        Some(&alert.tenant_id),
        Some("open"),
        50,
    )
    .await
    .unwrap_or_default();
    let similar = queue_repo::find_similar_alerts_in_tenant(&storage.pool, alert_id, 5)
        .await
        .unwrap_or_default();

    let admin_routing = load_admin_task_routing(&storage.pool).await;

    let mut baseline = analyze_alert_deterministic(&alert, &learnings, &similar);
    crate::triage_rules::apply_static_context_and_drift(
        &mut baseline,
        &alert,
        &statics,
        &open_suggestions,
    );
    check_triage_cancelled(kill_switch, cancel_token)?;
    let ks_engaged = ai_policy.kill_switch_engaged || kill_switch.is_some_and(|ks| ks.is_engaged());
    let assessment = if !ks_engaged {
        match try_llm_triage(
            &alert,
            &learnings,
            &statics,
            &similar,
            &baseline,
            llm_cfg,
            admin_routing.as_ref(),
            kill_switch,
            cancel_token,
        )
        .await
        {
            Some(mut llm_res) => {
                crate::triage_rules::apply_static_context_and_drift(
                    &mut llm_res,
                    &alert,
                    &statics,
                    &open_suggestions,
                );
                llm_res
            }
            None => baseline,
        }
    } else {
        baseline
    };
    check_triage_cancelled(kill_switch, cancel_token)?;
    if !assessment.matched_memory_ids.is_empty() {
        let _ = knowledge_repo::increment_learning_use_count(
            &storage.pool,
            &assessment.matched_memory_ids,
        )
        .await;
    }

    let updated = queue_repo::update_alert_ai_triage(&storage.pool, alert_id, &assessment)
        .await?
        .unwrap_or_else(|| {
            let mut cloned = alert;
            cloned.ai_triage = Some(assessment);
            cloned
        });
    storage.emit_sync("queue_updated", "queue", alert_id, "default");
    Ok(updated)
}

/// Refine a closeout note (`shorten`, `executive`, `add_iocs`, `regenerate`) with redaction.
pub async fn refine_closeout_note(
    alert: &AlertQueueItem,
    current_note: &str,
    style: &str,
    disposition: &str,
    llm_cfg: Option<&TriageLlmConfig>,
    ai_policy: Option<&AIPolicyConfig>,
) -> String {
    refine_closeout_note_with_kill_switch(
        alert,
        current_note,
        style,
        disposition,
        llm_cfg,
        ai_policy,
        None,
    )
    .await
}

pub async fn refine_closeout_note_with_kill_switch(
    alert: &AlertQueueItem,
    current_note: &str,
    style: &str,
    disposition: &str,
    llm_cfg: Option<&TriageLlmConfig>,
    ai_policy: Option<&AIPolicyConfig>,
    kill_switch: Option<&crate::orchestrator::KillSwitchController>,
) -> String {
    refine_closeout_note_with_cancel(
        alert,
        current_note,
        style,
        disposition,
        llm_cfg,
        ai_policy,
        kill_switch,
        None,
    )
    .await
    .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
pub async fn refine_closeout_note_with_cancel(
    alert: &AlertQueueItem,
    current_note: &str,
    style: &str,
    disposition: &str,
    llm_cfg: Option<&TriageLlmConfig>,
    ai_policy: Option<&AIPolicyConfig>,
    kill_switch: Option<&crate::orchestrator::KillSwitchController>,
    cancel_token: Option<&CancellationToken>,
) -> Result<String, AiError> {
    check_triage_cancelled(kill_switch, cancel_token)?;
    let clean_note = redact_secrets(current_note.trim());
    let norm_style = style.trim().to_ascii_lowercase();
    let eff_disp = if disposition.trim().is_empty() {
        alert.disposition.as_str()
    } else {
        disposition.trim()
    };

    if let Some(cfg) = llm_cfg {
        let ks_on = ai_policy.is_some_and(|p| p.kill_switch_engaged)
            || kill_switch.is_some_and(|ks| ks.is_engaged());
        if !ks_on {
            let maybe_refined = try_llm_refine_note(
                alert,
                &clean_note,
                &norm_style,
                eff_disp,
                cfg,
                kill_switch,
                cancel_token,
            )
            .await;
            check_triage_cancelled(kill_switch, cancel_token)?;
            if let Some(refined) = maybe_refined {
                return Ok(redact_secrets(&refined));
            }
        }
    }
    check_triage_cancelled(kill_switch, cancel_token)?;

    let out = match norm_style.as_str() {
        "shorten" => {
            let base = if clean_note.is_empty() {
                build_draft_note(alert, eff_disp, "")
            } else {
                clean_note
            };
            let compact = base
                .split(['\n', '.'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(2)
                .collect::<Vec<_>>()
                .join(". ");
            if compact.is_empty() {
                format!("Closed `{}` as {eff_disp}.", alert.title)
            } else if compact.ends_with('.') {
                compact
            } else {
                format!("{compact}.")
            }
        }
        "executive" => {
            let findings = if clean_note.is_empty() {
                redact_secrets(&alert.summary)
            } else {
                clean_note
            };
            format!(
                "Executive Summary — {} ({}, Tenant: {}):\n- Disposition: {}\n- Key Findings: {}\n- Action Taken: Alert reviewed and closed per SOC response procedure.",
                redact_secrets(&alert.title),
                alert.source.default_display_label(),
                alert.tenant_id,
                eff_disp,
                findings
            )
        }
        "add_iocs" => {
            let iocs = collect_defanged_iocs(alert);
            let base = if clean_note.is_empty() {
                build_draft_note(alert, eff_disp, "")
            } else {
                clean_note
            };
            if iocs.is_empty() {
                base
            } else {
                format!("{base}\n\nIndicators (defanged): {}", iocs.join(", "))
            }
        }
        _ => build_draft_note(alert, eff_disp, ""),
    };
    Ok(redact_secrets(&out))
}

pub fn build_llm_request(
    cfg: &TriageLlmConfig,
    sys: String,
    usr: String,
) -> Option<LlmStreamRequest> {
    build_llm_request_for_task(cfg, None, AiTaskKind::TriageFast, sys, usr)
}

pub fn build_llm_request_for_task(
    cfg: &TriageLlmConfig,
    admin_routing: Option<&AiTaskRoutingConfig>,
    task_kind: AiTaskKind,
    sys: String,
    usr: String,
) -> Option<LlmStreamRequest> {
    let prov = crate::providers::resolve_effective_provider(&cfg.settings, None);
    if prov.is_empty() {
        return None;
    }
    let is_directline = prov == "copilot_directline";
    let directline_token_endpoint = if is_directline {
        crate::providers::resolve_directline_token_endpoint(&cfg.secrets)
    } else {
        None
    };
    let key = resolve_llm_api_key(&prov, &cfg.secrets);
    let base_url = crate::providers::resolve_provider_base_url(&prov, &cfg.settings);
    if key.is_empty()
        && prov != "ollama"
        && !crate::providers::is_keyless_loopback_openai(&prov, &base_url)
        && !(is_directline && directline_token_endpoint.is_some())
    {
        return None;
    }
    let routing = resolve_routing_config(&cfg.settings, admin_routing);
    let model = resolve_task_model_with_routing(&cfg.settings, &routing, task_kind);

    let reasoning_effort = cfg
        .settings
        .custom_fields
        .get("rf_llm_reasoning_effort")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let verify_ssl = cfg.settings.effective_verify_ssl();
    let ca_bundle = cfg
        .settings
        .custom_fields
        .get("ca_bundle")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            (!cfg.settings.splunk_ca_bundle.trim().is_empty())
                .then(|| cfg.settings.splunk_ca_bundle.clone())
        });
    let https_proxy = if routing.llm_bypass_proxy {
        None
    } else {
        cfg.settings
            .custom_fields
            .get("https_proxy")
            .cloned()
            .filter(|s| !s.trim().is_empty())
    };
    Some(LlmStreamRequest {
        provider: prov,
        base_url,
        api_key: key,
        model,
        system_prompt: redact_secrets(&sys),
        user_prompt: redact_secrets(&usr),
        history: Vec::new(),
        reasoning_effort,
        response_format: None,
        verify_ssl,
        ca_bundle,
        https_proxy,
        tools: Vec::new(),
        session_key: None,
        directline_token_endpoint,
    })
}

const MAX_TRIAGE_LLM_BYTES: usize = 256 * 1024;

async fn run_one_shot_llm(
    req: LlmStreamRequest,
    routing: AiTaskRoutingConfig,
    kill_switch: Option<&crate::orchestrator::KillSwitchController>,
    cancel_token: Option<&CancellationToken>,
) -> Option<String> {
    struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);
    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    if cancel_token.is_some_and(|t| t.is_cancelled())
        || kill_switch.is_some_and(|ks| ks.is_engaged())
    {
        return None;
    }
    let tok_owned = cancel_token.cloned().unwrap_or_default();
    let (tx, mut rx) = mpsc::channel(256);
    let mut guard = AbortOnDrop(tokio::spawn(async move {
        stream_llm_completion_with_routing(
            &req,
            &routing,
            crate::providers::StreamDeltaTx::Bounded(tx),
            None,
            ToolLoopPolicy::default(),
        )
        .await
    }));
    let ks_wait = async {
        if let Some(ks) = kill_switch {
            ks.wait_engaged().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(ks_wait);
    let mut redactor = StreamingSecretRedactor::default();
    let mut buf = String::new();
    loop {
        if tok_owned.is_cancelled() || kill_switch.is_some_and(|ks| ks.is_engaged()) {
            guard.0.abort();
            return None;
        }
        let maybe_delta = tokio::select! {
            biased;
            _ = &mut ks_wait => {
                guard.0.abort();
                return None;
            }
            _ = tok_owned.cancelled() => {
                guard.0.abort();
                return None;
            }
            d = rx.recv() => d,
        };
        let Some(delta) = maybe_delta else {
            break;
        };
        if let StreamDelta::Token(tok) = delta {
            let chunk = redactor.push(&tok);
            if buf.len().saturating_add(chunk.len()) > MAX_TRIAGE_LLM_BYTES {
                guard.0.abort();
                return None;
            }
            buf.push_str(&chunk);
        }
    }
    if tok_owned.is_cancelled() || kill_switch.is_some_and(|ks| ks.is_engaged()) {
        guard.0.abort();
        return None;
    }
    let tail = redactor.finish();
    if buf.len().saturating_add(tail.len()) > MAX_TRIAGE_LLM_BYTES {
        guard.0.abort();
        return None;
    }
    buf.push_str(&tail);
    let join_res = tokio::select! {
        biased;
        _ = &mut ks_wait => {
            guard.0.abort();
            return None;
        }
        _ = tok_owned.cancelled() => {
            guard.0.abort();
            return None;
        }
        res = &mut guard.0 => res,
    };
    matches!(join_res, Ok(Ok(())))
        .then_some(buf)
        .filter(|s| !s.trim().is_empty())
}

async fn try_repair_triage_json(
    cfg: &TriageLlmConfig,
    admin_routing: Option<&AiTaskRoutingConfig>,
    broken_raw: &str,
    kill_switch: Option<&crate::orchestrator::KillSwitchController>,
    cancel_token: Option<&CancellationToken>,
) -> Option<AiTriageAssessment> {
    let sys = "Convert the following malformed triage output into a single valid JSON object matching AiTriageAssessment. Return ONLY JSON.".to_string();
    let truncated: String = redact_secrets(broken_raw).chars().take(6000).collect();
    let usr = format!("Malformed output:\n{truncated}");
    let mut req = build_llm_request_for_task(cfg, admin_routing, AiTaskKind::TriageFast, sys, usr)?;
    if !is_reasoning_model(&req.model) {
        req.response_format = Some(serde_json::json!({ "type": "json_object" }));
    }
    let repaired_raw = run_one_shot_llm(
        req,
        resolve_routing_config(&cfg.settings, admin_routing),
        kill_switch,
        cancel_token,
    )
    .await?;
    let json_str = extract_json_object(&repaired_raw)?;
    serde_json::from_str::<AiTriageAssessment>(&json_str).ok()
}

#[allow(clippy::too_many_arguments)]
async fn try_llm_triage(
    alert: &AlertQueueItem,
    learnings: &[SocLearningEntry],
    statics: &[soclens_core::static_context::StaticContextEntry],
    similar: &[AlertQueueItem],
    baseline: &AiTriageAssessment,
    cfg: &TriageLlmConfig,
    admin_routing: Option<&AiTaskRoutingConfig>,
    kill_switch: Option<&crate::orchestrator::KillSwitchController>,
    cancel_token: Option<&CancellationToken>,
) -> Option<AiTriageAssessment> {
    let (sys, usr) = build_triage_llm_prompts_with_static(alert, learnings, statics, similar);
    let mut req = build_llm_request_for_task(cfg, admin_routing, AiTaskKind::TriageFast, sys, usr)?;
    if !is_reasoning_model(&req.model) {
        req.response_format = Some(serde_json::json!({ "type": "json_object" }));
    }
    let raw = run_one_shot_llm(
        req,
        resolve_routing_config(&cfg.settings, admin_routing),
        kill_switch,
        cancel_token,
    )
    .await?;
    let parsed = match extract_json_object(&raw)
        .and_then(|s| serde_json::from_str::<AiTriageAssessment>(&s).ok())
    {
        Some(p) => p,
        None => try_repair_triage_json(cfg, admin_routing, &raw, kill_switch, cancel_token).await?,
    };
    Some(sanitize_llm_triage_assessment(parsed, alert, baseline))
}

async fn try_llm_refine_note(
    alert: &AlertQueueItem,
    current_note: &str,
    style: &str,
    disposition: &str,
    cfg: &TriageLlmConfig,
    kill_switch: Option<&crate::orchestrator::KillSwitchController>,
    cancel_token: Option<&CancellationToken>,
) -> Option<String> {
    let (sys, usr) = build_refine_note_prompts(alert, current_note, style, disposition);
    let routing = resolve_routing_config(&cfg.settings, None);
    let req = build_llm_request_for_task(cfg, None, AiTaskKind::TriageFast, sys, usr)?;
    run_one_shot_llm(req, routing, kill_switch, cancel_token).await
}
