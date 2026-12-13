use super::prompts::{try_llm_refine_note, try_llm_triage};
use crate::triage_rules::{analyze_alert_deterministic, build_draft_note, collect_defanged_iocs};
use crate::AiError;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AIPolicyConfig, AlertQueueItem, ConnectorSettings};
use soclens_storage::{entity_repo, knowledge_repo, queue_repo, StorageEngine, StorageError};
use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct TriageLlmConfig {
    pub settings: ConnectorSettings,
    pub secrets: HashMap<String, String>,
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
    run_alert_triage_with_kill_switch(storage, llm_cfg, ai_policy, alert_id, force, None).await
}

pub async fn run_alert_triage_with_kill_switch(
    storage: &StorageEngine,
    llm_cfg: &TriageLlmConfig,
    ai_policy: &AIPolicyConfig,
    alert_id: &str,
    force: bool,
    kill_switch: Option<&crate::orchestrator::KillSwitchController>,
) -> Result<AlertQueueItem, AiError> {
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

    let mut baseline = analyze_alert_deterministic(&alert, &learnings, &similar);
    crate::triage_rules::apply_static_context_and_drift(
        &mut baseline,
        &alert,
        &statics,
        &open_suggestions,
    );
    let ks_engaged = ai_policy.kill_switch_engaged || kill_switch.is_some_and(|ks| ks.is_engaged());
    let assessment = if !ks_engaged {
        match try_llm_triage(&alert, &learnings, &statics, &similar, &baseline, llm_cfg).await {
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
            if let Some(refined) =
                try_llm_refine_note(alert, &clean_note, &norm_style, eff_disp, cfg).await
            {
                return redact_secrets(&refined);
            }
        }
    }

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
    redact_secrets(&out)
}
