use crate::compaction::{compact_scope_context, render_anchored_ledger_markdown};
use crate::orchestrator::{ChatTurnParams, KillSwitchController};
use crate::provider_helpers::ensure_not_halted;
use crate::skills::FastPathOutcome;
use crate::AiError;
use soclens_core::redaction::redact_secrets;
use soclens_core::ToolTrace;
use soclens_storage::StorageEngine;
use std::time::Instant;
use tokio_util::sync::CancellationToken;

/// Execute the `/compact [optional focus]` fast-path skill on `(scope_type, scope_id, sub_id, tenant_id)`.
pub async fn run_compact_skill(
    focus: &str,
    storage: &StorageEngine,
    params: &ChatTurnParams,
    cancel_token: &CancellationToken,
    kill_switch: &KillSwitchController,
) -> Result<FastPathOutcome, AiError> {
    ensure_not_halted(kill_switch, cancel_token)?;
    let t0 = Instant::now();
    let focus_opt = (!focus.trim().is_empty()).then_some(focus.trim());
    let compact_res = tokio::select! {
        biased;
        _ = kill_switch.wait_engaged() => Err(AiError::KillSwitchEngaged),
        _ = cancel_token.cancelled() => Err(AiError::Cancelled),
        res = compact_scope_context(
            storage,
            kill_switch,
            cancel_token,
            &params.scope_type,
            &params.scope_id,
            &params.sub_id,
            &params.tenant_id,
            &params.analyst,
            focus_opt,
            &params.settings,
            &params.secrets,
        ) => res,
    };
    match compact_res {
        Ok((checkpoint, stats)) => {
            let ledger_md = render_anchored_ledger_markdown(&checkpoint.ledger);
            let content = format!(
                "### Context Compacted (`{}`)\n\
                 - **Compacted Messages:** {}\n\
                 - **Retained Recent Messages:** {}\n\
                 - **Pinned IOCs:** {} | **Pinned Entities:** {} | **MITRE IDs:** {}\n\
                 - **Estimated Tokens:** ~{} -> ~{}\n\n{}",
                checkpoint.tenant_id,
                stats.compacted_message_count,
                stats.retained_message_count,
                stats.pinned_iocs_count,
                stats.pinned_entities_count,
                checkpoint.ledger.mitre_ids.len(),
                stats.estimated_tokens_before,
                stats.estimated_tokens_after,
                ledger_md
            );
            Ok(FastPathOutcome {
                thinking: format!(
                    "Compacted {} messages into Anchored Case-Ledger ({} IOCs, {} entities).",
                    stats.compacted_message_count,
                    stats.pinned_iocs_count,
                    stats.pinned_entities_count
                ),
                content: redact_secrets(&content),
                tool_calls: vec![ToolTrace {
                    tool_name: "compact_scope_context".into(),
                    summary: format!(
                        "compacted={} retained={} iocs={} tokens={}->{}",
                        stats.compacted_message_count,
                        stats.retained_message_count,
                        stats.pinned_iocs_count,
                        stats.estimated_tokens_before,
                        stats.estimated_tokens_after
                    ),
                    status: "ok".into(),
                    duration_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
                }],
                matched_findings: checkpoint.ledger.exact_iocs.clone(),
                ..Default::default()
            })
        }
        Err(AiError::KillSwitchEngaged) => Err(AiError::KillSwitchEngaged),
        Err(AiError::Cancelled) => Err(AiError::Cancelled),
        Err(err) => Ok(FastPathOutcome {
            thinking: "Context compaction skipped.".into(),
            content: format!(
                "**Context Compaction:** {}",
                redact_secrets(&err.to_string())
            ),
            ..Default::default()
        }),
    }
}
