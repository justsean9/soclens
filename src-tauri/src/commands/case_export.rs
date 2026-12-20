//! Tauri v2 IPC command for redacted Evidence Locker & Case Export (#4C).

use crate::commands::auth::{ensure_still_unlocked_at_epoch, require_unlocked_epoch};
use crate::commands::chat_core::{ensure_scope_access, get_chat_messages_inner};
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::commands::swarm_handoff::{derive_mission_verdict, sanitize_handoff_text};
use crate::commands::swarm_ops::collect_mission_evidence;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_core::case_export::{
    build_redacted_case_export, CaseExportFormat, CaseExportInput, CaseExportNote, CaseExportOutput,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::{normalize_chat_tenant_id, SwarmEvidenceVerdict};
use soclens_storage::{audit_repo, channels_repo, queue_repo, swarm_repo, swarm_v2_repo, DbPool};
use std::collections::HashSet;
use tauri::State;

const MAX_EXPORT_SWARM_MISSIONS: usize = 25;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SwarmExportHypothesis {
    pub id: String,
    pub statement: String,
    pub kind: String,
    pub status: String,
    pub confidence: f64,
    pub verifier_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SwarmExportEvidence {
    pub id: String,
    pub source: String,
    pub summary: String,
    pub entities: Vec<String>,
    pub confidence: f64,
    pub verdict: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bisection_window: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SwarmExportMission {
    pub mission_id: String,
    pub title: String,
    pub status: String,
    pub verdict: String,
    pub tenant_id: String,
    pub phase_index: usize,
    pub max_phases: usize,
    pub final_report_md: String,
    pub hypotheses: Vec<SwarmExportHypothesis>,
    pub confirmed_evidence: Vec<SwarmExportEvidence>,
}

fn scrub_counted(raw: &str, redactions: &mut usize) -> String {
    let clean = sanitize_handoff_text(raw);
    if clean != raw {
        *redactions += 1;
    }
    clean
}

async fn load_linked_swarm_missions(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    scope_type: &str,
    scope_id: &str,
) -> (Vec<SwarmExportMission>, usize) {
    let mut redactions = 0usize;
    let Ok(missions) = swarm_repo::list_missions(pool, workspace_id, tenant_id, 200).await else {
        return (Vec::new(), 0);
    };
    let mut out = Vec::new();
    for m in missions {
        if out.len() >= MAX_EXPORT_SWARM_MISSIONS {
            break;
        }
        if m.workspace_id != workspace_id
            || m.tenant_id != tenant_id
            || !m.scope_type.trim().eq_ignore_ascii_case(scope_type)
            || m.scope_id.trim() != scope_id
        {
            continue;
        }
        let status_norm = m.status.trim().to_ascii_lowercase();
        if !matches!(
            status_norm.as_str(),
            "completed" | "paused" | "paused_checkpoint"
        ) {
            continue;
        }
        let raw_hyps = swarm_v2_repo::list_hypotheses(pool, &m.id, workspace_id, tenant_id)
            .await
            .unwrap_or_default();
        let mut workers = swarm_repo::list_mission_workers(pool, &m.id, tenant_id)
            .await
            .unwrap_or_default();
        workers.retain(|w| w.workspace_id == workspace_id);
        let mut events = swarm_repo::list_board_events(pool, &m.id, tenant_id, 500)
            .await
            .unwrap_or_default();
        events.retain(|e| e.workspace_id == workspace_id);
        let confirmed_evidence: Vec<SwarmExportEvidence> =
            collect_mission_evidence(&workers, &events)
                .into_iter()
                .filter(|ev| ev.verdict == Some(SwarmEvidenceVerdict::Confirmed))
                .map(|ev| SwarmExportEvidence {
                    id: ev.id,
                    source: scrub_counted(&ev.source, &mut redactions),
                    summary: scrub_counted(&ev.summary, &mut redactions),
                    entities: ev
                        .entities
                        .iter()
                        .map(|ent| scrub_counted(ent, &mut redactions))
                        .filter(|ent| !ent.trim().is_empty())
                        .collect(),
                    confidence: ev.confidence,
                    verdict: "confirmed".into(),
                    bisection_window: ev
                        .bisection_window
                        .as_deref()
                        .map(|w| scrub_counted(w, &mut redactions)),
                })
                .collect();
        let verdict = derive_mission_verdict(&raw_hyps, !confirmed_evidence.is_empty()).to_string();
        let hypotheses: Vec<SwarmExportHypothesis> = raw_hyps
            .into_iter()
            .map(|h| SwarmExportHypothesis {
                id: h.id,
                statement: scrub_counted(&h.statement, &mut redactions),
                kind: scrub_counted(&h.kind, &mut redactions),
                status: scrub_counted(&h.status, &mut redactions),
                confidence: h.confidence,
                verifier_note: scrub_counted(&h.verifier_note, &mut redactions),
            })
            .collect();
        out.push(SwarmExportMission {
            mission_id: m.id,
            title: scrub_counted(&m.title, &mut redactions),
            status: scrub_counted(&m.status, &mut redactions),
            verdict,
            tenant_id: m.tenant_id,
            phase_index: m.phase_index,
            max_phases: m.max_phases,
            final_report_md: scrub_counted(&m.final_report_md, &mut redactions),
            hypotheses,
            confirmed_evidence,
        });
    }
    (out, redactions)
}

fn enrich_export_output(
    output: &mut CaseExportOutput,
    fmt: CaseExportFormat,
    missions: &[SwarmExportMission],
    redactions: &mut usize,
) {
    match fmt {
        CaseExportFormat::Markdown => {
            let mut section = String::from("\n## Swarm Investigation Missions\n\n");
            for m in missions {
                section.push_str(&format!(
                    "### {} (`{}`) — `{}` / `{}` (Phase {}/{})\n\n",
                    m.title, m.mission_id, m.status, m.verdict, m.phase_index, m.max_phases
                ));
                if !m.final_report_md.trim().is_empty() {
                    section.push_str(&format!("{}\n\n", m.final_report_md.trim()));
                }
                for h in &m.hypotheses {
                    let conf = h.confidence.clamp(0.0, 1.0) * 100.0;
                    section.push_str(&format!(
                        "- **Hypothesis [{}]** ({}, {conf:.0}%): {}\n",
                        h.status, h.kind, h.statement
                    ));
                }
                for ev in &m.confirmed_evidence {
                    let conf = ev.confidence.clamp(0.0, 1.0) * 100.0;
                    section.push_str(&format!(
                        "- **Confirmed Evidence [{}]** ({conf:.0}%): {}\n",
                        ev.source, ev.summary
                    ));
                }
                section.push('\n');
            }
            let scrubbed = scrub_counted(&section, redactions);
            output.content.push_str(&scrubbed);
        }
        CaseExportFormat::OcsfJson => {
            if let (Ok(mut root), Ok(val)) = (
                serde_json::from_str::<serde_json::Value>(&output.content),
                serde_json::to_value(missions),
            ) {
                if let Some(unmapped) = root.get_mut("unmapped").and_then(|v| v.as_object_mut()) {
                    unmapped.insert("swarm_missions".into(), val);
                } else if let Some(obj) = root.as_object_mut() {
                    obj.insert(
                        "unmapped".into(),
                        serde_json::json!({ "swarm_missions": val }),
                    );
                }
                if let Ok(pretty) = serde_json::to_string_pretty(&root) {
                    let clean = redact_secrets(&pretty);
                    if clean != pretty {
                        *redactions += 1;
                    }
                    output.content = clean;
                }
            }
        }
        CaseExportFormat::Stix2Json => {
            if let (Ok(mut root), Ok(val)) = (
                serde_json::from_str::<serde_json::Value>(&output.content),
                serde_json::to_value(missions),
            ) {
                if let Some(obj) = root.as_object_mut() {
                    obj.insert("x_soclens_swarm_missions".into(), val);
                }
                if let Ok(pretty) = serde_json::to_string_pretty(&root) {
                    let clean = redact_secrets(&pretty);
                    if clean != pretty {
                        *redactions += 1;
                    }
                    output.content = clean;
                }
            }
        }
    }
}

pub async fn export_investigation_bundle_inner(
    state: &AppState,
    scope_type: String,
    scope_id: String,
    format: String,
) -> Result<CaseExportOutput, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let actor = resolve_verified_identity(state)?.analyst_id;
    let clean_scope = scope_type.trim().to_ascii_lowercase();
    let clean_id = scope_id.trim().to_string();
    if clean_id.is_empty() {
        return Err("Validation error: scope_id is required.".into());
    }
    let fmt = CaseExportFormat::from_str_strict(&format)?;
    ensure_scope_access(state, &clean_scope, &clean_id, &actor).await?;

    let (mut input, ws_id, swarm_tenant) = match clean_scope.as_str() {
        "queue" => {
            let alert = queue_repo::get_queue_item(&state.pool(), &clean_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Queue alert '{clean_id}' not found."))?;
            let ws_id = if alert.workspace_id.trim().is_empty() {
                "ws_default".to_string()
            } else {
                alert.workspace_id.trim().to_string()
            };
            let swarm_tenant = normalize_chat_tenant_id(&alert.tenant_id);
            let mut notes: Vec<CaseExportNote> = alert
                .notes
                .iter()
                .map(|n| CaseExportNote {
                    author: n.author.clone(),
                    timestamp: n.created_at.clone(),
                    body: n.text.clone(),
                })
                .collect();
            let threads = queue_repo::list_triage_threads(&state.pool(), &clean_id)
                .await
                .unwrap_or_default();
            let mut thread_ids: Vec<String> = vec!["default".to_string()];
            for t in threads {
                if !thread_ids.contains(&t.id) {
                    thread_ids.push(t.id);
                }
            }
            for thread_id in thread_ids {
                if let Ok(msgs) =
                    get_chat_messages_inner(state, "queue".into(), clean_id.clone(), thread_id)
                        .await
                {
                    for m in msgs.into_iter().take(30) {
                        notes.push(CaseExportNote {
                            author: m.author,
                            timestamp: m.created_at.to_rfc3339(),
                            body: m.content,
                        });
                    }
                }
            }
            let summary = alert
                .ai_triage
                .as_ref()
                .map(|t| t.executive_summary.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| alert.summary.clone());
            (
                CaseExportInput {
                    scope_type: "queue".into(),
                    scope_id: alert.id,
                    title: alert.title,
                    severity: alert.severity,
                    status: alert.status,
                    disposition: alert.disposition,
                    source: alert.source.as_str().to_string(),
                    tenant: alert.tenant_id,
                    analyst: actor.clone(),
                    timestamp: alert.occurred_at.to_rfc3339(),
                    summary,
                    entities: alert.entities,
                    mitre_techniques: Vec::new(),
                    notes,
                },
                ws_id,
                swarm_tenant,
            )
        }
        "channel" => {
            let ch = channels_repo::get_channel(&state.pool(), &clean_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Hunt channel '{clean_id}' not found."))?;
            let msgs = get_chat_messages_inner(
                state,
                "channel".into(),
                clean_id.clone(),
                "default".into(),
            )
            .await?;
            let summary = msgs
                .iter()
                .rev()
                .find(|m| m.role == "assistant")
                .map(|m| m.content.clone())
                .unwrap_or_else(|| ch.topic.clone());
            let notes = msgs
                .into_iter()
                .take(40)
                .map(|m| CaseExportNote {
                    author: m.author,
                    timestamp: m.created_at.to_rfc3339(),
                    body: m.content,
                })
                .collect();
            let ws_id = if ch.workspace_id.trim().is_empty() {
                "ws_default".to_string()
            } else {
                ch.workspace_id.trim().to_string()
            };
            (
                CaseExportInput {
                    scope_type: "channel".into(),
                    scope_id: ch.id,
                    title: ch.name,
                    severity: "medium".into(),
                    status: "investigating".into(),
                    disposition: "threat_hunt".into(),
                    source: "ai_threat_hunt".into(),
                    tenant: "default".into(),
                    analyst: actor.clone(),
                    timestamp: ch.created_at.to_rfc3339(),
                    summary,
                    entities: Vec::new(),
                    mitre_techniques: Vec::new(),
                    notes,
                },
                ws_id,
                "global".to_string(),
            )
        }
        other => return Err(format!("Unsupported export scope_type '{other}'.")),
    };

    let (swarm_missions, mut extra_redactions) = load_linked_swarm_missions(
        &state.pool(),
        &ws_id,
        &swarm_tenant,
        &clean_scope,
        &clean_id,
    )
    .await;
    if !swarm_missions.is_empty() {
        let mut seen_entities: HashSet<String> = input
            .entities
            .iter()
            .map(|e| e.trim().to_ascii_lowercase())
            .collect();
        for m in &swarm_missions {
            for ev in &m.confirmed_evidence {
                for ent in &ev.entities {
                    let key = ent.trim().to_ascii_lowercase();
                    if !key.is_empty() && seen_entities.insert(key) {
                        input.entities.push(ent.clone());
                    }
                }
            }
        }
    }

    let mut output = build_redacted_case_export(&input, fmt);
    if !swarm_missions.is_empty() {
        enrich_export_output(&mut output, fmt, &swarm_missions, &mut extra_redactions);
    }
    output.redaction_count = output.redaction_count.saturating_add(extra_redactions);
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "case_export",
            &format!("{clean_scope}:{clean_id}"),
            "ok",
            &format!(
                "Exported {format} brief ({}, {} redactions)",
                output.filename, output.redaction_count
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(output)
}

#[tauri::command]
pub async fn export_investigation_bundle(
    state: State<'_, AppState>,
    scope_type: String,
    scope_id: String,
    format: String,
) -> Result<CaseExportOutput, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    export_investigation_bundle_inner(&state, scope_type, scope_id, format)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[cfg(test)]
mod tests {
    use super::export_investigation_bundle_inner;
    use crate::state::AppState;
    use chrono::Utc;
    use soclens_core::{Channel, ChannelKind, ChatToolConfig, ShareScope};
    use soclens_storage::channels_repo;
    use uuid::Uuid;

    #[tokio::test]
    async fn case_export_rejects_unauthorized_private_channel_and_invalid_inputs() {
        let dir =
            std::env::temp_dir().join(format!("soclens_export_test_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = AppState::new_for_test(dir.clone()).await;

        let priv_ch = Channel {
            id: "ch-priv-export".into(),
            workspace_id: "ws_default".into(),
            slug: "priv-export".into(),
            name: "Private Export".into(),
            kind: ChannelKind::HuntChannel,
            is_shared: false,
            share_scope: ShareScope::Private,
            shared_with: Vec::new(),
            group_id: None,
            sort_order: 0,
            is_pinned: false,
            auto_named: false,
            title_locked: false,
            tool_config: ChatToolConfig::default(),
            owner: "other-analyst".into(),
            topic: "Secret Hunt".into(),
            persona_id: None,
            unread_count: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        channels_repo::upsert_channel(&state.pool(), &priv_ch)
            .await
            .unwrap();

        let err_priv = export_investigation_bundle_inner(
            &state,
            "channel".into(),
            "ch-priv-export".into(),
            "markdown".into(),
        )
        .await
        .expect_err("private channel owned by another user must be denied");
        assert!(err_priv.contains("Permission denied"));

        let err_scope = export_investigation_bundle_inner(
            &state,
            "unknown_scope".into(),
            "id-1".into(),
            "markdown".into(),
        )
        .await
        .expect_err("unsupported scope_type must be rejected");
        assert!(err_scope.contains("Permission denied: unsupported scope_type"));

        let err_fmt =
            export_investigation_bundle_inner(&state, "queue".into(), "id-1".into(), "exe".into())
                .await
                .expect_err("unsupported format must be rejected");
        assert!(err_fmt.contains("Unsupported export format"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
