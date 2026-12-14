//! Tauri v2 IPC command for redacted Evidence Locker & Case Export (#4C).

use crate::commands::chat_core::{ensure_scope_access, get_chat_messages_inner};
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::state::AppState;
use soclens_core::case_export::{
    build_redacted_case_export, CaseExportFormat, CaseExportInput, CaseExportNote, CaseExportOutput,
};
use soclens_storage::{audit_repo, channels_repo, queue_repo};
use tauri::State;

pub async fn export_investigation_bundle_inner(
    state: &AppState,
    scope_type: String,
    scope_id: String,
    format: String,
) -> Result<CaseExportOutput, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let clean_scope = scope_type.trim().to_ascii_lowercase();
    let clean_id = scope_id.trim().to_string();
    if clean_id.is_empty() {
        return Err("Validation error: scope_id is required.".into());
    }
    let fmt = CaseExportFormat::from_str_strict(&format)?;
    ensure_scope_access(state, &clean_scope, &clean_id, &actor).await?;

    let input = match clean_scope.as_str() {
        "queue" => {
            let alert = queue_repo::get_queue_item(&state.pool(), &clean_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Queue alert '{clean_id}' not found."))?;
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
            }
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
            }
        }
        other => return Err(format!("Unsupported export scope_type '{other}'.")),
    };

    let output = build_redacted_case_export(&input, fmt);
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
        assert!(err_scope.contains("Unsupported export scope_type"));

        let err_fmt =
            export_investigation_bundle_inner(&state, "queue".into(), "id-1".into(), "exe".into())
                .await
                .expect_err("unsupported format must be rejected");
        assert!(err_fmt.contains("Unsupported export format"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
