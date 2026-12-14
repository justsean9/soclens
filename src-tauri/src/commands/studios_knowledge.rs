//! Knowledge curation, persona administration, and forensic audit log IPC commands
//! with fail-closed RBAC, status allowlist validation, and secret redaction.

use crate::commands::ensure_scope_access;
use crate::commands::rbac::{
    redacted_audit_log, refresh_and_is_caller_admin, require_admin, resolve_verified_identity,
};
use crate::state::AppState;
use chrono::Utc;
use soclens_ai::prompt_safety::contains_prompt_injection;
use soclens_core::entity_map::{
    compute_learning_fingerprint, extract_entities_from_knowledge, extract_predicates_from_text,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    CommitLearningProposalsResult, ForensicAuditLog, LearningProposalCard, Persona,
    ProposedLearningItem, SocLearningEntry,
};
use soclens_storage::{audit_repo, channels_repo, entity_repo, knowledge_repo};
use tauri::State;
use uuid::Uuid;

#[tauri::command]
pub async fn list_knowledge(
    state: State<'_, AppState>,
    tenant_id: Option<String>,
    status_filter: Option<String>,
) -> Result<Vec<SocLearningEntry>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    knowledge_repo::query_relevant_learnings(
        &state.pool(),
        tenant_id.as_deref(),
        status_filter.as_deref(),
    )
    .await
    .map_err(|e| crate::ipc_error::IpcError::from(e.to_string()))
}

pub async fn review_knowledge_item_inner(
    state: &AppState,
    id: String,
    status: String,
) -> Result<(), String> {
    let actor = require_admin(state, "review_knowledge_item").await?;
    let clean_id = id.trim();
    if clean_id.is_empty() {
        return Err("Validation error: knowledge item id cannot be empty.".into());
    }
    let clean_status = status.trim().to_ascii_lowercase();
    if !matches!(clean_status.as_str(), "approved" | "rejected" | "pending") {
        return Err(format!(
            "Validation error: invalid knowledge review status `{}` (expected approved, rejected, or pending).",
            redact_secrets(status.trim())
        ));
    }
    knowledge_repo::update_learning_status(&state.pool(), clean_id, &clean_status)
        .await
        .map_err(|e| e.to_string())?;
    state.schedule_entity_map_rebuild();
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "knowledge_reviewed",
            clean_id,
            &clean_status,
            &format!("Updated knowledge item `{clean_id}` status to `{clean_status}`"),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("knowledge_updated", "knowledge", clean_id, "default");
    Ok(())
}

#[tauri::command]
pub async fn review_knowledge_item(
    state: State<'_, AppState>,
    id: String,
    status: String,
) -> Result<(), crate::ipc_error::IpcError> {
    review_knowledge_item_inner(&state, id, status)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn list_audit_logs(
    state: State<'_, AppState>,
) -> Result<Vec<ForensicAuditLog>, crate::ipc_error::IpcError> {
    let _actor = require_admin(&state, "list_audit_logs").await?;
    audit_repo::list_audit_logs(&state.pool(), 200)
        .await
        .map_err(|e| crate::ipc_error::IpcError::from(e.to_string()))
}

pub async fn list_personas_inner(state: &AppState) -> Result<Vec<Persona>, String> {
    crate::commands::auth::require_unlocked(state)?;
    channels_repo::list_personas(&state.pool())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_personas(
    state: State<'_, AppState>,
) -> Result<Vec<Persona>, crate::ipc_error::IpcError> {
    list_personas_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn upsert_persona_inner(
    state: &AppState,
    mut persona: Persona,
) -> Result<Persona, String> {
    let actor = require_admin(state, "upsert_persona").await?;
    if persona.name.trim().is_empty() {
        return Err("Persona name cannot be empty.".into());
    }
    if persona.id.trim().is_empty() {
        persona.id = format!("persona_{}", Uuid::new_v4().simple());
    }
    if persona.handle.trim().is_empty() {
        persona.handle = persona.name.trim().to_lowercase().replace(' ', "-");
    }
    channels_repo::upsert_persona(&state.pool(), &persona)
        .await
        .map_err(|e| e.to_string())?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "persona_upserted",
            &persona.id,
            "ok",
            &format!(
                "Upserted persona `{}` (handle `{}`)",
                persona.name.trim(),
                persona.handle.trim()
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("personas_updated", "persona", &persona.id, "default");
    Ok(persona)
}

#[tauri::command]
pub async fn upsert_persona(
    state: State<'_, AppState>,
    persona: Persona,
) -> Result<Persona, crate::ipc_error::IpcError> {
    upsert_persona_inner(&state, persona)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[allow(clippy::too_many_arguments)]
pub async fn add_knowledge_entry_inner(
    state: &AppState,
    tenant_id: String,
    tenant_field: String,
    category: String,
    title: String,
    lesson: String,
    tags: Vec<String>,
    status: Option<String>,
) -> Result<SocLearningEntry, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let is_admin = refresh_and_is_caller_admin(state).await?;
    let clean_title = redact_secrets(title.trim());
    let clean_lesson = redact_secrets(lesson.trim());
    if clean_title.is_empty() || clean_lesson.is_empty() {
        return Err("Knowledge title and lesson cannot be empty.".into());
    }
    if contains_prompt_injection(&title)
        || contains_prompt_injection(&lesson)
        || contains_prompt_injection(&clean_title)
        || contains_prompt_injection(&clean_lesson)
    {
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "knowledge_poisoning_blocked",
                "add_knowledge_entry",
                "blocked",
                "Blocked prompt-injection pattern in manual knowledge entry",
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(
            "Security policy blocked knowledge entry: prompt-injection pattern detected.".into(),
        );
    }
    let clean_tenant = {
        let t = tenant_id.trim();
        if t.is_empty() {
            "global".to_string()
        } else {
            t.to_string()
        }
    };
    let clean_field = {
        let f = tenant_field.trim();
        if f.is_empty() {
            "tenant".to_string()
        } else {
            f.to_string()
        }
    };
    let tenant_scope = if clean_tenant.eq_ignore_ascii_case("global") {
        "global".to_string()
    } else {
        "tenant".to_string()
    };
    let clean_status = if !is_admin {
        "pending".to_string()
    } else {
        match status
            .as_deref()
            .map(str::trim)
            .map(str::to_lowercase)
            .as_deref()
        {
            Some("approved") => "approved".to_string(),
            Some("rejected") => "rejected".to_string(),
            _ => "pending".to_string(),
        }
    };

    let clean_category = if category.trim().is_empty() {
        "general".to_string()
    } else {
        category.trim().to_string()
    };
    let fp =
        compute_learning_fingerprint(&clean_tenant, &clean_category, &clean_title, &clean_lesson);
    let preds = extract_predicates_from_text(&format!("{clean_title} {clean_lesson}"));
    let now = Utc::now();
    let mut clean_tags: Vec<String> = Vec::new();
    for raw_tag in tags {
        let t = redact_secrets(raw_tag.trim());
        if contains_prompt_injection(&t) {
            return Err(
                "Validation error: knowledge tag contains disallowed prompt-injection instructions."
                    .into(),
            );
        }
        if !t.is_empty() && !clean_tags.contains(&t) {
            clean_tags.push(t);
        }
    }
    let mut entry = SocLearningEntry {
        id: format!("lrn_{}", Uuid::new_v4().simple()),
        tenant_id: if tenant_scope == "global" {
            "global".into()
        } else {
            clean_tenant
        },
        tenant_field: clean_field,
        tenant_scope,
        category: clean_category,
        title: clean_title,
        lesson: clean_lesson,
        status: clean_status.clone(),
        source: "manual_ui".into(),
        tags: clean_tags,
        created_at: now,
        updated_at: Some(now),
        fingerprint: fp,
        predicates: preds,
        ..SocLearningEntry::default()
    };
    entry.linked_entities = extract_entities_from_knowledge(&entry).summary_names;
    knowledge_repo::upsert_learning(&state.pool(), &entry)
        .await
        .map_err(|e| e.to_string())?;
    if entry.status.eq_ignore_ascii_case("approved") {
        let _ = entity_repo::ingest_learning_entities(&state.pool(), &entry).await;
    }
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "knowledge_entry_added",
            &entry.id,
            &clean_status,
            &format!("Added knowledge entry for tenant `{}`", entry.tenant_id),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("knowledge_updated", "knowledge", &entry.id, "default");
    Ok(entry)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn add_knowledge_entry(
    state: State<'_, AppState>,
    tenant_id: String,
    tenant_field: String,
    category: String,
    title: String,
    lesson: String,
    tags: Vec<String>,
    status: Option<String>,
) -> Result<SocLearningEntry, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    add_knowledge_entry_inner(
        &state,
        tenant_id,
        tenant_field,
        category,
        title,
        lesson,
        tags,
        status,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn update_knowledge_entry_inner(
    state: &AppState,
    id: String,
    category: String,
    title: String,
    lesson: String,
    tags: Vec<String>,
) -> Result<SocLearningEntry, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let is_admin = refresh_and_is_caller_admin(state).await?;
    let clean_id = id.trim();
    if clean_id.is_empty() {
        return Err("Validation error: knowledge entry id cannot be empty.".into());
    }
    let existing = knowledge_repo::get_learning_by_id(&state.pool(), clean_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Not found: knowledge entry `{clean_id}` does not exist."))?;

    let clean_title = redact_secrets(title.trim());
    let clean_lesson = redact_secrets(lesson.trim());
    if clean_title.is_empty() || clean_lesson.is_empty() {
        return Err("Knowledge title and lesson cannot be empty.".into());
    }
    if contains_prompt_injection(&title)
        || contains_prompt_injection(&lesson)
        || contains_prompt_injection(&clean_title)
        || contains_prompt_injection(&clean_lesson)
    {
        if let Err(err) = audit_repo::append_audit_log(
            &state.pool(),
            &redacted_audit_log(
                &actor,
                "knowledge_poisoning_blocked",
                clean_id,
                "blocked",
                "Blocked prompt-injection pattern in knowledge entry edit",
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(
            "Security policy blocked knowledge update: prompt-injection pattern detected.".into(),
        );
    }

    let clean_category = if category.trim().is_empty() {
        existing.category.clone()
    } else {
        category.trim().to_string()
    };
    let mut clean_tags: Vec<String> = Vec::new();
    for raw_tag in tags {
        let t = redact_secrets(raw_tag.trim());
        if contains_prompt_injection(&t) {
            return Err(
                "Validation error: knowledge tag contains disallowed prompt-injection instructions."
                    .into(),
            );
        }
        if !t.is_empty() && !clean_tags.contains(&t) {
            clean_tags.push(t);
        }
    }
    // Preserve fail-closed RBAC: non-admin edits to an approved entry re-stage it to pending.
    let next_status = if !is_admin && existing.status.eq_ignore_ascii_case("approved") {
        "pending".to_string()
    } else {
        existing.status.clone()
    };

    let fp = compute_learning_fingerprint(
        &existing.tenant_id,
        &clean_category,
        &clean_title,
        &clean_lesson,
    );
    let preds = extract_predicates_from_text(&format!("{clean_title} {clean_lesson}"));
    let mut updated = SocLearningEntry {
        id: existing.id.clone(),
        tenant_id: existing.tenant_id.clone(),
        tenant_field: existing.tenant_field.clone(),
        tenant_scope: existing.tenant_scope.clone(),
        category: clean_category,
        title: clean_title,
        lesson: clean_lesson,
        status: next_status.clone(),
        source: existing.source.clone(),
        tags: clean_tags,
        created_at: existing.created_at,
        fingerprint: fp,
        confidence: existing.confidence,
        seen_count: existing.seen_count,
        use_count: existing.use_count,
        pinned: existing.pinned,
        expires_at: existing.expires_at,
        updated_at: Some(Utc::now()),
        linked_entities: Vec::new(),
        predicates: preds,
    };
    updated.linked_entities = extract_entities_from_knowledge(&updated).summary_names;
    knowledge_repo::update_learning_by_id(&state.pool(), &updated)
        .await
        .map_err(|e| e.to_string())?;
    if updated.status.eq_ignore_ascii_case("approved") {
        let _ = entity_repo::ingest_learning_entities(&state.pool(), &updated).await;
    } else if existing.status.eq_ignore_ascii_case("approved") {
        state.schedule_entity_map_rebuild();
    }
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "knowledge_entry_updated",
            &updated.id,
            &next_status,
            &format!(
                "Updated knowledge entry `{}` for tenant `{}`",
                updated.id, updated.tenant_id
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("knowledge_updated", "knowledge", &updated.id, "default");
    Ok(updated)
}

#[tauri::command]
pub async fn update_knowledge_entry(
    state: State<'_, AppState>,
    id: String,
    category: String,
    title: String,
    lesson: String,
    tags: Vec<String>,
) -> Result<SocLearningEntry, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    update_knowledge_entry_inner(&state, id, category, title, lesson, tags)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn commit_learning_proposals_inner(
    state: &AppState,
    message_id: String,
    items: Vec<ProposedLearningItem>,
    target_status: Option<String>,
) -> Result<CommitLearningProposalsResult, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let is_admin = refresh_and_is_caller_admin(state).await?;
    let (scope_type, scope_id, sub_id, card_opt) =
        knowledge_repo::get_chat_message_learning_proposal(&state.pool(), &message_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Not found: Chat message `{message_id}` not found."))?;
    ensure_scope_access(state, &scope_type, &scope_id, &actor).await?;
    let mut card = card_opt.ok_or_else(|| {
        format!("Validation error: Message `{message_id}` has no learning proposal.")
    })?;

    let can_direct_approve = is_admin;
    let status_str = match target_status
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("pending") => "pending".to_string(),
        Some("approved") if can_direct_approve => "approved".to_string(),
        _ => "pending".to_string(),
    };
    for item in items.iter().filter(|i| i.selected) {
        if contains_prompt_injection(&item.title)
            || contains_prompt_injection(&item.lesson)
            || contains_prompt_injection(&item.rationale)
        {
            if let Err(err) = audit_repo::append_audit_log(
                &state.pool(),
                &redacted_audit_log(
                    &actor,
                    "knowledge_poisoning_blocked",
                    &message_id,
                    "blocked",
                    "Blocked prompt-injection pattern in learning proposal commit",
                ),
            )
            .await
            {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return Err(
                "Security policy blocked learning proposal: prompt-injection pattern detected."
                    .into(),
            );
        }
    }
    let mut saved_entries = Vec::new();
    let mut committed_ids = Vec::new();
    let mut sanitized_items = Vec::new();

    for mut item in items {
        item.title = redact_secrets(item.title.trim()).chars().take(72).collect();
        item.lesson = redact_secrets(item.lesson.trim())
            .chars()
            .take(500)
            .collect();
        item.rationale = redact_secrets(item.rationale.trim());
        if item.selected && !item.lesson.is_empty() {
            let tid = item.tenant_id.trim();
            let is_global = tid.is_empty()
                || tid.eq_ignore_ascii_case("global")
                || item.tenant_scope.eq_ignore_ascii_case("global");
            let eff_tenant = if is_global {
                "global".to_string()
            } else {
                tid.to_string()
            };
            let eff_cat = if item.category.trim().is_empty() {
                "general".to_string()
            } else {
                item.category.trim().to_string()
            };
            let eff_title = if item.title.is_empty() {
                item.lesson.chars().take(72).collect()
            } else {
                item.title.clone()
            };
            let fp = compute_learning_fingerprint(&eff_tenant, &eff_cat, &eff_title, &item.lesson);
            let preds = extract_predicates_from_text(&format!("{eff_title} {}", item.lesson));
            let now = Utc::now();
            let clean_tags: Vec<String> = item
                .tags
                .iter()
                .map(|t| redact_secrets(t.trim()))
                .filter(|t| !t.is_empty() && !contains_prompt_injection(t))
                .collect();
            let mut entry = SocLearningEntry {
                id: format!("learn_{}", Uuid::new_v4().simple()),
                tenant_id: eff_tenant,
                tenant_field: if is_global {
                    String::new()
                } else {
                    "tenant".into()
                },
                tenant_scope: if is_global {
                    "global".into()
                } else {
                    "tenant".into()
                },
                category: eff_cat,
                title: eff_title,
                lesson: item.lesson.clone(),
                status: status_str.clone(),
                source: "slash_learn_ai".into(),
                tags: clean_tags,
                created_at: now,
                updated_at: Some(now),
                fingerprint: fp,
                predicates: preds,
                ..SocLearningEntry::default()
            };
            entry.linked_entities = extract_entities_from_knowledge(&entry).summary_names;
            knowledge_repo::upsert_learning(&state.pool(), &entry)
                .await
                .map_err(|e| e.to_string())?;
            if entry.status.eq_ignore_ascii_case("approved") {
                let _ = entity_repo::ingest_learning_entities(&state.pool(), &entry).await;
            }
            committed_ids.push(entry.id.clone());
            saved_entries.push(entry);
        }
        sanitized_items.push(item);
    }
    if saved_entries.is_empty() {
        return Err(
            "Validation error: Select at least one non-empty learning item to save.".into(),
        );
    }

    card.status = if status_str == "approved" {
        "approved".into()
    } else {
        "staged".into()
    };
    card.items = sanitized_items;
    card.committed_ids = committed_ids;
    knowledge_repo::update_chat_message_learning_proposal(&state.pool(), &message_id, &card)
        .await
        .map_err(|e| e.to_string())?;

    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "learning_proposals_committed",
            &message_id,
            &status_str,
            &format!("Committed {} SOC learning(s)", saved_entries.len()),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    state
        .storage()
        .emit_sync("knowledge_updated", "knowledge", &message_id, "default");
    state
        .storage()
        .emit_sync("chat_message_updated", &scope_type, &scope_id, &sub_id);

    Ok(CommitLearningProposalsResult {
        saved_entries,
        updated_card: card,
    })
}

#[tauri::command]
pub async fn commit_learning_proposals(
    state: State<'_, AppState>,
    message_id: String,
    items: Vec<ProposedLearningItem>,
    target_status: Option<String>,
) -> Result<CommitLearningProposalsResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    commit_learning_proposals_inner(&state, message_id, items, target_status)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn dismiss_learning_proposal_inner(
    state: &AppState,
    message_id: String,
) -> Result<LearningProposalCard, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let (scope_type, scope_id, sub_id, card_opt) =
        knowledge_repo::get_chat_message_learning_proposal(&state.pool(), &message_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Not found: Chat message `{message_id}` not found."))?;
    ensure_scope_access(state, &scope_type, &scope_id, &actor).await?;
    let mut card = card_opt.ok_or_else(|| {
        format!("Validation error: Message `{message_id}` has no learning proposal.")
    })?;
    card.status = "dismissed".into();
    knowledge_repo::update_chat_message_learning_proposal(&state.pool(), &message_id, &card)
        .await
        .map_err(|e| e.to_string())?;
    state
        .storage()
        .emit_sync("chat_message_updated", &scope_type, &scope_id, &sub_id);
    Ok(card)
}

#[tauri::command]
pub async fn dismiss_learning_proposal(
    state: State<'_, AppState>,
    message_id: String,
) -> Result<LearningProposalCard, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    dismiss_learning_proposal_inner(&state, message_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
