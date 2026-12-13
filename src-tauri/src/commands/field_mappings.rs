use crate::commands::rbac::{
    authorize_analyst_or_admin, is_caller_admin, redacted_audit_log, refresh_active_db_admin_rows,
};
use crate::state::AppState;
use soclens_core::{
    validate_and_normalize_field_mapping, ProviderFieldMapping, UpsertProviderFieldMappingInput,
};
use soclens_storage::{audit_repo, field_mappings_repo};
use uuid::Uuid;

pub const LOCK_PROVIDER_FIELD_MAPPINGS_KEY: &str = "lock_provider_field_mappings";

fn is_global_field_mapping_locked(state: &AppState) -> Result<bool, String> {
    let snap = state
        .snapshot()
        .map_err(|_| "Permission denied: admin settings state unavailable.".to_string())?;
    Ok(snap.db_admin_rows.iter().any(|r| {
        r.key
            .trim()
            .eq_ignore_ascii_case(LOCK_PROVIDER_FIELD_MAPPINGS_KEY)
            && matches!(
                r.value_text.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes"
            )
    }))
}

pub async fn list_provider_field_mappings_inner(
    state: &AppState,
    provider_id: Option<String>,
) -> Result<Vec<ProviderFieldMapping>, String> {
    let _ = authorize_analyst_or_admin(state, "field_mapping.list").await?;
    field_mappings_repo::list_provider_field_mappings(&state.storage.pool, provider_id.as_deref())
        .await
        .map_err(|e| format!("Failed to list provider field mappings: {e}"))
}

pub async fn upsert_provider_field_mapping_inner(
    state: &AppState,
    input: UpsertProviderFieldMappingInput,
) -> Result<ProviderFieldMapping, String> {
    let actor = authorize_analyst_or_admin(state, "field_mapping.upsert").await?;
    let _ = refresh_active_db_admin_rows(state).await?;
    let is_admin = is_caller_admin(state)?;
    let global_locked = is_global_field_mapping_locked(state)?;

    let clean_pid = input.provider_id.trim().to_ascii_lowercase();
    let clean_path = input.field_path.trim();

    let existing_by_id =
        if let Some(id) = input.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            field_mappings_repo::get_provider_field_mapping_by_id(&state.storage.pool, id)
                .await
                .map_err(|e| format!("Failed to lookup field mapping: {e}"))?
        } else {
            None
        };

    let existing_by_key = if !clean_pid.is_empty() && !clean_path.is_empty() {
        field_mappings_repo::get_provider_field_mapping_by_key(
            &state.storage.pool,
            &clean_pid,
            clean_path,
        )
        .await
        .map_err(|e| format!("Failed to lookup field mapping by key: {e}"))?
    } else {
        None
    };

    if let (Some(by_id), Some(by_key)) = (&existing_by_id, &existing_by_key) {
        if by_id.id != by_key.id {
            if !is_admin
                && (global_locked || by_key.locked_for_analysts || by_id.locked_for_analysts)
            {
                if let Err(err) = audit_repo::append_audit_log(
                    &state.storage.pool,
                    &redacted_audit_log(
                        &actor,
                        "field_mapping.upsert",
                        &format!("{clean_pid}:{clean_path}"),
                        "denied",
                        "Non-admin attempted to retarget a mapping onto an existing locked key.",
                    ),
                )
                .await
                {
                    eprintln!("[soclens] Forensic audit write failed: {err}");
                }
                return Err(
                    "Permission denied: administrator privilege is required for locked field mappings."
                        .into(),
                );
            }
            return Err("A field mapping for this provider and field_path already exists.".into());
        }
    }

    let existing = existing_by_id.as_ref().or(existing_by_key.as_ref());

    if !is_admin
        && (global_locked
            || input.locked_for_analysts
            || existing_by_id
                .as_ref()
                .is_some_and(|e| e.locked_for_analysts)
            || existing_by_key
                .as_ref()
                .is_some_and(|e| e.locked_for_analysts))
    {
        if let Err(err) = audit_repo::append_audit_log(
            &state.storage.pool,
            &redacted_audit_log(
                &actor,
                "field_mapping.upsert",
                &format!("{clean_pid}:{clean_path}"),
                "denied",
                "Non-admin attempted to create/modify a locked or admin-restricted field mapping.",
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(
            "Permission denied: administrator privilege is required for locked field mappings."
                .into(),
        );
    }

    let id = existing
        .as_ref()
        .map(|e| e.id.clone())
        .unwrap_or_else(|| format!("fm_{}", Uuid::new_v4().simple()));

    let normalized = validate_and_normalize_field_mapping(&input, id, &actor, existing)?;

    let saved = field_mappings_repo::upsert_provider_field_mapping_with_unlock(
        &state.storage.pool,
        &normalized,
        is_admin,
    )
    .await
    .map_err(|e| format!("Failed to save provider field mapping: {e}"))?;

    if let Err(err) = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(
            &actor,
            "field_mapping.upsert",
            &format!("{}:{}", saved.provider_id, saved.field_path),
            "ok",
            &format!(
                "Mapped '{}' -> section='{}', semantic='{}', locked={}",
                saved.display_label,
                saved.target_section,
                saved.semantic_type,
                saved.locked_for_analysts
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    state.storage.emit_sync(
        "field_mappings_updated",
        "provider",
        &saved.provider_id,
        &saved.id,
    );

    Ok(saved)
}

pub async fn delete_provider_field_mapping_inner(
    state: &AppState,
    id: &str,
) -> Result<bool, String> {
    let actor = authorize_analyst_or_admin(state, "field_mapping.delete").await?;
    let _ = refresh_active_db_admin_rows(state).await?;
    let is_admin = is_caller_admin(state)?;
    let global_locked = is_global_field_mapping_locked(state)?;

    let clean_id = id.trim();
    if clean_id.is_empty() {
        return Err("Mapping id is required.".into());
    }

    let Some(existing) =
        field_mappings_repo::get_provider_field_mapping_by_id(&state.storage.pool, clean_id)
            .await
            .map_err(|e| format!("Failed to lookup field mapping: {e}"))?
    else {
        return Ok(false);
    };

    if !is_admin && (global_locked || existing.locked_for_analysts) {
        if let Err(err) = audit_repo::append_audit_log(
            &state.storage.pool,
            &redacted_audit_log(
                &actor,
                "field_mapping.delete",
                &format!("{}:{}", existing.provider_id, existing.field_path),
                "denied",
                "Non-admin attempted to delete a locked or admin-restricted field mapping.",
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }
        return Err(
            "Permission denied: administrator privilege is required to delete locked field mappings."
                .into(),
        );
    }

    let deleted = field_mappings_repo::delete_provider_field_mapping(&state.storage.pool, clean_id)
        .await
        .map_err(|e| format!("Failed to delete provider field mapping: {e}"))?
        .is_some();

    if deleted {
        if let Err(err) = audit_repo::append_audit_log(
            &state.storage.pool,
            &redacted_audit_log(
                &actor,
                "field_mapping.delete",
                &format!("{}:{}", existing.provider_id, existing.field_path),
                "ok",
                &format!("Deleted field mapping '{}'", existing.display_label),
            ),
        )
        .await
        {
            eprintln!("[soclens] Forensic audit write failed: {err}");
        }

        state.storage.emit_sync(
            "field_mappings_updated",
            "provider",
            &existing.provider_id,
            clean_id,
        );
    }

    Ok(deleted)
}

#[tauri::command]
pub async fn list_provider_field_mappings(
    state: tauri::State<'_, AppState>,
    provider_id: Option<String>,
) -> Result<Vec<ProviderFieldMapping>, crate::ipc_error::IpcError> {
    list_provider_field_mappings_inner(&state, provider_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn upsert_provider_field_mapping(
    state: tauri::State<'_, AppState>,
    input: UpsertProviderFieldMappingInput,
) -> Result<ProviderFieldMapping, crate::ipc_error::IpcError> {
    upsert_provider_field_mapping_inner(&state, input)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn delete_provider_field_mapping(
    state: tauri::State<'_, AppState>,
    id: String,
) -> Result<bool, crate::ipc_error::IpcError> {
    delete_provider_field_mapping_inner(&state, &id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
