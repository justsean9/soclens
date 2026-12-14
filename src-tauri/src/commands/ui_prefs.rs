//! Per-user UI layout, theme, zoom, text-scale, and queue preference commands.

use crate::commands::rbac::resolve_verified_identity;
use crate::state::AppState;
use soclens_storage::{audit_repo, DbPool};
use tauri::State;

const MAX_UI_PREFS_BYTES: usize = 64 * 1024;

fn ui_prefs_kv_key(state: &AppState) -> String {
    match &state.pool() {
        DbPool::Sqlite(_) => "ui_prefs".to_string(),
        DbPool::Postgres(_) => {
            let actor = resolve_verified_identity(state)
                .map(|id| id.analyst_id)
                .unwrap_or_default();
            let slug: String = actor
                .trim()
                .to_ascii_lowercase()
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .take(64)
                .collect();
            if slug.is_empty() {
                "ui_prefs:default".to_string()
            } else {
                format!("ui_prefs:{slug}")
            }
        }
    }
}

pub async fn save_ui_prefs_inner(
    state: &AppState,
    theme_id: String,
    nav_layout: String,
    ui_zoom: Option<f64>,
    text_scale: Option<f64>,
) -> Result<(), String> {
    save_ui_prefs_with_theme_sync_inner(
        state, theme_id, nav_layout, ui_zoom, text_scale, None, None, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn save_ui_prefs_with_theme_sync_inner(
    state: &AppState,
    theme_id: String,
    nav_layout: String,
    ui_zoom: Option<f64>,
    text_scale: Option<f64>,
    follow_os_appearance: Option<bool>,
    preferred_dark_theme: Option<String>,
    preferred_light_theme: Option<String>,
) -> Result<(), String> {
    if theme_id.len() > 64 || nav_layout.len() > 32 {
        return Err("Validation error: UI preference values exceed length bounds.".into());
    }
    if let Some(ref d) = preferred_dark_theme {
        if d.len() > 64 {
            return Err("Validation error: preferred_dark_theme exceeds length bound.".into());
        }
    }
    if let Some(ref l) = preferred_light_theme {
        if l.len() > 64 {
            return Err("Validation error: preferred_light_theme exceeds length bound.".into());
        }
    }
    let _prefs_guard = state.ui_prefs_gate.lock().await;
    let existing = get_ui_prefs_inner(state).await.unwrap_or_else(|_| {
        serde_json::json!({
            "analyst_theme": "default",
            "nav_layout": "horizontal",
            "ui_zoom": 1.0,
            "text_scale": 1.0,
        })
    });
    let prev_zoom = existing
        .get("ui_zoom")
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite())
        .unwrap_or(1.0);
    let prev_scale = existing
        .get("text_scale")
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite())
        .unwrap_or(1.0);

    let zoom = ui_zoom
        .filter(|v| v.is_finite())
        .unwrap_or(prev_zoom)
        .clamp(0.75, 1.50);
    let scale = text_scale
        .filter(|v| v.is_finite())
        .unwrap_or(prev_scale)
        .clamp(0.85, 1.35);

    let mut obj = existing.as_object().cloned().unwrap_or_default();
    obj.insert("analyst_theme".into(), serde_json::Value::String(theme_id));
    obj.insert("nav_layout".into(), serde_json::Value::String(nav_layout));
    obj.insert("ui_zoom".into(), serde_json::json!(zoom));
    obj.insert("text_scale".into(), serde_json::json!(scale));
    if let Some(follow) = follow_os_appearance {
        obj.insert("follow_os_appearance".into(), serde_json::json!(follow));
    }
    if let Some(dark_id) = preferred_dark_theme {
        obj.insert(
            "preferred_dark_theme".into(),
            serde_json::Value::String(dark_id),
        );
    }
    if let Some(light_id) = preferred_light_theme {
        obj.insert(
            "preferred_light_theme".into(),
            serde_json::Value::String(light_id),
        );
    }
    let serialized = serde_json::Value::Object(obj).to_string();
    if serialized.len() > MAX_UI_PREFS_BYTES {
        return Err("Validation error: ui_prefs exceeds 64 KiB limit.".into());
    }
    let key = ui_prefs_kv_key(state);
    audit_repo::set_kv_setting(&state.pool(), &key, &serialized)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn save_ui_prefs(
    state: State<'_, AppState>,
    theme_id: String,
    nav_layout: String,
    ui_zoom: Option<f64>,
    text_scale: Option<f64>,
    follow_os_appearance: Option<bool>,
    preferred_dark_theme: Option<String>,
    preferred_light_theme: Option<String>,
) -> Result<(), crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    save_ui_prefs_with_theme_sync_inner(
        &state,
        theme_id,
        nav_layout,
        ui_zoom,
        text_scale,
        follow_os_appearance,
        preferred_dark_theme,
        preferred_light_theme,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn save_queue_ui_prefs_inner(
    state: &AppState,
    prefs: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let incoming = prefs
        .as_object()
        .ok_or_else(|| "Validation error: queue_prefs must be a JSON object.".to_string())?;
    let serialized_incoming = serde_json::to_string(&prefs).map_err(|e| e.to_string())?;
    if serialized_incoming.len() > MAX_UI_PREFS_BYTES {
        return Err("Validation error: queue_prefs payload exceeds 64 KiB limit.".into());
    }
    let _prefs_guard = state.ui_prefs_gate.lock().await;
    let existing = get_ui_prefs_inner(state).await?;
    let mut root = existing.as_object().cloned().unwrap_or_default();
    let mut merged_queue = root
        .get("queue_prefs")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    for (k, v) in incoming {
        merged_queue.insert(k.clone(), v.clone());
    }
    root.insert(
        "queue_prefs".into(),
        serde_json::Value::Object(merged_queue),
    );
    let updated = serde_json::Value::Object(root);
    let merged_serialized = updated.to_string();
    if merged_serialized.len() > MAX_UI_PREFS_BYTES {
        return Err("Validation error: merged ui_prefs exceeds 64 KiB limit.".into());
    }
    let key = ui_prefs_kv_key(state);
    audit_repo::set_kv_setting(&state.pool(), &key, &merged_serialized)
        .await
        .map_err(|e| e.to_string())?;
    Ok(updated)
}

#[tauri::command]
pub async fn save_queue_ui_prefs(
    state: State<'_, AppState>,
    prefs: serde_json::Value,
) -> Result<serde_json::Value, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    save_queue_ui_prefs_inner(&state, prefs)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

/// Merge and persist non-sensitive workspace UI layout & navigation state under `ui_prefs.workspace_ui_state`.
pub async fn save_workspace_ui_state_inner(
    state: &AppState,
    ui_state: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let incoming = ui_state
        .as_object()
        .ok_or_else(|| "Validation error: workspace_ui_state must be a JSON object.".to_string())?;
    let serialized_incoming = serde_json::to_string(&ui_state).map_err(|e| e.to_string())?;
    if serialized_incoming.len() > MAX_UI_PREFS_BYTES {
        return Err("Validation error: workspace_ui_state payload exceeds 64 KiB limit.".into());
    }
    let _prefs_guard = state.ui_prefs_gate.lock().await;
    let existing = get_ui_prefs_inner(state).await?;
    let mut root = existing.as_object().cloned().unwrap_or_default();
    let mut merged_ws = root
        .get("workspace_ui_state")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    for (section_key, section_val) in incoming {
        match (
            merged_ws
                .get_mut(section_key)
                .and_then(|v| v.as_object_mut()),
            section_val.as_object(),
        ) {
            (Some(existing_section), Some(incoming_section)) => {
                for (k, v) in incoming_section {
                    existing_section.insert(k.clone(), v.clone());
                }
            }
            _ => {
                merged_ws.insert(section_key.clone(), section_val.clone());
            }
        }
    }

    root.insert(
        "workspace_ui_state".into(),
        serde_json::Value::Object(merged_ws),
    );
    let updated = serde_json::Value::Object(root);
    let merged_serialized = updated.to_string();
    if merged_serialized.len() > MAX_UI_PREFS_BYTES {
        return Err("Validation error: merged ui_prefs exceeds 64 KiB limit.".into());
    }
    let key = ui_prefs_kv_key(state);
    audit_repo::set_kv_setting(&state.pool(), &key, &merged_serialized)
        .await
        .map_err(|e| e.to_string())?;
    Ok(updated)
}

#[tauri::command]
pub async fn save_workspace_ui_state(
    state: State<'_, AppState>,
    ui_state: serde_json::Value,
) -> Result<serde_json::Value, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    save_workspace_ui_state_inner(&state, ui_state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn get_ui_prefs_inner(state: &AppState) -> Result<serde_json::Value, String> {
    let key = ui_prefs_kv_key(state);
    let mut raw = audit_repo::get_kv_setting(&state.pool(), &key)
        .await
        .map_err(|e| e.to_string())?;
    if raw.is_none() && key != "ui_prefs" {
        raw = audit_repo::get_kv_setting(&state.pool(), "ui_prefs")
            .await
            .map_err(|e| e.to_string())?;
    }
    let mut obj = raw
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    obj.entry("analyst_theme")
        .or_insert_with(|| serde_json::Value::String("default".into()));
    obj.entry("nav_layout")
        .or_insert_with(|| serde_json::Value::String("horizontal".into()));
    obj.entry("ui_zoom")
        .or_insert_with(|| serde_json::json!(1.0));
    obj.entry("text_scale")
        .or_insert_with(|| serde_json::json!(1.0));
    obj.entry("follow_os_appearance")
        .or_insert_with(|| serde_json::json!(false));
    obj.entry("preferred_dark_theme")
        .or_insert_with(|| serde_json::Value::String("default".into()));
    obj.entry("preferred_light_theme")
        .or_insert_with(|| serde_json::Value::String("github-light".into()));
    Ok(serde_json::Value::Object(obj))
}

#[tauri::command]
pub async fn get_ui_prefs(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    get_ui_prefs_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
