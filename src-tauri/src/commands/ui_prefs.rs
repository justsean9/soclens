//! Per-user UI layout, theme, zoom, text-scale, and queue preference commands.

use crate::commands::rbac::resolve_verified_identity;
use crate::state::AppState;
use soclens_storage::{audit_repo, DbPool};
use tauri::State;

const MAX_UI_PREFS_BYTES: usize = 64 * 1024;

fn ui_prefs_kv_key(state: &AppState) -> String {
    match &state.storage.pool {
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
    if theme_id.len() > 64 || nav_layout.len() > 32 {
        return Err("Validation error: UI preference values exceed length bounds.".into());
    }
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
    let serialized = serde_json::Value::Object(obj).to_string();
    if serialized.len() > MAX_UI_PREFS_BYTES {
        return Err("Validation error: ui_prefs exceeds 64 KiB limit.".into());
    }
    let key = ui_prefs_kv_key(state);
    audit_repo::set_kv_setting(&state.storage.pool, &key, &serialized)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn save_ui_prefs(
    state: State<'_, AppState>,
    theme_id: String,
    nav_layout: String,
    ui_zoom: Option<f64>,
    text_scale: Option<f64>,
) -> Result<(), String> {
    save_ui_prefs_inner(&state, theme_id, nav_layout, ui_zoom, text_scale).await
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
    audit_repo::set_kv_setting(&state.storage.pool, &key, &merged_serialized)
        .await
        .map_err(|e| e.to_string())?;
    Ok(updated)
}

#[tauri::command]
pub async fn save_queue_ui_prefs(
    state: State<'_, AppState>,
    prefs: serde_json::Value,
) -> Result<serde_json::Value, String> {
    save_queue_ui_prefs_inner(&state, prefs).await
}

pub async fn get_ui_prefs_inner(state: &AppState) -> Result<serde_json::Value, String> {
    let key = ui_prefs_kv_key(state);
    let mut raw = audit_repo::get_kv_setting(&state.storage.pool, &key)
        .await
        .map_err(|e| e.to_string())?;
    if raw.is_none() && key != "ui_prefs" {
        raw = audit_repo::get_kv_setting(&state.storage.pool, "ui_prefs")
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
    Ok(serde_json::Value::Object(obj))
}

#[tauri::command]
pub async fn get_ui_prefs(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    get_ui_prefs_inner(&state).await
}
