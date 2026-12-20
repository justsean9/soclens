//! Per-user UI layout, theme, zoom, text-scale, and queue preference commands.

use crate::commands::rbac::resolve_verified_identity;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_storage::{audit_repo, DbPool};
use tauri::State;

const MAX_UI_PREFS_BYTES: usize = 64 * 1024;
const MAX_KEYBINDINGS_ENTRIES: usize = 64;
const MAX_KEYBINDING_STR_LEN: usize = 64;
const SWARM_SPLIT_MIN_PCT: f64 = 28.0;
const SWARM_SPLIT_MAX_PCT: f64 = 56.0;

fn sanitize_workspace_ui_state(
    ws_obj: &mut serde_json::Map<String, serde_json::Value>,
    strict: bool,
) -> Result<(), String> {
    if let Some(chat) = ws_obj.get_mut("chat").and_then(|v| v.as_object_mut()) {
        chat.remove("tenantId");
    }
    if let Some(queue) = ws_obj.get_mut("queue").and_then(|v| v.as_object_mut()) {
        queue.remove("slaConfig");
    }
    if let Some(tools) = ws_obj.get_mut("tools").and_then(|v| v.as_object_mut()) {
        tools.remove("activeTab");
    }
    if let Some(swarm) = ws_obj.get_mut("swarm").and_then(|v| v.as_object_mut()) {
        if let Some(raw_pct) = swarm.get("chatSplitPct").cloned() {
            match raw_pct.as_f64().filter(|v| v.is_finite()) {
                Some(pct) => {
                    swarm.insert(
                        "chatSplitPct".into(),
                        serde_json::json!(pct.clamp(SWARM_SPLIT_MIN_PCT, SWARM_SPLIT_MAX_PCT)),
                    );
                }
                None if strict => {
                    return Err(
                        "Validation error: swarm.chatSplitPct must be a finite number.".into(),
                    );
                }
                None => {
                    swarm.remove("chatSplitPct");
                }
            }
        }
    }
    if let Some(raw_kb) = ws_obj.get("keybindings").cloned() {
        let Some(kb_map) = raw_kb.as_object() else {
            if strict {
                return Err("Validation error: keybindings must be a JSON object.".into());
            }
            ws_obj.remove("keybindings");
            return Ok(());
        };
        if kb_map.len() > MAX_KEYBINDINGS_ENTRIES {
            if strict {
                return Err(format!(
                    "Validation error: keybindings exceeds {MAX_KEYBINDINGS_ENTRIES} entries."
                ));
            }
            ws_obj.remove("keybindings");
            return Ok(());
        }
        let mut clean_kb = serde_json::Map::new();
        for (k, v) in kb_map {
            let key_ok = !k.is_empty()
                && k.len() <= MAX_KEYBINDING_STR_LEN
                && !k.chars().any(|c| {
                    c.is_control() || soclens_core::redaction::is_forbidden_invisible_char(c)
                });
            let val_ok = v.as_str().is_some_and(|s| {
                s.len() <= MAX_KEYBINDING_STR_LEN
                    && !s.chars().any(|c| {
                        c.is_control() || soclens_core::redaction::is_forbidden_invisible_char(c)
                    })
            });
            if key_ok && val_ok {
                clean_kb.insert(k.clone(), v.clone());
            } else if strict {
                return Err(
                    "Validation error: keybindings entries must be bounded strings without control or invisible characters."
                        .into(),
                );
            }
        }
        ws_obj.insert("keybindings".into(), serde_json::Value::Object(clean_kb));
    }
    Ok(())
}

/// Strictly validated 3-seed custom OKLCH theme persisted inside per-user `ui_prefs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomThemeSeed {
    pub mode: String,
    pub base: String,
    pub accent: String,
    pub contrast: u8,
}

fn is_strict_hex6(value: &str) -> bool {
    value.len() == 7
        && value.starts_with('#')
        && value.as_bytes()[1..].iter().all(|b| b.is_ascii_hexdigit())
}

pub fn validate_custom_theme_seed(seed: &CustomThemeSeed) -> Result<CustomThemeSeed, String> {
    let mode = seed.mode.trim().to_ascii_lowercase();
    if mode != "dark" && mode != "light" {
        return Err("Validation error: custom_theme_seed.mode must be 'dark' or 'light'.".into());
    }
    let base = seed.base.trim().to_ascii_lowercase();
    if !is_strict_hex6(&base) {
        return Err("Validation error: custom_theme_seed.base must be #RRGGBB hex.".into());
    }
    let accent = seed.accent.trim().to_ascii_lowercase();
    if !is_strict_hex6(&accent) {
        return Err("Validation error: custom_theme_seed.accent must be #RRGGBB hex.".into());
    }
    if seed.contrast > 100 {
        return Err("Validation error: custom_theme_seed.contrast must be 0..=100.".into());
    }
    Ok(CustomThemeSeed {
        mode,
        base,
        accent,
        contrast: seed.contrast,
    })
}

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
    ui_zoom: Option<f64>,
    text_scale: Option<f64>,
) -> Result<(), String> {
    save_ui_prefs_with_theme_sync_inner(
        state, theme_id, ui_zoom, text_scale, None, None, None, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn save_ui_prefs_with_theme_sync_inner(
    state: &AppState,
    theme_id: String,
    ui_zoom: Option<f64>,
    text_scale: Option<f64>,
    follow_os_appearance: Option<bool>,
    preferred_dark_theme: Option<String>,
    preferred_light_theme: Option<String>,
    custom_theme_seed: Option<CustomThemeSeed>,
) -> Result<(), String> {
    if theme_id.len() > 64 {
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
    let validated_seed = match custom_theme_seed {
        Some(ref seed) => Some(validate_custom_theme_seed(seed)?),
        None => None,
    };
    let _prefs_guard = state.ui_prefs_gate.lock().await;
    let existing = get_ui_prefs_inner(state).await.unwrap_or_else(|_| {
        serde_json::json!({
            "analyst_theme": "default",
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
    obj.remove("nav_layout");
    if let Some(ws_obj) = obj
        .get_mut("workspace_ui_state")
        .and_then(|v| v.as_object_mut())
    {
        let _ = sanitize_workspace_ui_state(ws_obj, false);
    }
    obj.insert("analyst_theme".into(), serde_json::Value::String(theme_id));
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
    if let Some(seed) = validated_seed {
        obj.insert(
            "custom_theme_seed".into(),
            serde_json::to_value(seed).map_err(|e| e.to_string())?,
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
    ui_zoom: Option<f64>,
    text_scale: Option<f64>,
    follow_os_appearance: Option<bool>,
    preferred_dark_theme: Option<String>,
    preferred_light_theme: Option<String>,
    custom_theme_seed: Option<CustomThemeSeed>,
) -> Result<(), crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    save_ui_prefs_with_theme_sync_inner(
        &state,
        theme_id,
        ui_zoom,
        text_scale,
        follow_os_appearance,
        preferred_dark_theme,
        preferred_light_theme,
        custom_theme_seed,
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

    sanitize_workspace_ui_state(&mut merged_ws, true)?;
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
    obj.remove("nav_layout");
    if let Some(ws_obj) = obj
        .get_mut("workspace_ui_state")
        .and_then(|v| v.as_object_mut())
    {
        let _ = sanitize_workspace_ui_state(ws_obj, false);
    }
    obj.entry("analyst_theme")
        .or_insert_with(|| serde_json::Value::String("default".into()));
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

#[cfg(test)]
mod tests {
    use super::{
        get_ui_prefs_inner, save_ui_prefs_with_theme_sync_inner, validate_custom_theme_seed,
        CustomThemeSeed,
    };
    use crate::commands::test_support::TestWorkspace;

    #[test]
    fn custom_theme_seed_validation_rejects_css_injection_and_bad_bounds() {
        let valid = CustomThemeSeed {
            mode: "DARK".into(),
            base: "#15141B".into(),
            accent: "#A277FF".into(),
            contrast: 65,
        };
        let norm = validate_custom_theme_seed(&valid).expect("valid seed");
        assert_eq!(norm.mode, "dark");
        assert_eq!(norm.base, "#15141b");
        assert_eq!(norm.accent, "#a277ff");
        assert_eq!(norm.contrast, 65);

        for bad in [
            CustomThemeSeed {
                mode: "neon".into(),
                base: "#15141b".into(),
                accent: "#a277ff".into(),
                contrast: 50,
            },
            CustomThemeSeed {
                mode: "dark".into(),
                base: "url(javascript:alert(1))".into(),
                accent: "#a277ff".into(),
                contrast: 50,
            },
            CustomThemeSeed {
                mode: "dark".into(),
                base: "#fff".into(),
                accent: "#a277ff".into(),
                contrast: 50,
            },
            CustomThemeSeed {
                mode: "dark".into(),
                base: "#15141b".into(),
                accent: "#zzzzzz".into(),
                contrast: 50,
            },
            CustomThemeSeed {
                mode: "dark".into(),
                base: "#15141b".into(),
                accent: "#a277ff".into(),
                contrast: 101,
            },
        ] {
            assert!(
                validate_custom_theme_seed(&bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn custom_theme_seed_round_trips_inside_ui_prefs() {
        let ws = TestWorkspace::new("ui_prefs_custom_seed");
        let state = ws.state().await;
        let seed = CustomThemeSeed {
            mode: "dark".into(),
            base: "#15141b".into(),
            accent: "#a277ff".into(),
            contrast: 70,
        };
        save_ui_prefs_with_theme_sync_inner(
            &state,
            "custom".into(),
            Some(1.0),
            Some(1.0),
            Some(false),
            Some("aura-dark".into()),
            Some("github-light".into()),
            Some(seed.clone()),
        )
        .await
        .expect("save custom seed");

        let prefs = get_ui_prefs_inner(&state).await.expect("get_ui_prefs");
        assert_eq!(prefs["analyst_theme"], "custom");
        assert_eq!(prefs["custom_theme_seed"]["base"], "#15141b");
        assert_eq!(prefs["custom_theme_seed"]["accent"], "#a277ff");
        assert_eq!(prefs["custom_theme_seed"]["contrast"], 70);
    }
}
