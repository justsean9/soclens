//! Personal & Admin-Published Org Custom Theme persistence, strict CSS-injection
//! validation, invisible-Unicode hygiene, and fail-closed RBAC + audit logging (#48).

use crate::commands::rbac::{redacted_audit_log, require_admin, resolve_verified_identity};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use soclens_storage::{audit_repo, DbPool};
use std::collections::BTreeMap;
use tauri::State;

pub const MAX_SINGLE_THEME_BYTES: usize = 32 * 1024;
pub const MAX_PERSONAL_THEMES: usize = 32;
pub const MAX_PERSONAL_THEMES_BYTES: usize = 256 * 1024;
pub const MAX_ORG_THEMES: usize = 16;
pub const MAX_ORG_THEMES_BYTES: usize = 128 * 1024;

const ORG_THEMES_KV_KEY: &str = "org_custom_themes";

const BUILTIN_THEME_IDS: &[&str] = &[
    "andromeda",
    "aperture-science",
    "aura-dark",
    "ayu-dark",
    "ayu-mirage",
    "blade-runner",
    "catppuccin-frappe",
    "catppuccin-latte",
    "catppuccin-macchiato",
    "catppuccin-mocha",
    "cobalt2",
    "cyberdream",
    "cyberpunk-2077",
    "default",
    "doom-eternal",
    "doom-one",
    "dracula",
    "elden-ring",
    "eldritch",
    "everforest-dark",
    "everforest-light",
    "flexoki-dark",
    "flexoki-light",
    "gameboy-dmg",
    "github-dark",
    "github-light",
    "gruvbox-dark",
    "gruvbox-light",
    "halo-unsc",
    "high-contrast",
    "hollow-knight",
    "horizon",
    "houston",
    "kanagawa",
    "kanagawa-dragon",
    "kanagawa-lotus",
    "mass-effect-n7",
    "material-palenight",
    "matrix",
    "minecraft-deepslate",
    "monokai-pro",
    "night-owl",
    "nightfox",
    "noctis",
    "nord",
    "one-dark-pro",
    "one-light",
    "outrun-electric",
    "oxocarbon-dark",
    "oxocarbon-light",
    "persona-5",
    "poimandres",
    "psx-midnight",
    "retro-amber-crt",
    "retro-c64",
    "retro-dos-blue",
    "retro-green-crt",
    "retro-pipboy",
    "retro-win98",
    "rose-pine",
    "rose-pine-dawn",
    "rose-pine-moon",
    "shades-of-purple",
    "snes-console",
    "soc-arctic-blueprint",
    "soc-aurora-borealis",
    "soc-bioluminescent-abyss",
    "soc-ember-forge",
    "soc-red-team-ops",
    "soc-sakura-vellum",
    "solarized-dark",
    "solarized-light",
    "sonokai",
    "star-trek-lcars",
    "synthwave-84",
    "tokyo-night",
    "tokyo-night-day",
    "tokyo-night-storm",
    "tron-grid",
    "vesper",
    "vitesse-dark",
    "winter-is-coming-dark",
    "zelda-sheikah",
];

const ALLOWED_CSS_TOKEN_KEYS: &[&str] = &[
    "--bg-canvas",
    "--bg-deep",
    "--bg-header",
    "--bg-bar",
    "--bg-surface",
    "--bg-panel",
    "--bg-hover",
    "--bg-active",
    "--bg-btn",
    "--bg-table",
    "--bg-table-head",
    "--bg-table-head-hover",
    "--border",
    "--border-strong",
    "--accent",
    "--accent-bright",
    "--accent-soft",
    "--btn-primary-bg",
    "--btn-primary-hover",
    "--btn-primary-fg",
    "--btn-primary-border",
    "--text",
    "--text-muted",
    "--text-dim",
    "--text-bright",
    "--ok",
    "--ok-bright",
    "--ok-bg",
    "--warn",
    "--warn-bright",
    "--warn-bg",
    "--danger",
    "--danger-bright",
    "--danger-bg",
    "--sev-high",
    "--sev-high-bright",
    "--sev-high-bg",
    "--cyan",
    "--cyan-bright",
    "--cyan-bg",
    "--purple",
    "--purple-bg",
    "--json-key",
    "--json-string",
    "--json-number",
    "--json-boolean",
    "--json-null",
    "--json-punct",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CustomThemeStructure {
    pub radius_scale: String,
    pub elevation: String,
    pub font_preset: String,
    pub high_contrast_borders: bool,
    pub crt_scanlines: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CustomThemeRecord {
    pub version: u32,
    pub id: String,
    pub name: String,
    pub mode: String,
    pub scope: String,
    pub description: String,
    pub author: String,
    pub base_theme_id: Option<String>,
    pub tokens: BTreeMap<String, String>,
    pub structure: CustomThemeStructure,
    pub wcag_override: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CustomThemesListResponse {
    pub personal: Vec<CustomThemeRecord>,
    pub org_themes: Vec<CustomThemeRecord>,
}

fn contains_forbidden_unicode(s: &str) -> bool {
    s.chars().any(|ch| {
        matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        ) || (ch.is_control() && ch != '\n' && ch != '\t')
    })
}

fn validate_theme_id(id: &str) -> Result<String, String> {
    let trimmed = id.trim();
    if trimmed.len() < 2 || trimmed.len() > 48 {
        return Err("Validation error: theme id must be 2..=48 characters.".into());
    }
    let bytes = trimmed.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err("Validation error: theme id must match ^[a-z0-9][a-z0-9_-]{1,47}$.".into());
    }
    if BUILTIN_THEME_IDS.contains(&trimmed) {
        return Err(format!(
            "Validation error: theme id '{trimmed}' collides with a built-in theme."
        ));
    }
    Ok(trimmed.to_string())
}

fn is_safe_color_value(raw: &str) -> bool {
    let v = raw.trim();
    if v.is_empty() || v.len() > 64 {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    for banned in [
        ";",
        "{",
        "}",
        "url(",
        "expression(",
        "@import",
        "javascript:",
        "\\",
        "<",
        ">",
        "/*",
        "*/",
    ] {
        if lower.contains(banned) {
            return false;
        }
    }
    if let Some(hex) = lower.strip_prefix('#') {
        return matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    for prefix in ["rgb(", "rgba(", "hsl(", "hsla(", "oklch("] {
        if lower.starts_with(prefix) && lower.ends_with(')') {
            let inner = &lower[prefix.len()..lower.len() - 1];
            return !inner.is_empty()
                && inner.bytes().all(|b| {
                    b.is_ascii_digit()
                        || matches!(b, b' ' | b',' | b'.' | b'%' | b'/' | b'-' | b'+')
                });
        }
    }
    false
}

pub fn validate_custom_theme(
    input: &CustomThemeRecord,
    forced_scope: &str,
) -> Result<CustomThemeRecord, String> {
    if input.version != 1 {
        return Err("Validation error: unsupported theme schema version (expected 1).".into());
    }
    let clean_id = validate_theme_id(&input.id)?;
    let name = input.name.trim().to_string();
    if name.is_empty() || name.len() > 64 || contains_forbidden_unicode(&name) {
        return Err("Validation error: theme name must be 1..=64 safe characters.".into());
    }
    let mode = input.mode.trim().to_ascii_lowercase();
    if mode != "dark" && mode != "light" {
        return Err("Validation error: theme mode must be 'dark' or 'light'.".into());
    }
    let description = input.description.trim().to_string();
    if description.len() > 240 || contains_forbidden_unicode(&description) {
        return Err("Validation error: theme description exceeds 240 safe characters.".into());
    }
    let author = input.author.trim().to_string();
    if author.len() > 64 || contains_forbidden_unicode(&author) {
        return Err("Validation error: theme author exceeds 64 safe characters.".into());
    }
    if let Some(base) = &input.base_theme_id {
        if base.len() > 64 || contains_forbidden_unicode(base) {
            return Err("Validation error: invalid base_theme_id.".into());
        }
    }

    let radius = if input.structure.radius_scale.trim().is_empty() {
        "default".to_string()
    } else {
        input.structure.radius_scale.trim().to_ascii_lowercase()
    };
    if !matches!(radius.as_str(), "sharp" | "default" | "rounded" | "pill") {
        return Err("Validation error: invalid structure.radius_scale.".into());
    }

    let elevation = if input.structure.elevation.trim().is_empty() {
        "subtle".to_string()
    } else {
        input.structure.elevation.trim().to_ascii_lowercase()
    };
    if !matches!(elevation.as_str(), "flat" | "subtle" | "elevated" | "crisp") {
        return Err("Validation error: invalid structure.elevation.".into());
    }

    let font_preset = if input.structure.font_preset.trim().is_empty() {
        "system".to_string()
    } else {
        input.structure.font_preset.trim().to_ascii_lowercase()
    };
    if !matches!(
        font_preset.as_str(),
        "system" | "inter" | "ibm-plex" | "jetbrains-mono" | "retro-pixel"
    ) {
        return Err("Validation error: invalid structure.font_preset.".into());
    }

    if input.tokens.is_empty() {
        return Err("Validation error: theme must define at least one CSS token.".into());
    }
    let mut clean_tokens = BTreeMap::new();
    for (k, v) in &input.tokens {
        let key = k.trim();
        if !ALLOWED_CSS_TOKEN_KEYS.contains(&key) {
            return Err(format!(
                "Validation error: unallowlisted CSS token key '{}'.",
                redact_secrets(key)
            ));
        }
        if contains_forbidden_unicode(v) || !is_safe_color_value(v) {
            return Err(format!(
                "Validation error: disallowed or invalid color value for '{key}'."
            ));
        }
        clean_tokens.insert(key.to_string(), v.trim().to_string());
    }

    let normalized = CustomThemeRecord {
        version: 1,
        id: clean_id,
        name,
        mode,
        scope: forced_scope.to_string(),
        description,
        author,
        base_theme_id: input.base_theme_id.as_ref().map(|s| s.trim().to_string()),
        tokens: clean_tokens,
        structure: CustomThemeStructure {
            radius_scale: radius,
            elevation,
            font_preset,
            high_contrast_borders: input.structure.high_contrast_borders,
            crt_scanlines: input.structure.crt_scanlines,
        },
        wcag_override: input.wcag_override,
        updated_at: chrono::Utc::now().to_rfc3339(),
    };

    let bytes = serde_json::to_vec(&normalized)
        .map_err(|e| format!("Failed to serialize theme: {e}"))?
        .len();
    if bytes > MAX_SINGLE_THEME_BYTES {
        return Err("Validation error: single custom theme exceeds 32 KiB cap.".into());
    }
    Ok(normalized)
}

pub(crate) fn personal_themes_kv_key(state: &AppState) -> Result<String, String> {
    match &state.pool() {
        DbPool::Sqlite(_) => Ok("custom_themes".to_string()),
        DbPool::Postgres(_) => {
            let actor = resolve_verified_identity(state)?.analyst_id;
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
                Err("Verified analyst identity is required for personal custom themes.".into())
            } else {
                Ok(format!("custom_themes:{slug}"))
            }
        }
    }
}

async fn load_themes_by_key(state: &AppState, key: &str) -> Result<Vec<CustomThemeRecord>, String> {
    let raw = audit_repo::get_kv_setting(&state.pool(), key)
        .await
        .map_err(|e| e.to_string())?;
    let Some(json_str) = raw else {
        return Ok(Vec::new());
    };
    serde_json::from_str::<Vec<CustomThemeRecord>>(&json_str).map_err(|e| e.to_string())
}

async fn save_themes_by_key(
    state: &AppState,
    key: &str,
    list: &[CustomThemeRecord],
    max_count: usize,
    max_bytes: usize,
) -> Result<(), String> {
    if list.len() > max_count {
        return Err(format!(
            "Validation error: cannot store more than {max_count} custom themes."
        ));
    }
    let serialized = serde_json::to_string(list).map_err(|e| e.to_string())?;
    if serialized.len() > max_bytes {
        return Err(format!(
            "Validation error: custom themes payload exceeds {} KiB limit.",
            max_bytes / 1024
        ));
    }
    audit_repo::set_kv_setting(&state.pool(), key, &serialized)
        .await
        .map_err(|e| e.to_string())
}

pub async fn list_custom_themes_inner(
    state: &AppState,
) -> Result<CustomThemesListResponse, String> {
    let personal_key = personal_themes_kv_key(state)?;
    let personal = load_themes_by_key(state, &personal_key).await?;
    let org_themes = load_themes_by_key(state, ORG_THEMES_KV_KEY).await?;
    Ok(CustomThemesListResponse {
        personal,
        org_themes,
    })
}

pub async fn save_custom_theme_inner(
    state: &AppState,
    theme: CustomThemeRecord,
) -> Result<CustomThemesListResponse, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let clean = validate_custom_theme(&theme, "personal")?;
    let key = personal_themes_kv_key(state)?;
    let _themes_guard = state.custom_themes_gate.lock().await;
    let mut list = load_themes_by_key(state, &key).await?;
    if let Some(pos) = list.iter().position(|t| t.id == clean.id) {
        list[pos] = clean.clone();
    } else {
        list.push(clean.clone());
    }
    save_themes_by_key(
        state,
        &key,
        &list,
        MAX_PERSONAL_THEMES,
        MAX_PERSONAL_THEMES_BYTES,
    )
    .await?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "save_personal_custom_theme",
            &clean.id,
            "ok",
            &format!("Saved personal custom theme '{}'", clean.name),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    list_custom_themes_inner(state).await
}

pub async fn delete_custom_theme_inner(
    state: &AppState,
    theme_id: String,
) -> Result<CustomThemesListResponse, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let clean_id = validate_theme_id(&theme_id)?;
    let key = personal_themes_kv_key(state)?;
    let _themes_guard = state.custom_themes_gate.lock().await;
    let mut list = load_themes_by_key(state, &key).await?;
    list.retain(|t| t.id != clean_id);
    save_themes_by_key(
        state,
        &key,
        &list,
        MAX_PERSONAL_THEMES,
        MAX_PERSONAL_THEMES_BYTES,
    )
    .await?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "delete_personal_custom_theme",
            &clean_id,
            "ok",
            "Deleted personal custom theme",
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    list_custom_themes_inner(state).await
}

pub async fn save_org_custom_theme_inner(
    state: &AppState,
    theme: CustomThemeRecord,
) -> Result<CustomThemesListResponse, String> {
    let actor = require_admin(state, "save_org_custom_theme").await?;
    let clean = validate_custom_theme(&theme, "org")?;
    let _themes_guard = state.custom_themes_gate.lock().await;
    let mut list = load_themes_by_key(state, ORG_THEMES_KV_KEY).await?;
    if let Some(pos) = list.iter().position(|t| t.id == clean.id) {
        list[pos] = clean.clone();
    } else {
        list.push(clean.clone());
    }
    save_themes_by_key(
        state,
        ORG_THEMES_KV_KEY,
        &list,
        MAX_ORG_THEMES,
        MAX_ORG_THEMES_BYTES,
    )
    .await?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "save_org_custom_theme",
            &clean.id,
            "ok",
            &format!("Published org custom theme '{}'", clean.name),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("custom_themes_updated", "theme", &clean.id, "default");
    list_custom_themes_inner(state).await
}

pub async fn delete_org_custom_theme_inner(
    state: &AppState,
    theme_id: String,
) -> Result<CustomThemesListResponse, String> {
    let actor = require_admin(state, "delete_org_custom_theme").await?;
    let clean_id = validate_theme_id(&theme_id)?;
    let _themes_guard = state.custom_themes_gate.lock().await;
    let mut list = load_themes_by_key(state, ORG_THEMES_KV_KEY).await?;
    list.retain(|t| t.id != clean_id);
    save_themes_by_key(
        state,
        ORG_THEMES_KV_KEY,
        &list,
        MAX_ORG_THEMES,
        MAX_ORG_THEMES_BYTES,
    )
    .await?;
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "delete_org_custom_theme",
            &clean_id,
            "ok",
            "Deleted org custom theme",
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    state
        .storage()
        .emit_sync("custom_themes_updated", "theme", &clean_id, "default");
    list_custom_themes_inner(state).await
}

#[tauri::command]
pub async fn list_custom_themes(
    state: State<'_, AppState>,
) -> Result<CustomThemesListResponse, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    list_custom_themes_inner(&state)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn save_custom_theme(
    state: State<'_, AppState>,
    theme: CustomThemeRecord,
) -> Result<CustomThemesListResponse, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    save_custom_theme_inner(&state, theme)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn delete_custom_theme(
    state: State<'_, AppState>,
    theme_id: String,
) -> Result<CustomThemesListResponse, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    delete_custom_theme_inner(&state, theme_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn save_org_custom_theme(
    state: State<'_, AppState>,
    theme: CustomThemeRecord,
) -> Result<CustomThemesListResponse, crate::ipc_error::IpcError> {
    save_org_custom_theme_inner(&state, theme)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn delete_org_custom_theme(
    state: State<'_, AppState>,
    theme_id: String,
) -> Result<CustomThemesListResponse, crate::ipc_error::IpcError> {
    delete_org_custom_theme_inner(&state, theme_id)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
