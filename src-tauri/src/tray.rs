use crate::commands::rbac::require_admin;
use crate::commands::settings_db::apply_kill_switch_state;
use crate::state::AppState;
use soclens_core::redaction::redact_secrets;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

pub const MENU_ID_SETTINGS: &str = "app_settings";
pub const MENU_ID_LOCK_WORKSPACE: &str = "app_lock_workspace";
pub const EVENT_OPEN_SETTINGS: &str = "app:open-settings";
pub const TRAY_ICON_TEMPLATE_PNG: &[u8] = include_bytes!("../icons/tray-icon-template.png");

static TRAY_KILL_SWITCH_ITEM: OnceLock<Mutex<Option<CheckMenuItem<tauri::Wry>>>> = OnceLock::new();
static TRAY_TOGGLE_GATE: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosMenuItemSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub accelerator: &'static str,
}

const MACOS_CUSTOM_MENU_SPECS: [MacosMenuItemSpec; 2] = [
    MacosMenuItemSpec {
        id: MENU_ID_SETTINGS,
        label: "Settings…",
        accelerator: "CmdOrCtrl+,",
    },
    MacosMenuItemSpec {
        id: MENU_ID_LOCK_WORKSPACE,
        label: "Lock Workspace",
        accelerator: "CmdOrCtrl+Shift+L",
    },
];

pub fn macos_custom_menu_specs() -> &'static [MacosMenuItemSpec] {
    &MACOS_CUSTOM_MENU_SPECS
}

pub fn format_tray_kill_switch_tooltip(engaged: bool) -> &'static str {
    if engaged {
        "SOCLens — AI Kill Switch ENGAGED"
    } else {
        "SOCLens — Native Desktop"
    }
}

pub fn format_tray_kill_switch_label(engaged: bool) -> &'static str {
    if engaged {
        "AI Kill Switch: ENGAGED"
    } else {
        "AI Kill Switch: OFF"
    }
}

fn sync_tray_kill_switch_menu_item(engaged: bool) {
    if let Some(cell) = TRAY_KILL_SWITCH_ITEM.get() {
        if let Ok(guard) = cell.lock() {
            if let Some(item) = guard.as_ref() {
                let _ = item.set_checked(engaged);
                let _ = item.set_text(format_tray_kill_switch_label(engaged));
            }
        }
    }
}

/// Scrub PAM secrets, cancel/wipe active swarm missions, and lock the workspace before exit.
pub fn perform_tray_quit_cleanup(state: &AppState) {
    state.clear_pam_secrets();
    state.swarm_supervisor.shutdown_all_for_exit();
    crate::commands::auth::perform_lock_workspace_sync(state);
}

/// Toggle the Global AI Kill Switch from the desktop system tray while keeping
/// `AppState::kill_switch`, `AppState::policy`, persistent `ai_policy` DB state,
/// `workspace:sync_event`, and `forensic_audit_logs` strictly synchronized.
pub async fn toggle_kill_switch_for_tray(state: &AppState) -> Result<bool, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let _gate = TRAY_TOGGLE_GATE
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let actor = require_admin(state, "tray_toggle_kill_switch").await?;
    let next = !state.kill_switch.is_engaged();
    apply_kill_switch_state(state, next, &actor, "tray_menu", Some(start_epoch)).await
}

pub fn update_tray_kill_switch(state: &AppState, engaged: bool) {
    let tooltip = format_tray_kill_switch_tooltip(engaged);
    if let Ok(guard) = state.tray_icon.lock() {
        if let Some(tray) = guard.as_ref() {
            let _ = tray.set_tooltip(Some(tooltip));
        }
    }
    sync_tray_kill_switch_menu_item(engaged);
}

pub fn build_macos_app_menu<R: tauri::Runtime>(app: &AppHandle<R>) -> tauri::Result<Menu<R>> {
    let settings_spec = &MACOS_CUSTOM_MENU_SPECS[0];
    let lock_spec = &MACOS_CUSTOM_MENU_SPECS[1];

    let about = PredefinedMenuItem::about(app, None, None)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let settings_i = MenuItem::with_id(
        app,
        settings_spec.id,
        settings_spec.label,
        true,
        Some(settings_spec.accelerator),
    )?;
    let lock_i = MenuItem::with_id(
        app,
        lock_spec.id,
        lock_spec.label,
        true,
        Some(lock_spec.accelerator),
    )?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let services = PredefinedMenuItem::services(app, None)?;
    let sep3 = PredefinedMenuItem::separator(app)?;
    let hide = PredefinedMenuItem::hide(app, None)?;
    let hide_others = PredefinedMenuItem::hide_others(app, None)?;
    let show_all = PredefinedMenuItem::show_all(app, None)?;
    let sep4 = PredefinedMenuItem::separator(app)?;
    let quit = PredefinedMenuItem::quit(app, None)?;

    let app_submenu = Submenu::with_items(
        app,
        "SOCLens",
        true,
        &[
            &about,
            &sep1,
            &settings_i,
            &lock_i,
            &sep2,
            &services,
            &sep3,
            &hide,
            &hide_others,
            &show_all,
            &sep4,
            &quit,
        ],
    )?;

    let undo = PredefinedMenuItem::undo(app, None)?;
    let redo = PredefinedMenuItem::redo(app, None)?;
    let edit_sep = PredefinedMenuItem::separator(app)?;
    let cut = PredefinedMenuItem::cut(app, None)?;
    let copy = PredefinedMenuItem::copy(app, None)?;
    let paste = PredefinedMenuItem::paste(app, None)?;
    let select_all = PredefinedMenuItem::select_all(app, None)?;

    let edit_submenu = Submenu::with_items(
        app,
        "Edit",
        true,
        &[&undo, &redo, &edit_sep, &cut, &copy, &paste, &select_all],
    )?;

    let minimize = PredefinedMenuItem::minimize(app, None)?;
    let maximize = PredefinedMenuItem::maximize(app, None)?;
    let win_sep = PredefinedMenuItem::separator(app)?;
    let close_window = PredefinedMenuItem::close_window(app, None)?;

    let window_submenu = Submenu::with_items(
        app,
        "Window",
        true,
        &[&minimize, &maximize, &win_sep, &close_window],
    )?;

    Menu::with_items(app, &[&app_submenu, &edit_submenu, &window_submenu])
}

pub(crate) fn can_emit_open_settings(state: &AppState) -> bool {
    crate::commands::auth::require_unlocked(state).is_ok()
}

pub fn handle_app_menu_event(app: &AppHandle, event_id: &str) {
    match event_id {
        MENU_ID_SETTINGS => {
            show_main_window(app);
            if let Some(st) = app.try_state::<AppState>() {
                if can_emit_open_settings(&st) {
                    let _ = app.emit(EVENT_OPEN_SETTINGS, ());
                }
            }
        }
        MENU_ID_LOCK_WORKSPACE => {
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Some(st) = handle.try_state::<AppState>() {
                    if let Err(err) = crate::commands::auth::lock_workspace_inner(&st).await {
                        eprintln!(
                            "[soclens] App menu lock workspace failed: {}",
                            redact_secrets(&err)
                        );
                    }
                }
            });
        }
        _ => {}
    }
}

pub fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let initial_engaged = app
        .try_state::<AppState>()
        .map(|s| s.kill_switch.is_engaged())
        .unwrap_or(false);
    let show_i = MenuItem::with_id(app, "show", "Open SOCLens", true, None::<&str>)?;
    let lock_i = MenuItem::with_id(app, "lock_workspace", "Lock Workspace", true, None::<&str>)?;
    let ks_i = CheckMenuItem::with_id(
        app,
        "kill_switch",
        format_tray_kill_switch_label(initial_engaged),
        true,
        initial_engaged,
        None::<&str>,
    )?;
    let quit_i = MenuItem::with_id(app, "quit", "Quit SOCLens", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_i, &lock_i, &ks_i, &quit_i])?;
    let initial_tooltip = format_tray_kill_switch_tooltip(initial_engaged);

    let mut builder = TrayIconBuilder::with_id("main")
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .tooltip(initial_tooltip)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "lock_workspace" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(st) = handle.try_state::<AppState>() {
                        if let Err(err) = crate::commands::auth::lock_workspace_inner(&st).await {
                            eprintln!(
                                "[soclens] Tray lock workspace failed: {}",
                                redact_secrets(&err)
                            );
                        }
                    }
                });
            }
            "kill_switch" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(st) = handle.try_state::<AppState>() {
                        if let Err(err) = toggle_kill_switch_for_tray(&st).await {
                            eprintln!(
                                "[soclens] Tray kill-switch toggle rejected: {}",
                                redact_secrets(&err)
                            );
                            sync_tray_kill_switch_menu_item(st.kill_switch.is_engaged());
                        }
                    }
                });
            }
            "quit" => {
                if let Some(quitting) = app.try_state::<AtomicBool>() {
                    quitting.store(true, Ordering::SeqCst);
                }
                if let Some(st) = app.try_state::<AppState>() {
                    perform_tray_quit_cleanup(&st);
                }
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if !cfg!(target_os = "macos") {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    show_main_window(tray.app_handle());
                }
            }
        });

    #[cfg(target_os = "macos")]
    {
        if let Ok(icon) = tauri::image::Image::from_bytes(TRAY_ICON_TEMPLATE_PNG) {
            builder = builder.icon_templated(icon);
        } else if let Some(icon) = app.default_window_icon() {
            builder = builder.icon(icon.clone());
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(icon) = app.default_window_icon() {
            builder = builder.icon(icon.clone());
        }
    }

    let tray = builder.build(app)?;
    let cell = TRAY_KILL_SWITCH_ITEM.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = Some(ks_i);
    }
    if let Some(st) = app.try_state::<AppState>() {
        if let Ok(mut guard) = st.tray_icon.lock() {
            *guard = Some(tray);
        }
    }
    Ok(())
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

#[cfg(test)]
#[path = "tray_tests.rs"]
mod tests;
