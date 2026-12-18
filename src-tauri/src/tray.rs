use crate::commands::rbac::require_admin;
use crate::commands::settings_db::apply_kill_switch_state;
use crate::state::AppState;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

/// Toggle the Global AI Kill Switch from the desktop system tray while keeping
/// `AppState::kill_switch`, `AppState::policy`, persistent `ai_policy` DB state,
/// `workspace:sync_event`, and `forensic_audit_logs` strictly synchronized.
pub async fn toggle_kill_switch_for_tray(state: &AppState) -> Result<bool, String> {
    let start_epoch = crate::commands::auth::require_unlocked_epoch(state)?;
    let actor = require_admin(state, "tray_toggle_kill_switch").await?;
    let next = !state.kill_switch.is_engaged();
    apply_kill_switch_state(state, next, &actor, "tray_menu", Some(start_epoch)).await
}

pub fn update_tray_kill_switch(state: &AppState, engaged: bool) {
    let tooltip = if engaged {
        "SOCLens — AI Kill Switch ENGAGED"
    } else {
        "SOCLens — Native Desktop"
    };
    if let Ok(guard) = state.tray_icon.lock() {
        if let Some(tray) = guard.as_ref() {
            let _ = tray.set_tooltip(Some(tooltip));
        }
    }
}

pub fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let show_i = MenuItem::with_id(app, "show", "Open SOCLens", true, None::<&str>)?;
    let lock_i = MenuItem::with_id(app, "lock_workspace", "Lock Workspace", true, None::<&str>)?;
    let ks_i = MenuItem::with_id(
        app,
        "kill_switch",
        "Toggle AI Kill Switch",
        true,
        None::<&str>,
    )?;
    let quit_i = MenuItem::with_id(app, "quit", "Quit SOCLens", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_i, &lock_i, &ks_i, &quit_i])?;
    let initial_engaged = app
        .try_state::<AppState>()
        .map(|s| s.kill_switch.is_engaged())
        .unwrap_or(false);
    let initial_tooltip = if initial_engaged {
        "SOCLens — AI Kill Switch ENGAGED"
    } else {
        "SOCLens — Native Desktop"
    };

    let mut builder = TrayIconBuilder::with_id("main")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip(initial_tooltip)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "lock_workspace" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(st) = handle.try_state::<AppState>() {
                        if let Err(err) = crate::commands::auth::lock_workspace_inner(&st).await {
                            eprintln!("[soclens] Tray lock workspace failed: {err}");
                        }
                    }
                });
            }
            "kill_switch" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(st) = handle.try_state::<AppState>() {
                        if let Err(err) = toggle_kill_switch_for_tray(&st).await {
                            eprintln!("[soclens] Tray kill-switch toggle rejected: {err}");
                        }
                    }
                });
            }
            "quit" => {
                if let Some(quitting) = app.try_state::<AtomicBool>() {
                    quitting.store(true, Ordering::SeqCst);
                }
                if let Some(st) = app.try_state::<AppState>() {
                    st.clear_pam_secrets();
                }
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    let tray = builder.build(app)?;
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
