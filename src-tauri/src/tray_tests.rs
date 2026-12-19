use super::{
    build_macos_app_menu, can_emit_open_settings, format_tray_kill_switch_label,
    format_tray_kill_switch_tooltip, macos_custom_menu_specs, perform_tray_quit_cleanup,
    toggle_kill_switch_for_tray, MacosMenuItemSpec, EVENT_OPEN_SETTINGS, MENU_ID_LOCK_WORKSPACE,
    MENU_ID_SETTINGS, TRAY_ICON_TEMPLATE_PNG,
};
use crate::auth_state::AuthPhase;
use crate::commands::rbac::CallerRole;
use crate::commands::settings_db::set_kill_switch_inner;
use crate::commands::test_support::{set_analyst, set_role, TestWorkspace};
use soclens_storage::AdminSettingsKey;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[test]
fn tray_icon_template_png_is_valid_monochrome_black_with_alpha() {
    let img = tauri::image::Image::from_bytes(TRAY_ICON_TEMPLATE_PNG)
        .expect("tray-icon-template.png must decode cleanly");
    let width = img.width();
    let height = img.height();
    assert!(width > 0 && height > 0, "icon dimensions must be non-zero");

    let rgba = img.rgba();
    assert_eq!(
        rgba.len(),
        (width as usize) * (height as usize) * 4,
        "decoded image must be RGBA8"
    );

    let mut non_zero_alpha = 0usize;
    let (pixels, remainder) = rgba.as_chunks::<4>();
    assert!(remainder.is_empty(), "RGBA8 length must be a multiple of 4");
    for &[r, g, b, a] in pixels {
        if a > 0 {
            non_zero_alpha += 1;
            assert!(
                r == 0 && g == 0 && b == 0,
                "template icon pixel with alpha={a} must be pure black, got rgb=({r},{g},{b})"
            );
        }
    }
    assert!(
        non_zero_alpha > 0,
        "template icon must contain non-transparent pixels"
    );
}

#[test]
fn format_tray_kill_switch_tooltip_and_label_match_state() {
    assert_eq!(
        format_tray_kill_switch_tooltip(true),
        "SOCLens — AI Kill Switch ENGAGED"
    );
    assert_eq!(
        format_tray_kill_switch_tooltip(false),
        "SOCLens — Native Desktop"
    );
    assert_eq!(
        format_tray_kill_switch_label(true),
        "AI Kill Switch: ENGAGED"
    );
    assert_eq!(format_tray_kill_switch_label(false), "AI Kill Switch: OFF");
}

#[tokio::test]
async fn perform_tray_quit_cleanup_clears_pam_cancels_swarm_and_locks_workspace() {
    let ws = TestWorkspace::new("tray_quit_cleanup");
    let state = ws.state().await;

    let mut pam = HashMap::new();
    pam.insert(
        "splunk_token".to_string(),
        ["tok", "-tray-quit-fixture"].concat(),
    );
    assert_eq!(state.apply_pam_secrets_in_memory(pam).unwrap(), 1);
    *state.vault_master_key.lock().unwrap() =
        Some(Zeroizing::new(["vault", "-tray-quit-fixture"].concat()));
    state.set_admin_settings_key_in_memory(Some(AdminSettingsKey::generate()));

    let (_reservation, cancel_token) = state
        .swarm_supervisor
        .reserve_and_register(
            &state,
            "mission-tray-quit",
            "channel",
            "general",
            "analyst@example.com",
        )
        .expect("reserve swarm mission");

    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Unlocked);
    assert!(!state.snapshot().unwrap().pam_secrets.is_empty());
    assert!(state.vault_master_key.lock().unwrap().is_some());
    assert!(state.admin_key_clone().is_some());
    assert!(!cancel_token.is_cancelled());
    assert!(state
        .swarm_supervisor
        .is_mission_running("mission-tray-quit"));

    perform_tray_quit_cleanup(&state);

    assert!(
        state.snapshot().unwrap().pam_secrets.is_empty(),
        "PAM secrets must be cleared on tray quit"
    );
    assert!(
        cancel_token.is_cancelled(),
        "active swarm cancellation token must be cancelled on tray quit"
    );
    assert!(
        !state
            .swarm_supervisor
            .is_mission_running("mission-tray-quit"),
        "active swarm mission must be drained on tray quit"
    );
    assert_eq!(
        state.auth.lock().unwrap().phase,
        AuthPhase::Locked,
        "workspace must be locked on tray quit"
    );
    assert!(
        state.vault_master_key.lock().unwrap().is_none(),
        "vault master key must be cleared on tray quit"
    );
    assert!(
        state.admin_key_clone().is_none(),
        "admin settings key must be cleared on tray quit"
    );
}

#[test]
fn macos_custom_menu_specs_include_settings_and_lock_workspace() {
    assert_eq!(EVENT_OPEN_SETTINGS, "app:open-settings");
    assert_eq!(
        macos_custom_menu_specs(),
        &[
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
        ]
    );
}

#[test]
fn build_macos_app_menu_compiles_and_populates_submenus() {
    let builder_fn: fn(
        &tauri::AppHandle<tauri::test::MockRuntime>,
    ) -> tauri::Result<tauri::menu::Menu<tauri::test::MockRuntime>> = build_macos_app_menu;

    // AppKit/`muda` requires NSMenuItem creation on the main thread, whereas Rust's
    // default libtest harness runs `#[test]` functions on worker threads. Production
    // calls `build_macos_app_menu` inside Tauri `setup()` on the macOS main thread.
    #[cfg(target_os = "macos")]
    {
        let _ = builder_fn;
    }

    #[cfg(not(target_os = "macos"))]
    {
        let app = tauri::test::mock_app();
        let menu = builder_fn(app.handle()).expect("build_macos_app_menu should succeed");
        let items = menu.items().expect("read top-level menu items");
        assert_eq!(
            items.len(),
            3,
            "expected SOCLens, Edit, and Window submenus"
        );

        let app_sub = items[0]
            .as_submenu()
            .expect("first item must be SOCLens submenu");
        assert_eq!(app_sub.text().unwrap(), "SOCLens");
        let app_sub_items = app_sub.items().unwrap();
        let has_settings = app_sub_items
            .iter()
            .any(|i| i.id().as_ref() == MENU_ID_SETTINGS);
        let has_lock = app_sub_items
            .iter()
            .any(|i| i.id().as_ref() == MENU_ID_LOCK_WORKSPACE);
        assert!(has_settings, "SOCLens submenu must include Settings item");
        assert!(has_lock, "SOCLens submenu must include Lock Workspace item");

        let edit_sub = items[1]
            .as_submenu()
            .expect("second item must be Edit submenu");
        assert_eq!(edit_sub.text().unwrap(), "Edit");
        assert!(
            edit_sub.items().unwrap().len() >= 7,
            "Edit submenu must include undo, redo, separator, cut, copy, paste, select_all"
        );

        let win_sub = items[2]
            .as_submenu()
            .expect("third item must be Window submenu");
        assert_eq!(win_sub.text().unwrap(), "Window");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_tray_kill_switch_toggles_preserve_both_flips() {
    let ws = TestWorkspace::new("tray_toggle_race");
    let state = Arc::new(ws.state().await);
    set_role(&state, CallerRole::Admin);
    set_analyst(&state, "admin@example.com");
    assert!(set_kill_switch_inner(&state, true).await.unwrap());
    assert!(state.kill_switch.is_engaged());

    let s1 = Arc::clone(&state);
    let s2 = Arc::clone(&state);
    let t1 = tokio::spawn(async move { toggle_kill_switch_for_tray(&s1).await });
    let t2 = tokio::spawn(async move { toggle_kill_switch_for_tray(&s2).await });

    let r1 = t1.await.expect("join toggle 1").expect("toggle 1 ok");
    let r2 = t2.await.expect("join toggle 2").expect("toggle 2 ok");
    let mut results = [r1, r2];
    results.sort_unstable();
    assert_eq!(
        results,
        [false, true],
        "serialized concurrent toggles must apply both flips instead of dropping one"
    );
    assert!(
        state.kill_switch.is_engaged(),
        "final kill-switch state must return to initially engaged after two flips"
    );
}

#[tokio::test]
async fn settings_menu_gate_rejects_idle_expired_workspace() {
    let ws = TestWorkspace::new("tray_idle_gate");
    let state = ws.state().await;
    assert!(can_emit_open_settings(&state));

    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("idle_auto_lock_minutes".into(), "1".into());
        })
        .unwrap();
    {
        let mut auth = state.auth.lock().unwrap();
        auth.last_activity_at = Instant::now() - Duration::from_secs(65);
    }

    assert!(
        !can_emit_open_settings(&state),
        "idle-expired workspace must not emit app:open-settings"
    );
    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Locked);
}
