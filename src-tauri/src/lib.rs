#[cfg(all(not(debug_assertions), dev))]
compile_error!(
    "Refusing to compile a release SOCLens binary in Tauri dev mode (loads http://localhost:1420 instead of embedded ui/dist). Build with default features (`custom-protocol`) or via `tauri build`."
);

pub mod auth_state;
pub mod commands;
pub mod hydration;
pub mod hydration_commit;
pub mod ipc_error;
pub(crate) mod keybag_bridge;
pub mod pam_auto;
#[cfg(test)]
mod pam_auto_tests;
pub mod secret_keys;
pub mod state;
pub mod state_persistence;
pub mod swarm_scheduler;
pub mod swarm_supervisor;
pub mod tray;

use state::AppState;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tauri::{Emitter, Manager, RunEvent, WindowEvent};

const STORAGE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

struct StorageShutdownGuard(AtomicBool);

/// Run `storage.shutdown()` at most once inside a bounded timeout without blocking
/// or panicking on an active Tokio multi-thread worker.
pub(crate) fn shutdown_storage_once_bounded(
    storage: soclens_storage::StorageEngine,
    once_flag: &AtomicBool,
    timeout: Duration,
) -> bool {
    if once_flag.swap(true, Ordering::SeqCst) {
        return false;
    }
    storage.cancel_listener();
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let spawned = std::thread::Builder::new()
        .name("soclens-storage-shutdown".to_string())
        .spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                let _ = rt.block_on(tokio::time::timeout(timeout, storage.shutdown()));
            }
            let _ = done_tx.send(());
        });
    if spawned.is_ok() {
        let _ = done_rx.recv_timeout(timeout + Duration::from_millis(250));
    }
    true
}

/// Verify that the compiled Tauri context embeds the built `ui/dist` frontend bundle
/// rather than pointing at `http://localhost:1420` (`devUrl`).
pub fn verify_embedded_frontend_assets() -> Result<(usize, usize), String> {
    if cfg!(dev) {
        return Err(
            "Compiled in Tauri dev mode (loads http://localhost:1420 instead of embedded ui/dist)"
                .to_string(),
        );
    }
    let ctx: tauri::Context<tauri::Wry> = tauri::generate_context!();
    let index_bytes = ctx
        .assets()
        .get(&"index.html".into())
        .map(|bytes| bytes.len())
        .ok_or_else(|| "Embedded Tauri frontend assets are missing index.html".to_string())?;
    if index_bytes == 0 {
        return Err("Embedded index.html is empty".to_string());
    }
    let asset_count = ctx.assets().iter().count();
    if asset_count < 2 {
        return Err(format!(
            "Expected compiled JS/CSS assets alongside index.html, found only {asset_count} embedded asset(s)"
        ));
    }
    Ok((asset_count, index_bytes))
}

#[macro_export]
macro_rules! soclens_invoke_handler {
    () => {
        tauri::generate_handler![
            $crate::commands::get_bootstrap_state,
            $crate::commands::create_channel,
            $crate::commands::get_chat_messages,
            $crate::commands::get_live_chat_states,
            $crate::commands::send_chat_message,
            $crate::commands::update_typing_presence,
            $crate::commands::set_kill_switch,
            $crate::commands::stop_ai_run,
            $crate::commands::list_active_runs,
            $crate::commands::list_queue_items,
            $crate::commands::get_alert_threads,
            $crate::commands::create_alert_thread,
            $crate::commands::closeout_alert,
            $crate::commands::assign_alert_to_self,
            $crate::commands::splunk_owner::list_splunk_es_users,
            $crate::commands::es_workflow::refresh_es_workflow_metadata,
            $crate::commands::queue_v2::list_alert_providers,
            $crate::commands::queue_v2::save_custom_provider,
            $crate::commands::queue_v2::delete_custom_provider,
            $crate::commands::queue_v2::import_alert_payload,
            $crate::commands::queue_v2::run_alert_ai_triage,
            $crate::commands::queue_v2::refine_closeout_note,
            $crate::commands::queue_v2::execute_provider_action,
            $crate::commands::queue_v2::bulk_closeout_alerts,
            $crate::commands::queue_v2::find_similar_alerts,
            $crate::commands::queue_v2::fetch_alert_notes,
            $crate::commands::queue_v2::add_alert_note,
            $crate::commands::trio_actions::escalate_alert_to_servicenow,
            $crate::commands::trio_actions_snow::hydrate_servicenow_options,
            $crate::commands::trio_actions_snow::get_servicenow_catalog_item,
            $crate::commands::trio_actions_snow::escalate_to_servicenow_and_close_source,
            $crate::commands::servicenow::servicenow_search_records,
            $crate::commands::servicenow::servicenow_get_record,
            $crate::commands::servicenow::servicenow_create_record,
            $crate::commands::servicenow::servicenow_update_record,
            $crate::commands::servicenow::servicenow_assign_to_me,
            $crate::commands::servicenow::servicenow_refresh_hydration_cache,
            $crate::commands::trio_actions::get_xmatters_on_call,
            $crate::commands::trio_actions::page_on_call_xmatters,
            $crate::commands::trio_actions::list_slack_channels,
            $crate::commands::trio_actions::slack_escalate_or_war_room,
            $crate::commands::notifications::list_notification_targets,
            $crate::commands::notifications::send_slack_notification,
            $crate::commands::notifications::send_teams_notification,
            $crate::commands::notifications::send_test_notification,
            $crate::commands::notifications::evaluate_notification_routing,
            $crate::commands::queue_event_link::get_alert_event_url,
            $crate::commands::queue_event_link::open_alert_event_url,
            $crate::commands::chat_collab::update_channel_sharing,
            $crate::commands::chat_collab::list_known_analysts,
            $crate::commands::chat_collab::list_chat_groups,
            $crate::commands::chat_collab::create_chat_group,
            $crate::commands::chat_collab::update_chat_group,
            $crate::commands::chat_collab::delete_chat_group,
            $crate::commands::chat_collab::assign_channel_group,
            $crate::commands::chat_collab::rename_channel,
            $crate::commands::chat_collab::rename_alert_thread,
            $crate::commands::chat_collab::auto_name_chat,
            $crate::commands::chat_collab::list_available_tools,
            $crate::commands::chat_collab::get_chat_tool_config,
            $crate::commands::chat_collab::set_chat_tool_config,
            $crate::commands::chat_collab::delete_channel,
            $crate::commands::chat_collab::clear_channel_messages,
            $crate::commands::chat_collab::duplicate_channel,
            $crate::commands::chat_collab::set_channel_pinned,
            $crate::commands::chat_collab::delete_alert_thread,
            $crate::commands::chat_collab::list_chat_skills,
            $crate::commands::chat_collab::mark_channel_read,
            $crate::commands::saved_commands::list_saved_commands,
            $crate::commands::saved_commands::save_saved_command,
            $crate::commands::saved_commands::delete_saved_command,
            $crate::commands::saved_commands::record_saved_command_use,
            $crate::commands::studios::convert_sigma,
            $crate::commands::studios::list_sigma_library,
            $crate::commands::studios::scan_sigma_folder,
            $crate::commands::studios::export_sigma_bulk,
            $crate::commands::studios::dry_run_splunk_query,
            $crate::commands::studios::lookup_ioc_intel,
            $crate::commands::studios::get_osint_feed_catalog,
            $crate::commands::studios_osint::open_osint_external_url,
            $crate::commands::studios::sync_connectors_now,
            $crate::commands::connectors::sync_connectors_detailed,
            $crate::commands::connectors::list_discovered_tenants,
            $crate::commands::studios::list_static_context,
            $crate::commands::studios::upsert_static_context,
            $crate::commands::studios::delete_static_context,
            $crate::commands::studios::import_static_context_bulk,
            $crate::commands::studios::list_entity_suggestions,
            $crate::commands::studios::resolve_entity_suggestion,
            $crate::commands::studios::hydrate_pam_secrets,
            $crate::commands::studios::start_copilot_oauth,
            $crate::commands::studios::list_knowledge,
            $crate::commands::studios::review_knowledge_item,
            $crate::commands::studios::add_knowledge_entry,
            $crate::commands::studios::update_knowledge_entry,
            $crate::commands::studios::delete_knowledge_entry,
            $crate::commands::studios::consolidate_knowledge_base,
            $crate::commands::studios::list_knowledge_entities,
            $crate::commands::studios::list_knowledge_edges,
            $crate::commands::studios::get_entity_neighborhood,
            $crate::commands::studios::rebuild_knowledge_entity_map,
            $crate::commands::studios::commit_learning_proposals,
            $crate::commands::studios::dismiss_learning_proposal,
            $crate::commands::studios::list_audit_logs,
            $crate::commands::studios::list_ai_models,
            $crate::commands::studios::list_personas,
            $crate::commands::studios::upsert_persona,
            $crate::commands::studios::test_connector_health,
            $crate::commands::sigma_studio::sigma_transpile,
            $crate::commands::sigma_studio::sigma_validate_live,
            $crate::commands::sigma_studio::sigma_validation_targets,
            $crate::commands::admin_settings::list_admin_controlled_settings,
            $crate::commands::admin_settings::upsert_admin_controlled_setting,
            $crate::commands::admin_settings::delete_admin_controlled_setting,
            $crate::commands::admin_settings::rehydrate_settings,
            $crate::commands::save_settings,
            $crate::commands::test_database_connection,
            $crate::commands::configure_database_backend,
            $crate::commands::settings_store::get_structured_settings,
            $crate::commands::settings_store::save_structured_settings,
            $crate::commands::settings_store::switch_or_create_profile,
            $crate::commands::settings_store::import_settings_from_path,
            $crate::commands::settings_store::save_ui_prefs,
            $crate::commands::settings_store::save_workspace_ui_state,
            $crate::commands::settings_store::get_ui_prefs,
            $crate::commands::settings_store::save_queue_ui_prefs,
            $crate::commands::grafana::list_grafana_instances,
            $crate::commands::grafana::list_grafana_datasources,
            $crate::commands::grafana::save_grafana_instances,
            $crate::commands::grafana::test_grafana_connection,
            $crate::commands::grafana::query_grafana_loki,
            $crate::commands::grafana::query_grafana_promql,
            $crate::commands::grafana::search_grafana_dashboards,
            $crate::commands::grafana::get_grafana_dashboard,
            $crate::commands::grafana::build_grafana_deep_link,
            $crate::commands::salesforce::list_salesforce_instances,
            $crate::commands::salesforce::save_salesforce_instances,
            $crate::commands::salesforce::test_salesforce_connection,
            $crate::commands::salesforce::hydrate_salesforce_reference_data,
            $crate::commands::salesforce::get_salesforce_hydrated_reference_data,
            $crate::commands::salesforce::search_salesforce_cases,
            $crate::commands::salesforce::get_salesforce_case,
            $crate::commands::salesforce::create_salesforce_case,
            $crate::commands::salesforce_escalate::escalate_to_salesforce_and_close_source,
            $crate::commands::salesforce::update_salesforce_case,
            $crate::commands::salesforce::assign_salesforce_case,
            $crate::commands::salesforce::add_salesforce_case_comment,
            $crate::commands::webhooks::list_webhook_targets,
            $crate::commands::webhooks::save_webhook_targets,
            $crate::commands::webhooks::list_notification_rules,
            $crate::commands::webhooks::save_notification_rules,
            $crate::commands::webhooks::test_webhook_target,
            $crate::commands::webhooks::send_webhook_notification,
            $crate::commands::webhooks::evaluate_notification_rules,
            $crate::commands::webhooks::list_xmatters_recipients,
            $crate::commands::containment_blocks::list_containment_blocks,
            $crate::commands::containment_blocks::expire_containment_blocks,
            $crate::commands::case_export::export_investigation_bundle,
            $crate::commands::field_mappings::list_provider_field_mappings,
            $crate::commands::field_mappings::upsert_provider_field_mapping,
            $crate::commands::field_mappings::delete_provider_field_mapping,
            $crate::commands::swarm::get_caller_rbac_role,
            $crate::commands::swarm::list_swarm_accessible_models,
            $crate::commands::swarm::list_swarm_missions,
            $crate::commands::swarm::get_swarm_mission_detail,
            $crate::commands::swarm::request_tier2_swarm_escalation,
            $crate::commands::swarm::list_swarm_escalations,
            $crate::commands::swarm::plan_swarm_mission,
            $crate::commands::swarm::start_swarm_mission,
            $crate::commands::swarm::steer_swarm_worker,
            $crate::commands::swarm::stop_swarm_mission,
            $crate::commands::swarm_v2::resume_swarm_mission,
            $crate::commands::swarm_v2::get_swarm_events_since,
            $crate::commands::swarm_v2::get_swarm_artifact,
            $crate::commands::swarm::create_swarm_schedule,
            $crate::commands::swarm::list_swarm_schedules,
            $crate::commands::swarm::delete_swarm_schedule,
            $crate::commands::swarm_handoff::format_swarm_closeout_handoff,
            $crate::commands::swarm_handoff::post_swarm_summary_to_chat,
            $crate::commands::swarm_handoff::propose_swarm_learnings,
            $crate::commands::auth::get_auth_status,
            $crate::commands::integration_users::list_integration_users,
            $crate::commands::auth::unlock_workspace,
            $crate::commands::auth::lock_workspace,
            $crate::commands::auth::update_auth_preferences,
            $crate::commands::auth::set_admin_settings_key,
            $crate::commands::auth::export_admin_settings_key,
            $crate::commands::role_elevation::get_role_elevation_status,
            $crate::commands::role_elevation::configure_role_password,
            $crate::commands::role_elevation::disable_role_password,
            $crate::commands::role_elevation::elevate_session_role,
            $crate::commands::role_elevation::drop_elevated_role,
            $crate::commands::onboarding::probe_onboarding_database,
            $crate::commands::onboarding::complete_onboarding,
            $crate::commands::onboarding::test_onboarding_integration_connection,
            $crate::commands::onboarding::test_onboarding_ai_connection,
            $crate::commands::threat::probe_rf_capabilities,
            $crate::commands::threat::query_rf_cti,
            $crate::commands::threat::decode_offline_payload,
            $crate::commands::splunk_catalog::list_splunk_telemetry_catalog,
            $crate::commands::splunk_catalog::sync_splunk_telemetry_catalog,
            $crate::commands::splunk_catalog::list_tenant_knowledge_summaries,
        ]
    };
}

pub(crate) fn should_emit_workspace_sync_event(state: &AppState) -> bool {
    state
        .auth
        .lock()
        .map(|a| a.phase == auth_state::AuthPhase::Unlocked)
        .unwrap_or(false)
}

pub fn run() {
    let app_state = tauri::async_runtime::block_on(AppState::init())
        .expect("Failed to initialize SOCLens storage");
    let mut rx = app_state.events_tx.subscribe();

    let builder = tauri::Builder::default();
    #[cfg(not(target_os = "macos"))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
        tray::show_main_window(app);
    }));
    let app = builder
        .plugin(tauri_plugin_notification::init())
        .manage(app_state)
        .manage(AtomicBool::new(false))
        .manage(StorageShutdownGuard(AtomicBool::new(false)))
        .invoke_handler(soclens_invoke_handler!())
        .setup(move |app| {
            let handle = app.handle().clone();
            if let Some(st) = handle.try_state::<AppState>() {
                if let Ok(mut guard) = st.app_handle.lock() {
                    *guard = Some(handle.clone());
                }
            }
            #[cfg(target_os = "macos")]
            {
                let menu = tray::build_macos_app_menu(&handle)?;
                app.set_menu(menu)?;
                app.on_menu_event(|app_handle, event| {
                    tray::handle_app_menu_event(app_handle, event.id().as_ref());
                });
            }
            tray::build_tray(&handle)?;

            let sync_handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(evt) => {
                            let is_unlocked = sync_handle
                                .try_state::<AppState>()
                                .map(|st| should_emit_workspace_sync_event(&st))
                                .unwrap_or(false);
                            if !is_unlocked {
                                continue;
                            }
                            if let Some(st) = sync_handle.try_state::<AppState>() {
                                let _ = crate::hydration_commit::handle_workspace_sync_rehydration(
                                    &st,
                                    &evt.event_type,
                                )
                                .await;
                            }
                            if sync_handle
                                .try_state::<AppState>()
                                .map(|st| should_emit_workspace_sync_event(&st))
                                .unwrap_or(false)
                            {
                                let _ = sync_handle.emit("workspace:sync_event", evt);
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            let is_unlocked = sync_handle
                                .try_state::<AppState>()
                                .map(|st| should_emit_workspace_sync_event(&st))
                                .unwrap_or(false);
                            if !is_unlocked {
                                continue;
                            }
                            eprintln!(
                                "[soclens] workspace:sync_event lagged by {skipped} event(s); emitting resync"
                            );
                            if let Some(st) = sync_handle.try_state::<AppState>() {
                                let _ = crate::hydration_commit::handle_workspace_sync_rehydration(
                                    &st,
                                    "resync",
                                )
                                .await;
                            }
                            if sync_handle
                                .try_state::<AppState>()
                                .map(|st| should_emit_workspace_sync_event(&st))
                                .unwrap_or(false)
                            {
                                let _ = sync_handle.emit(
                                    "workspace:sync_event",
                                    soclens_storage::WorkspaceSyncEvent {
                                        event_type: "resync".into(),
                                        scope_type: "workspace".into(),
                                        scope_id: "default".into(),
                                        sub_id: "default".into(),
                                        timestamp: chrono::Utc::now(),
                                    },
                                );
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            // PAM hydration is deferred until unlock_workspace / complete_onboarding succeeds.
            let swarm_handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                if let Some(st) = swarm_handle.try_state::<AppState>() {
                    let _ =
                        crate::swarm_supervisor::recover_orphaned_swarm_missions(&st.storage())
                            .await;
                }
                crate::swarm_scheduler::run_scheduler_daemon(swarm_handle).await;
            });

            if let Some(win) = handle.get_webview_window("main") {
                let close_app = handle.clone();
                win.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        let is_quitting = close_app
                            .try_state::<AtomicBool>()
                            .map(|f| f.load(Ordering::SeqCst))
                            .unwrap_or(false);
                        let min_to_tray = close_app
                            .try_state::<AppState>()
                            .and_then(|s| {
                                s.snapshot().ok().map(|snap| {
                                    snap.preferences.minimize_to_tray
                                        && !snap.preferences.quit_on_close
                                })
                            })
                            .unwrap_or(true);
                        if !is_quitting && min_to_tray {
                            api.prevent_close();
                            if let Some(w) = close_app.get_webview_window("main") {
                                let _ = w.hide();
                            }
                        }
                    }
                });
            }

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error building SOCLens desktop application");

    app.run(|app_handle, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen {
            has_visible_windows,
            ..
        } => {
            if !has_visible_windows {
                tray::show_main_window(app_handle);
            }
        }
        RunEvent::ExitRequested { .. } => {
            if let Some(q) = app_handle.try_state::<AtomicBool>() {
                q.store(true, Ordering::SeqCst);
            }
            if let Some(st) = app_handle.try_state::<AppState>() {
                tray::perform_tray_quit_cleanup(&st);
                if let Some(guard) = app_handle.try_state::<StorageShutdownGuard>() {
                    shutdown_storage_once_bounded(st.storage(), &guard.0, STORAGE_SHUTDOWN_TIMEOUT);
                }
            }
        }
        RunEvent::Exit => {
            if let Some(st) = app_handle.try_state::<AppState>() {
                tray::perform_tray_quit_cleanup(&st);
                if let Some(guard) = app_handle.try_state::<StorageShutdownGuard>() {
                    shutdown_storage_once_bounded(st.storage(), &guard.0, STORAGE_SHUTDOWN_TIMEOUT);
                }
            }
        }
        _ => {}
    });
}

#[cfg(all(test, not(dev)))]
mod tests {
    #[test]
    fn embedded_frontend_assets_present_for_custom_protocol() {
        let (asset_count, index_bytes) =
            super::verify_embedded_frontend_assets().expect("embedded ui/dist assets");
        assert!(
            asset_count >= 2,
            "expected JS/CSS assets alongside index.html"
        );
        assert!(index_bytes > 0, "expected non-empty index.html");
    }
}
