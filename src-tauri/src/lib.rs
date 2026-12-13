#[cfg(all(not(debug_assertions), dev))]
compile_error!(
    "Refusing to compile a release SOCLens binary in Tauri dev mode (loads http://localhost:1420 instead of embedded ui/dist). Build with default features (`custom-protocol`) or via `tauri build`."
);

pub mod commands;
pub mod hydration;
pub mod hydration_commit;
pub mod pam_auto;
#[cfg(test)]
mod pam_auto_tests;
pub mod secret_keys;
pub mod state;
pub mod state_persistence;
pub mod tray;

use state::AppState;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{Emitter, Manager, RunEvent, WindowEvent};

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

pub fn run() {
    let app_state = tauri::async_runtime::block_on(AppState::init())
        .expect("Failed to initialize SOCLens storage");
    let mut rx = app_state.storage.events_tx.subscribe();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            tray::show_main_window(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .manage(app_state)
        .manage(AtomicBool::new(false))
        .invoke_handler(tauri::generate_handler![
            commands::get_bootstrap_state,
            commands::create_channel,
            commands::get_chat_messages,
            commands::get_live_chat_states,
            commands::send_chat_message,
            commands::update_typing_presence,
            commands::set_kill_switch,
            commands::stop_ai_run,
            commands::list_active_runs,
            commands::list_queue_items,
            commands::get_alert_threads,
            commands::create_alert_thread,
            commands::closeout_alert,
            commands::assign_alert_to_self,
            commands::splunk_owner::list_splunk_es_users,
            commands::queue_v2::list_alert_providers,
            commands::queue_v2::save_custom_provider,
            commands::queue_v2::delete_custom_provider,
            commands::queue_v2::import_alert_payload,
            commands::queue_v2::run_alert_ai_triage,
            commands::queue_v2::refine_closeout_note,
            commands::queue_v2::execute_provider_action,
            commands::queue_v2::bulk_closeout_alerts,
            commands::queue_v2::find_similar_alerts,
            commands::queue_v2::fetch_alert_notes,
            commands::queue_v2::add_alert_note,
            commands::trio_actions::escalate_alert_to_servicenow,
            commands::trio_actions_snow::hydrate_servicenow_options,
            commands::trio_actions_snow::get_servicenow_catalog_item,
            commands::trio_actions_snow::escalate_to_servicenow_and_close_source,
            commands::servicenow::servicenow_search_records,
            commands::servicenow::servicenow_get_record,
            commands::servicenow::servicenow_create_record,
            commands::servicenow::servicenow_update_record,
            commands::servicenow::servicenow_assign_to_me,
            commands::servicenow::servicenow_refresh_hydration_cache,
            commands::trio_actions::get_xmatters_on_call,
            commands::trio_actions::page_on_call_xmatters,
            commands::trio_actions::list_slack_channels,
            commands::trio_actions::slack_escalate_or_war_room,
            commands::notifications::list_notification_targets,
            commands::notifications::send_slack_notification,
            commands::notifications::send_teams_notification,
            commands::notifications::send_test_notification,
            commands::notifications::evaluate_notification_routing,
            commands::queue_event_link::get_alert_event_url,
            commands::queue_event_link::open_alert_event_url,
            commands::chat_collab::update_channel_sharing,
            commands::chat_collab::list_known_analysts,
            commands::chat_collab::list_chat_groups,
            commands::chat_collab::create_chat_group,
            commands::chat_collab::update_chat_group,
            commands::chat_collab::delete_chat_group,
            commands::chat_collab::assign_channel_group,
            commands::chat_collab::rename_channel,
            commands::chat_collab::rename_alert_thread,
            commands::chat_collab::auto_name_chat,
            commands::chat_collab::list_available_tools,
            commands::chat_collab::get_chat_tool_config,
            commands::chat_collab::set_chat_tool_config,
            commands::chat_collab::delete_channel,
            commands::chat_collab::clear_channel_messages,
            commands::chat_collab::duplicate_channel,
            commands::chat_collab::set_channel_pinned,
            commands::chat_collab::delete_alert_thread,
            commands::chat_collab::list_chat_skills,
            commands::chat_collab::mark_channel_read,
            commands::studios::convert_sigma,
            commands::studios::list_sigma_library,
            commands::studios::scan_sigma_folder,
            commands::studios::export_sigma_bulk,
            commands::studios::dry_run_splunk_query,
            commands::studios::lookup_ioc_intel,
            commands::studios::sync_connectors_now,
            commands::connectors::sync_connectors_detailed,
            commands::connectors::list_discovered_tenants,
            commands::studios::list_static_context,
            commands::studios::upsert_static_context,
            commands::studios::delete_static_context,
            commands::studios::import_static_context_bulk,
            commands::studios::list_entity_suggestions,
            commands::studios::resolve_entity_suggestion,
            commands::studios::hydrate_pam_secrets,
            commands::studios::start_copilot_oauth,
            commands::studios::list_knowledge,
            commands::studios::review_knowledge_item,
            commands::studios::add_knowledge_entry,
            commands::studios::update_knowledge_entry,
            commands::studios::delete_knowledge_entry,
            commands::studios::consolidate_knowledge_base,
            commands::studios::list_knowledge_entities,
            commands::studios::list_knowledge_edges,
            commands::studios::get_entity_neighborhood,
            commands::studios::rebuild_knowledge_entity_map,
            commands::studios::commit_learning_proposals,
            commands::studios::dismiss_learning_proposal,
            commands::studios::list_audit_logs,
            commands::studios::list_ai_models,
            commands::studios::list_personas,
            commands::studios::upsert_persona,
            commands::studios::test_connector_health,
            commands::sigma_studio::sigma_transpile,
            commands::sigma_studio::sigma_validate_live,
            commands::sigma_studio::sigma_validation_targets,
            commands::admin_settings::list_admin_controlled_settings,
            commands::admin_settings::upsert_admin_controlled_setting,
            commands::admin_settings::delete_admin_controlled_setting,
            commands::admin_settings::rehydrate_settings,
            commands::save_settings,
            commands::test_database_connection,
            commands::configure_database_backend,
            commands::settings_store::get_structured_settings,
            commands::settings_store::save_structured_settings,
            commands::settings_store::switch_or_create_profile,
            commands::settings_store::import_settings_from_path,
            commands::settings_store::save_ui_prefs,
            commands::settings_store::get_ui_prefs,
            commands::settings_store::save_queue_ui_prefs,
            commands::grafana::list_grafana_instances,
            commands::grafana::save_grafana_instances,
            commands::grafana::test_grafana_connection,
            commands::grafana::query_grafana_loki,
            commands::grafana::query_grafana_promql,
            commands::grafana::search_grafana_dashboards,
            commands::grafana::get_grafana_dashboard,
            commands::grafana::build_grafana_deep_link,
            commands::salesforce::list_salesforce_instances,
            commands::salesforce::save_salesforce_instances,
            commands::salesforce::test_salesforce_connection,
            commands::salesforce::hydrate_salesforce_reference_data,
            commands::salesforce::get_salesforce_hydrated_reference_data,
            commands::salesforce::search_salesforce_cases,
            commands::salesforce::get_salesforce_case,
            commands::salesforce::create_salesforce_case,
            commands::salesforce_escalate::escalate_to_salesforce_and_close_source,
            commands::salesforce::update_salesforce_case,
            commands::salesforce::assign_salesforce_case,
            commands::salesforce::add_salesforce_case_comment,
            commands::webhooks::list_webhook_targets,
            commands::webhooks::save_webhook_targets,
            commands::webhooks::list_notification_rules,
            commands::webhooks::save_notification_rules,
            commands::webhooks::test_webhook_target,
            commands::webhooks::send_webhook_notification,
            commands::webhooks::evaluate_notification_rules,
            commands::webhooks::list_xmatters_recipients,
            commands::containment_blocks::list_containment_blocks,
            commands::containment_blocks::expire_containment_blocks,
            commands::custom_themes::list_custom_themes,
            commands::custom_themes::save_custom_theme,
            commands::custom_themes::delete_custom_theme,
            commands::custom_themes::save_org_custom_theme,
            commands::custom_themes::delete_org_custom_theme,
            commands::case_export::export_investigation_bundle,
            commands::field_mappings::list_provider_field_mappings,
            commands::field_mappings::upsert_provider_field_mapping,
            commands::field_mappings::delete_provider_field_mapping,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            #[cfg(target_os = "macos")]
            {
                let menu = tauri::menu::Menu::default(&handle)?;
                app.set_menu(menu)?;
            }
            tray::build_tray(&handle)?;

            let sync_handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                while let Ok(evt) = rx.recv().await {
                    let _ = sync_handle.emit("workspace:sync_event", evt);
                }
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
                                s.preferences
                                    .lock()
                                    .ok()
                                    .map(|p| p.minimize_to_tray && !p.quit_on_close)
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
                st.clear_pam_secrets();
            }
        }
        RunEvent::Exit => {
            if let Some(st) = app_handle.try_state::<AppState>() {
                st.clear_pam_secrets();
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
