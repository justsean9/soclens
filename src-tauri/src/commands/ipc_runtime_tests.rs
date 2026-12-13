//! Real Tauri v2 runtime IPC dispatch tests exercising `tauri::test::get_ipc_response`
//! through `crate::soclens_invoke_handler!()` with `tauri::test::MockRuntime`.

use crate::commands::rbac::CallerRole;
use crate::commands::test_support::{
    build_mock_tauri_app, invoke_ipc, seed_alert, set_analyst, set_role, TestWorkspace,
};
use serde_json::json;
use soclens_core::AlertSource;

#[test]
fn ipc_runtime_dispatches_core_high_arg_and_untested_commands() {
    let ws = TestWorkspace::new("ipc_runtime");
    let state = tauri::async_runtime::block_on(ws.state());
    set_role(&state, CallerRole::Admin);
    set_analyst(&state, "analyst.ipc");
    tauri::async_runtime::block_on(seed_alert(
        &state,
        "alert_ipc_1",
        AlertSource::SplunkEs,
        "ES-IPC-1",
    ));

    let (_app, webview) = build_mock_tauri_app(state);

    // 1. get_bootstrap_state
    let boot = invoke_ipc(&webview, "get_bootstrap_state", json!({}))
        .expect("get_bootstrap_state should succeed");
    assert!(boot.get("policy").is_some(), "bootstrap missing policy");

    // 2. save_ui_prefs with followOsAppearance / preferredDarkTheme / preferredLightTheme + get_ui_prefs round-trip
    invoke_ipc(
        &webview,
        "save_ui_prefs",
        json!({
            "themeId": "nord-dark",
            "navLayout": "rail",
            "uiZoom": 1.0,
            "textScale": 1.0,
            "followOsAppearance": true,
            "preferredDarkTheme": "nord-dark",
            "preferredLightTheme": "catppuccin-latte"
        }),
    )
    .expect("save_ui_prefs should succeed");
    let prefs = invoke_ipc(&webview, "get_ui_prefs", json!({})).expect("get_ui_prefs");
    assert_eq!(prefs["analyst_theme"], "nord-dark");
    assert_eq!(prefs["follow_os_appearance"], true);
    assert_eq!(prefs["preferred_dark_theme"], "nord-dark");
    assert_eq!(prefs["preferred_light_theme"], "catppuccin-latte");

    // 3. save_structured_settings deserializes all args & fails closed on TLS downgrade + set_kill_switch
    let save_err = invoke_ipc(
        &webview,
        "save_structured_settings",
        json!({
            "profile": "default",
            "updates": { "splunk_verify_ssl": "false" },
            "clearKeys": []
        }),
    )
    .unwrap_err();
    let save_msg = save_err.to_string().to_ascii_lowercase();
    assert!(
        save_msg.contains("tls") || save_msg.contains("ssl") || save_msg.contains("validation"),
        "expected TLS/validation rejection after IPC deserialization, got: {save_err}"
    );

    let ks = invoke_ipc(&webview, "set_kill_switch", json!({ "engaged": true }))
        .expect("set_kill_switch should succeed");
    assert_eq!(ks, true);

    // 4. create_channel + send_chat_message (11 camelCase params) fails closed when kill switch is active
    let created_ch = invoke_ipc(
        &webview,
        "create_channel",
        json!({
            "name": "ipc-hunt",
            "kind": "hunt_channel",
            "topic": "IPC test",
            "isShared": false,
            "shareScope": null,
            "sharedWith": null,
            "groupId": null
        }),
    )
    .expect("create_channel should succeed");
    let ch_id = created_ch["id"].as_str().expect("channel id");

    let chat_err = invoke_ipc(
        &webview,
        "send_chat_message",
        json!({
            "scopeType": "channel",
            "scopeId": ch_id,
            "subId": "default",
            "prompt": "Check IOC",
            "tenantId": "default",
            "personaPrompt": "",
            "providerOverride": null,
            "modelOverride": null,
            "reasoningEffort": null,
            "enableTools": false,
            "toolConfig": null
        }),
    )
    .unwrap_err();
    assert!(
        chat_err.to_string().to_ascii_lowercase().contains("kill")
            || chat_err.to_string().to_ascii_lowercase().contains("paused")
            || chat_err
                .to_string()
                .to_ascii_lowercase()
                .contains("blocked"),
        "expected kill-switch rejection, got: {chat_err}"
    );

    // 5. escalate_to_servicenow_and_close_source (34 camelCase params) deserializes & returns structured fail-closed result when not configured
    let snow_res = invoke_ipc(
        &webview,
        "escalate_to_servicenow_and_close_source",
        json!({
            "alertId": "alert_ipc_1",
            "table": "incident",
            "shortDescription": "IPC contract test",
            "description": "Testing 34-param IPC deserialization",
            "aiDescription": null,
            "workNotes": null,
            "accountSysId": null,
            "contactSysId": null,
            "callerSysId": null,
            "requestedForSysId": null,
            "productSysId": null,
            "cmdbCiSysId": null,
            "assignmentGroupSysId": null,
            "assignedToSysId": null,
            "category": null,
            "subcategory": null,
            "contactType": null,
            "urgency": null,
            "impact": null,
            "catItemSysId": null,
            "catalogVariables": null,
            "extraFields": null,
            "closeSource": false,
            "sourceActionId": null,
            "sourceStatus": null,
            "sourceDisposition": null,
            "confirmedSnow": false,
            "confirmedSource": false,
            "changeType": null,
            "justification": null,
            "backoutPlan": null,
            "implementationPlan": null,
            "testPlan": null,
            "riskImpactAnalysis": null
        }),
    )
    .expect("34-param IPC deserialization should succeed");
    assert_eq!(snow_res["ok"], false);
    assert!(
        snow_res["message"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("not configured"),
        "expected unconfigured ServiceNow message, got: {snow_res}"
    );

    // 6. configure_database_backend (rejects invalid DSN cleanly after IPC deserialization)
    let db_err = invoke_ipc(
        &webview,
        "configure_database_backend",
        json!({ "postgresUrl": "http://not-postgres.invalid:5432/db" }),
    )
    .unwrap_err();
    assert!(!db_err.to_string().contains("invalid args"));

    // 7. Previously untested IPC commands
    let sync_rep = invoke_ipc(&webview, "sync_connectors_detailed", json!({}))
        .expect("sync_connectors_detailed");
    assert_eq!(sync_rep["total_synced"], 0);

    let sync_count =
        invoke_ipc(&webview, "sync_connectors_now", json!({})).expect("sync_connectors_now");
    assert_eq!(sync_count, 0);

    let themes = invoke_ipc(
        &webview,
        "delete_custom_theme",
        json!({ "themeId": "nonexistent_theme_id" }),
    )
    .expect("delete_custom_theme");
    assert!(themes.get("personal").is_some() && themes.get("org_themes").is_some());

    let static_ctx = invoke_ipc(
        &webview,
        "list_static_context",
        json!({ "tenantId": null, "kind": null, "query": null, "limit": 10 }),
    )
    .expect("list_static_context");
    assert!(static_ctx.is_array());

    let knowledge = invoke_ipc(
        &webview,
        "list_knowledge",
        json!({ "tenantId": null, "statusFilter": null }),
    )
    .expect("list_knowledge");
    assert!(knowledge.is_array());

    let audit = invoke_ipc(&webview, "list_audit_logs", json!({})).expect("list_audit_logs");
    assert!(audit.is_array() && !audit.as_array().unwrap().is_empty());

    let stopped =
        invoke_ipc(&webview, "stop_ai_run", json!({ "runId": "run_none" })).expect("stop_ai_run");
    assert_eq!(stopped, false);

    let runs = invoke_ipc(&webview, "list_active_runs", json!({})).expect("list_active_runs");
    assert_eq!(runs, json!([]));

    let queue = invoke_ipc(&webview, "list_queue_items", json!({})).expect("list_queue_items");
    assert!(queue
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == "alert_ipc_1"));

    let threads = invoke_ipc(
        &webview,
        "get_alert_threads",
        json!({ "alertId": "alert_ipc_1" }),
    )
    .expect("get_alert_threads");
    assert!(!threads.as_array().unwrap().is_empty());

    let tenants = invoke_ipc(&webview, "list_discovered_tenants", json!({}))
        .expect("list_discovered_tenants");
    assert!(tenants.is_array());

    let sigma_lib =
        invoke_ipc(&webview, "list_sigma_library", json!({})).expect("list_sigma_library");
    assert!(!sigma_lib.as_array().unwrap().is_empty());

    let sigma_conv = invoke_ipc(
        &webview,
        "convert_sigma",
        json!({
            "yaml": "title: Test Rule\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '\\cmd.exe'\n  condition: selection\n",
            "profile": soclens_sigma::SigmaConversionProfile::default()
        }),
    )
    .expect("convert_sigma");
    assert!(!sigma_conv.as_array().unwrap().is_empty());
}

#[test]
fn ipc_runtime_rejects_malformed_args_and_unknown_commands() {
    let ws = TestWorkspace::new("ipc_neg");
    let state = tauri::async_runtime::block_on(ws.state());
    let (_app, webview) = build_mock_tauri_app(state);

    // Unknown command
    let unknown = invoke_ipc(&webview, "definitely_unknown_command", json!({}));
    assert!(unknown.is_err(), "unknown command must fail");

    // Missing required parameter
    let missing = invoke_ipc(&webview, "stop_ai_run", json!({}));
    assert!(missing.is_err(), "missing required param must fail");

    // Invalid parameter type (array instead of string)
    let bad_type = invoke_ipc(&webview, "stop_ai_run", json!({ "runId": [1, 2, 3] }));
    assert!(bad_type.is_err(), "mismatched param type must fail");

    // Non-finite NaN / string for numeric f64 zoom
    let bad_num = invoke_ipc(
        &webview,
        "save_ui_prefs",
        json!({
            "themeId": "nord-dark",
            "navLayout": "rail",
            "uiZoom": "NaN",
            "textScale": 1.0
        }),
    );
    assert!(bad_num.is_err(), "string NaN for f64 must fail");
}
