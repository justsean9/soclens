use crate::common::{
    extract_brace_block, extract_functions, extract_tauri_commands, find_banned_reqwest_calls,
    production_rs_files, rel_unix, repo_root, strip_production_code,
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use walkdir::WalkDir;

#[test]
fn tauri_capabilities_least_privilege_and_csp_hardened() {
    let root = repo_root();
    let cap_dir = root.join("src-tauri/capabilities");
    let allowed: HashSet<&str> = [
        "core:default",
        "notification:default",
        "dialog:allow-open",
        "dialog:allow-save",
    ]
    .into_iter()
    .collect();

    let mut cap_count = 0usize;
    for entry in WalkDir::new(&cap_dir).into_iter().filter_map(Result::ok) {
        let p = entry.path();
        if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        cap_count += 1;
        let val: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let perms = val
            .get("permissions")
            .and_then(|v| v.as_array())
            .expect("permissions array");
        for perm in perms {
            let ident = perm
                .as_str()
                .or_else(|| perm.get("identifier").and_then(|v| v.as_str()))
                .expect("permission identifier");
            let low = ident.to_ascii_lowercase();
            for banned in [
                "shell", "fs:", "opener", "http:", "process:", "cli:", "execute",
            ] {
                assert!(
                    !low.contains(banned),
                    "Forbidden Tauri capability '{ident}' in {}",
                    p.display()
                );
            }
            assert!(
                allowed.contains(ident),
                "Non-allowlisted Tauri capability '{ident}' in {}",
                p.display()
            );
        }
    }
    assert!(
        cap_count >= 1,
        "Expected at least one Tauri capability JSON"
    );

    let tauri_cargo = std::fs::read_to_string(root.join("src-tauri/Cargo.toml")).unwrap();
    for banned in [
        "tauri-plugin-opener",
        "tauri-plugin-shell",
        "tauri-plugin-fs",
    ] {
        assert!(
            !tauri_cargo.contains(banned),
            "Forbidden Tauri plugin '{banned}' in src-tauri/Cargo.toml"
        );
    }
    let tauri_lib =
        strip_production_code(&std::fs::read_to_string(root.join("src-tauri/src/lib.rs")).unwrap());
    assert!(
        !tauri_lib.contains("tauri_plugin_opener") && !tauri_lib.contains("tauri_plugin_shell")
    );

    let conf: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("src-tauri/tauri.conf.json")).unwrap(),
    )
    .unwrap();
    assert_ne!(
        conf.pointer("/app/withGlobalTauri")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    let csp = conf
        .pointer("/app/security/csp")
        .and_then(|v| v.as_str())
        .expect("CSP missing at /app/security/csp");
    assert!(
        !csp.contains("'unsafe-eval'"),
        "CSP must not allow unsafe-eval"
    );

    let mut directives: HashMap<&str, Vec<&str>> = HashMap::new();
    for part in csp.split(';') {
        let mut tokens = part.split_whitespace();
        if let Some(name) = tokens.next() {
            directives.insert(name, tokens.collect());
        }
    }
    for (dir_name, expected) in [
        ("default-src", "'self'"),
        ("object-src", "'none'"),
        ("base-uri", "'none'"),
        ("form-action", "'none'"),
        ("frame-ancestors", "'none'"),
        ("frame-src", "'none'"),
    ] {
        let actual = directives
            .get(dir_name)
            .unwrap_or_else(|| panic!("CSP missing '{dir_name}'"));
        assert_eq!(
            actual.as_slice(),
            &[expected],
            "CSP '{dir_name}' must be '{expected}'"
        );
    }
}

#[test]
fn zero_plaintext_dsn_persistence() {
    let root = repo_root();
    let struct_re = Regex::new(r"\bstruct\s+DbBackend[A-Za-z0-9_]*\s*\{").unwrap();
    let json_dsn_key_re = Regex::new(r#"(?:"postgres_url"|"db_dsn")\s*:"#).unwrap();

    for path in production_rs_files(&root) {
        let rel = rel_unix(&root, &path);
        if !rel.starts_with("src-tauri/src/") {
            continue;
        }
        let prod = strip_production_code(&std::fs::read_to_string(&path).unwrap());
        for m in struct_re.find_iter(&prod) {
            let block = extract_brace_block(&prod, m.end() - 1).expect("DbBackend struct");
            assert!(
                !block.contains("postgres_url") && !block.contains("db_dsn"),
                "DbBackend struct in {rel} must not contain postgres_url/db_dsn"
            );
        }
        for (fn_name, body) in extract_functions(&prod) {
            let writes_db_file = body.contains("db_backend.json")
                && (body.contains("fs::write") || body.contains("write_private_atomic"));
            if writes_db_file {
                assert!(
                    !body.contains("postgres_url:") && !json_dsn_key_re.is_match(&body),
                    "Function '{fn_name}' in {rel} must not serialize postgres_url/db_dsn to db_backend.json"
                );
            }
        }
    }
}

#[test]
fn privileged_ipc_commands_require_rbac_and_audit() {
    let root = repo_root();
    let mut fn_map: HashMap<String, String> = HashMap::new();
    for path in production_rs_files(&root) {
        if !rel_unix(&root, &path).starts_with("src-tauri/src/") {
            continue;
        }
        let prod = strip_production_code(&std::fs::read_to_string(&path).unwrap());
        for (name, body) in extract_functions(&prod) {
            fn_map
                .entry(name)
                .and_modify(|existing| {
                    existing.push('\n');
                    existing.push_str(&body);
                })
                .or_insert(body);
        }
    }

    let call_re = Regex::new(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(").unwrap();
    let skip: HashSet<&str> = [
        "get_bootstrap_state",
        "get_bootstrap_state_inner",
        "rehydrate_state_from_storage",
        "persist_runtime_settings_kv",
    ]
    .into_iter()
    .collect();

    let resolve_tree = |entry: &str| -> String {
        let mut combined = String::new();
        let mut visited: HashSet<String> = HashSet::new();
        let mut stack = vec![(entry.to_string(), 0usize)];
        while let Some((name, depth)) = stack.pop() {
            if !visited.insert(name.clone()) {
                continue;
            }
            if let Some(body) = fn_map.get(&name) {
                combined.push_str(body);
                combined.push('\n');
                if depth < 2 {
                    for cap in call_re.captures_iter(body) {
                        let callee = &cap[1];
                        if !skip.contains(callee) && fn_map.contains_key(callee) {
                            stack.push((callee.to_string(), depth + 1));
                        }
                    }
                }
            }
        }
        combined
    };

    let rbac_markers = [
        "require_admin",
        "enforce_admin",
        "verify_admin",
        "authorize_admin",
        "ensure_admin",
        "check_admin",
        "assert_admin",
        "require_rbac",
        "authorize_privileged",
        "require_privileged",
        "enforce_rbac",
        "require_role",
        "check_rbac",
        "authorize_",
        "require_swarm_operator",
        "is_caller_admin",
        "_rbac",
    ];
    for cmd in [
        "upsert_admin_controlled_setting",
        "delete_admin_controlled_setting",
        "rehydrate_settings",
        "set_kill_switch",
        "save_settings",
        "save_structured_settings",
        "switch_or_create_profile",
        "save_grafana_instances",
        "save_salesforce_instances",
        "save_webhook_targets",
        "save_notification_rules",
        "import_settings_from_path",
        "configure_database_backend",
        "test_database_connection",
        "export_admin_settings_key",
        "configure_role_password",
        "disable_role_password",
        "elevate_session_role",
        "drop_elevated_role",
        "update_auth_preferences",
        "set_admin_settings_key",
        "save_custom_provider",
        "delete_custom_provider",
        "clear_channel_messages",
        "delete_alert_thread",
        "upsert_persona",
        "review_knowledge_item",
        "delete_knowledge_entry",
        "consolidate_knowledge_base",
        "rebuild_knowledge_entity_map",
        "upsert_static_context",
        "delete_static_context",
        "import_static_context_bulk",
        "resolve_entity_suggestion",
        "sigma_transpile",
        "sigma_validate_live",
        "sigma_validation_targets",
        "save_saved_command",
        "delete_saved_command",
        "start_swarm_mission",
        "resume_swarm_mission",
        "steer_swarm_worker",
        "stop_swarm_mission",
        "create_swarm_schedule",
        "delete_swarm_schedule",
        "post_swarm_summary_to_chat",
        "propose_swarm_learnings",
    ] {
        assert!(
            fn_map.contains_key(cmd),
            "Privileged IPC command '{cmd}' missing in src-tauri/src"
        );
        let code = resolve_tree(cmd);
        assert!(
            rbac_markers.iter().any(|m| code.contains(m)),
            "'{cmd}' must enforce RBAC or owner/admin authorization"
        );
        assert!(
            code.contains("append_audit_log"),
            "'{cmd}' must append forensic audit log"
        );
        if matches!(
            cmd,
            "save_settings"
                | "save_structured_settings"
                | "switch_or_create_profile"
                | "save_grafana_instances"
                | "save_salesforce_instances"
                | "save_webhook_targets"
                | "import_settings_from_path"
                | "rehydrate_settings"
        ) {
            assert!(
                code.contains("locked_for_analysts") || code.contains("locked_keys"),
                "{cmd} must enforce locked org-policy setting protection"
            );
            assert!(
                code.contains("is_privileged_setting_key")
                    || code.contains("map_privileged_differs"),
                "{cmd} must enforce privileged-setting RBAC protection"
            );
        }
    }
    assert!(fn_map.contains_key("dry_run_splunk_query"));
    assert!(
        resolve_tree("dry_run_splunk_query").contains("append_audit_log"),
        "dry_run_splunk_query must append forensic audit log"
    );
}

#[test]
fn tauri_release_embeds_frontend_custom_protocol_by_default() {
    let root = repo_root();
    let cargo_toml =
        std::fs::read_to_string(root.join("src-tauri/Cargo.toml")).expect("src-tauri/Cargo.toml");
    assert!(
        cargo_toml.contains("default = [\"custom-protocol\"]"),
        "src-tauri/Cargo.toml must enable custom-protocol by default so cargo build embeds ui/dist instead of devUrl localhost:1420"
    );
    assert!(
        cargo_toml.contains("custom-protocol = [\"tauri/custom-protocol\"]"),
        "src-tauri/Cargo.toml must forward custom-protocol to tauri/custom-protocol"
    );

    let lib_rs =
        std::fs::read_to_string(root.join("src-tauri/src/lib.rs")).expect("src-tauri/src/lib.rs");
    assert!(
        lib_rs.contains("#[cfg(all(not(debug_assertions), dev))]")
            && lib_rs.contains("compile_error!"),
        "src-tauri/src/lib.rs must fail compilation if a release binary is built in Tauri dev mode"
    );

    let build_rs =
        std::fs::read_to_string(root.join("src-tauri/build.rs")).expect("src-tauri/build.rs");
    assert!(
        build_rs.contains("cargo:rerun-if-changed=../ui/dist"),
        "src-tauri/build.rs must watch ../ui/dist for frontend rebuilds"
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandPolicy {
    PublicReadOnly,
    AnalystVerified,
    SwarmOperator,
    AdminOnly,
}

const COMMAND_POLICY_ENTRIES: &[(&str, CommandPolicy)] = &[
    // PublicReadOnly (strictly pre-unlock / onboarding / lock lifecycle)
    ("complete_onboarding", CommandPolicy::PublicReadOnly),
    ("get_auth_status", CommandPolicy::PublicReadOnly),
    ("get_role_elevation_status", CommandPolicy::PublicReadOnly),
    ("lock_workspace", CommandPolicy::PublicReadOnly),
    ("probe_onboarding_database", CommandPolicy::PublicReadOnly),
    (
        "test_onboarding_ai_connection",
        CommandPolicy::PublicReadOnly,
    ),
    (
        "test_onboarding_integration_connection",
        CommandPolicy::PublicReadOnly,
    ),
    ("unlock_workspace", CommandPolicy::PublicReadOnly),
    // AnalystVerified (authenticated analyst actions / workspace reads / external queries / triage)
    ("add_alert_note", CommandPolicy::AnalystVerified),
    ("add_knowledge_entry", CommandPolicy::AnalystVerified),
    (
        "add_salesforce_case_comment",
        CommandPolicy::AnalystVerified,
    ),
    ("assign_alert_to_self", CommandPolicy::AnalystVerified),
    ("assign_channel_group", CommandPolicy::AnalystVerified),
    ("assign_salesforce_case", CommandPolicy::AnalystVerified),
    ("auto_name_chat", CommandPolicy::AnalystVerified),
    ("build_grafana_deep_link", CommandPolicy::AnalystVerified),
    ("bulk_closeout_alerts", CommandPolicy::AnalystVerified),
    ("closeout_alert", CommandPolicy::AnalystVerified),
    ("commit_learning_proposals", CommandPolicy::AnalystVerified),
    ("configure_database_backend", CommandPolicy::AnalystVerified),
    ("convert_sigma", CommandPolicy::AnalystVerified),
    ("create_alert_thread", CommandPolicy::AnalystVerified),
    ("create_channel", CommandPolicy::AnalystVerified),
    ("create_chat_group", CommandPolicy::AnalystVerified),
    ("create_salesforce_case", CommandPolicy::AnalystVerified),
    ("delete_channel", CommandPolicy::AnalystVerified),
    ("delete_chat_group", CommandPolicy::AnalystVerified),
    (
        "delete_provider_field_mapping",
        CommandPolicy::AnalystVerified,
    ),
    ("delete_saved_command", CommandPolicy::AnalystVerified),
    ("decode_offline_payload", CommandPolicy::AnalystVerified),
    ("dismiss_learning_proposal", CommandPolicy::AnalystVerified),
    ("drop_elevated_role", CommandPolicy::AnalystVerified),
    ("dry_run_splunk_query", CommandPolicy::AnalystVerified),
    ("duplicate_channel", CommandPolicy::AnalystVerified),
    ("elevate_session_role", CommandPolicy::AnalystVerified),
    (
        "escalate_alert_to_servicenow",
        CommandPolicy::AnalystVerified,
    ),
    (
        "escalate_to_salesforce_and_close_source",
        CommandPolicy::AnalystVerified,
    ),
    (
        "escalate_to_servicenow_and_close_source",
        CommandPolicy::AnalystVerified,
    ),
    (
        "evaluate_notification_routing",
        CommandPolicy::AnalystVerified,
    ),
    (
        "evaluate_notification_rules",
        CommandPolicy::AnalystVerified,
    ),
    ("execute_provider_action", CommandPolicy::AnalystVerified),
    ("expire_containment_blocks", CommandPolicy::AnalystVerified),
    (
        "export_investigation_bundle",
        CommandPolicy::AnalystVerified,
    ),
    ("export_sigma_bulk", CommandPolicy::AnalystVerified),
    ("fetch_alert_notes", CommandPolicy::AnalystVerified),
    ("find_similar_alerts", CommandPolicy::AnalystVerified),
    (
        "format_swarm_closeout_handoff",
        CommandPolicy::AnalystVerified,
    ),
    ("get_alert_event_url", CommandPolicy::AnalystVerified),
    ("get_alert_threads", CommandPolicy::AnalystVerified),
    ("get_bootstrap_state", CommandPolicy::AnalystVerified),
    ("get_caller_rbac_role", CommandPolicy::AnalystVerified),
    ("get_chat_messages", CommandPolicy::AnalystVerified),
    ("get_chat_tool_config", CommandPolicy::AnalystVerified),
    ("get_entity_neighborhood", CommandPolicy::AnalystVerified),
    ("get_grafana_dashboard", CommandPolicy::AnalystVerified),
    ("get_live_chat_states", CommandPolicy::AnalystVerified),
    ("get_osint_feed_catalog", CommandPolicy::AnalystVerified),
    ("get_salesforce_case", CommandPolicy::AnalystVerified),
    (
        "get_salesforce_hydrated_reference_data",
        CommandPolicy::AnalystVerified,
    ),
    ("get_structured_settings", CommandPolicy::AnalystVerified),
    ("get_swarm_artifact", CommandPolicy::AnalystVerified),
    ("get_swarm_events_since", CommandPolicy::AnalystVerified),
    ("get_swarm_mission_detail", CommandPolicy::AnalystVerified),
    (
        "get_servicenow_catalog_item",
        CommandPolicy::AnalystVerified,
    ),
    ("get_ui_prefs", CommandPolicy::AnalystVerified),
    ("get_xmatters_on_call", CommandPolicy::AnalystVerified),
    ("hydrate_pam_secrets", CommandPolicy::AnalystVerified),
    (
        "hydrate_salesforce_reference_data",
        CommandPolicy::AnalystVerified,
    ),
    ("hydrate_servicenow_options", CommandPolicy::AnalystVerified),
    ("import_alert_payload", CommandPolicy::AnalystVerified),
    ("list_active_runs", CommandPolicy::AnalystVerified),
    (
        "list_admin_controlled_settings",
        CommandPolicy::AnalystVerified,
    ),
    ("list_ai_models", CommandPolicy::AnalystVerified),
    ("list_alert_providers", CommandPolicy::AnalystVerified),
    ("list_audit_logs", CommandPolicy::AnalystVerified),
    ("list_available_tools", CommandPolicy::AnalystVerified),
    ("list_chat_groups", CommandPolicy::AnalystVerified),
    ("list_chat_skills", CommandPolicy::AnalystVerified),
    ("list_containment_blocks", CommandPolicy::AnalystVerified),
    ("list_discovered_tenants", CommandPolicy::AnalystVerified),
    ("list_entity_suggestions", CommandPolicy::AnalystVerified),
    ("list_grafana_datasources", CommandPolicy::AnalystVerified),
    ("list_grafana_instances", CommandPolicy::AnalystVerified),
    ("list_integration_users", CommandPolicy::AnalystVerified),
    ("list_knowledge", CommandPolicy::AnalystVerified),
    ("list_knowledge_edges", CommandPolicy::AnalystVerified),
    ("list_knowledge_entities", CommandPolicy::AnalystVerified),
    ("list_known_analysts", CommandPolicy::AnalystVerified),
    ("list_notification_rules", CommandPolicy::AnalystVerified),
    ("list_notification_targets", CommandPolicy::AnalystVerified),
    ("list_personas", CommandPolicy::AnalystVerified),
    (
        "list_provider_field_mappings",
        CommandPolicy::AnalystVerified,
    ),
    ("list_queue_items", CommandPolicy::AnalystVerified),
    ("list_salesforce_instances", CommandPolicy::AnalystVerified),
    ("list_saved_commands", CommandPolicy::AnalystVerified),
    ("list_sigma_library", CommandPolicy::AnalystVerified),
    ("list_slack_channels", CommandPolicy::AnalystVerified),
    ("list_splunk_es_users", CommandPolicy::AnalystVerified),
    (
        "list_splunk_telemetry_catalog",
        CommandPolicy::AnalystVerified,
    ),
    ("list_static_context", CommandPolicy::AnalystVerified),
    (
        "list_swarm_accessible_models",
        CommandPolicy::AnalystVerified,
    ),
    ("list_swarm_escalations", CommandPolicy::AnalystVerified),
    ("list_swarm_missions", CommandPolicy::AnalystVerified),
    ("list_swarm_schedules", CommandPolicy::AnalystVerified),
    (
        "list_tenant_knowledge_summaries",
        CommandPolicy::AnalystVerified,
    ),
    ("list_webhook_targets", CommandPolicy::AnalystVerified),
    ("list_xmatters_recipients", CommandPolicy::AnalystVerified),
    ("lookup_ioc_intel", CommandPolicy::AnalystVerified),
    ("mark_channel_read", CommandPolicy::AnalystVerified),
    ("open_alert_event_url", CommandPolicy::AnalystVerified),
    ("open_osint_external_url", CommandPolicy::AnalystVerified),
    ("page_on_call_xmatters", CommandPolicy::AnalystVerified),
    ("probe_rf_capabilities", CommandPolicy::AnalystVerified),
    ("query_grafana_loki", CommandPolicy::AnalystVerified),
    ("query_grafana_promql", CommandPolicy::AnalystVerified),
    ("query_rf_cti", CommandPolicy::AnalystVerified),
    ("record_saved_command_use", CommandPolicy::AnalystVerified),
    ("refine_closeout_note", CommandPolicy::AnalystVerified),
    (
        "refresh_es_workflow_metadata",
        CommandPolicy::AnalystVerified,
    ),
    (
        "request_tier2_swarm_escalation",
        CommandPolicy::AnalystVerified,
    ),
    ("rename_alert_thread", CommandPolicy::AnalystVerified),
    ("rename_channel", CommandPolicy::AnalystVerified),
    ("run_alert_ai_triage", CommandPolicy::AnalystVerified),
    ("save_queue_ui_prefs", CommandPolicy::AnalystVerified),
    ("save_saved_command", CommandPolicy::AnalystVerified),
    ("save_ui_prefs", CommandPolicy::AnalystVerified),
    ("save_workspace_ui_state", CommandPolicy::AnalystVerified),
    ("scan_sigma_folder", CommandPolicy::AnalystVerified),
    ("search_grafana_dashboards", CommandPolicy::AnalystVerified),
    ("search_salesforce_cases", CommandPolicy::AnalystVerified),
    ("send_chat_message", CommandPolicy::AnalystVerified),
    ("send_slack_notification", CommandPolicy::AnalystVerified),
    ("send_teams_notification", CommandPolicy::AnalystVerified),
    ("send_test_notification", CommandPolicy::AnalystVerified),
    ("send_webhook_notification", CommandPolicy::AnalystVerified),
    ("servicenow_assign_to_me", CommandPolicy::AnalystVerified),
    ("servicenow_create_record", CommandPolicy::AnalystVerified),
    ("servicenow_get_record", CommandPolicy::AnalystVerified),
    (
        "servicenow_refresh_hydration_cache",
        CommandPolicy::AnalystVerified,
    ),
    ("servicenow_search_records", CommandPolicy::AnalystVerified),
    ("servicenow_update_record", CommandPolicy::AnalystVerified),
    ("set_admin_settings_key", CommandPolicy::AnalystVerified),
    ("set_channel_pinned", CommandPolicy::AnalystVerified),
    ("set_chat_tool_config", CommandPolicy::AnalystVerified),
    ("sigma_validation_targets", CommandPolicy::AnalystVerified),
    ("slack_escalate_or_war_room", CommandPolicy::AnalystVerified),
    ("start_copilot_oauth", CommandPolicy::AnalystVerified),
    ("stop_ai_run", CommandPolicy::AnalystVerified),
    ("sync_connectors_detailed", CommandPolicy::AnalystVerified),
    ("sync_connectors_now", CommandPolicy::AnalystVerified),
    (
        "sync_splunk_telemetry_catalog",
        CommandPolicy::AnalystVerified,
    ),
    ("test_connector_health", CommandPolicy::AnalystVerified),
    ("test_database_connection", CommandPolicy::AnalystVerified),
    ("test_grafana_connection", CommandPolicy::AnalystVerified),
    ("test_salesforce_connection", CommandPolicy::AnalystVerified),
    ("test_webhook_target", CommandPolicy::AnalystVerified),
    ("update_auth_preferences", CommandPolicy::AnalystVerified),
    ("update_channel_sharing", CommandPolicy::AnalystVerified),
    ("update_chat_group", CommandPolicy::AnalystVerified),
    ("update_knowledge_entry", CommandPolicy::AnalystVerified),
    ("update_salesforce_case", CommandPolicy::AnalystVerified),
    ("update_typing_presence", CommandPolicy::AnalystVerified),
    (
        "upsert_provider_field_mapping",
        CommandPolicy::AnalystVerified,
    ),
    // SwarmOperator (Tier-2 Analyst or Admin)
    ("create_swarm_schedule", CommandPolicy::SwarmOperator),
    ("delete_swarm_schedule", CommandPolicy::SwarmOperator),
    ("plan_swarm_mission", CommandPolicy::SwarmOperator),
    ("post_swarm_summary_to_chat", CommandPolicy::SwarmOperator),
    ("propose_swarm_learnings", CommandPolicy::SwarmOperator),
    ("resume_swarm_mission", CommandPolicy::SwarmOperator),
    ("start_swarm_mission", CommandPolicy::SwarmOperator),
    ("steer_swarm_worker", CommandPolicy::SwarmOperator),
    ("stop_swarm_mission", CommandPolicy::SwarmOperator),
    // AdminOnly (org policy, settings, connectors, KB curation, Sigma live)
    ("clear_channel_messages", CommandPolicy::AdminOnly),
    ("configure_role_password", CommandPolicy::AdminOnly),
    ("consolidate_knowledge_base", CommandPolicy::AdminOnly),
    ("delete_admin_controlled_setting", CommandPolicy::AdminOnly),
    ("delete_alert_thread", CommandPolicy::AdminOnly),
    ("delete_custom_provider", CommandPolicy::AdminOnly),
    ("delete_knowledge_entry", CommandPolicy::AdminOnly),
    ("delete_static_context", CommandPolicy::AdminOnly),
    ("disable_role_password", CommandPolicy::AdminOnly),
    ("export_admin_settings_key", CommandPolicy::AdminOnly),
    ("import_settings_from_path", CommandPolicy::AdminOnly),
    ("import_static_context_bulk", CommandPolicy::AdminOnly),
    ("rebuild_knowledge_entity_map", CommandPolicy::AdminOnly),
    ("rehydrate_settings", CommandPolicy::AdminOnly),
    ("resolve_entity_suggestion", CommandPolicy::AdminOnly),
    ("review_knowledge_item", CommandPolicy::AdminOnly),
    ("save_custom_provider", CommandPolicy::AdminOnly),
    ("save_grafana_instances", CommandPolicy::AdminOnly),
    ("save_notification_rules", CommandPolicy::AdminOnly),
    ("save_salesforce_instances", CommandPolicy::AdminOnly),
    ("save_settings", CommandPolicy::AdminOnly),
    ("save_structured_settings", CommandPolicy::AdminOnly),
    ("save_webhook_targets", CommandPolicy::AdminOnly),
    ("set_kill_switch", CommandPolicy::AdminOnly),
    ("sigma_transpile", CommandPolicy::AdminOnly),
    ("sigma_validate_live", CommandPolicy::AdminOnly),
    ("switch_or_create_profile", CommandPolicy::AdminOnly),
    ("upsert_admin_controlled_setting", CommandPolicy::AdminOnly),
    ("upsert_persona", CommandPolicy::AdminOnly),
    ("upsert_static_context", CommandPolicy::AdminOnly),
];

#[test]
fn all_tauri_commands_exhaustively_classified_by_policy() {
    let root = repo_root();
    let mut discovered: HashSet<String> = HashSet::new();
    for path in production_rs_files(&root) {
        if !rel_unix(&root, &path).starts_with("src-tauri/src/") {
            continue;
        }
        let src = std::fs::read_to_string(&path).unwrap();
        for cmd in extract_tauri_commands(&src) {
            discovered.insert(cmd.fn_name);
        }
    }

    let policy_map: HashMap<&str, CommandPolicy> = COMMAND_POLICY_ENTRIES.iter().copied().collect();
    assert_eq!(
        policy_map.len(),
        COMMAND_POLICY_ENTRIES.len(),
        "Duplicate entries in CommandPolicy table"
    );

    let mut unclassified: Vec<String> = discovered
        .iter()
        .filter(|name| !policy_map.contains_key(name.as_str()))
        .cloned()
        .collect();
    unclassified.sort();
    assert!(
        unclassified.is_empty(),
        "Unclassified #[tauri::command] functions (classify in fitness/tauri.rs): {unclassified:?}"
    );

    let mut stale: Vec<&str> = policy_map
        .keys()
        .copied()
        .filter(|name| !discovered.contains(*name))
        .collect();
    stale.sort();
    assert!(
        stale.is_empty(),
        "Stale CommandPolicy entries no longer in src-tauri/src/: {stale:?}"
    );
}

/// Extract only top-level statements inside a function's outer `{ ... }` block
/// (brace depth == 1, skipping nested `{ ... }` blocks such as `if`, `match`,
/// loops, and closures, as well as string literals).
fn top_level_statements(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
    for ch in body.chars() {
        if in_string {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ if depth == 1 => out.push(ch),
            _ => {}
        }
    }
    out
}

#[test]
fn all_non_public_commands_require_unlocked_workspace() {
    let root = repo_root();
    let mut fn_map: HashMap<String, String> = HashMap::new();
    for path in production_rs_files(&root) {
        if !rel_unix(&root, &path).starts_with("src-tauri/src/") {
            continue;
        }
        let prod = strip_production_code(&std::fs::read_to_string(&path).unwrap());
        for (name, body) in extract_functions(&prod) {
            let top = top_level_statements(&body);
            fn_map
                .entry(name)
                .and_modify(|existing| {
                    existing.push('\n');
                    existing.push_str(&top);
                })
                .or_insert(top);
        }
    }

    // Verify that the central RBAC guards themselves enforce `require_unlocked` unconditionally at top level.
    for guard in [
        "authorize_analyst_or_admin",
        "require_admin",
        "require_swarm_operator",
    ] {
        let top = fn_map
            .get(guard)
            .unwrap_or_else(|| panic!("Missing RBAC guard `{guard}`"));
        assert!(
            top.contains("require_unlocked"),
            "RBAC guard `{guard}` must call `require_unlocked` unconditionally at top level"
        );
    }

    let call_re = Regex::new(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(").unwrap();
    let mut missing_unlock: Vec<String> = Vec::new();

    for &(cmd, policy) in COMMAND_POLICY_ENTRIES {
        if policy == CommandPolicy::PublicReadOnly {
            continue;
        }
        let mut combined_top = String::new();
        let mut visited: HashSet<String> = HashSet::new();
        let mut stack = vec![(cmd.to_string(), 0usize)];
        while let Some((name, depth)) = stack.pop() {
            if !visited.insert(name.clone()) {
                continue;
            }
            if let Some(top_body) = fn_map.get(&name) {
                combined_top.push_str(top_body);
                combined_top.push('\n');
                if depth < 4 {
                    for cap in call_re.captures_iter(top_body) {
                        let callee = &cap[1];
                        if fn_map.contains_key(callee) {
                            stack.push((callee.to_string(), depth + 1));
                        }
                    }
                }
            }
        }
        let has_unconditional_unlock = combined_top.contains("require_unlocked")
            || combined_top.contains("authorize_analyst_or_admin")
            || combined_top.contains("require_admin")
            || combined_top.contains("require_swarm_operator");
        if !has_unconditional_unlock {
            missing_unlock.push(cmd.to_string());
        }
    }
    missing_unlock.sort();
    assert!(
        missing_unlock.is_empty(),
        "Non-public IPC commands missing unconditional top-level `require_unlocked` (or RBAC guard): {missing_unlock:?}"
    );
}

#[test]
fn zero_banned_reqwest_constructors_outside_central_builders() {
    let root = repo_root();
    let allowed_paths = [
        "crates/soclens-connectors/src/http_client/mod.rs",
        "crates/soclens-secrets/src/http.rs",
    ];
    for path in production_rs_files(&root) {
        let rel = rel_unix(&root, &path);
        if allowed_paths.contains(&rel.as_str()) {
            continue;
        }
        let src = std::fs::read_to_string(&path).unwrap();
        let banned = find_banned_reqwest_calls(&src);
        assert!(
            banned.is_empty(),
            "Banned reqwest constructor(s) {banned:?} in {rel} (use centralized hardened builder)"
        );
    }
}
