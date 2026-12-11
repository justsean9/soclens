use serde_json::{json, Value};
use soclens_guards::{
    is_forbidden_mutating_method, is_known_readonly_tool, list_readonly_tools, GuardError,
    ReadOnlyToolRegistry, FORBIDDEN_MUTATING_METHOD_NAMES, MAX_TOOL_ARGS_BYTES,
    READONLY_TOOL_CATALOG,
};

#[test]
fn rejects_unknown_case_variant_padded_and_obfuscated_tool_names() {
    let mut reg = ReadOnlyToolRegistry::new();
    let bad_names = [
        "",
        "   ",
        "unknown_tool",
        "SPLUNK_SEARCH",
        "Splunk_Search",
        " splunk_search",
        "splunk_search ",
        " splunk_search ",
        "splunk_search\n",
        "\tgrafana_loki_query",
        "GRAFANA_LOKI_QUERY",
        "GRAFANA_PROMQL_QUERY",
        "../splunk_search",
        "splunk_search\0",
        "splunk_search\u{200B}",
    ];

    for name in bad_names {
        assert!(
            matches!(reg.authorize_tool(name), Err(GuardError::UnknownTool(_))),
            "expected UnknownTool for authorize_tool({name:?})"
        );
        assert!(
            matches!(reg.register(name), Err(GuardError::UnknownTool(_))),
            "expected UnknownTool for register({name:?})"
        );
        assert!(
            matches!(
                reg.validate_call(name, &json!({})),
                Err(GuardError::UnknownTool(_))
            ),
            "expected UnknownTool for validate_call({name:?})"
        );
    }
}

#[test]
fn blocks_all_mutating_write_and_admin_tools_from_registration_or_invocation() {
    let mut reg = ReadOnlyToolRegistry::new();

    // Every explicitly forbidden Grafana mutating method (plus uppercase & padded variants)
    for forbidden in FORBIDDEN_MUTATING_METHOD_NAMES {
        for variant in [
            (*forbidden).to_string(),
            forbidden.to_ascii_uppercase(),
            format!(" {forbidden} "),
        ] {
            assert!(is_forbidden_mutating_method(&variant));
            assert!(
                matches!(
                    reg.register(&variant),
                    Err(GuardError::ForbiddenMutatingTool(_))
                ),
                "expected ForbiddenMutatingTool on register({variant:?})"
            );
            assert!(
                matches!(
                    reg.authorize_tool(&variant),
                    Err(GuardError::ForbiddenMutatingTool(_))
                ),
                "expected ForbiddenMutatingTool on authorize_tool({variant:?})"
            );
            assert!(
                matches!(
                    reg.validate_call(&variant, &json!({})),
                    Err(GuardError::ForbiddenMutatingTool(_))
                ),
                "expected ForbiddenMutatingTool on validate_call({variant:?})"
            );
        }
    }

    // Ad-hoc mutating/write tools across Splunk, S1, ServiceNow, Slack, Grafana, and Admin
    let mutating_tools = [
        "grafana_post_alert",
        "grafana-delete-org",
        "grafana_rotate_secret",
        "grafana_pause_alert",
        "splunk_delete_index",
        "splunk_write_lookup",
        "s1_isolate_endpoint",
        "s1_quarantine_file",
        "s1_terminate_process",
        "snow_create_incident",
        "snow_update_incident",
        "snow_close_incident",
        "slack_post_message",
        "sf_assign_case",
        "create_salesforce_case",
        "update_salesforce_case",
        "assign_salesforce_case",
        "add_salesforce_case_comment",
        "admin_write_settings",
        "admin_revoke_token",
        "db_drop_table",
    ];
    for name in mutating_tools {
        assert!(
            matches!(
                reg.register(name),
                Err(GuardError::ForbiddenMutatingTool(_))
            ),
            "expected ForbiddenMutatingTool for register({name:?})"
        );
        assert!(
            matches!(
                reg.authorize_tool(name),
                Err(GuardError::ForbiddenMutatingTool(_))
            ),
            "expected ForbiddenMutatingTool for authorize_tool({name:?})"
        );
    }

    // Non-catalog admin/exec tools fail closed (UnknownTool or ForbiddenMutatingTool)
    for admin_tool in [
        "save_settings",
        "kill_switch_toggle",
        "exec_shell",
        "run_playbook",
        "admin_panel",
    ] {
        assert!(reg.register(admin_tool).is_err());
        assert!(reg.authorize_tool(admin_tool).is_err());
    }
}

#[test]
fn rejects_non_object_null_and_oversized_argument_payloads() {
    let reg = ReadOnlyToolRegistry::new();
    let bad_args = [
        Value::Null,
        json!(true),
        json!(42),
        json!("index=main"),
        json!(["index=main"]),
    ];
    for args in &bad_args {
        assert!(
            matches!(
                reg.validate_call("splunk_search", args),
                Err(GuardError::InvalidArguments { .. })
            ),
            "expected InvalidArguments for {args:?}"
        );
    }

    // Exact MAX_TOOL_ARGS_BYTES boundary check
    let overhead = serde_json::to_vec(&json!({"q": ""})).unwrap().len();
    let exact_ok = json!({"q": "a".repeat(MAX_TOOL_ARGS_BYTES - overhead)});
    assert_eq!(
        serde_json::to_vec(&exact_ok).unwrap().len(),
        MAX_TOOL_ARGS_BYTES
    );
    assert!(reg.validate_call("splunk_search", &exact_ok).is_ok());

    let one_over = json!({"q": "a".repeat(MAX_TOOL_ARGS_BYTES - overhead + 1)});
    assert!(matches!(
        reg.validate_call("splunk_search", &one_over),
        Err(GuardError::InvalidArguments { .. })
    ));

    // Custom limit and zero-clamping (0 -> 1 byte, rejecting even `{}` which is 2 bytes)
    let tiny = ReadOnlyToolRegistry::new().with_max_args_bytes(0);
    assert_eq!(tiny.max_args_bytes(), 1);
    assert!(matches!(
        tiny.validate_call("splunk_search", &json!({})),
        Err(GuardError::InvalidArguments { .. })
    ));
}

#[test]
fn scoped_registry_and_canonical_catalog_invariants_hold() {
    let empty = ReadOnlyToolRegistry::empty();
    assert!(empty.is_empty());
    assert!(matches!(
        empty.authorize_tool("splunk_search"),
        Err(GuardError::UnknownTool(_))
    ));

    // from_allowed fails closed if any tool is invalid or mutating
    assert!(ReadOnlyToolRegistry::from_allowed(["splunk_search", "SPLUNK_SEARCH"]).is_err());
    assert!(ReadOnlyToolRegistry::from_allowed(["splunk_search", "splunk_delete_index"]).is_err());

    let scoped = ReadOnlyToolRegistry::from_allowed([
        "splunk_search",
        "grafana_loki_query",
        "grafana_promql_query",
    ])
    .unwrap();
    assert_eq!(scoped.len(), 3);
    assert!(scoped.authorize_tool("splunk_search").is_ok());
    assert!(scoped.authorize_tool("osint_lookup_ioc").is_err());

    // Full registry authorizes all 88 canonical read-only tools and lists them sorted
    let full = ReadOnlyToolRegistry::new();
    assert_eq!(full.len(), 88);
    assert_eq!(list_readonly_tools().len(), READONLY_TOOL_CATALOG.len());
    let listed = full.list_tools();
    assert!(listed.windows(2).all(|w| w[0].name < w[1].name));
    for def in READONLY_TOOL_CATALOG {
        assert!(is_known_readonly_tool(def.name));
        assert!(!is_forbidden_mutating_method(def.name));
        assert!(full.authorize_tool(def.name).is_ok());
        assert!(full.validate_call(def.name, &json!({})).is_ok());
    }
}
