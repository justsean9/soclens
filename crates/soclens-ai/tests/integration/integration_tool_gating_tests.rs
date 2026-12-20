use super::top25_support;

use serde_json::{json, Value};
use soclens_ai::orchestrator::{
    check_tool_allowed, execute_dual_chat_turn_with_tools, resolve_effective_llm_request_with_tools,
};
use soclens_ai::tool_exec::{
    build_native_tool_declarations, convert_declarations_to_openai_tools, execute_native_tool,
};
use soclens_core::tools::{core_builtin_tools, tools_for_integration, READONLY_TOOL_CATALOG};
use soclens_core::ChatToolConfig;
use soclens_storage::{audit_repo, StorageEngine};
use std::collections::HashSet;
use tempfile::TempDir;
use top25_support::{base_params, make_kill_switch};

#[tokio::test]
async fn empty_settings_expose_only_8_core_tools_and_block_all_89_integration_tools() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("empty_gating.db"))
        .await
        .unwrap();
    let ks = make_kill_switch(false);
    let cfg = ChatToolConfig::default();

    for (scope_type, scope_id, sub_id) in [
        ("channel", "ch_empty", "default"),
        ("queue", "alert_empty", "thr_1"),
    ] {
        let mut params = base_params(scope_type, scope_id, sub_id);
        params.settings.llm_provider = "openai".into();

        let decls = build_native_tool_declarations(&params, &cfg);
        let openai_tools = convert_declarations_to_openai_tools(&decls);
        let req = resolve_effective_llm_request_with_tools(&params, &cfg);

        assert_eq!(decls.len(), 8);
        assert_eq!(openai_tools.len(), 8);
        assert_eq!(req.tools.len(), 8);
        assert!(req.system_prompt.contains("Active Per-Chat Tools (8/8)"));

        let core_names: HashSet<&str> = core_builtin_tools().into_iter().map(|t| t.name).collect();
        for d in &decls {
            let name = d.get("name").and_then(Value::as_str).unwrap();
            assert!(
                core_names.contains(name),
                "Only core tools allowed when no integration is enabled, found `{name}`"
            );
        }

        // Direct execution of any integration tool fails closed with status=blocked
        for tool in READONLY_TOOL_CATALOG
            .iter()
            .filter(|t| t.integration.is_some())
        {
            let out = execute_native_tool(&engine, &ks, &params, &cfg, tool.name, &json!({})).await;
            assert_eq!(
                out.status, "blocked",
                "Disabled integration tool `{}` must fail closed in `{scope_type}`",
                tool.name
            );
        }
    }

    let logs = audit_repo::list_audit_logs(&engine.pool, 300)
        .await
        .unwrap();
    assert!(logs.len() >= 178);
    assert!(logs.iter().all(|l| l.status == "blocked"));
}

#[tokio::test]
async fn disabling_configured_integration_hides_declarations_blocks_custom_override_and_audits() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("disable_cfg.db"))
        .await
        .unwrap();
    let ks = make_kill_switch(false);

    for (scope_type, scope_id, sub_id) in [
        ("channel", "ch_cfg", "default"),
        ("queue", "alert_cfg", "thr_1"),
    ] {
        let mut params = base_params(scope_type, scope_id, sub_id);
        params.settings.llm_provider = "openai".into();
        params.settings.splunk_base_url = "https://splunk.example.com:8089".into();
        params
            .secrets
            .insert("splunk_token".into(), "tok-splunk-01".into());
        // Case-variant explicit false must override configured URL + token.
        params
            .settings
            .custom_fields
            .insert("SPLUNK_ENABLED".into(), "FALSE".into());
        // Enable only osint.
        params
            .settings
            .custom_fields
            .insert("osint_enabled".into(), "true".into());

        // Even if per-chat custom config explicitly requests splunk_search, it MUST fail closed!
        let custom_cfg = ChatToolConfig {
            tools_enabled: true,
            mode: "custom".into(),
            enabled_tools: vec![
                "splunk_search".into(),
                "osint_lookup_ioc".into(),
                "sigma_convert_rule".into(),
            ],
            disabled_tools: vec![],
        };

        let decls = build_native_tool_declarations(&params, &custom_cfg);
        let names: HashSet<&str> = decls
            .iter()
            .filter_map(|d| d.get("name").and_then(Value::as_str))
            .collect();
        assert!(!names.contains("splunk_search"));
        assert!(names.contains("osint_lookup_ioc"));
        assert!(names.contains("sigma_convert_rule"));

        let req = resolve_effective_llm_request_with_tools(&params, &custom_cfg);
        assert_eq!(req.tools.len(), 2);
        assert!(!req.system_prompt.contains("splunk_search"));
        // 8 core + 2 osint = 10 available tools
        assert!(req.system_prompt.contains("Active Per-Chat Tools (2/10)"));

        for t in tools_for_integration("splunk") {
            assert!(check_tool_allowed(t.name, &params, &custom_cfg).is_err());
            let out =
                execute_native_tool(&engine, &ks, &params, &custom_cfg, t.name, &json!({})).await;
            assert_eq!(out.status, "blocked");
        }
    }
}

#[tokio::test]
async fn unified_research_and_slash_ioc_skip_disabled_external_integrations() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("unified_disabled.db"))
        .await
        .unwrap();
    let ks = make_kill_switch(false);
    let cfg = ChatToolConfig::default();

    let mut params = base_params("channel", "ch_uni", "default");
    // Both osint and recorded_future are disabled in default settings.
    let out = execute_native_tool(
        &engine,
        &ks,
        &params,
        &cfg,
        "unified_research_target",
        &json!({ "indicator": "198.51.100.42" }),
    )
    .await;
    assert_eq!(out.status, "ok");
    let data = out.result_json.get("data").unwrap();
    assert_eq!(data["osint"], Value::Null);
    assert_eq!(data["recorded_future"], Value::Null);

    // /ioc fast-path skill is also blocked when osint is disabled.
    params.prompt = "/ioc 198.51.100.42".into();
    let msg = execute_dual_chat_turn_with_tools(&engine, &ks, params, Some(cfg))
        .await
        .unwrap();
    assert_eq!(msg.tool_calls.len(), 1);
    assert_eq!(msg.tool_calls[0].tool_name, "osint_lookup_ioc");
    assert_eq!(msg.tool_calls[0].status, "blocked");
    assert!(msg.content.contains("disabled"));

    let logs = audit_repo::list_audit_logs(&engine.pool, 50).await.unwrap();
    assert!(logs
        .iter()
        .any(|l| l.target.ends_with(":osint_lookup_ioc") && l.status == "blocked"));
}
