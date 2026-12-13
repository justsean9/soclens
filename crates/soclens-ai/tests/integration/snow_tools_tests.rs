use super::top25_support;

use serde_json::{json, Value};
use soclens_ai::tool_exec::{
    build_native_tool_declarations, filter_snow_contacts_for_tenant,
    filter_snow_incidents_for_tenant,
};
use soclens_connectors::servicenow::{
    ServiceNowAuthMode, ServiceNowConfig, ServiceNowConnector, ServiceNowContact,
    ServiceNowIncident,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::HttpMethod;
use soclens_core::ChatToolConfig;
use soclens_storage::{audit_repo, StorageEngine};
use tempfile::TempDir;
use top25_support::{base_params, make_kill_switch, run_tool, safe_offline_args};

const ALL_SNOW_TOOLS: [&str; 8] = [
    "snow_search_incidents",
    "snow_get_incident",
    "snow_lookup_ci",
    "snow_lookup_user",
    "snow_lookup_contacts",
    "snow_lookup_products",
    "snow_list_catalog_items",
    "snow_search_cases_ritms",
];

const NEW_SNOW_TOOLS: [&str; 4] = [
    "snow_lookup_contacts",
    "snow_lookup_products",
    "snow_list_catalog_items",
    "snow_search_cases_ritms",
];

#[test]
fn snow_contacts_and_cases_ritms_enforce_fail_closed_cross_tenant_isolation() {
    let mk_contact = |id: &str, acct_id: &str, acct_name: &str| ServiceNowContact {
        sys_id: id.into(),
        name: format!("Contact {id}"),
        email: format!("{id}@example.com"),
        account_sys_id: acct_id.into(),
        account_name: acct_name.into(),
        source_table: "customer_contact".into(),
        ..Default::default()
    };
    let contacts = vec![
        mk_contact(
            "c-alpha",
            "11111111111111111111111111111111",
            "tenant-alpha",
        ),
        mk_contact("c-beta", "22222222222222222222222222222222", "tenant-beta"),
        mk_contact("c-opaque-id", "33333333333333333333333333333333", ""),
        mk_contact("c-global", "", ""),
    ];
    let cids = |v: Vec<ServiceNowContact>| v.into_iter().map(|c| c.sys_id).collect::<Vec<_>>();
    assert_eq!(
        cids(filter_snow_contacts_for_tenant(
            contacts.clone(),
            "tenant-alpha"
        )),
        vec!["c-alpha", "c-global"]
    );
    assert_eq!(
        cids(filter_snow_contacts_for_tenant(
            contacts.clone(),
            "tenant-beta"
        )),
        vec!["c-beta", "c-global"]
    );
    assert_eq!(
        cids(filter_snow_contacts_for_tenant(contacts, "global")),
        vec!["c-global"]
    );

    let mk_rec = |num: &str, table: &str, company: &str, account: &str| ServiceNowIncident {
        number: num.into(),
        table: table.into(),
        company: company.into(),
        account: account.into(),
        short_description: format!("Case/RITM {num}"),
        ..Default::default()
    };
    let records = vec![
        mk_rec(
            "CS001001",
            "sn_customerservice_case",
            "tenant-alpha",
            "tenant-alpha",
        ),
        mk_rec("CS001002", "sn_customerservice_case", "", "tenant-beta"),
        mk_rec("RITM002001", "sc_req_item", "tenant-beta", ""),
        mk_rec("RITM002002", "sc_req_item", "", ""),
    ];
    let nums = |v: Vec<ServiceNowIncident>| v.into_iter().map(|r| r.number).collect::<Vec<_>>();
    assert_eq!(
        nums(filter_snow_incidents_for_tenant(
            records.clone(),
            "tenant-alpha"
        )),
        vec!["CS001001", "RITM002002"]
    );
    assert_eq!(
        nums(filter_snow_incidents_for_tenant(
            records.clone(),
            "tenant-beta"
        )),
        vec!["CS001002", "RITM002001", "RITM002002"]
    );
    assert_eq!(
        nums(filter_snow_incidents_for_tenant(records, "global")),
        vec!["RITM002002"]
    );
}

#[tokio::test]
async fn new_snow_tools_enforce_kill_switch_dual_chat_parity_and_input_guards() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("snow_tools.db"))
        .await
        .unwrap();
    let cfg = ChatToolConfig::default();

    for (scope_type, scope_id, sub_id) in [
        ("channel", "ch_snow_hunt", "default"),
        ("queue", "alert_snow_77", "thread_1"),
    ] {
        let ks_on = make_kill_switch(true);
        let mut params_ks = base_params(scope_type, scope_id, sub_id);
        params_ks.policy.kill_switch_engaged = true;
        assert!(build_native_tool_declarations(&params_ks, &cfg).is_empty());

        for tool in NEW_SNOW_TOOLS {
            let out = run_tool(&engine, &ks_on, &params_ks, &cfg, tool, json!({})).await;
            assert_eq!(
                out.status, "blocked",
                "kill switch must block '{tool}' in scope '{scope_type}'"
            );
            assert!(out.summary.contains("Kill Switch"));
        }

        let ks_off = make_kill_switch(false);
        let mut params_open = base_params(scope_type, scope_id, sub_id);
        params_open
            .settings
            .custom_fields
            .insert("servicenow_enabled".into(), "true".into());

        // Invalid table on snow_search_cases_ritms must fail closed BEFORE connector config/network.
        let bad_tbl = run_tool(
            &engine,
            &ks_off,
            &params_open,
            &cfg,
            "snow_search_cases_ritms",
            json!({ "table": "sys_user", "query": "admin" }),
        )
        .await;
        assert_eq!(bad_tbl.status, "blocked");
        assert!(bad_tbl
            .result_json
            .to_string()
            .contains("Unsupported ServiceNow table"));

        // Valid table options reach connector configuration check offline.
        for valid_tbl in [
            "sn_customerservice_case",
            "sc_req_item",
            "incident",
            "sn_si_incident",
        ] {
            let res = run_tool(
                &engine,
                &ks_off,
                &params_open,
                &cfg,
                "snow_search_cases_ritms",
                json!({ "table": valid_tbl, "query": "phishing" }),
            )
            .await;
            assert_eq!(res.status, "error");
            assert!(res.summary.to_ascii_lowercase().contains("not configured"));
        }

        // Invalid account_sys_id on snow_lookup_contacts must fail closed BEFORE network.
        let bad_acct = run_tool(
            &engine,
            &ks_off,
            &params_open,
            &cfg,
            "snow_lookup_contacts",
            json!({ "account_sys_id": "../sys_user" }),
        )
        .await;
        assert_eq!(bad_acct.status, "blocked");
        assert!(bad_acct
            .result_json
            .to_string()
            .contains("32-character hexadecimal"));

        // Admin disabled_tools blocks new SNOW tools in declarations and execution.
        let mut params_dis = base_params(scope_type, scope_id, sub_id);
        params_dis
            .settings
            .custom_fields
            .insert("servicenow_enabled".into(), "true".into());
        params_dis.policy.disabled_tools = vec!["snow_lookup_contacts".into()];
        let decls = build_native_tool_declarations(&params_dis, &cfg);
        assert!(!decls
            .iter()
            .any(|d| d.get("name").and_then(Value::as_str) == Some("snow_lookup_contacts")));
        let dis_out = run_tool(
            &engine,
            &ks_off,
            &params_dis,
            &cfg,
            "snow_lookup_contacts",
            json!({}),
        )
        .await;
        assert_eq!(dis_out.status, "blocked");
    }

    let logs = audit_repo::list_audit_logs(&engine.pool, 100)
        .await
        .unwrap();
    assert!(logs.iter().any(|l| l
        .target
        .starts_with("channel:ch_snow_hunt:default:snow_lookup_contacts")));
    assert!(logs.iter().any(|l| l
        .target
        .starts_with("queue:alert_snow_77:thread_1:snow_search_cases_ritms")));
}

#[tokio::test]
async fn servicenow_enabled_false_disables_all_8_snow_ai_tools() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("snow_disabled.db"))
        .await
        .unwrap();
    let ks = make_kill_switch(false);
    let cfg = ChatToolConfig::default();

    for disabled_val in ["false", "FALSE", "0"] {
        let mut params = base_params("channel", "ch_snow_dis", "default");
        params.settings.custom_fields.insert(
            "servicenow_instance_url".into(),
            "https://demo.service-now.example".into(),
        );
        params
            .settings
            .custom_fields
            .insert("servicenow_auth_mode".into(), "basic".into());
        params
            .settings
            .custom_fields
            .insert("servicenow_username".into(), "soc_svc".into());
        params
            .secrets
            .insert("servicenow_password".into(), "mock-pass-001".into());
        params
            .settings
            .custom_fields
            .insert("servicenow_enabled".into(), disabled_val.into());

        for tool in ALL_SNOW_TOOLS {
            let out = run_tool(&engine, &ks, &params, &cfg, tool, safe_offline_args(tool)).await;
            assert_eq!(
                out.status, "blocked",
                "disabled SNOW tool '{tool}' (servicenow_enabled={disabled_val}) must fail closed"
            );
            assert!(
                out.summary.to_ascii_lowercase().contains("disabled"),
                "expected disabled for '{tool}', got: {}",
                out.summary
            );
        }
    }
}

#[tokio::test]
async fn ritm_search_records_end_to_end_filters_tenant_b_via_company_and_requested_for_company() {
    let mut snow_cfg = ServiceNowConfig::default();
    snow_cfg.instance_url = "https://demo.service-now.example".into();
    snow_cfg.auth_mode = ServiceNowAuthMode::Basic;
    snow_cfg.username = "soc_svc".into();
    snow_cfg.password = "mock-pass-001".into();
    snow_cfg.table = "sc_req_item".into();
    let conn = ServiceNowConnector::new(snow_cfg);
    let mock = MockJsonTransport::new();
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/api/now/table/sc_req_item"),
        MockResponse::json(
            200,
            json!({
                "result": [
                    {
                        "sys_id": "11111111111111111111111111111111",
                        "number": "RITM0010001",
                        "short_description": "Alpha isolation",
                        "company": { "value": "acct_a", "display_value": "tenant-alpha" },
                        "requested_for": { "value": "u1", "display_value": "Alice" }
                    },
                    {
                        "sys_id": "22222222222222222222222222222222",
                        "number": "RITM0010002",
                        "short_description": "Beta confidential secret request",
                        "company": "",
                        "requested_for.company": { "value": "acct_b", "display_value": "tenant-beta" },
                        "requested_for": { "value": "u2", "display_value": "Bob" }
                    },
                    {
                        "sys_id": "33333333333333333333333333333333",
                        "number": "RITM0010003",
                        "short_description": "Global shared baseline",
                        "company": "",
                        "requested_for.company": ""
                    }
                ]
            }),
        ),
    );

    let rows = conn
        .search_records_with(&mock, Some("sc_req_item"), "", 20)
        .await
        .unwrap();
    let reqs = mock.recorded_requests();
    let fields_q = reqs[0]
        .query
        .iter()
        .find(|(k, _)| k == "sysparm_fields")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert!(
        fields_q.contains("company") && fields_q.contains("requested_for.company"),
        "RITM_FIELDS must request company and requested_for.company, got: {fields_q}"
    );

    let nums = |v: Vec<ServiceNowIncident>| v.into_iter().map(|r| r.number).collect::<Vec<_>>();
    assert_eq!(
        nums(filter_snow_incidents_for_tenant(
            rows.clone(),
            "tenant-alpha"
        )),
        vec!["RITM0010001", "RITM0010003"]
    );
    assert_eq!(
        nums(filter_snow_incidents_for_tenant(
            rows.clone(),
            "tenant-beta"
        )),
        vec!["RITM0010002", "RITM0010003"]
    );
    assert_eq!(
        nums(filter_snow_incidents_for_tenant(rows, "global")),
        vec!["RITM0010003"]
    );
}
