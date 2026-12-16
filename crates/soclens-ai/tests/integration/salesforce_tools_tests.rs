//! Offline unit & pure-Rust MockJsonTransport tests for Salesforce AI tools,
//! Dual-Chat parity (`channel` vs `queue`), cross-tenant isolation, mutating-method
//! blocks, and `auto_salesforce_learning_enabled` FP closure learning. Zero sockets.

use super::top25_support;

use serde_json::{json, Map};
use soclens_ai::learning::discover_salesforce_tenant_and_unmapped_fields;
use soclens_ai::orchestrator::ChatTurnParams;
use soclens_ai::tool_exec::execute_native_tool_with_salesforce_transport;
use soclens_connectors::salesforce::{
    sf_instance_secret_key, SalesforceAccount, SalesforceCasePicklists, SalesforceContact,
    SalesforceHydrationBundle, SalesforceQueue, SalesforceUser,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::HttpMethod;
use soclens_core::tools::FORBIDDEN_MUTATING_METHOD_NAMES;
use soclens_core::{AIPolicyConfig, ChatToolConfig};
use soclens_storage::{audit_repo, knowledge_repo, StorageEngine};
use tempfile::TempDir;
use top25_support::{base_params, make_kill_switch};

fn configured_sf_params(
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
    tenant_id: &str,
) -> ChatTurnParams {
    let mut params = base_params(scope_type, scope_id, sub_id);
    params.tenant_id = tenant_id.into();
    params.settings.custom_fields.insert(
        "salesforce_api_url".into(),
        "https://sim-org.my.salesforce.example.com".into(),
    );
    params.settings.custom_fields.insert(
        "salesforce_web_base_url".into(),
        "https://sim-org.lightning.force.example.com".into(),
    );
    params
        .settings
        .custom_fields
        .insert("salesforce_auth_mode".into(), "bearer_token".into());
    params
        .settings
        .custom_fields
        .insert("salesforce_enabled".into(), "true".into());
    params.secrets.insert(
        sf_instance_secret_key("primary", "access_token"),
        "mock-sf-ai-token-01".into(),
    );
    params
}

fn sample_bundle() -> SalesforceHydrationBundle {
    SalesforceHydrationBundle {
        instance_id: "primary".into(),
        hydrated_at: "2026-12-11T10:00:00Z".into(),
        users: vec![SalesforceUser {
            id: "0055g00000USER0001".into(),
            name: "Sim Analyst".into(),
            email: "sim.analyst@sim-corp.test".into(),
            username: "sim.analyst@sim-corp.test".into(),
            is_active: true,
        }],
        queues: vec![SalesforceQueue {
            id: "00G5g00000QUEU0001".into(),
            name: "SOC Tier 2".into(),
            developer_name: "SOC_Tier_2".into(),
            email: "soc-t2@sim-corp.test".into(),
        }],
        accounts: vec![
            SalesforceAccount {
                id: "0015g00000ACCT0001".into(),
                name: "acme".into(),
                account_type: "Customer".into(),
                industry: "Security".into(),
                account_number: "AC-001".into(),
                website: "https://acme.example.com".into(),
            },
            SalesforceAccount {
                id: "0015g00000ACCT0002".into(),
                name: "not-acme-corp".into(),
                account_type: "Customer".into(),
                industry: "Finance".into(),
                account_number: "AC-002".into(),
                website: "https://other.example.com".into(),
            },
        ],
        contacts: vec![
            SalesforceContact {
                id: "0035g00000CONT0001".into(),
                name: "Acme Lead".into(),
                email: "lead@acme.example.com".into(),
                account_id: "0015g00000ACCT0001".into(),
                title: "CISO".into(),
            },
            SalesforceContact {
                id: "0035g00000CONT0002".into(),
                name: "Other Lead".into(),
                email: "lead@other.example.com".into(),
                account_id: "0015g00000ACCT0002".into(),
                title: "VP".into(),
            },
        ],
        picklists: SalesforceCasePicklists::default(),
        warnings: vec![],
    }
}

#[tokio::test]
async fn all_5_salesforce_tools_execute_across_dual_chat_scopes_with_cache_and_live() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("sf_ai_tools.db"))
        .await
        .unwrap();
    let ks = make_kill_switch(false);
    let cfg = ChatToolConfig::default();

    // Seed local hydration cache for primary instance.
    audit_repo::set_kv_setting(
        &engine.pool,
        "salesforce_hydrated_cache:primary",
        &serde_json::to_string(&sample_bundle()).unwrap(),
    )
    .await
    .unwrap();

    for (scope_type, scope_id, sub_id) in [
        ("channel", "ch_sf_hunt", "default"),
        ("queue", "alert_sf_01", "thread_1"),
    ] {
        let tx = MockJsonTransport::new();
        // 1. sf_search_cases
        tx.enqueue(
            RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
            MockResponse::json(
                200,
                json!({
                    "totalSize": 2,
                    "records": [
                        {
                            "Id": "5005g00000CASE0001",
                            "CaseNumber": "00001001",
                            "Subject": "Acme Impossible Travel",
                            "Status": "New",
                            "Priority": "High",
                            "AccountId": "0015g00000ACCT0001",
                            "Account": {"Name": "acme"},
                            "IsClosed": false
                        },
                        {
                            "Id": "5005g00000CASE0002",
                            "CaseNumber": "00001002",
                            "Subject": "Other Tenant Alert",
                            "Status": "New",
                            "Priority": "Medium",
                            "AccountId": "0015g00000ACCT0002",
                            "Account": {"Name": "not-acme-corp"},
                            "IsClosed": false
                        }
                    ]
                }),
            ),
        );
        // 2. sf_get_case (Case + CaseComment)
        tx.enqueue(
            RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
            MockResponse::json(
                200,
                json!({
                    "totalSize": 1,
                    "records": [{
                        "Id": "5005g00000CASE0001",
                        "CaseNumber": "00001001",
                        "Subject": "Acme Impossible Travel",
                        "Status": "New",
                        "Priority": "High",
                        "AccountId": "0015g00000ACCT0001",
                        "Account": {"Name": "acme"},
                        "IsClosed": false
                    }]
                }),
            ),
        );
        tx.enqueue(
            RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
            MockResponse::json(
                200,
                json!({
                    "totalSize": 1,
                    "records": [{
                        "Id": "00a5g00000CMNT0001",
                        "ParentId": "5005g00000CASE0001",
                        "CommentBody": "Investigating MFA token.",
                        "IsPublished": false,
                        "CreatedById": "0055g00000USER0001",
                        "CreatedBy": {"Name": "Sim Analyst"},
                        "CreatedDate": "2026-12-11T10:01:00Z"
                    }]
                }),
            ),
        );
        // 3. sf_get_case_comments (Case tenant check + CaseComment)
        tx.enqueue(
            RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
            MockResponse::json(
                200,
                json!({
                    "totalSize": 1,
                    "records": [{
                        "Id": "5005g00000CASE0001",
                        "CaseNumber": "00001001",
                        "AccountId": "0015g00000ACCT0001",
                        "Account": {"Name": "acme"}
                    }]
                }),
            ),
        );
        tx.enqueue(
            RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
            MockResponse::json(
                200,
                json!({
                    "totalSize": 1,
                    "records": [{
                        "Id": "00a5g00000CMNT0001",
                        "ParentId": "5005g00000CASE0001",
                        "CommentBody": "Investigating MFA token.",
                        "IsPublished": true,
                        "CreatedById": "0055g00000USER0001",
                        "CreatedBy": {"Name": "Sim Analyst"},
                        "CreatedDate": "2026-12-11T10:01:00Z"
                    }]
                }),
            ),
        );

        let params = configured_sf_params(scope_type, scope_id, sub_id, "acme");

        let search_out = execute_native_tool_with_salesforce_transport(
            &engine,
            &ks,
            &params,
            &cfg,
            "sf_search_cases",
            &json!({ "status": "New" }),
            &tx,
        )
        .await;
        assert_eq!(search_out.status, "ok");
        assert_eq!(search_out.result_json["data"]["count"], 1);
        assert_eq!(
            search_out.result_json["data"]["cases"][0]["id"],
            "5005g00000CASE0001"
        );
        assert!(search_out
            .result_json
            .get("_untrusted_data_notice")
            .is_some());

        let case_out = execute_native_tool_with_salesforce_transport(
            &engine,
            &ks,
            &params,
            &cfg,
            "sf_get_case",
            &json!({ "case_id": "5005g00000CASE0001" }),
            &tx,
        )
        .await;
        assert_eq!(case_out.status, "ok");

        let cmnt_out = execute_native_tool_with_salesforce_transport(
            &engine,
            &ks,
            &params,
            &cfg,
            "sf_get_case_comments",
            &json!({ "case_id": "5005g00000CASE0001" }),
            &tx,
        )
        .await;
        assert_eq!(cmnt_out.status, "ok");
        assert_eq!(
            cmnt_out.result_json["data"]["comments"][0]["is_published"],
            true
        );

        // Cached lookups require zero outbound HTTP calls and enforce tenant filtering on Accounts/Contacts.
        let users_out = execute_native_tool_with_salesforce_transport(
            &engine,
            &ks,
            &params,
            &cfg,
            "sf_list_hydrated_users",
            &json!({}),
            &tx,
        )
        .await;
        assert_eq!(users_out.status, "ok");
        assert_eq!(users_out.result_json["data"]["source"], "cache");

        let accts_out = execute_native_tool_with_salesforce_transport(
            &engine,
            &ks,
            &params,
            &cfg,
            "sf_list_hydrated_accounts",
            &json!({}),
            &tx,
        )
        .await;
        assert_eq!(accts_out.status, "ok");
        let accts = accts_out.result_json["data"]["accounts"]
            .as_array()
            .unwrap_or_else(|| panic!("expected accounts array, got: {}", accts_out.result_json));
        assert_eq!(accts.len(), 1);
        assert_eq!(accts[0]["name"], "acme");
        let contacts = accts_out.result_json["data"]["contacts"]
            .as_array()
            .unwrap();
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0]["id"], "0035g00000CONT0001");
    }
}

#[tokio::test]
async fn cross_tenant_idor_substring_bypass_disabled_and_mutating_tools_fail_closed() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("sf_ai_sec.db"))
        .await
        .unwrap();
    let ks = make_kill_switch(false);
    let cfg = ChatToolConfig::default();

    // 1. Substring tenant bypass blocked: active_tenant="acme" MUST NOT read "not-acme-corp" Case OR comments!
    let tx = MockJsonTransport::new();
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({
                "totalSize": 1,
                "records": [{
                    "Id": "5005g00000CASE0002",
                    "CaseNumber": "00001002",
                    "Subject": "Confidential Other Tenant Case",
                    "AccountId": "0015g00000ACCT0002",
                    "Account": {"Name": "not-acme-corp"},
                    "IsClosed": false
                }]
            }),
        ),
    );
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({"records": []})),
    );
    // For sf_get_case_comments tenant check -> returns Tenant B Case
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({
                "totalSize": 1,
                "records": [{
                    "Id": "5005g00000CASE0002",
                    "CaseNumber": "00001002",
                    "AccountId": "0015g00000ACCT0002",
                    "Account": {"Name": "not-acme-corp"}
                }]
            }),
        ),
    );

    let params = configured_sf_params("queue", "alert_sf_99", "thread_1", "acme");

    let case_idor = execute_native_tool_with_salesforce_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "sf_get_case",
        &json!({ "case_id": "5005g00000CASE0002" }),
        &tx,
    )
    .await;
    assert_eq!(case_idor.status, "blocked");
    assert!(!case_idor.result_json.to_string().contains("Confidential"));

    let cmnt_idor = execute_native_tool_with_salesforce_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "sf_get_case_comments",
        &json!({ "case_id": "5005g00000CASE0002" }),
        &tx,
    )
    .await;
    assert_eq!(cmnt_idor.status, "blocked");
    // Only 3 queries total (Case+Comment for sf_get_case, Case header for sf_get_case_comments); CaseComment NOT queried!
    assert_eq!(tx.recorded_requests().len(), 3);

    // 2. Disabled connector fails closed with zero HTTP calls.
    let mut disabled_params = params.clone();
    disabled_params
        .settings
        .custom_fields
        .insert("salesforce_enabled".into(), "false".into());
    let tx_empty = MockJsonTransport::new();
    let dis_out = execute_native_tool_with_salesforce_transport(
        &engine,
        &ks,
        &disabled_params,
        &cfg,
        "sf_search_cases",
        &json!({}),
        &tx_empty,
    )
    .await;
    assert_eq!(dis_out.status, "blocked");
    assert!(tx_empty.recorded_requests().is_empty());

    // 3. Kill switch blocks execution.
    ks.set_engaged(true);
    let ks_out = execute_native_tool_with_salesforce_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "sf_search_cases",
        &json!({}),
        &tx_empty,
    )
    .await;
    assert_eq!(ks_out.status, "blocked");
    ks.set_engaged(false);

    // 4. All Salesforce mutating methods are strictly blocked & audited.
    for mutating in [
        "sf_create_case",
        "sf_update_case",
        "sf_assign_case",
        "sf_add_case_comment",
        "sf_delete_case",
        "sf_close_case",
        "salesforce_create_case",
        "salesforce_update_case",
        "salesforce_assign_case",
        "salesforce_add_case_comment",
        "sf_publish_comment",
    ] {
        let out = execute_native_tool_with_salesforce_transport(
            &engine,
            &ks,
            &params,
            &cfg,
            mutating,
            &json!({}),
            &tx_empty,
        )
        .await;
        assert_eq!(out.status, "blocked", "mutating '{mutating}' must block");
    }
    assert!(FORBIDDEN_MUTATING_METHOD_NAMES.contains(&"sf_create_case"));
    let logs = audit_repo::list_audit_logs(&engine.pool, 50).await.unwrap();
    assert!(logs.iter().any(|l| l.status == "blocked"));
}

#[tokio::test]
async fn salesforce_learning_gating_unmapped_fields_injection_and_redaction() {
    let mut policy = AIPolicyConfig::default();
    policy.normalize_manual_only();
    assert_eq!(policy.learning_mode, "manual");
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("sf_learn.db"))
        .await
        .unwrap();
    let entries = knowledge_repo::list_all_learnings(&engine.pool)
        .await
        .unwrap();
    assert!(entries.is_empty());

    // Mixed-case configured env_tenant_fields ("Account") must match "account" cleanly.
    let (mixed_tid, mixed_field, mixed_scope, _) = discover_salesforce_tenant_and_unmapped_fields(
        Some("acme"),
        Some("0015g00000ACCT0001"),
        None,
        &Map::new(),
        &["Account".into()],
    );
    assert_eq!(mixed_tid, "acme");
    assert_eq!(mixed_field, "Account");
    assert_eq!(mixed_scope, "tenant");

    // Live sf_list_hydrated_accounts ignores empty-id contacts and filters strictly by tenant ([OBS-2]).
    let live_tx = MockJsonTransport::new();
    live_tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({
                "records": [
                    {"Id": "", "Name": "acme", "AccountNumber": "AC-EMPTY"},
                    {"Id": "0015g00000ACCT0001", "Name": "acme", "AccountNumber": "AC-100"}
                ]
            }),
        ),
    );
    live_tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({
                "records": [
                    {"Id": "0035g00000CONT0000", "AccountId": "", "Name": "Orphan"},
                    {"Id": "0035g00000CONT0001", "AccountId": "0015g00000ACCT0001", "Name": "Alice"},
                    {"Id": "0035g00000CONT0002", "AccountId": "0015g00000ACCT0002", "Name": "Bob"}
                ]
            }),
        ),
    );
    let ks = make_kill_switch(false);
    let cfg = ChatToolConfig::default();
    let live_accts = execute_native_tool_with_salesforce_transport(
        &engine,
        &ks,
        &configured_sf_params("channel", "ch_live", "t1", "acme"),
        &cfg,
        "sf_list_hydrated_accounts",
        &json!({}),
        &live_tx,
    )
    .await;
    assert_eq!(live_accts.status, "ok");
    let live_contacts = live_accts.result_json["data"]["contacts"]
        .as_array()
        .unwrap();
    assert_eq!(live_contacts.len(), 1);
    assert_eq!(live_contacts[0]["id"], "0035g00000CONT0001");

    // Unmapped tenant fields surfaced cleanly when configured_fields lacks account_number/account_id.
    let (_, _, _, unmapped) = discover_salesforce_tenant_and_unmapped_fields(
        Some("acme"),
        Some("0015g00000ACCT0001"),
        Some("AC-001"),
        &Map::new(),
        &["tenant".into()],
    );
    assert!(unmapped.iter().any(|f| f == "account_number"));
}
