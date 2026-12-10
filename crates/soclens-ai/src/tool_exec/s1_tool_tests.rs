use super::super::handlers_external::{
    execute_external_tool_with_s1_transport, resolve_s1_tenant_site_ids,
};
use super::super::{execute_native_tool, ToolExecutionOutput};
use super::execute_core_extra_tool_with_s1_transport;
use crate::orchestrator::{ChatTurnParams, KillSwitchController};
use serde_json::{json, Value};
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::{
    HttpMethod, TransportBody, TransportRequest, TransportResponse,
};
use soclens_connectors::ConnectorError;
use soclens_core::{AIPolicyConfig, ChatToolConfig, ConnectorSettings};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{audit_repo, StorageEngine};
use std::collections::HashMap;
use tempfile::TempDir;

const S1_URL: &str = "https://s1.sim-corp.test";
const S1_TOK: &str = "mock-s1-tool-secret-9988";

fn s1_params(
    scope_type: &str,
    scope_id: &str,
    tenant_id: &str,
    configured: bool,
) -> ChatTurnParams {
    let mut settings = ConnectorSettings::default();
    let mut secrets = HashMap::new();
    if configured {
        settings.s1_base_url = S1_URL.into();
        secrets.insert("s1_token".into(), S1_TOK.into());
    }
    ChatTurnParams {
        scope_type: scope_type.into(),
        scope_id: scope_id.into(),
        sub_id: "default".into(),
        analyst: "analyst.alpha".into(),
        tenant_id: tenant_id.into(),
        prompt: "investigate s1".into(),
        persona_system_prompt: String::new(),
        settings,
        secrets,
        policy: AIPolicyConfig::default(),
        sigma_profile: SigmaConversionProfile::default(),
        provider_override: None,
        model_override: None,
        reasoning_effort: None,
        enable_tools: true,
    }
}

fn qv<'a>(req: &'a TransportRequest, key: &str) -> Option<&'a str> {
    req.query
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn json_ok(val: Value) -> Result<TransportResponse, ConnectorError> {
    let mut r = TransportResponse::new(200, val.to_string());
    r.headers
        .insert("content-type".into(), "application/json".into());
    Ok(r)
}

fn build_multi_tenant_s1_mock() -> MockJsonTransport {
    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        if req.url.ends_with("/web/api/v2.1/sites") {
            return json_ok(json!({
                "data": {
                    "sites": [
                        { "id": "site-alpha", "name": "Alpha HQ", "accountName": "ACME", "tenant_id": "tenant-alpha" },
                        { "id": "site-beta", "name": "Beta HQ", "accountName": "BetaCorp", "tenant_id": "tenant-beta" }
                    ]
                }
            }));
        }
        if req.method == HttpMethod::Post && req.url.ends_with("/web/api/v2.1/dv/init-query") {
            if let Some(TransportBody::Json(body)) = &req.body {
                assert_eq!(body.get("siteIds"), Some(&json!(["site-alpha"])));
            }
            return json_ok(json!({ "data": { "queryId": "dv-alpha-1" } }));
        }
        if req.url.ends_with("/web/api/v2.1/dv/query-status") {
            return json_ok(json!({ "data": { "responseState": "FINISHED", "progressStatus": 100 } }));
        }
        if req.url.ends_with("/web/api/v2.1/dv/events") {
            return json_ok(json!({
                "data": [
                    { "siteId": "site-alpha", "srcProcName": "powershell.exe", "cmd": format!("Authorization: Bearer {S1_TOK}") },
                    { "siteId": "site-beta", "srcProcName": "SECRET_BETA_PROC" }
                ]
            }));
        }
        if req.url.ends_with("/web/api/v2.1/agents") {
            return json_ok(json!({
                "data": [
                    { "id": "ag-alpha-1", "computerName": "wks-alpha-01.ad.sim-corp.test", "siteId": "site-alpha", "siteName": "Alpha HQ", "networkStatus": "connected", "isActive": true },
                    { "id": "ag-beta-9", "computerName": "BETA_SECRET_HOST", "siteId": "site-beta", "siteName": "Beta HQ", "networkStatus": "connected", "isActive": true }
                ]
            }));
        }
        if req.url.ends_with("/web/api/v2.1/activities") {
            return json_ok(json!({
                "data": [
                    { "id": "act-alpha-1", "activityType": 19, "primaryDescription": "Mitigated alpha", "threatId": "thr-alpha-1", "siteId": "site-alpha", "siteName": "Alpha HQ", "createdAt": "2026-12-10T10:05:00Z" },
                    { "id": "act-beta-9", "activityType": 19, "primaryDescription": "BETA_SECRET_ACT", "threatId": "thr-beta-9", "siteId": "site-beta", "siteName": "Beta HQ", "createdAt": "2026-12-10T10:06:00Z" }
                ]
            }));
        }
        if req.url.ends_with("/web/api/v2.1/threats") {
            return json_ok(json!({
                "data": [
                    {
                        "id": "thr-alpha-1",
                        "agentRealtimeInfo": { "siteId": "site-alpha", "siteName": "Alpha HQ", "agentComputerName": "wks-alpha-01.ad.sim-corp.test" },
                        "threatInfo": { "threatName": "Alpha Malware", "confidenceLevel": "malicious", "incidentStatus": "unresolved", "createdAt": "2026-12-10T10:00:00Z" }
                    },
                    {
                        "id": "thr-beta-9",
                        "agentRealtimeInfo": { "siteId": "site-beta", "siteName": "Beta HQ", "agentComputerName": "BETA_SECRET_HOST" },
                        "threatInfo": { "threatName": "BETA_SECRET_THREAT", "confidenceLevel": "malicious", "incidentStatus": "unresolved", "createdAt": "2026-12-10T10:01:00Z" }
                    }
                ]
            }));
        }
        if req.url.ends_with("/web/api/v2.1/threats/thr-alpha-1/notes") {
            return json_ok(json!({
                "data": [
                    { "id": "n-1", "text": "Triage started", "creatorName": "analyst.alpha", "createdAt": "2026-12-10T10:10:00Z" }
                ]
            }));
        }
        Err(ConnectorError::Http(format!("Unexpected mock request: {}", req.url)))
    });
    mock
}

async fn run_s1(
    params: &ChatTurnParams,
    tool: &str,
    args: Value,
    mock: &MockJsonTransport,
) -> ToolExecutionOutput {
    if tool == "s1_get_threat_timeline" {
        execute_external_tool_with_s1_transport(params, tool, &args, mock).await
    } else {
        execute_core_extra_tool_with_s1_transport(params, tool, &args, mock).await
    }
}

#[tokio::test]
async fn all_5_s1_tools_enforce_tenant_scoping_defense_in_depth_and_redaction() {
    let mock = build_multi_tenant_s1_mock();
    let params = s1_params("channel", "ch_hunt", "tenant-alpha", true);

    let dv = run_s1(
        &params,
        "s1_dv_query",
        json!({ "query": "SrcProcName = 'powershell.exe'", "limit": 500 }),
        &mock,
    )
    .await;
    assert_eq!(dv.status, "ok");
    assert_eq!(dv.result_json["count"], 1);
    assert!(!dv.result_json.to_string().contains("SECRET_BETA_PROC"));
    assert!(!dv.result_json.to_string().contains(S1_TOK));
    let dv_events_req = mock
        .recorded_requests()
        .into_iter()
        .find(|r| r.url.ends_with("/dv/events"))
        .unwrap();
    assert_eq!(qv(&dv_events_req, "limit"), Some("100"));

    let agents = run_s1(&params, "s1_list_agents", json!({ "query": "wks" }), &mock).await;
    assert_eq!(agents.status, "ok");
    assert_eq!(agents.result_json["count"], 1);
    assert!(!agents.result_json.to_string().contains("BETA_SECRET_HOST"));

    let single = run_s1(
        &params,
        "s1_get_agent",
        json!({ "agent_id": "ag-alpha-1" }),
        &mock,
    )
    .await;
    assert_eq!(single.status, "ok");
    assert_eq!(single.result_json["count"], 1);
    assert_eq!(single.result_json["agent"]["id"], "ag-alpha-1");
    assert!(!single.result_json.to_string().contains("BETA_SECRET_HOST"));

    let acts = run_s1(
        &params,
        "s1_list_activities",
        json!({ "threat_id": "thr-alpha-1" }),
        &mock,
    )
    .await;
    assert_eq!(acts.status, "ok");
    assert_eq!(acts.result_json["count"], 1);
    assert!(!acts.result_json.to_string().contains("BETA_SECRET_ACT"));

    let timeline = run_s1(
        &params,
        "s1_get_threat_timeline",
        json!({ "threat_id": "thr-alpha-1" }),
        &mock,
    )
    .await;
    assert_eq!(timeline.status, "ok");
    assert_eq!(timeline.result_json["count"], 3);
    assert_eq!(timeline.result_json["threats"].as_array().unwrap().len(), 1);
    assert_eq!(
        timeline.result_json["activities"].as_array().unwrap().len(),
        1
    );
    assert_eq!(timeline.result_json["notes"].as_array().unwrap().len(), 1);
    assert!(!timeline
        .result_json
        .to_string()
        .contains("BETA_SECRET_THREAT"));
    assert!(!timeline.result_json.to_string().contains("BETA_SECRET_ACT"));
}

#[tokio::test]
async fn zero_matching_sites_for_specific_tenant_fails_closed_without_unscoped_queries() {
    let mock = build_multi_tenant_s1_mock();
    let params = s1_params("channel", "ch_hunt", "tenant-gamma", true);

    let conn = super::super::handlers_external::s1_connector(&params).unwrap();
    let scope = resolve_s1_tenant_site_ids(&conn, "tenant-gamma", &mock)
        .await
        .unwrap();
    assert!(scope.no_matching_sites);
    assert!(scope.site_ids.is_empty());

    for (tool, args) in [
        ("s1_dv_query", json!({ "query": "SrcProcName = 'cmd.exe'" })),
        ("s1_list_agents", json!({})),
        ("s1_get_agent", json!({ "agent_id": "ag-alpha-1" })),
        ("s1_list_activities", json!({})),
        ("s1_list_threats", json!({})),
        (
            "s1_get_threat_timeline",
            json!({ "threat_id": "thr-alpha-1" }),
        ),
    ] {
        let out = run_s1(&params, tool, args, &mock).await;
        assert_eq!(out.status, "ok", "tool {tool} should fail closed cleanly");
        assert_eq!(out.result_json["count"], 0);
    }

    for req in mock.recorded_requests() {
        assert!(
            req.url.ends_with("/web/api/v2.1/sites"),
            "zero matching sites must never issue unscoped request to {}",
            req.url
        );
    }
}

#[tokio::test]
async fn cross_tenant_direct_lookup_blocks_and_global_scope_excludes_tenant_rows() {
    let cross_mock = MockJsonTransport::new();
    cross_mock.set_handler(|req| {
        if req.url.ends_with("/sites") {
            return json_ok(json!({ "data": { "sites": [{ "id": "site-alpha", "name": "Alpha", "tenant_id": "tenant-alpha" }, { "id": "site-beta", "name": "Beta", "tenant_id": "tenant-beta" }] } }));
        }
        if req.url.ends_with("/agents") {
            return json_ok(json!({ "data": [{ "id": "ag-beta-9", "computerName": "BETA_SECRET_HOST", "siteId": "site-beta", "siteName": "Beta" }] }));
        }
        if req.url.ends_with("/threats") {
            return json_ok(json!({ "data": [{ "id": "thr-beta-9", "agentRealtimeInfo": { "siteId": "site-beta", "siteName": "Beta" }, "threatInfo": { "threatName": "BETA_SECRET_THREAT" } }] }));
        }
        json_ok(json!({ "data": [] }))
    });
    let alpha = s1_params("queue", "alert_1", "tenant-alpha", true);
    let ag_blk = run_s1(
        &alpha,
        "s1_get_agent",
        json!({ "agent_id": "ag-beta-9" }),
        &cross_mock,
    )
    .await;
    assert_eq!(ag_blk.status, "blocked");
    assert!(!ag_blk.result_json.to_string().contains("BETA_SECRET_HOST"));

    let tl_blk = run_s1(
        &alpha,
        "s1_get_threat_timeline",
        json!({ "threat_id": "thr-beta-9" }),
        &cross_mock,
    )
    .await;
    assert_eq!(tl_blk.status, "blocked");
    assert!(!tl_blk
        .result_json
        .to_string()
        .contains("BETA_SECRET_THREAT"));

    // Global scope must exclude tenant-specific rows
    let global = s1_params("channel", "ch_global", "global", true);
    let g_agents = run_s1(&global, "s1_list_agents", json!({}), &cross_mock).await;
    assert_eq!(g_agents.status, "ok");
    assert_eq!(g_agents.result_json["count"], 0);
}

#[tokio::test]
async fn validation_unconfigured_error_scrubbing_and_dual_chat_parity() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("s1_tools.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let cfg = ChatToolConfig::default();

    for scope in [("channel", "ch_s1"), ("queue", "alert_s1")] {
        let p = s1_params(scope.0, scope.1, "tenant-alpha", false);
        for bad_q in [
            "   ",
            "SrcProcName = 'cmd.exe'\n",
            "SrcProcName\u{202E}='a'",
            &"x".repeat(4097),
        ] {
            let out = execute_native_tool(
                &engine,
                &ks,
                &p,
                &cfg,
                "s1_dv_query",
                &json!({ "query": bad_q }),
            )
            .await;
            assert_eq!(out.status, "blocked");
        }
        let uncfg = execute_native_tool(&engine, &ks, &p, &cfg, "s1_list_agents", &json!({})).await;
        assert_eq!(uncfg.status, "error");
        assert!(uncfg
            .summary
            .to_ascii_lowercase()
            .contains("not configured"));
    }

    // Error scrubbing from upstream mock
    let err_mock = MockJsonTransport::new();
    err_mock.set_handler(|_| Ok(TransportResponse::new(500, format!("boom token={S1_TOK}"))));
    let p_cfg = s1_params("channel", "ch_s1", "tenant-alpha", true);
    let err_out = run_s1(&p_cfg, "s1_list_agents", json!({}), &err_mock).await;
    assert_eq!(err_out.status, "error");
    assert!(!err_out.summary.contains(S1_TOK));
    assert!(!err_out.result_json.to_string().contains(S1_TOK));

    let logs = audit_repo::list_audit_logs(&engine.pool, 50).await.unwrap();
    assert!(logs.iter().all(|l| !l.detail.contains(S1_TOK)));
}
