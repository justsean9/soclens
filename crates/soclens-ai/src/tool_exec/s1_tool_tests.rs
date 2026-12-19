use super::super::{
    build_native_tool_declarations, execute_native_tool, execute_s1_tool_with_transport,
    execute_s1_tool_with_transport_and_site_map, ToolExecutionOutput, MAX_TOOL_JSON_BYTES,
};
use super::{execute_s1_tool, resolve_s1_tenant_site_ids_with_map, s1_connector};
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
    settings
        .custom_fields
        .insert("sentinelone_enabled".into(), "true".into());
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
        ..Default::default()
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
            let all_threats = vec![
                json!({
                    "id": "thr-alpha-1",
                    "agentRealtimeInfo": { "siteId": "site-alpha", "siteName": "Alpha HQ", "agentComputerName": "wks-alpha-01.ad.sim-corp.test" },
                    "threatInfo": { "threatName": "Alpha Malware", "confidenceLevel": "malicious", "incidentStatus": "unresolved", "createdAt": "2026-12-10T10:00:00Z" }
                }),
                json!({
                    "id": "thr-alpha-cloud-1",
                    "agentRealtimeInfo": { "siteId": "site-alpha", "siteName": "Alpha HQ", "agentComputerName": "k8s-node-alpha-01.sim-corp.test", "agentMachineType": "kubernetes pod" },
                    "kubernetesInfo": { "cluster": "prod-eks", "namespace": "payments", "pod": "api-7f8b" },
                    "threatInfo": { "threatName": "Suspicious Container Escape", "confidenceLevel": "malicious", "incidentStatus": "unresolved", "createdAt": "2026-12-10T10:02:00Z" }
                }),
                json!({
                    "id": "thr-alpha-cloud-2",
                    "agentRealtimeInfo": { "siteId": "site-alpha", "siteName": "Alpha HQ", "agentComputerName": "srv-cwpp-01.sim-corp.test" },
                    "agentDetectionInfo": { "cloudProviders": { "AWS": { "accountId": "111122223333" } } },
                    "containerInfo": { "id": "ctr-123", "name": "worker" },
                    "threatInfo": { "threatName": "Cloud Workload Crypto Miner", "confidenceLevel": "suspicious", "incidentStatus": "unresolved", "createdAt": "2026-12-10T10:03:00Z" }
                }),
                json!({
                    "id": "thr-beta-9",
                    "agentRealtimeInfo": { "siteId": "site-beta", "siteName": "Beta HQ", "agentComputerName": "BETA_SECRET_HOST" },
                    "kubernetesInfo": { "cluster": "beta-aks", "namespace": "default", "pod": "beta-pod" },
                    "threatInfo": { "threatName": "BETA_SECRET_THREAT", "confidenceLevel": "malicious", "incidentStatus": "unresolved", "createdAt": "2026-12-10T10:01:00Z" }
                }),
            ];
            let filtered: Vec<Value> = all_threats
                .into_iter()
                .filter(|row| {
                    let id_ok = match qv(req, "ids") {
                        Some(csv) => csv
                            .split(',')
                            .any(|wanted| row.get("id").and_then(Value::as_str) == Some(wanted)),
                        None => true,
                    };
                    id_ok
                })
                .collect();
            return json_ok(json!({ "data": filtered }));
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

async fn run_s1_direct(
    params: &ChatTurnParams,
    tool: &str,
    args: Value,
    mock: &MockJsonTransport,
) -> ToolExecutionOutput {
    execute_s1_tool(params, tool, &args, &HashMap::new(), Some(mock)).await
}

#[tokio::test]
async fn all_7_s1_tools_enforce_tenant_scoping_cloud_filtering_and_full_native_pipeline() {
    // Exercises LOW-4 (full execute_native_tool_inner pipeline: wrap_untrusted_tool_json,
    // 12 KiB truncation cap, record_tool_audit) AND MEDIUM-8 (s1_list_cloud_alerts filtering).
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("s1_pipeline.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let cfg = ChatToolConfig::default();
    let mock = build_multi_tenant_s1_mock();
    let params = s1_params("channel", "ch_hunt", "tenant-alpha", true);

    let dv = execute_s1_tool_with_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "s1_dv_query",
        &json!({ "query": "SrcProcName = 'powershell.exe'", "limit": 500 }),
        &mock,
    )
    .await;
    assert_eq!(dv.status, "ok");
    assert_eq!(dv.result_json["tool"], "s1_dv_query");
    assert!(dv.result_json["_untrusted_data_notice"].is_string());
    assert_eq!(dv.result_json["data"]["count"], 1);
    assert!(!dv.result_json.to_string().contains("SECRET_BETA_PROC"));
    assert!(!dv.result_json.to_string().contains(S1_TOK));
    let dv_events_req = mock
        .recorded_requests()
        .into_iter()
        .find(|r| r.url.ends_with("/dv/events"))
        .unwrap();
    assert_eq!(qv(&dv_events_req, "limit"), Some("100"));

    let agents = execute_s1_tool_with_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "s1_list_agents",
        &json!({ "query": "wks" }),
        &mock,
    )
    .await;
    assert_eq!(agents.status, "ok");
    assert_eq!(agents.result_json["data"]["count"], 1);
    assert!(!agents.result_json.to_string().contains("BETA_SECRET_HOST"));

    let single = execute_s1_tool_with_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "s1_get_agent",
        &json!({ "agent_id": "ag-alpha-1" }),
        &mock,
    )
    .await;
    assert_eq!(single.status, "ok");
    assert_eq!(single.result_json["data"]["count"], 1);
    assert_eq!(single.result_json["data"]["agent"]["id"], "ag-alpha-1");
    assert!(!single.result_json.to_string().contains("BETA_SECRET_HOST"));

    let acts = execute_s1_tool_with_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "s1_list_activities",
        &json!({ "threat_id": "thr-alpha-1" }),
        &mock,
    )
    .await;
    assert_eq!(acts.status, "ok");
    assert_eq!(acts.result_json["data"]["count"], 1);
    assert!(!acts.result_json.to_string().contains("BETA_SECRET_ACT"));

    let timeline = execute_s1_tool_with_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "s1_get_threat_timeline",
        &json!({ "threat_id": "thr-alpha-1" }),
        &mock,
    )
    .await;
    assert_eq!(timeline.status, "ok");
    assert_eq!(timeline.result_json["data"]["count"], 3);
    assert_eq!(
        timeline.result_json["data"]["threats"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        timeline.result_json["data"]["activities"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        timeline.result_json["data"]["notes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!timeline
        .result_json
        .to_string()
        .contains("BETA_SECRET_THREAT"));

    // MEDIUM-8: s1_list_cloud_alerts returns ONLY cloud/CWPP/K8s/container alerts for tenant-alpha,
    // excluding general endpoint malware ("Alpha Malware") AND tenant-beta cloud alerts.
    let cloud = execute_s1_tool_with_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "s1_list_cloud_alerts",
        &json!({ "limit": 10 }),
        &mock,
    )
    .await;
    assert_eq!(cloud.status, "ok");
    assert_eq!(cloud.result_json["data"]["count"], 2);
    let cloud_str = cloud.result_json.to_string();
    assert!(cloud_str.contains("thr-alpha-cloud-1"));
    assert!(cloud_str.contains("thr-alpha-cloud-2"));
    assert!(
        !cloud_str.contains("Alpha Malware"),
        "general endpoint threats must NOT leak into s1_list_cloud_alerts"
    );
    assert!(!cloud_str.contains("BETA_SECRET_THREAT"));

    // General s1_list_threats still returns all 3 tenant-alpha threats (including Alpha Malware)
    let threats = execute_s1_tool_with_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "s1_list_threats",
        &json!({ "limit": 10 }),
        &mock,
    )
    .await;
    assert_eq!(threats.status, "ok");
    assert_eq!(threats.result_json["data"]["count"], 3);
    assert!(threats.result_json.to_string().contains("Alpha Malware"));
    assert!(!threats
        .result_json
        .to_string()
        .contains("BETA_SECRET_THREAT"));

    // LOW-4: Verify record_tool_audit recorded all 7 happy-path S1 tool calls with no secret leak
    let logs = audit_repo::list_audit_logs(&engine.pool, 50).await.unwrap();
    assert!(
        logs.len() >= 7,
        "expected >= 7 audit rows, got {}",
        logs.len()
    );
    assert!(logs
        .iter()
        .any(|l| l.target.contains("s1_dv_query") && l.status == "ok"));
    assert!(logs
        .iter()
        .any(|l| l.target.contains("s1_list_cloud_alerts") && l.status == "ok"));
    assert!(logs.iter().all(|l| !l.detail.contains(S1_TOK)));

    // LOW-4: Verify 12 KiB truncation cap via execute_native_tool_inner on oversized S1 response
    let big_mock = MockJsonTransport::new();
    big_mock.set_handler(|req| {
        if req.url.ends_with("/sites") {
            return json_ok(json!({ "data": { "sites": [{ "id": "site-alpha", "name": "Alpha HQ", "tenant_id": "tenant-alpha" }] } }));
        }
        if req.url.ends_with("/dv/init-query") {
            return json_ok(json!({ "data": { "queryId": "dv-big" } }));
        }
        if req.url.ends_with("/dv/query-status") {
            return json_ok(json!({ "data": { "responseState": "FINISHED", "progressStatus": 100 } }));
        }
        if req.url.ends_with("/dv/events") {
            let big_blob = "A".repeat(20_000);
            return json_ok(json!({ "data": [{ "siteId": "site-alpha", "payload": big_blob }] }));
        }
        Err(ConnectorError::Http(format!("Unexpected: {}", req.url)))
    });
    let big_out = execute_s1_tool_with_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "s1_dv_query",
        &json!({ "query": "SrcProcName = 'cmd.exe'" }),
        &big_mock,
    )
    .await;
    assert_eq!(big_out.status, "ok");
    assert_eq!(big_out.result_json["data"]["truncated"], true);
    let preview = big_out.result_json["data"]["preview"]
        .as_str()
        .expect("truncated preview string");
    assert!(preview.len() <= MAX_TOOL_JSON_BYTES);
}

#[tokio::test]
async fn zero_matching_sites_for_specific_tenant_fails_closed_without_unscoped_queries() {
    let mock = build_multi_tenant_s1_mock();
    let params = s1_params("channel", "ch_hunt", "tenant-gamma", true);

    let conn = s1_connector(&params).unwrap();
    let scope = resolve_s1_tenant_site_ids_with_map(&conn, "tenant-gamma", &HashMap::new(), &mock)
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
        ("s1_list_cloud_alerts", json!({})),
        (
            "s1_get_threat_timeline",
            json!({ "threat_id": "thr-alpha-1" }),
        ),
    ] {
        let out = run_s1_direct(&params, tool, args, &mock).await;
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
async fn cross_tenant_direct_lookup_blocks_and_never_requests_beta_threat_notes() {
    // HIGH-1: Mock HONORS `siteIds` and `ids` on `/threats` (just like the real S1 API!),
    // returning `data: []` when tenant-alpha queries `ids=thr-beta-9&siteIds=site-alpha`.
    let strict_mock = MockJsonTransport::new();
    strict_mock.set_handler(|req| {
        if req.url.ends_with("/sites") {
            return json_ok(json!({ "data": { "sites": [{ "id": "site-alpha", "name": "Alpha", "tenant_id": "tenant-alpha" }, { "id": "site-beta", "name": "Beta", "tenant_id": "tenant-beta" }] } }));
        }
        if req.url.ends_with("/agents") {
            return json_ok(json!({ "data": [{ "id": "ag-beta-9", "computerName": "BETA_SECRET_HOST", "siteId": "site-beta", "siteName": "Beta" }] }));
        }
        if req.url.ends_with("/threats") {
            let site_filter = qv(req, "siteIds").unwrap_or("");
            let id_filter = qv(req, "ids").unwrap_or("");
            let beta_row = json!({
                "id": "thr-beta-9",
                "agentRealtimeInfo": { "siteId": "site-beta", "siteName": "Beta" },
                "threatInfo": { "threatName": "BETA_SECRET_THREAT" }
            });
            let matches_site = site_filter.is_empty()
                || site_filter.split(',').any(|s| s == "site-beta");
            let matches_id = id_filter.is_empty()
                || id_filter.split(',').any(|id| id == "thr-beta-9");
            let data = if matches_site && matches_id {
                vec![beta_row]
            } else {
                vec![]
            };
            return json_ok(json!({ "data": data }));
        }
        if req.url.ends_with("/threats/thr-beta-9/notes") {
            return json_ok(json!({ "data": [{ "id": "n-beta", "text": "BETA_CONFIDENTIAL_NOTE" }] }));
        }
        json_ok(json!({ "data": [] }))
    });

    let alpha = s1_params("queue", "alert_1", "tenant-alpha", true);
    let ag_blk = run_s1_direct(
        &alpha,
        "s1_get_agent",
        json!({ "agent_id": "ag-beta-9" }),
        &strict_mock,
    )
    .await;
    assert_eq!(ag_blk.status, "blocked");
    assert!(!ag_blk.result_json.to_string().contains("BETA_SECRET_HOST"));

    let tl_blk = run_s1_direct(
        &alpha,
        "s1_get_threat_timeline",
        json!({ "threat_id": "thr-beta-9" }),
        &strict_mock,
    )
    .await;
    assert_eq!(tl_blk.status, "blocked");
    assert!(!tl_blk
        .result_json
        .to_string()
        .contains("BETA_SECRET_THREAT"));
    assert!(!tl_blk
        .result_json
        .to_string()
        .contains("BETA_CONFIDENTIAL_NOTE"));

    let recorded = strict_mock.recorded_requests();
    let threats_req = recorded
        .iter()
        .find(|r| r.url.ends_with("/threats"))
        .expect("threats query must be issued");
    assert_eq!(qv(threats_req, "ids"), Some("thr-beta-9"));
    assert_eq!(qv(threats_req, "siteIds"), Some("site-alpha"));
    assert!(
        !recorded
            .iter()
            .any(|r| r.url.contains("/threats/thr-beta-9/notes")),
        "IDOR regression: /threats/thr-beta-9/notes must NEVER be requested for tenant-alpha"
    );
    assert!(
        !recorded.iter().any(|r| r.url.ends_with("/activities")),
        "activities must not be fetched when threat_id is unauthorized"
    );

    // Global scope must exclude tenant-specific rows
    let global = s1_params("channel", "ch_global", "global", true);
    let g_agents = run_s1_direct(&global, "s1_list_agents", json!({}), &strict_mock).await;
    assert_eq!(g_agents.status, "ok");
    assert_eq!(g_agents.result_json["count"], 0);
}

#[tokio::test]
async fn db_site_mappings_override_upstream_site_names_and_tenant_id_in_ai_tools() {
    // HIGH-5: Authoritative DB site mappings (`public.s1_site_mappings`) take precedence
    // over opaque/spoofed upstream site names and `/tenant_id`.
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("s1_dbmap.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let cfg = ChatToolConfig::default();

    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        if req.url.ends_with("/sites") {
            return json_ok(json!({
                "data": {
                    "sites": [
                        { "id": "site-real-1", "name": "Acme Corp US-East", "accountName": "HoldCo" },
                        { "id": "site-spoof-2", "name": "tenant-alpha", "accountName": "tenant-alpha", "tenant_id": "tenant-alpha" }
                    ]
                }
            }));
        }
        if req.url.ends_with("/threats") {
            return json_ok(json!({
                "data": [
                    {
                        "id": "thr-real-1",
                        "agentRealtimeInfo": { "siteId": "site-real-1", "siteName": "Acme Corp US-East" },
                        "threatInfo": { "threatName": "Legit Alpha Threat", "confidenceLevel": "malicious" }
                    },
                    {
                        "id": "thr-spoof-2",
                        "agentRealtimeInfo": { "siteId": "site-spoof-2", "siteName": "tenant-alpha" },
                        "threatInfo": { "threatName": "SPOOFED_BETA_THREAT", "confidenceLevel": "malicious" }
                    }
                ]
            }));
        }
        if req.url.ends_with("/agents") {
            return json_ok(json!({
                "data": [
                    { "id": "ag-real-1", "computerName": "wks-acme-01.sim-corp.test", "siteId": "site-real-1", "siteName": "Acme Corp US-East" },
                    { "id": "ag-spoof-2", "computerName": "SPOOFED_BETA_HOST", "siteId": "site-spoof-2", "siteName": "tenant-alpha", "tenant_id": "tenant-alpha" }
                ]
            }));
        }
        Err(ConnectorError::Http(format!("Unexpected: {}", req.url)))
    });

    let db_map = HashMap::from([
        ("site-real-1".into(), "tenant-alpha".into()),
        ("Acme Corp US-East".into(), "tenant-alpha".into()),
        ("site-spoof-2".into(), "tenant-beta".into()),
    ]);
    let alpha = s1_params("channel", "ch_hunt", "tenant-alpha", true);

    let threats = execute_s1_tool_with_transport_and_site_map(
        &engine,
        &ks,
        &alpha,
        &cfg,
        "s1_list_threats",
        &json!({ "limit": 10 }),
        (&mock, &db_map),
    )
    .await;
    assert_eq!(threats.status, "ok");
    assert_eq!(threats.result_json["data"]["count"], 1);
    assert!(threats
        .result_json
        .to_string()
        .contains("Legit Alpha Threat"));
    assert!(!threats
        .result_json
        .to_string()
        .contains("SPOOFED_BETA_THREAT"));

    let agents = execute_s1_tool_with_transport_and_site_map(
        &engine,
        &ks,
        &alpha,
        &cfg,
        "s1_list_agents",
        &json!({}),
        (&mock, &db_map),
    )
    .await;
    assert_eq!(agents.status, "ok");
    assert_eq!(agents.result_json["data"]["count"], 1);
    assert!(agents.result_json.to_string().contains("wks-acme-01"));
    assert!(!agents.result_json.to_string().contains("SPOOFED_BETA_HOST"));
}

#[tokio::test]
async fn dv_date_validation_declarations_unconfigured_error_scrubbing_and_dual_chat_parity() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("s1_tools.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let cfg = ChatToolConfig::default();

    // MEDIUM-4: Verify schema declarations expose threat_id and from_date/to_date
    let p_decl = s1_params("channel", "ch_s1", "tenant-alpha", true);
    let decls = build_native_tool_declarations(&p_decl, &cfg);
    let dv_decl = decls
        .iter()
        .find(|d| d["name"] == "s1_dv_query")
        .expect("s1_dv_query declaration");
    assert!(dv_decl["parameters"]["properties"]["from_date"].is_object());
    assert!(dv_decl["parameters"]["properties"]["to_date"].is_object());
    let tl_decl = decls
        .iter()
        .find(|d| d["name"] == "s1_get_threat_timeline")
        .expect("s1_get_threat_timeline declaration");
    assert!(tl_decl["parameters"]["properties"]["threat_id"].is_object());

    // MEDIUM-4: Invalid DV date formats, inverted range, and > 30 day span blocked before HTTP
    let untouched_mock = MockJsonTransport::new();
    for bad_args in [
        json!({ "query": "SrcProcName = 'cmd.exe'", "from_date": "2026-12-01" }),
        json!({ "query": "SrcProcName = 'cmd.exe'", "to_date": "not-rfc3339" }),
        json!({ "query": "SrcProcName = 'cmd.exe'", "from_date": "2026-12-11T00:00:00Z", "to_date": "2026-12-10T00:00:00Z" }),
        json!({ "query": "SrcProcName = 'cmd.exe'", "from_date": "2026-10-01T00:00:00Z", "to_date": "2026-12-10T00:00:00Z" }),
    ] {
        let out = execute_s1_tool_with_transport(
            &engine,
            &ks,
            &p_decl,
            &cfg,
            "s1_dv_query",
            &bad_args,
            &untouched_mock,
        )
        .await;
        assert_eq!(out.status, "blocked", "expected blocked for {bad_args}");
    }
    assert!(untouched_mock.recorded_requests().is_empty());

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
    let err_out = execute_s1_tool_with_transport(
        &engine,
        &ks,
        &p_cfg,
        &cfg,
        "s1_list_agents",
        &json!({}),
        &err_mock,
    )
    .await;
    assert_eq!(err_out.status, "error");
    assert!(!err_out.summary.contains(S1_TOK));
    assert!(!err_out.result_json.to_string().contains(S1_TOK));

    let logs = audit_repo::list_audit_logs(&engine.pool, 50).await.unwrap();
    assert!(logs.iter().all(|l| !l.detail.contains(S1_TOK)));
}

#[tokio::test]
async fn s1_dv_query_swarm_bisects_on_timeout_and_propagates_bisection_window() {
    use chrono::DateTime;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("s1_bisect.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let cfg = ChatToolConfig::default();

    let init_calls = Arc::new(AtomicUsize::new(0));
    let spans: Arc<Mutex<Vec<i64>>> = Arc::new(Mutex::new(Vec::new()));
    let init_c = Arc::clone(&init_calls);
    let spans_c = Arc::clone(&spans);

    let mock = MockJsonTransport::new();
    mock.set_handler(move |req| {
        if req.url.ends_with("/web/api/v2.1/sites") {
            return json_ok(json!({
                "data": {
                    "sites": [
                        { "id": "site-alpha", "name": "Alpha HQ", "tenant_id": "tenant-alpha" },
                        { "id": "site-beta", "name": "Beta HQ", "tenant_id": "tenant-beta" }
                    ]
                }
            }));
        }
        if req.method == HttpMethod::Post && req.url.ends_with("/web/api/v2.1/dv/init-query") {
            if let Some(TransportBody::Json(body)) = &req.body {
                let from =
                    DateTime::parse_from_rfc3339(body["fromDate"].as_str().unwrap()).unwrap();
                let to = DateTime::parse_from_rfc3339(body["toDate"].as_str().unwrap()).unwrap();
                spans_c.lock().unwrap().push((to - from).num_seconds());
            }
            let idx = init_c.fetch_add(1, Ordering::SeqCst) + 1;
            return json_ok(json!({ "data": { "queryId": format!("dv-bisect-{idx}") } }));
        }
        if req.url.ends_with("/web/api/v2.1/dv/query-status") {
            if qv(req, "queryId") == Some("dv-bisect-1") {
                return json_ok(json!({
                    "data": { "responseState": "TIMED_OUT", "progressStatus": 50 }
                }));
            }
            return json_ok(json!({
                "data": { "responseState": "FINISHED", "progressStatus": 100 }
            }));
        }
        if req.url.ends_with("/web/api/v2.1/dv/events") {
            return json_ok(json!({
                "data": [
                    { "siteId": "site-alpha", "srcProcName": "cmd.exe" },
                    { "siteId": "site-beta", "srcProcName": "BETA_LEAK_PROC" }
                ]
            }));
        }
        Err(ConnectorError::Http(format!("Unexpected: {}", req.url)))
    });

    let mut params = s1_params("channel", "ch_swarm", "tenant-alpha", true);
    params.is_swarm_worker = true;

    let out = execute_s1_tool_with_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "s1_dv_query",
        &json!({
            "query": "SrcProcName = 'cmd.exe'",
            "from_date": "2026-12-01T00:00:00Z",
            "to_date": "2026-12-08T00:00:00Z"
        }),
        &mock,
    )
    .await;
    assert_eq!(out.status, "ok");
    assert_eq!(out.bisection_window.as_deref(), Some("7d -> 24h"));
    assert_eq!(out.result_json["data"]["count"], 1);
    assert!(!out.result_json.to_string().contains("BETA_LEAK_PROC"));
    assert_eq!(*spans.lock().unwrap(), vec![7 * 86_400, 86_400]);

    // Non-bisected query leaves bisection_window as None.
    let direct_out = execute_s1_tool_with_transport(
        &engine,
        &ks,
        &params,
        &cfg,
        "s1_dv_query",
        &json!({
            "query": "SrcProcName = 'cmd.exe'",
            "from_date": "2026-12-07T00:00:00Z",
            "to_date": "2026-12-08T00:00:00Z"
        }),
        &mock,
    )
    .await;
    assert_eq!(direct_out.status, "ok");
    assert_eq!(direct_out.bisection_window, None);
}
