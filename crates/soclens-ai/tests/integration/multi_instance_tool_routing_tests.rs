use super::top25_support::base_params;
use chrono::Utc;
use serde_json::json;
use soclens_ai::orchestrator::{ChatTurnParams, KillSwitchController};
use soclens_ai::tool_exec::{build_native_tool_declarations, execute_s1_tool_with_transport};
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::{TransportRequest, TransportResponse};
use soclens_core::{AlertQueueItem, AlertSource, ChatToolConfig};
use soclens_storage::{queue_repo, StorageEngine};
use tempfile::TempDir;

async fn new_test_storage() -> (TempDir, StorageEngine) {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = StorageEngine::connect_sqlite_with_options(&dir.path().join("test.db"), false)
        .await
        .expect("sqlite");
    (dir, engine)
}

fn mock_s1_transport() -> MockJsonTransport {
    let tx = MockJsonTransport::new();
    tx.set_handler(|req: &TransportRequest| {
        if req.url.contains("/web/api/v2.1/sites") {
            let body = json!({
                "data": {
                    "sites": [{ "id": "site-1", "name": "Global" }]
                }
            });
            return Ok(TransportResponse::new(200, body.to_string()));
        }
        Ok(TransportResponse::new(
            200,
            json!({ "data": [] }).to_string(),
        ))
    });
    tx
}

fn s1_multi_params(
    scope_type: &str,
    scope_id: &str,
    include_primary: bool,
    mssp_enabled: bool,
) -> ChatTurnParams {
    let mut params = base_params(scope_type, scope_id, "thr_1");
    params.tenant_id = "global".to_string();
    params
        .settings
        .custom_fields
        .insert("s1_enabled".into(), "true".into());
    if include_primary {
        params.settings.s1_base_url = "https://primary.s1.example.com".into();
        params
            .secrets
            .insert("s1_api_token".into(), "tok-primary-secret".into());
    }
    let instances_json = json!([
        {
            "id": "mssp-eu",
            "name": "MSSP EU",
            "enabled": mssp_enabled,
            "settings": { "s1_console_url": "https://eu.s1.example.com" }
        },
        {
            "id": "lab-us",
            "name": "Lab US",
            "enabled": true,
            "settings": { "s1_console_url": "https://lab.s1.example.com" }
        }
    ])
    .to_string();
    params
        .settings
        .custom_fields
        .insert("sentinelone_instances_json".into(), instances_json);
    params.secrets.insert(
        "sentinelone_instance_mssp-eu_s1_api_token".into(),
        "tok-mssp-eu-secret".into(),
    );
    params.secrets.insert(
        "sentinelone_instance_lab-us_s1_api_token".into(),
        "tok-lab-us-secret".into(),
    );
    params
}

#[test]
fn test_ai_tool_declarations_include_instance_id_for_multi_instance_integrations() {
    let params = s1_multi_params("channel", "ch_1", true, true);
    let decls = build_native_tool_declarations(&params, &ChatToolConfig::default());
    for tool in ["s1_list_threats", "s1_dv_query"] {
        let found = decls
            .iter()
            .find(|d| d.get("name").and_then(|v| v.as_str()) == Some(tool))
            .unwrap_or_else(|| panic!("missing declaration for {tool}"));
        assert!(
            found["parameters"]["properties"]
                .get("instance_id")
                .is_some(),
            "tool {tool} must expose optional instance_id parameter"
        );
    }
    let local_found = decls
        .iter()
        .find(|d| d.get("name").and_then(|v| v.as_str()) == Some("local_search_alerts_history"))
        .expect("local tool declaration");
    assert!(
        local_found["parameters"]["properties"]
            .get("instance_id")
            .is_none(),
        "local tools must not have instance_id injected"
    );
}

#[tokio::test]
async fn test_ai_tool_rejects_unknown_or_disabled_instance_id() {
    let (_tmp, storage) = new_test_storage().await;
    let ks = KillSwitchController::default();
    let cfg = ChatToolConfig::default();
    let tx = mock_s1_transport();

    // 1. Unknown explicit instance_id -> blocked, zero HTTP calls
    let params = s1_multi_params("channel", "ch_1", true, true);
    let out = execute_s1_tool_with_transport(
        &storage,
        &ks,
        &params,
        &cfg,
        "s1_list_threats",
        &json!({ "instance_id": "unknown-evil" }),
        &tx,
    )
    .await;
    assert_eq!(out.status, "blocked");
    assert!(tx.recorded_requests().is_empty());

    // 2. Disabled explicit instance_id -> blocked, zero HTTP calls
    let params_dis = s1_multi_params("channel", "ch_1", true, false);
    let out_dis = execute_s1_tool_with_transport(
        &storage,
        &ks,
        &params_dis,
        &cfg,
        "s1_list_threats",
        &json!({ "instance_id": "mssp-eu" }),
        &tx,
    )
    .await;
    assert_eq!(out_dis.status, "blocked");
    assert!(tx.recorded_requests().is_empty());

    // 3. Channel scope with no primary ("default") and 2 enabled named instances, omitting instance_id -> fail closed listing slugs (T-07)
    let params_ambig = s1_multi_params("channel", "ch_1", false, true);
    let out_ambig = execute_s1_tool_with_transport(
        &storage,
        &ks,
        &params_ambig,
        &cfg,
        "s1_list_threats",
        &json!({}),
        &tx,
    )
    .await;
    assert_eq!(out_ambig.status, "blocked");
    let err_text = out_ambig.result_json.to_string();
    assert!(err_text.contains("mssp-eu") && err_text.contains("lab-us"));
    assert!(tx.recorded_requests().is_empty());
}

#[tokio::test]
async fn test_ai_tool_queue_scope_binds_strictly_to_alert_instance_id() {
    let (_tmp, storage) = new_test_storage().await;
    let ks = KillSwitchController::default();
    let cfg = ChatToolConfig::default();
    let now = Utc::now();

    let alert = AlertQueueItem {
        id: "s1_mssp-eu_threat-42".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SentinelOne,
        external_id: "threat-42".into(),
        title: "Suspicious binary".into(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        assignee: String::new(),
        tenant_id: "global".into(),
        entities: vec![],
        summary: "Test".into(),
        raw_json: json!({ "soclens_instance_id": "mssp-eu" }),
        occurred_at: now,
        updated_at: now,
        unread: true,
        source_label: "SentinelOne · MSSP EU".into(),
        source_category: "edr".into(),
        ai_triage: None,
        evidence: None,
        closeout_note: String::new(),
        closed_at: None,
        closed_by: None,
        fingerprint: "fp-42".into(),
        status_label: "New".into(),
        disposition_label: String::new(),
        instance_id: "mssp-eu".into(),
        instance_name: "MSSP EU".into(),
        notes: vec![],
    };
    queue_repo::upsert_queue_item(&storage.pool, &alert)
        .await
        .expect("insert alert");

    // 1. Omitting instance_id in queue scope routes strictly to mssp-eu (NOT primary)
    let tx = mock_s1_transport();
    let params = s1_multi_params("queue", "s1_mssp-eu_threat-42", true, true);
    let out = execute_s1_tool_with_transport(
        &storage,
        &ks,
        &params,
        &cfg,
        "s1_list_threats",
        &json!({}),
        &tx,
    )
    .await;
    assert_eq!(out.status, "ok", "unexpected failure: {}", out.summary);
    let reqs = tx.recorded_requests();
    assert!(!reqs.is_empty());
    for req in &reqs {
        assert!(req.url.starts_with("https://eu.s1.example.com/"));
    }

    // 2. When mssp-eu is disabled, queue scope fails closed and NEVER falls back to primary
    let tx_dis = mock_s1_transport();
    let params_dis = s1_multi_params("queue", "s1_mssp-eu_threat-42", true, false);
    let out_dis = execute_s1_tool_with_transport(
        &storage,
        &ks,
        &params_dis,
        &cfg,
        "s1_list_threats",
        &json!({}),
        &tx_dis,
    )
    .await;
    assert_eq!(out_dis.status, "blocked");
    assert!(tx_dis.recorded_requests().is_empty());
}
