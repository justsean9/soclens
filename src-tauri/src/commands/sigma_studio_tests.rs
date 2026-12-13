//! Integration, IPC contract, and RBAC tests for Sigma Studio Tauri commands.

use crate::commands::admin_settings::{
    delete_admin_controlled_setting_inner, upsert_admin_controlled_setting_inner,
};
use crate::commands::rbac::{is_privileged_setting_key, CallerRole};
use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
use crate::commands::settings_store::save_structured_settings_inner;
use crate::commands::sigma_studio::{
    available_sigma_pipelines, sigma_transpile_inner, sigma_validate_live_with_transport,
    sigma_validation_targets_with_transport, SigmaTranspileResponse,
};
use crate::commands::sigma_studio_config::{
    lk_tx, resolve_loki_target_config, resolve_loki_target_config_with,
    resolve_splunk_target_config_with, sp_tx,
};
use crate::hydration::rehydrate_state_from_storage;
use crate::state::AppState;
use serde_json::{json, Value};
use sigma_studio::Dialect;
use soclens_connectors::sigma_validation::{
    LokiValidationConfig, SigmaLiveTarget, SigmaLiveValidationResult, SigmaValidationTargetStatus,
    SplunkValidationConfig,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{
    HttpJsonTransport, HttpMethod, TransportRequest, TransportResponse,
};
use soclens_connectors::ConnectorError;
use soclens_core::ConnectorSettings;
use soclens_storage::audit_repo;
use std::collections::HashMap;
use std::path::PathBuf;
use uuid::Uuid;

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("soclens_{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SAMPLE_RULE: &str = r#"title: Suspicious PowerShell Encoded Command
id: 11111111-2222-3333-4444-555555555555
status: test
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: '-EncodedCommand'
  condition: selection
"#;

async fn live(
    state: &AppState,
    target: SigmaLiveTarget,
    q: &str,
    mock: &MockJsonTransport,
) -> SigmaLiveValidationResult {
    sigma_validate_live_with_transport(state, target, q.into(), None, None, mock)
        .await
        .unwrap()
}

fn set_role(state: &AppState, role: CallerRole) {
    state.rbac.lock().unwrap().role_override = Some(role);
}

#[test]
fn sigma_studio_ipc_json_contract_roundtrips() {
    let dialects: Vec<Dialect> = serde_json::from_value(json!(["spl", "kql", "logql", "s1ql"]))
        .expect("deserialize target dialects");
    assert_eq!(
        dialects,
        vec![Dialect::Spl, Dialect::Kql, Dialect::Logql, Dialect::S1ql]
    );
    let live_targets: Vec<SigmaLiveTarget> =
        serde_json::from_value(json!(["splunk", "loki"])).expect("deserialize live targets");
    assert_eq!(
        live_targets,
        vec![SigmaLiveTarget::Splunk, SigmaLiveTarget::Loki]
    );
}

#[tokio::test]
async fn sigma_studio_commands_allow_verified_analyst_and_fail_closed_on_invalid_identity() {
    let dir = TempDirGuard::new("sigma_rbac");
    let state = AppState::new_for_test(dir.0.clone()).await;
    set_role(&state, CallerRole::Analyst);

    // 1. Verified non-admin analyst can transpile and check read-only validation targets.
    let resp = sigma_transpile_inner(&state, SAMPLE_RULE.into(), vec![Dialect::Spl], None)
        .await
        .expect("verified analyst must be allowed to use Sigma Studio transpiler");
    assert_eq!(resp.results.len(), 1);
    assert!(resp.results[0].query.is_some());

    let mock = MockJsonTransport::new();
    let targets = sigma_validation_targets_with_transport(&state, &mock, &mock)
        .await
        .expect("verified analyst must be allowed to check Sigma validation targets");
    assert_eq!(targets.len(), 2);

    let live_res = sigma_validate_live_with_transport(
        &state,
        SigmaLiveTarget::Splunk,
        "index=main".into(),
        None,
        None,
        &mock,
    )
    .await
    .expect("verified analyst must reach read-only validation handler");
    assert!(!live_res.valid);
    assert!(mock.recorded_requests().is_empty());

    // 2. Fail-closed: reserved `system` or unverified identity is rejected across all 3 commands.
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.os_identity.analyst_id = "system".into();
        rbac.shared_db_mode = true;
        rbac.db_session_user = None;
    }

    let err1 = sigma_transpile_inner(&state, SAMPLE_RULE.into(), vec![Dialect::Spl], None)
        .await
        .unwrap_err();
    assert!(err1.contains("Permission denied"), "got: {err1}");

    let err2 = sigma_validate_live_with_transport(
        &state,
        SigmaLiveTarget::Splunk,
        "index=main".into(),
        None,
        None,
        &mock,
    )
    .await
    .unwrap_err();
    assert!(err2.contains("Permission denied"), "got: {err2}");

    let err3 = sigma_validation_targets_with_transport(&state, &mock, &mock)
        .await
        .unwrap_err();
    assert!(err3.contains("Permission denied"), "got: {err3}");
    assert!(mock.recorded_requests().is_empty());

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(
        logs.iter().filter(|l| l.status == "denied").count() >= 3,
        "expected 3 RBAC/identity denial audit entries"
    );
}

#[tokio::test]
async fn sigma_transpile_admin_contract_pipelines_and_errors() {
    let dir = TempDirGuard::new("sigma_transpile");
    let state = AppState::new_for_test(dir.0.clone()).await;
    set_role(&state, CallerRole::Admin);

    let resp = sigma_transpile_inner(
        &state,
        SAMPLE_RULE.into(),
        vec![
            Dialect::Spl,
            Dialect::Kql,
            Dialect::Logql,
            Dialect::S1ql,
            Dialect::Spl,
        ],
        Some("splunk_windows".into()),
    )
    .await
    .unwrap();
    assert_eq!(
        resp.rule_title.as_deref(),
        Some("Suspicious PowerShell Encoded Command")
    );
    assert_eq!(
        resp.rule_id.as_deref(),
        Some("11111111-2222-3333-4444-555555555555")
    );
    assert_eq!(resp.results.len(), 4);
    for r in &resp.results {
        assert!(
            r.error.is_none(),
            "unexpected error for {:?}: {:?}",
            r.target,
            r.error
        );
        assert!(r.query.as_deref().is_some_and(|q| !q.is_empty()));
    }

    let val: Value = serde_json::to_value(&resp).unwrap();
    let rt: SigmaTranspileResponse = serde_json::from_value(val.clone()).unwrap();
    assert_eq!(rt.results.len(), 4);
    assert_eq!(
        val["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["target"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["spl", "kql", "logql", "s1ql"]
    );
    assert!(val.get("rule_title").is_some() && val.get("rule_id").is_some());

    assert!(available_sigma_pipelines().contains(&"loki_logfmt"));
    let logfmt_resp = sigma_transpile_inner(
        &state,
        SAMPLE_RULE.into(),
        vec![Dialect::Logql],
        Some("loki_logfmt".into()),
    )
    .await
    .unwrap();
    assert!(logfmt_resp.results[0]
        .query
        .as_deref()
        .unwrap()
        .contains("| logfmt |"));

    let bad_pipe = sigma_transpile_inner(
        &state,
        SAMPLE_RULE.into(),
        vec![Dialect::Spl],
        Some("nonexistent_pipeline".into()),
    )
    .await
    .unwrap_err();
    assert!(bad_pipe.contains("Available pipelines"));

    assert!(
        sigma_transpile_inner(&state, "not: [valid".into(), vec![Dialect::Spl], None)
            .await
            .is_err()
    );

    let bad_cmp = "title: BadGt\nlogsource:\n  product: windows\ndetection:\n  sel:\n    EventID|gt: not_a_num\n  condition: sel\n";
    let per_target_err = sigma_transpile_inner(&state, bad_cmp.into(), vec![Dialect::Spl], None)
        .await
        .unwrap();
    assert_eq!(per_target_err.rule_title.as_deref(), Some("BadGt"));
    assert!(per_target_err.results[0].error.is_some());

    let empty_ok = sigma_transpile_inner(&state, SAMPLE_RULE.into(), vec![], None)
        .await
        .unwrap();
    assert!(empty_ok.results.is_empty());
    assert!(
        sigma_transpile_inner(&state, "not: [valid".into(), vec![], None)
            .await
            .is_err()
    );

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "sigma_transpile" && l.status == "ok"));
    assert!(logs
        .iter()
        .any(|l| l.action == "sigma_transpile" && l.status == "error"));
}

#[tokio::test]
async fn sigma_validate_live_and_targets_with_mock_transport() {
    let dir = TempDirGuard::new("sigma_live");
    let state = AppState::new_for_test(dir.0.clone()).await;
    set_role(&state, CallerRole::Admin);
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.splunk_base_url = "https://splunk.example.com:8089".into();
            s.custom_fields.insert(
                "grafana_loki_direct_url".into(),
                "http://127.0.0.1:3100".into(),
            );
            s.custom_fields
                .insert("loki_allow_loopback_http".into(), "true".into());
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            let sec = &mut snap.secrets;
            sec.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("mock-splunk-tok".into()),
            );
        })
        .unwrap();

    let splunk_mock = MockJsonTransport::new();
    splunk_mock.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/server/info"),
        MockResponse::json(200, json!({"entry": [{"content": {"version": "9.2.1"}}]})),
    );
    let loki_mock = MockJsonTransport::new();
    loki_mock.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/ready"),
        MockResponse::Response(TransportResponse::new(200, "ready")),
    );
    let targets = sigma_validation_targets_with_transport(&state, &splunk_mock, &loki_mock)
        .await
        .unwrap();
    assert_eq!(targets.len(), 2);
    assert!(targets[0].configured && targets[0].healthy);
    assert!(targets[1].configured && targets[1].healthy);
    let targets_val: Value = serde_json::to_value(&targets).unwrap();
    let _: Vec<SigmaValidationTargetStatus> = serde_json::from_value(targets_val.clone()).unwrap();
    assert_eq!(targets_val[0]["target"], "splunk");
    assert_eq!(targets_val[1]["target"], "loki");
    assert!(targets_val[0].get("label").is_some() && targets_val[0].get("endpoint").is_some());

    splunk_mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/search/parser"),
        MockResponse::json(200, json!({"messages": []})),
    );
    splunk_mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/search/jobs/oneshot"),
        MockResponse::json(
            200,
            json!({"results": [{"_raw": "powershell.exe -EncodedCommand ZQBjAGgAbwA="}]}),
        ),
    );
    let splunk_res = sigma_validate_live_with_transport(
        &state,
        SigmaLiveTarget::Splunk,
        "index=main -EncodedCommand".into(),
        None,
        None,
        &splunk_mock,
    )
    .await
    .unwrap();
    assert!(splunk_res.valid && splunk_res.syntax_ok);
    assert_eq!(splunk_res.match_count, Some(1));
    let sp_json: Value = serde_json::to_value(&splunk_res).unwrap();
    let _: SigmaLiveValidationResult = serde_json::from_value(sp_json.clone()).unwrap();
    for key in [
        "target",
        "valid",
        "syntax_ok",
        "execution_ms",
        "match_count",
        "sample_events",
        "diagnostics",
        "error",
    ] {
        assert!(sp_json.get(key).is_some(), "missing field {key}");
    }

    loki_mock.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/loki/api/v1/query_range"),
        MockResponse::json(
            200,
            json!({
                "status": "success",
                "data": {
                    "resultType": "streams",
                    "result": [{
                        "stream": {"job": "sysmon"},
                        "values": [["1700000000000000000", "powershell.exe"]]
                    }]
                }
            }),
        ),
    );
    let loki_res = sigma_validate_live_with_transport(
        &state,
        SigmaLiveTarget::Loki,
        r#"{job="sysmon"} |= "powershell.exe""#.into(),
        Some("-15m".into()),
        Some("now".into()),
        &loki_mock,
    )
    .await
    .unwrap();
    assert!(loki_res.valid && loki_res.syntax_ok);
    assert_eq!(loki_res.match_count, Some(1));
    let logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "sigma_validation_targets" && l.status == "ok"));
    assert!(
        logs.iter()
            .filter(|l| l.action == "sigma_validate_live" && l.status == "ok")
            .count()
            >= 2
    );
}

#[tokio::test]
async fn sigma_validate_live_negative_paths_origin_isolation_and_redacted_audits() {
    let dir = TempDirGuard::new("sigma_neg");
    let state = AppState::new_for_test(dir.0.clone()).await;
    set_role(&state, CallerRole::Admin);
    let mock = MockJsonTransport::new();

    let uncfg = sigma_validation_targets_with_transport(&state, &mock, &mock)
        .await
        .unwrap();
    assert!(!uncfg[0].configured && !uncfg[1].configured);
    assert!(
        !live(&state, SigmaLiveTarget::Splunk, "index=main", &mock)
            .await
            .valid
    );
    assert!(
        sigma_transpile_inner(&state, "title: x\u{202E}".into(), vec![Dialect::Spl], None)
            .await
            .is_err()
    );

    for val in [None, Some("false")] {
        state
            .update_snapshot(|snap| {
                let s = &mut snap.settings;
                s.custom_fields.insert(
                    "grafana_loki_direct_url".into(),
                    "http://127.0.0.1:3100".into(),
                );
                match val {
                    Some(v) => {
                        s.custom_fields
                            .insert("loki_allow_loopback_http".into(), v.into());
                    }
                    None => {
                        s.custom_fields.remove("loki_allow_loopback_http");
                    }
                }
            })
            .unwrap();
        let blk = live(&state, SigmaLiveTarget::Loki, r#"{job="sysmon"}"#, &mock).await;
        assert!(!blk.valid && mock.recorded_requests().is_empty());
    }

    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.splunk_base_url = "https://splunk.example.com:8089".into();
            s.custom_fields.insert(
                "grafana_base_url".into(),
                "https://grafana.example.com".into(),
            );
            s.custom_fields.insert(
                "grafana_loki_direct_url".into(),
                "https://loki-other.example.com".into(),
            );
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            let sec = &mut snap.secrets;
            sec.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("mock-sp-secret-0001".into()),
            );
            sec.insert(
                "grafana_api_token".into(),
                zeroize::Zeroizing::new("glsa_mock_graf_0001".into()),
            );
        })
        .unwrap();
    let loki_ok = MockResponse::json(
        200,
        json!({"status":"success","data":{"resultType":"streams","result":[]}}),
    );
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/loki/api/v1/query_range"),
        loki_ok.clone(),
    );
    assert!(
        live(&state, SigmaLiveTarget::Loki, r#"{job="sysmon"}"#, &mock)
            .await
            .valid
    );
    assert!(mock.recorded_requests()[0]
        .header_value("Authorization")
        .is_none());

    state
        .update_snapshot(|snap| {
            snap.settings.custom_fields.insert(
                "grafana_loki_direct_url".into(),
                "https://grafana.example.com/loki".into(),
            );
        })
        .unwrap();
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/loki/api/v1/query_range"),
        loki_ok,
    );
    assert!(
        live(&state, SigmaLiveTarget::Loki, r#"{job="sysmon"}"#, &mock)
            .await
            .valid
    );
    assert_eq!(
        mock.recorded_requests()[1].header_value("Authorization"),
        Some("[REDACTED]")
    );

    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("splunk_enabled".into(), "false".into());
        })
        .unwrap();
    assert!(
        !live(&state, SigmaLiveTarget::Splunk, "index=main", &mock)
            .await
            .valid
    );
    state
        .update_snapshot(|snap| {
            snap.settings.custom_fields.remove("splunk_enabled");
        })
        .unwrap();

    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/search/parser"),
        MockResponse::Response(TransportResponse::new(401, "Bad mock-sp-secret-0001")),
    );
    let auth_fail = live(&state, SigmaLiveTarget::Splunk, "index=main", &mock).await;
    assert!(
        !auth_fail.valid
            && !auth_fail
                .error
                .as_deref()
                .unwrap_or("")
                .contains("mock-sp-secret-0001")
    );

    state
        .update_snapshot(|snap| {
            snap.settings.splunk_verify_ssl = false;
        })
        .unwrap();
    let before = mock.recorded_requests().len();
    let tls_blk = live(&state, SigmaLiveTarget::Splunk, "index=main", &mock).await;
    assert!(
        !tls_blk.valid
            && tls_blk.error.as_deref().unwrap_or("").contains("ca_bundle")
            && mock.recorded_requests().len() == before
    );

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 30)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "sigma_validate_live" && l.status == "failed"));
    assert!(logs
        .iter()
        .any(|l| l.action == "sigma_transpile" && l.status == "error"));
    for log in logs {
        assert!(
            !log.detail.contains("mock-sp-secret-0001")
                && !log.detail.contains("glsa_mock_graf_0001")
        );
    }
}

#[tokio::test]
async fn ui_pipelines_e2e_transpile_to_live_rbac_key_and_ca_precedence() {
    let dir = TempDirGuard::new("sigma_ui_parity");
    let state = AppState::new_for_test(dir.0.clone()).await;
    set_role(&state, CallerRole::Admin);

    for opt in [
        None,
        Some("splunk_cim"),
        Some("splunk_windows"),
        Some("sentinel_kql"),
        Some("loki_json"),
        Some("sentinelone"),
    ] {
        let resp = sigma_transpile_inner(
            &state,
            SAMPLE_RULE.into(),
            vec![Dialect::Spl, Dialect::Kql, Dialect::Logql, Dialect::S1ql],
            opt.map(str::to_string),
        )
        .await
        .unwrap();
        assert!(resp.results.iter().all(|r| r.error.is_none()));
    }

    let kql_rule = "title: Mapping\nlogsource:\n  product: windows\ndetection:\n  sel:\n    ComputerName: srv01\n    CommandLine|contains: whoami\n  condition: sel\n";
    let kql_r = sigma_transpile_inner(
        &state,
        kql_rule.into(),
        vec![Dialect::Kql],
        Some("sentinel_kql".into()),
    )
    .await
    .unwrap();
    assert!(kql_r.results[0]
        .query
        .as_deref()
        .unwrap()
        .contains("Computer"));
    let s1_r = sigma_transpile_inner(
        &state,
        kql_rule.into(),
        vec![Dialect::S1ql],
        Some("sentinelone".into()),
    )
    .await
    .unwrap();
    assert!(s1_r.results[0]
        .query
        .as_deref()
        .unwrap()
        .contains("tgt.process.cmdline"));

    for bad in ["bad\u{202E}pipe", &"p".repeat(65)] {
        assert!(sigma_transpile_inner(
            &state,
            SAMPLE_RULE.into(),
            vec![Dialect::Spl],
            Some(bad.into())
        )
        .await
        .is_err());
    }

    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.splunk_base_url = "https://splunk.example.com:8089".into();
            s.custom_fields.insert(
                "grafana_loki_direct_url".into(),
                "http://127.0.0.1:3100".into(),
            );
            s.custom_fields
                .insert("loki_allow_loopback_http".into(), "true".into());
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            snap.secrets.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("mock-sp-tok-e2e".into()),
            );
        })
        .unwrap();

    let spl_q = sigma_transpile_inner(
        &state,
        SAMPLE_RULE.into(),
        vec![Dialect::Spl],
        Some("splunk_windows".into()),
    )
    .await
    .unwrap()
    .results[0]
        .query
        .clone()
        .unwrap();
    let ssh_rule = "title: SSH\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  sel:\n    message|contains: 'Failed password'\n  condition: sel\n";
    let lql_q = sigma_transpile_inner(
        &state,
        ssh_rule.into(),
        vec![Dialect::Logql],
        Some("loki_json".into()),
    )
    .await
    .unwrap()
    .results[0]
        .query
        .clone()
        .unwrap();

    let mock = MockJsonTransport::new();
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/search/parser"),
        MockResponse::json(200, json!({"messages": []})),
    );
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/search/jobs/oneshot"),
        MockResponse::json(200, json!({"results": []})),
    );
    assert!(
        live(&state, SigmaLiveTarget::Splunk, &spl_q, &mock)
            .await
            .valid
    );
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/loki/api/v1/query_range"),
        MockResponse::json(
            200,
            json!({"status":"success","data":{"resultType":"streams","result":[]}}),
        ),
    );
    assert!(
        live(&state, SigmaLiveTarget::Loki, &lql_q, &mock)
            .await
            .valid
    );

    let mut cfg_s = ConnectorSettings::default();
    cfg_s.custom_fields.insert(
        "grafana_loki_direct_url".into(),
        "https://loki.example.com".into(),
    );
    cfg_s
        .custom_fields
        .insert("grafana_ca_bundle".into(), "/etc/ssl/shadow.pem".into());
    cfg_s.splunk_ca_bundle = "/etc/ssl/org.pem".into();
    assert_eq!(
        resolve_loki_target_config(&cfg_s, &HashMap::new())
            .ca_bundle
            .as_deref(),
        Some("/etc/ssl/org.pem")
    );
    cfg_s
        .custom_fields
        .insert("ca_bundle".into(), "/etc/ssl/root.pem".into());
    assert_eq!(
        resolve_loki_target_config(&cfg_s, &HashMap::new())
            .ca_bundle
            .as_deref(),
        Some("/etc/ssl/root.pem")
    );

    assert!(is_privileged_setting_key("loki_allow_loopback_http"));
    set_role(&state, CallerRole::Analyst);
    let mut attacker = state.snapshot().unwrap().settings.clone();
    attacker
        .custom_fields
        .insert("loki_allow_loopback_http".into(), "false".into());
    let policy = state.snapshot().unwrap().policy.clone();
    let preferences = state.snapshot().unwrap().preferences.clone();
    let branding = state.snapshot().unwrap().branding.clone();
    let err = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: attacker,
            policy,
            preferences,
            branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err();
    assert!(err.contains("Permission denied"));
}

#[tokio::test]
async fn real_transport_wiring_admin_hydration_sync_and_origin_isolation() {
    // 1. Real ReqwestTransport wiring (`sp_tx`, `lk_tx`) enforces loopback/TLS/proxy/CA invariants
    let mut sp_loop = SplunkValidationConfig::default();
    sp_loop.base_url = "http://127.0.0.1:8089".into();
    sp_loop.token = "mock-sp".into();
    let s_tx = sp_tx(&sp_loop, Some("https://proxy.example:8443".into()));
    assert!(!s_tx.allow_loopback_http && s_tx.https_proxy.is_none());
    assert!(matches!(
        s_tx.execute(TransportRequest::get(
            "http://127.0.0.1:8089/services/server/info"
        ))
        .await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    let mut sp_remote = SplunkValidationConfig::default();
    sp_remote.base_url = "https://splunk.example.com:8089".into();
    sp_remote.token = "mock-sp".into();
    assert_eq!(
        sp_tx(&sp_remote, Some("https://proxy.example:8443".into()))
            .https_proxy
            .as_deref(),
        Some("https://proxy.example:8443")
    );
    let mut lk_bad_ca = LokiValidationConfig::default();
    lk_bad_ca.base_url = "http://127.0.0.1:3100".into();
    lk_bad_ca.allow_loopback_http = true;
    lk_bad_ca.ca_bundle = Some("/nonexistent/sigma-ca.pem".into());
    let l_tx = lk_tx(&lk_bad_ca, Some("https://proxy.example:8443".into()));
    assert!(l_tx.allow_loopback_http && l_tx.https_proxy.is_none());
    assert!(matches!(
        l_tx.execute(TransportRequest::get("http://127.0.0.1:3100/ready"))
            .await,
        Err(ConnectorError::Http(_))
    ));
    let mut lk_strict = LokiValidationConfig::default();
    lk_strict.base_url = "http://127.0.0.1:3100".into();
    lk_strict.allow_loopback_http = false;
    assert!(matches!(
        lk_tx(&lk_strict, None)
            .execute(TransportRequest::get("http://127.0.0.1:3100/ready"))
            .await,
        Err(ConnectorError::GuardBlocked(_))
    ));

    // 2. Real RBAC + admin_controlled_settings + hydration sync for `loki_allow_loopback_http`
    let dir = TempDirGuard::new("sigma_hydration");
    let state = AppState::new_for_test(dir.0.clone()).await;
    set_role(&state, CallerRole::Analyst);
    let mut updates = HashMap::new();
    updates.insert("loki_allow_loopback_http".into(), "true".into());
    assert!(
        save_structured_settings_inner(&state, "default".into(), updates, vec![], false)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );

    set_role(&state, CallerRole::Admin);
    upsert_admin_controlled_setting_inner(
        &state,
        None,
        "loki_allow_loopback_http".into(),
        "true".into(),
        None,
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    // Verify `upsert("true")` -> `delete` directly revokes runtime flag and KV persistence
    let mut s1 = state.snapshot().unwrap().settings.clone();
    s1.custom_fields
        .insert("grafana_enabled".into(), "true".into());
    assert!(resolve_loki_target_config(&s1, &HashMap::new()).allow_loopback_http);

    delete_admin_controlled_setting_inner(&state, None, "loki_allow_loopback_http".into())
        .await
        .unwrap();
    {
        let s_del = state.snapshot().unwrap().settings.clone();
        assert!(!s_del.custom_fields.contains_key("loki_allow_loopback_http"));
        assert!(!resolve_loki_target_config(&s_del, &HashMap::new()).allow_loopback_http);
    }
    let kv_after_del = audit_repo::get_kv_setting(&state.storage.pool, "connector_settings")
        .await
        .unwrap()
        .unwrap_or_default();
    assert!(!kv_after_del.contains("loki_allow_loopback_http"));
    rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
        .await
        .unwrap();
    assert!(!state
        .snapshot()
        .unwrap()
        .settings
        .custom_fields
        .contains_key("loki_allow_loopback_http"));

    upsert_admin_controlled_setting_inner(
        &state,
        None,
        "loki_allow_loopback_http".into(),
        "false".into(),
        None,
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    let s2 = state.snapshot().unwrap().settings.clone();
    let env_allow = |k: &str| match k {
        "SOCLENS_LOKI_URL" => Some("http://127.0.0.1:3100".into()),
        "SOCLENS_LOKI_ALLOW_LOOPBACK_HTTP" => Some("true".into()),
        _ => None,
    };
    assert!(!resolve_loki_target_config_with(&s2, &HashMap::new(), &env_allow).allow_loopback_http);

    // 3. Env origin isolation + multi-instance Grafana + fail-closed dual TLS flag
    let sp_url_only = ConnectorSettings {
        splunk_base_url: "https://splunk.example.com:8089".into(),
        ..Default::default()
    };
    let env_sp = |k: &str| match k {
        "SOCLENS_SPLUNK_URL" => Some("https://other.example.com:8089".into()),
        "SOCLENS_SPLUNK_TOKEN" => Some("mock-env-sp-tok".into()),
        _ => None,
    };
    let sp_iso = resolve_splunk_target_config_with(&sp_url_only, &HashMap::new(), &env_sp);
    assert!(sp_iso.token.is_empty() && !sp_iso.is_configured());

    let mut lk_url_only = ConnectorSettings::default();
    lk_url_only.custom_fields.insert(
        "grafana_loki_direct_url".into(),
        "https://loki.example.com".into(),
    );
    let env_lk = |k: &str| match k {
        "SOCLENS_LOKI_URL" => Some("https://other-loki.example.com".into()),
        "SOCLENS_LOKI_TOKEN" => Some("mock-env-lk-tok".into()),
        _ => None,
    };
    let lk_iso = resolve_loki_target_config_with(&lk_url_only, &HashMap::new(), &env_lk);
    assert!(lk_iso.bearer_token.is_none());

    let mut multi = ConnectorSettings::default();
    multi.custom_fields.insert(
        "grafana_instances_json".into(),
        json!([{
            "id": "lab",
            "name": "Lab",
            "base_url": "https://grafana-lab.example.com",
            "loki_direct_url": "https://grafana-lab.example.com/loki",
            "auth_mode": "bearer",
            "enabled": true
        }])
        .to_string(),
    );
    multi
        .custom_fields
        .insert("grafana_verify_ssl".into(), "true".into());
    multi
        .custom_fields
        .insert("verify_ssl".into(), "false".into());
    let mut multi_sec = HashMap::new();
    multi_sec.insert(
        "grafana_instance_lab_api_token".into(),
        "glsa_lab_001".into(),
    );
    let lk_multi = resolve_loki_target_config(&multi, &multi_sec);
    assert_eq!(lk_multi.bearer_token.as_deref(), Some("glsa_lab_001"));
    assert!(!lk_multi.verify_ssl);

    // Named multi-instance cross-origin isolation + non-allowlisted SSL value rejection
    let mut multi_cross = ConnectorSettings::default();
    multi_cross.custom_fields.insert(
        "grafana_instances_json".into(),
        json!([{
            "id": "lab",
            "name": "Lab",
            "base_url": "https://grafana-lab.example.com",
            "loki_direct_url": "https://loki-other.example.com",
            "auth_mode": "bearer",
            "enabled": true
        }])
        .to_string(),
    );
    multi_cross
        .custom_fields
        .insert("verify_ssl".into(), "no".into());
    multi_cross
        .custom_fields
        .insert("splunk_enabled".into(), "true".into());
    let lk_cross = resolve_loki_target_config(&multi_cross, &multi_sec);
    assert!(lk_cross.bearer_token.is_none());
    assert!(!lk_cross.verify_ssl);
    assert!(
        !resolve_splunk_target_config_with(&multi_cross, &HashMap::new(), &|_| None).verify_ssl
    );

    // Case-insensitive uncanonicalized SSL + non-true loopback policy overrides fail closed
    let mut mixed_case = ConnectorSettings::default();
    mixed_case
        .custom_fields
        .insert(" Verify_SSL ".into(), "false".into());
    mixed_case
        .custom_fields
        .insert("Loki_Allow_Loopback_HTTP".into(), "no".into());
    mixed_case
        .custom_fields
        .insert("splunk_enabled".into(), "true".into());
    mixed_case
        .custom_fields
        .insert("grafana_enabled".into(), "true".into());
    assert!(!resolve_splunk_target_config_with(&mixed_case, &HashMap::new(), &|_| None).verify_ssl);
    assert!(!resolve_loki_target_config_with(&mixed_case, &HashMap::new(), &env_allow).verify_ssl);
    assert!(
        !resolve_loki_target_config_with(&mixed_case, &HashMap::new(), &env_allow)
            .allow_loopback_http
    );
}

#[tokio::test]
async fn db_admin_loki_loopback_does_not_leak_through_save_settings_into_settings_store() {
    let dir = TempDirGuard::new("sigma_no_db_leak");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // 1. Admin upserts `loki_allow_loopback_http = "true"` (even unlocked) into DB policy
    set_role(&state, CallerRole::Admin);
    upsert_admin_controlled_setting_inner(
        &state,
        None,
        "loki_allow_loopback_http".into(),
        "true".into(),
        None,
        Some(false),
        Some(false),
    )
    .await
    .unwrap();

    // 2. Analyst saves unrelated settings (`preferences.timezone` via `save_settings_inner`
    //    and `display_name` via `save_structured_settings_inner`) while mirroring runtime settings.
    set_role(&state, CallerRole::Analyst);
    let analyst_settings = state.snapshot().unwrap().settings.clone();
    let policy = state.snapshot().unwrap().policy.clone();
    let mut prefs = state.snapshot().unwrap().preferences.clone();
    prefs.timezone = "Europe/London".into();
    let branding = state.snapshot().unwrap().branding.clone();
    save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: analyst_settings,
            policy: policy.clone(),
            preferences: prefs.clone(),
            branding: branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();

    let mut non_priv = HashMap::new();
    non_priv.insert("display_name".into(), "SOC Analyst".into());
    save_structured_settings_inner(&state, "default".into(), non_priv, vec![], false)
        .await
        .unwrap();

    // Even an Admin saving unrelated timezone via `save_settings_inner` must not copy the DB row.
    set_role(&state, CallerRole::Admin);
    let admin_settings = state.snapshot().unwrap().settings.clone();
    prefs.timezone = "UTC".into();
    save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: admin_settings,
            policy,
            preferences: prefs,
            branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();

    {
        let store = state.settings_store.lock().unwrap();
        let prof = store.profiles.get("default").cloned().unwrap_or_default();
        assert!(!prof.contains_key("loki_allow_loopback_http"));
    }

    // 3. Admin revokes `loki_allow_loopback_http`: runtime, settings_store, KV, and rehydration must clear it.
    delete_admin_controlled_setting_inner(&state, None, "loki_allow_loopback_http".into())
        .await
        .unwrap();
    {
        let s_del = state.snapshot().unwrap().settings.clone();
        assert!(!s_del.custom_fields.contains_key("loki_allow_loopback_http"));
        assert!(!resolve_loki_target_config(&s_del, &HashMap::new()).allow_loopback_http);
    }
    let kv_after_del = audit_repo::get_kv_setting(&state.storage.pool, "connector_settings")
        .await
        .unwrap()
        .unwrap_or_default();
    assert!(!kv_after_del.contains("loki_allow_loopback_http"));
    assert!(!state
        .settings_store
        .lock()
        .unwrap()
        .profiles
        .get("default")
        .cloned()
        .unwrap_or_default()
        .contains_key("loki_allow_loopback_http"));
    rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
        .await
        .unwrap();
    assert!(
        !resolve_loki_target_config(&state.snapshot().unwrap().settings.clone(), &HashMap::new())
            .allow_loopback_http
    );
}
