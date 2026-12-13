use chrono::{TimeZone, Utc};
use serde_json::json;
use soclens_connectors::replay::{
    build_loki_payload, build_splunk_payload, dry_run_scenario, execute_replay,
    generate_replay_run_id, parse_scenario_json, parse_scenario_yaml, rebase_timestamp_ms,
    scenario_json_schema, ExpectedVerdict, LokiPushConfig, LokiPushEmitter, LokiPushPayload,
    LokiStream, ReplayOptions, ReplayPacing, ReplaySchemaError, SinkTarget, SplunkHecConfig,
    SplunkHecEmitter, LAB_ISOLATION_LABEL_KEY, LAB_ISOLATION_LABEL_VALUE,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::HttpMethod;
use soclens_connectors::ConnectorError;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

fn sample_yaml() -> &'static str {
    r#"
schema_version: "1.0"
scenario_id: "art-t1059-powershell-enc"
title: "Encoded PowerShell Execution"
description: "Synthetic Atomic Red Team T1059.001 execution"
category: "atomic_red_team"
tags:
  suite: "purple-team"
events:
  - id: "ev-1"
    target: "both"
    offset_ms: 0
    source: "WinEventLog:Microsoft-Windows-Sysmon/Operational"
    sourcetype: "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
    host: "ws-sim-01.corp.test"
    labels:
      event_id: "1"
    payload:
      EventID: 1
      Image: 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
      CommandLine: "powershell.exe -NoP -NonI -Enc SQBFAFgA"
  - id: "ev-2"
    target: "loki"
    offset_ms: 2500
    source: "edr"
    labels:
      severity: "high"
    payload: "EDR alert: suspicious encoded PowerShell on ws-sim-01.corp.test"
ground_truth:
  expected_verdict: "malicious"
  expected_severity: "high"
  is_true_positive: true
  mitre_techniques:
    - "T1059.001"
  expected_entities:
    - kind: "host"
      value: "ws-sim-01.corp.test"
    - "powershell.exe"
  notes: "Synthetic encoded PowerShell test case"
"#
}

#[test]
fn yaml_and_json_schema_parse_and_json_schema_valid() {
    let scenario = parse_scenario_yaml(sample_yaml()).expect("valid YAML scenario");
    assert_eq!(scenario.scenario_id, "art-t1059-powershell-enc");
    assert_eq!(scenario.events.len(), 2);
    assert!(scenario.ground_truth.is_true_positive);
    assert_eq!(
        scenario.ground_truth.expected_verdict,
        ExpectedVerdict::Malicious
    );

    let as_json = serde_json::to_string(&scenario).expect("serialize");
    let reparsed = parse_scenario_json(&as_json).expect("reparse JSON");
    assert_eq!(scenario, reparsed);

    let js_schema = scenario_json_schema();
    assert_eq!(js_schema["type"], "object");
    assert!(js_schema["properties"]["ground_truth"].is_object());
}

#[test]
fn validation_rejects_malformed_scenarios_with_actionable_errors() {
    let cases = [
        (
            "unsupported schema_version",
            sample_yaml().replace("schema_version: \"1.0\"", "schema_version: \"9.9\""),
        ),
        (
            "invalid scenario_id",
            sample_yaml().replace("art-t1059-powershell-enc", "INVALID ID!"),
        ),
        (
            "invalid MITRE technique",
            sample_yaml().replace("T1059.001", "NOT-A-MITRE-ID"),
        ),
        (
            "is_true_positive=true",
            sample_yaml().replace(
                "expected_verdict: \"malicious\"",
                "expected_verdict: \"benign\"",
            ),
        ),
        (
            "reserved label",
            sample_yaml().replace("event_id: \"1\"", "lab: \"prod\""),
        ),
        (
            "reserved label",
            sample_yaml().replace("event_id: \"1\"", "replay_run_id: \"spoofed\""),
        ),
    ];

    for (expected_substr, yaml_text) in cases {
        let err = parse_scenario_yaml(&yaml_text).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(expected_substr),
            "expected '{expected_substr}' in error: {msg}"
        );
    }

    // Reject YAML aliases (billion laughs protection)
    let alias_yaml = format!(
        "{}
  extra: &a [1, 2]
  extra2: *a",
        sample_yaml()
    );
    let err = parse_scenario_yaml(&alias_yaml).unwrap_err();
    assert!(matches!(err, ReplaySchemaError::Yaml(_)));
}

#[test]
fn deterministic_run_id_and_timestamp_rebasing() {
    let anchor = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let r1 = generate_replay_run_id("art-t1059-powershell-enc", anchor, Some("ci-seed"));
    let r2 = generate_replay_run_id("art-t1059-powershell-enc", anchor, Some("ci-seed"));
    let r3 = generate_replay_run_id("art-t1059-powershell-enc", anchor, Some("other-seed"));
    assert_eq!(r1, r2);
    assert_ne!(r1, r3);
    assert!(r1.starts_with("run-"));

    let rebased = rebase_timestamp_ms(anchor, 2500);
    assert_eq!((rebased - anchor).num_milliseconds(), 2500);
}

#[test]
fn config_debug_redacts_tokens() {
    let splunk_cfg = SplunkHecConfig {
        base_url: "https://splunk-dev-splunk-1:8088".into(),
        token: Zeroizing::new("mock-splunk-hec-token-secret".into()),
        index: "purple_team".into(),
        default_sourcetype: Some("soclens:synthetic".into()),
        ca_bundle: None,
        timeout_secs: 15,
        max_retries: 2,
        retry_backoff_ms: 0,
    };
    let sdbg = format!("{splunk_cfg:?}");
    assert!(!sdbg.contains("mock-splunk-hec-token-secret"));
    assert!(sdbg.contains("[REDACTED]"));

    let loki_cfg = LokiPushConfig {
        base_url: "https://loki.sim-corp.test:3100".into(),
        tenant_id: Some("purple".into()),
        bearer_token: Some(Zeroizing::new("mock-loki-bearer-secret".into())),
        ca_bundle: None,
        timeout_secs: 15,
        max_retries: 2,
        retry_backoff_ms: 0,
    };
    let ldbg = format!("{loki_cfg:?}");
    assert!(!ldbg.contains("mock-loki-bearer-secret"));
    assert!(ldbg.contains("[REDACTED]"));
}

#[tokio::test]
async fn splunk_hec_emitter_retries_and_sends_isolation_fields() {
    let transport = MockJsonTransport::new();
    // First attempt returns 503, second succeeds
    transport.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/collector/event"),
        MockResponse::Status(503, "busy".into()),
    );
    transport.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/collector/event"),
        MockResponse::json(200, json!({"text": "Success", "code": 0})),
    );
    transport.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/collector/health"),
        MockResponse::json(200, json!({"text": "HEC is healthy", "code": 17})),
    );

    let cfg = SplunkHecConfig {
        base_url: "https://splunk-dev-splunk-1:8088".into(),
        token: Zeroizing::new("mock-hec-token".into()),
        index: "purple_team".into(),
        default_sourcetype: Some("soclens:synthetic".into()),
        ca_bundle: None,
        timeout_secs: 10,
        max_retries: 2,
        retry_backoff_ms: 0,
    };
    let emitter = SplunkHecEmitter::with_transport(cfg, transport.clone()).unwrap();
    let scenario = parse_scenario_yaml(sample_yaml()).unwrap();
    let anchor = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let payload = build_splunk_payload(
        &scenario,
        &scenario.events[0],
        anchor,
        "run-1234abcd",
        "purple_team",
        Some("soclens:synthetic"),
    );
    assert_eq!(
        payload.fields.get("lab").map(String::as_str),
        Some("purple-team")
    );
    assert_eq!(
        payload.fields.get("replay_run_id").map(String::as_str),
        Some("run-1234abcd")
    );
    assert_eq!(
        payload.fields.get("scenario_id").map(String::as_str),
        Some("art-t1059-powershell-enc")
    );

    emitter.emit(&payload).await.expect("retry should succeed");
    let health = emitter.health_check().await.expect("health check");
    assert!(health.contains("Splunk HEC healthy"));

    let reqs = transport.recorded_requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].header_value("authorization"), Some("[REDACTED]"));
}

#[tokio::test]
async fn loki_push_emitter_enforces_isolation_and_retries() {
    let transport = MockJsonTransport::new();
    transport.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/loki/api/v1/push"),
        MockResponse::Status(429, "rate limited".into()),
    );
    transport.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/loki/api/v1/push"),
        MockResponse::Status(204, String::new()),
    );
    transport.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/ready"),
        MockResponse::Status(200, "ready".into()),
    );

    let cfg = LokiPushConfig {
        base_url: "https://loki.sim-corp.test:3100".into(),
        tenant_id: Some("purple-tenant".into()),
        bearer_token: None,
        ca_bundle: None,
        timeout_secs: 10,
        max_retries: 2,
        retry_backoff_ms: 0,
    };
    let emitter = LokiPushEmitter::with_transport(cfg, transport.clone()).unwrap();
    let scenario = parse_scenario_yaml(sample_yaml()).unwrap();
    let anchor = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let payload = build_loki_payload(&scenario, &scenario.events[1], anchor, "run-abcd1234");
    assert_eq!(
        payload.streams[0]
            .stream
            .get(LAB_ISOLATION_LABEL_KEY)
            .map(String::as_str),
        Some(LAB_ISOLATION_LABEL_VALUE)
    );
    emitter.emit(&payload).await.expect("retry should succeed");
    let health = emitter.health_check().await.expect("ready");
    assert!(health.contains("Loki healthy"));

    let reqs = transport.recorded_requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].header_value("x-scope-orgid"), Some("purple-tenant"));

    // Reject payload missing mandatory lab=purple-team label
    let bad_payload = LokiPushPayload {
        streams: vec![LokiStream {
            stream: BTreeMap::from([
                ("replay_run_id".into(), "run-1".into()),
                ("scenario_id".into(), "sc-1".into()),
            ]),
            values: vec![["1700000000000000000".into(), "line".into()]],
        }],
    };
    let err = emitter.emit(&bad_payload).await.unwrap_err();
    assert!(matches!(err, ConnectorError::GuardBlocked(_)));
}

#[tokio::test]
async fn execute_replay_and_dry_run_end_to_end() {
    let scenario = parse_scenario_yaml(sample_yaml()).unwrap();
    let anchor = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let opts = ReplayOptions {
        sink_filter: SinkTarget::Both,
        anchor,
        seed: Some("e2e".into()),
        pacing: ReplayPacing::Immediate,
        dry_run: true,
        default_splunk_index: "purple_team".into(),
        default_splunk_sourcetype: Some("soclens:synthetic".into()),
    };
    let dry = dry_run_scenario(&scenario, &opts).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.splunk_events_sent, 0);
    assert_eq!(dry.loki_events_sent, 0);
    assert_eq!(dry.rendered.len(), 2);
    assert!(dry.rendered[0].splunk.is_some());
    assert!(dry.rendered[0].loki.is_some());
    assert!(dry.rendered[1].splunk.is_none());
    assert!(dry.rendered[1].loki.is_some());

    // Live execution via MockJsonTransport
    let transport = MockJsonTransport::new();
    transport.set_handler(|_req| {
        Ok(soclens_connectors::transport::TransportResponse::new(
            200, "{}",
        ))
    });
    let splunk_emitter = SplunkHecEmitter::with_transport(
        SplunkHecConfig {
            base_url: "https://splunk-dev-splunk-1:8088".into(),
            token: Zeroizing::new("mock-tok".into()),
            index: "purple_team".into(),
            default_sourcetype: None,
            ca_bundle: None,
            timeout_secs: 10,
            max_retries: 0,
            retry_backoff_ms: 0,
        },
        transport.clone(),
    )
    .unwrap();
    let loki_emitter = LokiPushEmitter::with_transport(
        LokiPushConfig {
            base_url: "https://loki.sim-corp.test:3100".into(),
            tenant_id: None,
            bearer_token: None,
            ca_bundle: None,
            timeout_secs: 10,
            max_retries: 0,
            retry_backoff_ms: 0,
        },
        transport.clone(),
    )
    .unwrap();
    let mut live_opts = opts;
    live_opts.dry_run = false;
    let report = execute_replay(
        &scenario,
        &live_opts,
        Some(&splunk_emitter),
        Some(&loki_emitter),
    )
    .await
    .unwrap();
    assert_eq!(report.splunk_events_sent, 1);
    assert_eq!(report.loki_events_sent, 2);
    assert_eq!(transport.recorded_requests().len(), 3);
}
