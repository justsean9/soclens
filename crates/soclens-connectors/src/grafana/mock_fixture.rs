//! Pure-Rust in-memory Grafana/Loki/Prometheus mock fixture backed by `MockJsonTransport`.
//! Zero HTTP servers, zero listening sockets, RFC 2606 / RFC 5737 synthetic data only.

use super::models::{GrafanaAuthMode, GrafanaConfig};
use crate::transport::mock::MockJsonTransport;
use crate::transport::{HttpMethod, TransportBody, TransportRequest, TransportResponse};
use crate::ConnectorError;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct MockGrafanaState {
    pub org_id: u64,
    pub org_name: String,
    pub expected_auth: Option<String>,
    pub expected_org_id: Option<String>,
    pub datasources: Vec<Value>,
    pub alerts: Vec<Value>,
    pub rules_response: Value,
    pub silences: Vec<Value>,
    pub annotations: Vec<Value>,
    pub dashboards_search: Vec<Value>,
    pub dashboards_by_uid: std::collections::HashMap<String, Value>,
    pub loki_streams: Vec<Value>,
    pub loki_labels: Vec<String>,
    pub loki_label_values: std::collections::HashMap<String, Vec<String>>,
    pub prom_instant_result: Vec<Value>,
    pub prom_range_result: Vec<Value>,
    pub prom_baseline_result: Vec<Value>,
    pub prom_labels: Vec<String>,
    pub prom_label_values: std::collections::HashMap<String, Vec<String>>,
    pub next_annotation_id: u64,
    pub next_silence_seq: u64,
}

impl Default for MockGrafanaState {
    fn default() -> Self {
        let now = Utc::now();
        let started = (now - Duration::minutes(12)).to_rfc3339();
        let updated = (now - Duration::minutes(1)).to_rfc3339();
        let ts_ns_1 = (now - Duration::minutes(5))
            .timestamp_nanos_opt()
            .unwrap_or(1_700_000_000_000_000_000)
            .to_string();
        let ts_ns_2 = (now - Duration::minutes(2))
            .timestamp_nanos_opt()
            .unwrap_or(1_700_000_120_000_000_000)
            .to_string();
        let now_secs = now.timestamp() as f64;
        let mut dashboards_by_uid = std::collections::HashMap::new();
        dashboards_by_uid.insert(
            "sec-auth-01".into(),
            json!({
                "meta": {
                    "folderUid": "folder-sec",
                    "folderTitle": "Security Ops",
                    "url": "https://evil.example/ignored-meta-url"
                },
                "dashboard": {
                    "uid": "sec-auth-01",
                    "title": "Auth Gateway Security Overview",
                    "description": "Synthetic SOCLens Grafana dashboard fixture",
                    "tags": ["security", "auth"],
                    "templating": {
                        "list": [
                            {
                                "name": "tenant",
                                "label": "Tenant",
                                "type": "query",
                                "current": { "text": "acme", "value": "acme" },
                                "query": "label_values(http_requests_total, tenant)"
                            }
                        ]
                    },
                    "panels": [
                        {
                            "id": 1,
                            "title": "Failed Logins Rate",
                            "type": "timeseries",
                            "datasource": { "type": "prometheus", "uid": "prom-main" },
                            "targets": [
                                {
                                    "refId": "A",
                                    "expr": "sum(rate(auth_failures_total{service=\"auth-gw\"}[5m])) by (tenant)",
                                    "legendFormat": "{{tenant}}"
                                }
                            ]
                        },
                        {
                            "id": 10,
                            "title": "Nested Row: Loki Logs",
                            "type": "row",
                            "collapsed": true,
                            "panels": [
                                {
                                    "id": 11,
                                    "title": "Auth Error Stream",
                                    "type": "logs",
                                    "datasource": { "type": "loki", "uid": "loki-main" },
                                    "targets": [
                                        {
                                            "refId": "B",
                                            "expr": "{app=\"auth-gw\", env=\"prod\"} |= \"401\""
                                        }
                                    ]
                                }
                            ]
                        }
                    ]
                }
            }),
        );

        let mut loki_label_values = std::collections::HashMap::new();
        loki_label_values.insert("app".into(), vec!["auth-gw".into(), "edge-proxy".into()]);
        loki_label_values.insert("tenant".into(), vec!["acme".into(), "beta".into()]);

        let mut prom_label_values = std::collections::HashMap::new();
        prom_label_values.insert("service".into(), vec!["auth-gw".into(), "payments".into()]);
        prom_label_values.insert("tenant".into(), vec!["acme".into(), "beta".into()]);

        Self {
            org_id: 1,
            org_name: "SOCLens Sim Org".into(),
            expected_auth: Some("Bearer mock-grafana-sa-token-01".into()),
            expected_org_id: None,
            datasources: vec![
                json!({
                    "id": 1, "uid": "loki-main", "name": "Loki Primary",
                    "type": "loki", "isDefault": true, "access": "proxy", "readOnly": true
                }),
                json!({
                    "id": 2, "uid": "prom-main", "name": "Prometheus Primary",
                    "type": "prometheus", "isDefault": false, "access": "proxy", "readOnly": true
                }),
            ],
            alerts: vec![
                json!({
                    "fingerprint": "fp-acme-auth-001",
                    "startsAt": started,
                    "endsAt": "0001-01-01T00:00:00Z",
                    "updatedAt": updated,
                    "generatorURL": "https://evil.example/phish?x=1",
                    "status": { "state": "active", "silencedBy": [], "inhibitedBy": [] },
                    "labels": {
                        "alertname": "HighAuthFailureBurst",
                        "severity": "high",
                        "tenant": "acme",
                        "host": "srv-sim-auth01.sim-corp.test",
                        "src_ip": "198.51.100.42",
                        "service": "auth-gw",
                        "grafana_folder": "Security Ops",
                        "__alert_rule_uid__": "rule-auth-burst-01"
                    },
                    "annotations": {
                        "summary": "Auth failure spike detected from 198.51.100.42 on srv-sim-auth01.sim-corp.test",
                        "description": "More than 50 failed logins/min for tenant acme"
                    }
                }),
                json!({
                    "fingerprint": "fp-beta-egress-002",
                    "startsAt": started,
                    "endsAt": "0001-01-01T00:00:00Z",
                    "updatedAt": updated,
                    "status": { "state": "active", "silencedBy": [], "inhibitedBy": [] },
                    "labels": {
                        "alertname": "AnomalousEgressSpike",
                        "severity": "critical",
                        "tenant": "beta",
                        "host": "srv-sim-egress02.sim-corp.test",
                        "src_ip": "203.0.113.17",
                        "service": "egress-gw",
                        "grafana_folder": "Network Sec",
                        "__alert_rule_uid__": "rule-egress-02"
                    },
                    "annotations": {
                        "summary": "Egress anomaly from 203.0.113.17 in tenant beta"
                    }
                }),
                json!({
                    "fingerprint": "fp-acme-silenced-003",
                    "startsAt": started,
                    "endsAt": "0001-01-01T00:00:00Z",
                    "updatedAt": updated,
                    "status": { "state": "suppressed", "silencedBy": ["sil-001"], "inhibitedBy": [] },
                    "labels": {
                        "alertname": "MaintenanceWindowNoise",
                        "severity": "low",
                        "tenant": "acme",
                        "grafana_folder": "Security Ops"
                    },
                    "annotations": { "summary": "Silenced maintenance alert" }
                }),
            ],
            rules_response: json!({
                "status": "success",
                "data": {
                    "groups": [
                        {
                            "name": "auth-alerts",
                            "file": "Security Ops",
                            "rules": [
                                {
                                    "uid": "rule-auth-burst-01",
                                    "name": "HighAuthFailureBurst",
                                    "state": "firing",
                                    "health": "ok",
                                    "query": "sum(rate(auth_failures_total{service=\"auth-gw\"}[5m])) > 50",
                                    "labels": { "severity": "high", "tenant": "acme" },
                                    "annotations": { "summary": "High auth failures" }
                                }
                            ]
                        }
                    ]
                }
            }),
            silences: vec![json!({
                "id": "sil-001",
                "status": { "state": "active" },
                "createdBy": "sim.analyst",
                "comment": "Planned maintenance window",
                "startsAt": started,
                "endsAt": (now + Duration::hours(2)).to_rfc3339(),
                "matchers": [{ "name": "alertname", "value": "MaintenanceWindowNoise", "isRegex": false }]
            })],
            annotations: vec![json!({
                "id": 101,
                "dashboardId": 7,
                "dashboardUID": "sec-auth-01",
                "panelId": 1,
                "time": now.timestamp_millis() - 300_000,
                "text": "Deploy auth-gw v2.4.1 for tenant=acme",
                "tags": ["deploy", "acme"],
                "login": "sim.analyst"
            })],
            dashboards_search: vec![json!({
                "uid": "sec-auth-01",
                "title": "Auth Gateway Security Overview",
                "folderUid": "folder-sec",
                "folderTitle": "Security Ops",
                "tags": ["security", "auth"],
                "url": "https://evil.example/hijack"
            })],
            dashboards_by_uid,
            loki_streams: vec![json!({
                "stream": { "app": "auth-gw", "env": "prod", "tenant": "acme" },
                "values": [
                    [ts_ns_1, "level=error msg=\"login failed\" src_ip=198.51.100.42 user=simuser_01"],
                    [ts_ns_2, "level=error msg=\"token rejected\" src_ip=198.51.100.42 status=401"]
                ]
            })],
            loki_labels: vec!["app".into(), "env".into(), "tenant".into(), "host".into()],
            loki_label_values,
            prom_instant_result: vec![json!({
                "metric": { "__name__": "auth_failures_total", "service": "auth-gw", "tenant": "acme" },
                "value": [now_secs, "120"]
            })],
            prom_range_result: vec![json!({
                "metric": { "__name__": "auth_failures_total", "service": "auth-gw", "tenant": "acme" },
                "values": [[now_secs - 300.0, "100"], [now_secs, "140"]]
            })],
            prom_baseline_result: vec![json!({
                "metric": { "__name__": "auth_failures_total", "service": "auth-gw", "tenant": "acme" },
                "values": [[now_secs - 86700.0, "30"], [now_secs - 86400.0, "30"]],
                "value": [now_secs - 86400.0, "30"]
            })],
            prom_labels: vec!["service".into(), "tenant".into(), "host".into()],
            prom_label_values,
            next_annotation_id: 200,
            next_silence_seq: 2,
        }
    }
}

/// Reusable Pure-Rust in-memory Grafana fixture backed by `MockJsonTransport`.
#[derive(Clone)]
pub struct MockGrafanaFixture {
    pub state: Arc<Mutex<MockGrafanaState>>,
    pub transport: MockJsonTransport,
}

impl Default for MockGrafanaFixture {
    fn default() -> Self {
        Self::new()
    }
}

impl MockGrafanaFixture {
    pub fn new() -> Self {
        Self::with_state(MockGrafanaState::default())
    }

    pub fn with_state(initial: MockGrafanaState) -> Self {
        let state = Arc::new(Mutex::new(initial));
        let transport = MockJsonTransport::new();
        let st_handle = state.clone();
        transport.set_handler(move |req| handle_mock_request(&st_handle, req));
        Self { state, transport }
    }

    pub fn default_config(&self) -> GrafanaConfig {
        let mut cfg = GrafanaConfig::default();
        cfg.instance_id = "default".into();
        cfg.name = "Grafana Sim".into();
        cfg.base_url = "https://grafana.sim-corp.test".into();
        cfg.auth_mode = GrafanaAuthMode::Bearer;
        cfg.api_token = "mock-grafana-sa-token-01".into();
        cfg.org_id = "1".into();
        cfg
    }
}

fn json_ok(val: Value) -> Result<TransportResponse, ConnectorError> {
    Ok(TransportResponse::new(200, val.to_string()))
}

fn handle_mock_request(
    state: &Arc<Mutex<MockGrafanaState>>,
    req: &TransportRequest,
) -> Result<TransportResponse, ConnectorError> {
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref exp_auth) = st.expected_auth {
        if req.header_value("authorization") != Some(exp_auth.as_str()) {
            return Ok(TransportResponse::new(401, r#"{"message":"Unauthorized"}"#));
        }
    }
    if let Some(ref exp_org) = st.expected_org_id {
        if req.header_value("x-grafana-org-id") != Some(exp_org.as_str()) {
            return Ok(TransportResponse::new(403, r#"{"message":"Org mismatch"}"#));
        }
    }

    let path = req
        .url
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|idx| &rest[idx..]))
        .unwrap_or(req.url.as_str());

    match (req.method, path) {
        (HttpMethod::Get, "/api/org") => json_ok(json!({ "id": st.org_id, "name": st.org_name })),
        (HttpMethod::Get, "/api/user") => json_ok(json!({ "id": 1, "login": "sim.analyst" })),
        (HttpMethod::Get, "/api/datasources") => json_ok(Value::Array(st.datasources.clone())),
        (HttpMethod::Get, "/api/alertmanager/grafana/api/v2/alerts") => {
            json_ok(Value::Array(st.alerts.clone()))
        }
        (HttpMethod::Get, "/api/prometheus/grafana/api/v1/rules") => {
            json_ok(st.rules_response.clone())
        }
        (HttpMethod::Get, p) if p.starts_with("/api/v1/provisioning/alert-rules/") => {
            let uid = p.trim_start_matches("/api/v1/provisioning/alert-rules/");
            if uid == "rule-auth-burst-01" {
                json_ok(json!({
                    "uid": "rule-auth-burst-01",
                    "title": "HighAuthFailureBurst",
                    "folderUID": "folder-sec",
                    "condition": "C"
                }))
            } else {
                Ok(TransportResponse::new(404, r#"{"message":"Not found"}"#))
            }
        }
        (HttpMethod::Get, "/api/alertmanager/grafana/api/v2/silences") => {
            json_ok(Value::Array(st.silences.clone()))
        }
        (HttpMethod::Post, "/api/alertmanager/grafana/api/v2/silences") => {
            let id = format!("sil-{:03}", st.next_silence_seq);
            st.next_silence_seq += 1;
            if let Some(TransportBody::Json(mut body)) = req.body.clone() {
                if let Some(obj) = body.as_object_mut() {
                    obj.insert("id".into(), Value::String(id.clone()));
                    obj.insert("status".into(), json!({ "state": "active" }));
                }
                st.silences.push(body);
            }
            json_ok(json!({ "silenceID": id }))
        }
        (HttpMethod::Get, "/api/annotations") => json_ok(Value::Array(st.annotations.clone())),
        (HttpMethod::Post, "/api/annotations") => {
            let id = st.next_annotation_id;
            st.next_annotation_id += 1;
            if let Some(TransportBody::Json(mut body)) = req.body.clone() {
                if let Some(obj) = body.as_object_mut() {
                    obj.insert("id".into(), json!(id));
                }
                st.annotations.push(body);
            }
            json_ok(json!({ "id": id, "message": "Annotation added" }))
        }
        (HttpMethod::Get, "/api/search") => json_ok(Value::Array(st.dashboards_search.clone())),
        (HttpMethod::Get, p) if p.starts_with("/api/dashboards/uid/") => {
            let uid = p.trim_start_matches("/api/dashboards/uid/");
            match st.dashboards_by_uid.get(uid) {
                Some(dash) => json_ok(dash.clone()),
                None => Ok(TransportResponse::new(
                    404,
                    r#"{"message":"Dashboard not found"}"#,
                )),
            }
        }
        (HttpMethod::Get, p) if p.ends_with("/loki/api/v1/query_range") => json_ok(json!({
            "status": "success",
            "data": { "resultType": "streams", "result": st.loki_streams }
        })),
        (HttpMethod::Get, p) if p.ends_with("/loki/api/v1/labels") => {
            json_ok(json!({ "status": "success", "data": st.loki_labels }))
        }
        (HttpMethod::Get, p) if p.contains("/loki/api/v1/label/") && p.ends_with("/values") => {
            let name = p
                .split("/loki/api/v1/label/")
                .nth(1)
                .and_then(|rest| rest.strip_suffix("/values"))
                .unwrap_or("");
            let vals = st.loki_label_values.get(name).cloned().unwrap_or_default();
            json_ok(json!({ "status": "success", "data": vals }))
        }
        (HttpMethod::Get, p) if p.ends_with("/api/v1/query") => {
            let is_baseline = req.query.iter().any(|(k, v)| {
                k == "time"
                    && v.parse::<i64>()
                        .is_ok_and(|t| t < Utc::now().timestamp() - 3600)
            });
            let res = if is_baseline {
                &st.prom_baseline_result
            } else {
                &st.prom_instant_result
            };
            json_ok(json!({
                "status": "success",
                "data": { "resultType": "vector", "result": res }
            }))
        }
        (HttpMethod::Get, p) if p.ends_with("/api/v1/query_range") => {
            let is_baseline = req.query.iter().any(|(k, v)| {
                k == "end"
                    && v.parse::<i64>()
                        .is_ok_and(|t| t < Utc::now().timestamp() - 3600)
            });
            let res = if is_baseline {
                &st.prom_baseline_result
            } else {
                &st.prom_range_result
            };
            json_ok(json!({
                "status": "success",
                "data": { "resultType": "matrix", "result": res }
            }))
        }
        (HttpMethod::Get, p) if p.ends_with("/api/v1/labels") => {
            json_ok(json!({ "status": "success", "data": st.prom_labels }))
        }
        (HttpMethod::Get, p) if p.contains("/api/v1/label/") && p.ends_with("/values") => {
            let name = p
                .split("/api/v1/label/")
                .nth(1)
                .and_then(|rest| rest.strip_suffix("/values"))
                .unwrap_or("");
            let vals = st.prom_label_values.get(name).cloned().unwrap_or_default();
            json_ok(json!({ "status": "success", "data": vals }))
        }
        _ => Ok(TransportResponse::new(
            404,
            json!({ "message": format!("No mock route for {} {path}", req.method.as_str()) })
                .to_string(),
        )),
    }
}
