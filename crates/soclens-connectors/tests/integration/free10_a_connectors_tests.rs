//! Pure-Rust MockJsonTransport contract & negative security tests for
//! Wazuh, Elastic Security, OpenSearch Security Analytics, DFIR-IRIS, and MISP.

use serde_json::{json, Value};
use soclens_connectors::dfir_iris::{DfirIrisConfig, DfirIrisConnector};
use soclens_connectors::elastic_security::{ElasticSecurityConfig, ElasticSecurityConnector};
use soclens_connectors::misp::{
    MispConfig, MispConnector, MISP_SIGHTING_EXPIRATION, MISP_SIGHTING_FALSE_POSITIVE,
    MISP_SIGHTING_POSITIVE,
};
use soclens_connectors::opensearch_siem::{OpenSearchSiemConfig, OpenSearchSiemConnector};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{HttpMethod, TransportBody, TransportResponse};
use soclens_connectors::wazuh::{WazuhConfig, WazuhConnector};
use soclens_connectors::ConnectorError;
use soclens_core::AlertSource;
use std::sync::{Arc, Mutex};

type MockRes = Result<TransportResponse, ConnectorError>;
fn ok(s: &str) -> MockRes {
    Ok(TransportResponse::new(200, s))
}
fn err_s<T: std::fmt::Debug>(r: Result<T, ConnectorError>) -> String {
    r.unwrap_err().to_string()
}
fn guard<T>(res: Result<T, ConnectorError>) -> bool {
    matches!(res, Err(ConnectorError::GuardBlocked(_)))
}
fn wz_cfg(mgr: &str, idx: &str) -> WazuhConfig {
    WazuhConfig {
        manager_url: mgr.into(),
        manager_user: "wazuh-wui".into(),
        manager_password: "mgr-mock-pass-0001".into(),
        indexer_url: idx.into(),
        indexer_user: "admin".into(),
        indexer_password: "idx-mock-pass-0002".into(),
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
    }
}
fn es_cfg(es: &str, kbn: &str, key: &str, u: &str, p: &str, sp: &str) -> ElasticSecurityConfig {
    ElasticSecurityConfig {
        es_url: es.into(),
        kibana_url: kbn.into(),
        api_key: key.into(),
        username: u.into(),
        password: p.into(),
        space_id: sp.into(),
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
    }
}
fn os_cfg(url: &str, tok: &str) -> OpenSearchSiemConfig {
    OpenSearchSiemConfig {
        url: url.into(),
        username: "".into(),
        password: "".into(),
        api_token: tok.into(),
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
    }
}

#[tokio::test]
async fn wazuh_contract_jwt_indexer_vulns_active_response_and_security() {
    let ser: WazuhConfig = serde_json::from_str("{}").unwrap();
    assert!(ser.verify_ssl && WazuhConfig::default().verify_ssl);
    let mgr = "https://wazuh.example.com:55000/";
    let idx = "https://indexer.example.com:9200";
    let cfg = wz_cfg(mgr, idx);
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("mgr-mock-pass-0001") && !dbg.contains("idx-mock-pass-0002"));

    let ar = Arc::new(Mutex::new(Vec::<String>::new()));
    let ar2 = ar.clone();
    let mock = MockJsonTransport::new();
    mock.set_handler(move |r| {
        let (m, u, a) = (r.method, r.url.as_str(), r.header_value("authorization"));
        if m == HttpMethod::Post && u.ends_with("/security/user/authenticate?raw=true") {
            assert!(a.is_some_and(|h| h.starts_with("Basic ")));
            return ok("mock-wazuh-jwt-01");
        }
        if m == HttpMethod::Get && u == "https://wazuh.example.com:55000/" {
            assert_eq!(a, Some("Bearer mock-wazuh-jwt-01"));
            return ok(r#"{"data":{"api_version":"4.14.5"},"error":0}"#);
        }
        if m == HttpMethod::Get && u.ends_with("/_cluster/health") {
            assert!(a.is_some_and(|h| h.starts_with("Basic ")));
            return ok(r#"{"status":"green"}"#);
        }
        if m == HttpMethod::Get && u.ends_with("/agents") {
            assert_eq!(a, Some("Bearer mock-wazuh-jwt-01"));
            assert!(r.query.iter().any(|(k, v)| k == "search" && v == "web"));
            return ok(r#"{"data":{"affected_items":[{"id":"001","name":"web-01","ip":"192.0.2.10","status":"active","version":"4.14.5","os":{"name":"Ubuntu","platform":"ubuntu","version":"24.04"},"lastKeepAlive":"2026-06-06T12:00:00Z"}]},"error":0}"#);
        }
        if m == HttpMethod::Post && u.ends_with("/wazuh-alerts-*/_search") {
            return ok(r#"{"hits":{"hits":[{"_id":"wz-901","_source":{"timestamp":"2026-06-06T11:31:57.620+0000","rule":{"id":"5712","level":13,"description":"SSH brute force","mitre":{"id":["T1110"]}},"agent":{"id":"001","name":"web-01","ip":"192.0.2.10"},"data":{"srcip":"203.0.113.45","srcuser":"root"},"syscheck":{"path":"/etc/passwd","sha256_after":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"full_log":"Failed Bearer mock-leaked-bearer-token-99999 from 203.0.113.45"}}]}}"#);
        }
        if m == HttpMethod::Post && u.ends_with("/wazuh-states-vulnerabilities-*/_search") {
            return ok(r#"{"hits":{"hits":[{"_source":{"vulnerability":{"id":"CVE-2026-0001","severity":"Critical","status":"Active","score":{"base":9.8}},"package":{"name":"openssl","version":"3.0.2"},"agent":{"id":"001","name":"web-01"},"host":{"os":{"name":"Ubuntu"}}}}]}}"#);
        }
        if m == HttpMethod::Put && u.contains("/active-response?agents_list=001") {
            assert_eq!(a, Some("Bearer mock-wazuh-jwt-01"));
            ar2.lock().unwrap().push(r.url.clone());
            return ok(r#"{"data":{"affected_items":["001"],"total_failed_items":0},"error":0}"#);
        }
        Ok(TransportResponse::new(404, format!("unexpected {u}")))
    });

    let c = WazuhConnector::new(cfg);
    let st = c.check_connection_with_transport(&mock).await.unwrap();
    assert!(st.contains("4.14.5") && st.contains("green"));
    let ag = c.list_agents_with_transport(25, Some("web"), &mock).await;
    assert_eq!(ag.unwrap()[0].id, "001");

    let al = c.fetch_alerts_with_transport("ws_1", 10, &mock).await;
    let al = al.unwrap();
    assert_eq!(al[0].source, AlertSource::Wazuh);
    assert_eq!(al[0].severity, "critical");
    assert!(!al[0].summary.contains("mock-leaked-bearer-token-99999"));
    let ep = al[0].evidence.as_ref().unwrap().endpoint.as_ref().unwrap();
    assert_eq!(ep.agent_id, "001");
    let sr = c
        .search_alerts_with_transport(Some("brute"), 5, &mock)
        .await;
    assert!(!sr.unwrap().is_empty());

    let vu = c.search_vulns_with_transport(Some("001"), 10, &mock).await;
    assert_eq!(vu.unwrap()[0].cve, "CVE-2026-0001");
    let reqs = mock.recorded_requests();
    assert!(reqs.iter().all(|r| !r.url.contains("/vulnerability/")));

    let al_arg = Some(json!({"data": {"srcip": "1.1.1.1"}, "untrusted_extra": "drop-me"}));
    let wb =
        c.trigger_active_response_with_transport("001", "firewall-drop", al_arg.clone(), &mock);
    let wb = wb.await.unwrap();
    assert!(wb.synced && wb.upstream_action == "active_response_block");
    assert_eq!(ar.lock().unwrap().len(), 1);
    // Custom !firewall-drop is rejected by default allowlist, permitted when explicitly allowlisted.
    assert!(guard(
        c.trigger_active_response_with_transport("001", "!firewall-drop", al_arg.clone(), &mock)
            .await
    ));
    let allowed = vec!["!firewall-drop".to_string()];
    let custom_ok = c
        .trigger_active_response_guarded_with_transport(
            "001",
            "!firewall-drop",
            al_arg,
            &[],
            &allowed,
            &mock,
        )
        .await
        .unwrap();
    assert_eq!(custom_ok.canonical_ip, "1.1.1.1");
    assert_eq!(ar.lock().unwrap().len(), 2);

    // Negative security: traversal, control chars, unallowlisted commands, non-public/protected IPs, missing IP, error redaction, remote http://
    let b1 = c.trigger_active_response_with_transport("../001", "firewall-drop", None, &mock);
    let b2 = c.trigger_active_response_with_transport("001", "cmd\nwhoami", None, &mock);
    let b3 = c.search_vulns_with_transport(Some("001/../../etc"), 5, &mock);
    let prot_cidr = ["1.1.1.0/24".to_string()];
    let bad_ip = Some(json!({"data": {"srcip": "203.0.113.45"}}));
    let prot_ip = Some(json!({"data": {"srcip": "1.1.1.1"}}));
    let b4 = c.trigger_active_response_with_guard_and_transport(
        "001",
        "firewall-drop",
        bad_ip,
        &[],
        &mock,
    );
    let b5 = c.trigger_active_response_with_guard_and_transport(
        "001",
        "firewall-drop",
        prot_ip,
        &prot_cidr,
        &mock,
    );
    let b6 = c.trigger_active_response_with_guard_and_transport(
        "001",
        "firewall-drop",
        None,
        &[],
        &mock,
    );
    let b7 = c.trigger_active_response_with_guard_and_transport(
        "001",
        "disable-account",
        Some(json!({"data": {"srcip": "8.8.8.8"}})),
        &[],
        &mock,
    );
    assert!(
        guard(b1.await)
            && guard(b2.await)
            && guard(b3.await)
            && guard(b4.await)
            && guard(b5.await)
            && guard(b6.await)
            && guard(b7.await)
    );
    mock.inject_fault(MockResponse::Status(401, "bad mgr-mock-pass-0001".into()));
    let r = c.check_connection_with_transport(&mock).await;
    assert!(!err_s(r).contains("mgr-mock-pass-0001"));
    let http_c = WazuhConnector::new(wz_cfg("http://wazuh.example.com:55000", ""));
    assert!(guard(http_c.check_connection_with_transport(&mock).await));
}

#[tokio::test]
async fn elastic_security_kibana_space_es_fallback_status_and_security() {
    let ser: ElasticSecurityConfig = serde_json::from_str("{}").unwrap();
    assert!(ser.verify_ssl && ElasticSecurityConfig::default().verify_ssl);
    let es = "https://es.example.com:9200";
    let kbn = "https://kibana.example.com:5601";
    let key = "elastic-key-secret-01";
    let cfg = es_cfg(es, kbn, key, "", "", "soc-prod");
    assert!(!format!("{cfg:?}").contains(key));

    let closed = Arc::new(Mutex::new(Vec::<String>::new()));
    let cl2 = closed.clone();
    let mock = MockJsonTransport::new();
    mock.set_handler(move |r| {
        let (m, u, a) = (r.method, r.url.as_str(), r.header_value("authorization"));
        if m == HttpMethod::Get && u == "https://es.example.com:9200/" {
            assert_eq!(a, Some("ApiKey elastic-key-secret-01"));
            return ok(r#"{"cluster_name":"soc-lab","version":{"number":"8.17.0"}}"#);
        }
        let sig_u = "https://kibana.example.com:5601/s/soc-prod/api/detection_engine/signals";
        if m == HttpMethod::Post && u == format!("{sig_u}/search") {
            assert_eq!(r.header_value("kbn-xsrf"), Some("true"));
            assert_eq!(a, Some("ApiKey elastic-key-secret-01"));
            return ok(r#"{"hits":{"hits":[{"_id":"sig-42","_source":{"@timestamp":"2026-06-06T12:00:00Z","kibana":{"alert":{"workflow_status":"open","risk_score":85,"severity":"critical","rule":{"name":"Suspicious Regsvr32","rule_id":"rule-regsvr"}}},"host":{"name":"workstation-07"},"user":{"name":"alice"},"source":{"ip":"198.51.100.7"},"process":{"name":"regsvr32.exe"},"note":"Authorization: Basic dXNlcjpwYXNzd29yZA=="}}]}}"#);
        }
        if m == HttpMethod::Post && u == format!("{sig_u}/status") {
            assert_eq!(r.header_value("kbn-xsrf"), Some("true"));
            if let Some(TransportBody::Json(v)) = &r.body {
                assert_eq!(v["status"], "closed");
                assert_eq!(v["reason"], "false_positive");
                cl2.lock().unwrap().push(v["signal_ids"][0].as_str().unwrap().into());
            }
            return ok(r#"{"updated":1,"version_conflicts":0,"failures":[]}"#);
        }
        if m == HttpMethod::Post && u.ends_with("/.alerts-security.alerts-*/_search") {
            assert!(a.is_some_and(|h| h.starts_with("Basic ")));
            return ok(r#"{"hits":{"hits":[{"_id":"es-sig-1","_source":{"kibana":{"alert":{"risk_score":50,"rule":{"name":"ES Fallback Alert"}}}}}]}}"#);
        }
        Ok(TransportResponse::new(404, format!("unexpected {u}")))
    });

    let c = ElasticSecurityConnector::new(cfg);
    let st = c.check_connection_with_transport(&mock).await.unwrap();
    assert!(st.contains("8.17.0"));
    let al = c.fetch_alerts_with_transport("ws_1", 10, &mock).await;
    let al = al.unwrap();
    assert_eq!(al[0].source, AlertSource::ElasticSecurity);
    assert_eq!(
        (al[0].tenant_id.as_str(), al[0].severity.as_str()),
        ("soc-prod", "critical")
    );
    assert!(!al[0].raw_json.to_string().contains("dXNlcjpwYXNzd29yZA=="));

    let ids = vec!["sig-42".into()];
    let wb = c.update_alert_status_with_transport(&ids, "closed", Some("false_positive"), &mock);
    assert!(wb.await.unwrap().synced && closed.lock().unwrap().as_slice() == ["sig-42"]);

    // ES-only fallback with Basic auth when kibana_url is empty
    let es_only = ElasticSecurityConnector::new(es_cfg(es, "", "", "elastic", "es-pw", ""));
    let fb = es_only
        .search_alerts_with_transport(Some("Fallback"), 5, &mock)
        .await;
    assert_eq!(fb.unwrap()[0].external_id, "es-sig-1");

    // Negative security: invalid status, space_id traversal, secret scrubbing
    let b1 = c.update_alert_status_with_transport(&ids, "invalid", None, &mock);
    let bad_sp = ElasticSecurityConnector::new(es_cfg("", kbn, key, "", "", "../admin"));
    let b2 = bad_sp.fetch_alerts_with_transport("ws_1", 5, &mock);
    assert!(guard(b1.await) && guard(b2.await));
    mock.inject_fault(MockResponse::Status(403, format!("denied {key}")));
    assert!(!err_s(c.check_connection_with_transport(&mock).await).contains(key));
}

#[tokio::test]
async fn opensearch_siem_auto_detectors_findings_ack_and_security() {
    let ser: OpenSearchSiemConfig = serde_json::from_str("{}").unwrap();
    assert!(ser.verify_ssl && OpenSearchSiemConfig::default().verify_ssl);
    let tok = "os-bearer-secret-77";
    let cfg = os_cfg("https://os.example.com:9200", tok);
    assert!(!format!("{cfg:?}").contains(tok));

    let mock = MockJsonTransport::new();
    mock.set_handler(|r| {
        assert_eq!(r.header_value("authorization"), Some("Bearer os-bearer-secret-77"));
        let (m, u) = (r.method, r.url.as_str());
        if m == HttpMethod::Get && u == "https://os.example.com:9200/" {
            return ok(r#"{"cluster_name":"os-sec","version":{"number":"2.19.8"}}"#);
        }
        if m == HttpMethod::Post && u.ends_with("/_plugins/_security_analytics/detectors/_search") {
            return ok(r#"{"hits":{"hits":[{"_id":"det-win-01","_source":{"detector":{"name":"Win Sigma","detector_type":"windows","enabled":true,"last_update_time":1749211200000}}},{"_id":"Pr7FbaIBDODyfMDVOGWZ","_source":{"name":"hellpot-detector","detector_type":"network","enabled":true,"last_update_time":1749211200000}}]}}"#);
        }
        if m == HttpMethod::Get && u.ends_with("/findings/_search?size=25") {
            return ok(r#"{"total_findings":1,"findings":[{"id":"find-1","index":"win-2026","timestamp":1749211200000,"related_doc_ids":["doc-1"],"queries":[{"name":"Suspicious PowerShell","tags":["high"]}]}]}"#);
        }
        if m == HttpMethod::Get && u.contains("/alerts?detector_id=det-win-01") {
            return ok(r#"{"total_alerts":1,"alerts":[{"id":"os-alert-1","detector_id":"det-win-01","trigger_name":"High Trigger","state":"ACTIVE","severity":"1","start_time":1749211200000,"finding_ids":["find-1"]}]}"#);
        }
        if m == HttpMethod::Get && u.contains("/alerts?detector_id=Pr7FbaIBDODyfMDVOGWZ") {
            return ok(r#"{"total_alerts":0,"alerts":[]}"#);
        }
        if m == HttpMethod::Get && u.contains("/alerts?detectorType=windows") {
            return ok(r#"{"total_alerts":1,"alerts":[{"id":"os-alert-2","detector_id":"det-win-01","trigger_name":"Win Trigger","state":"ACTIVE","severity":"2","start_time":1749211200000,"finding_ids":[]}]}"#);
        }
        if m == HttpMethod::Post && u.ends_with("/detectors/det-win-01/_acknowledge/alerts") {
            return ok(r#"{"acknowledged":[{"id":"os-alert-1","state":"ACKNOWLEDGED"}],"failed":[]}"#);
        }
        Ok(TransportResponse::new(404, format!("unexpected {u}")))
    });

    let c = OpenSearchSiemConnector::new(cfg);
    let st = c.check_connection_with_transport(&mock).await.unwrap();
    assert!(st.contains("2.19.8"));
    let d = c.list_detectors_with_transport(&mock).await.unwrap();
    assert_eq!(d.len(), 2);
    assert_eq!(d[0].id, "det-win-01");
    assert_eq!(d[1].id, "Pr7FbaIBDODyfMDVOGWZ");
    assert_eq!(d[1].name, "hellpot-detector");
    let f = c.list_findings_with_transport(25, &mock).await.unwrap();
    assert_eq!(f[0].rule_names, vec!["Suspicious PowerShell"]);

    let auto = c.fetch_alerts_with_transport("ws_1", None, 10, &mock).await;
    let auto = auto.unwrap();
    assert_eq!(auto[0].source, AlertSource::OpenSearchSiem);
    assert_eq!(auto[0].severity, "critical");
    let by_t = c
        .fetch_alerts_with_transport("ws_1", Some("windows"), 10, &mock)
        .await;
    assert_eq!(by_t.unwrap()[0].external_id, "os-alert-2");

    let ids = vec!["os-alert-1".into()];
    let ack = c
        .acknowledge_alerts_with_transport("det-win-01", &ids, &mock)
        .await;
    let ack = ack.unwrap();
    assert!(ack.synced && ack.upstream_action == "acknowledge_alert");

    let b1 = c.acknowledge_alerts_with_transport("../evil", &ids, &mock);
    let b2 = c.fetch_alerts_with_transport("ws_1", Some("det/../../x"), 5, &mock);
    assert!(guard(b1.await) && guard(b2.await));
    mock.inject_fault(MockResponse::Status(500, format!("boom {tok}")));
    assert!(!err_s(c.check_connection_with_transport(&mock).await).contains(tok));
}

#[tokio::test]
async fn dfir_iris_tenant_isolation_escalation_closeout_ioc_and_security() {
    let ser: DfirIrisConfig = serde_json::from_str("{}").unwrap();
    assert!(ser.verify_ssl && DfirIrisConfig::default().verify_ssl);
    let key = "iris-secret-token-88";
    let cfg = DfirIrisConfig {
        base_url: "https://iris.example.com".into(),
        api_key: key.into(),
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
    };
    assert!(!format!("{cfg:?}").contains(key));

    let patched = Arc::new(Mutex::new(Vec::<String>::new()));
    let p2 = patched.clone();
    let mock = MockJsonTransport::new();
    mock.set_handler(move |r| {
        assert_eq!(r.header_value("authorization"), Some("Bearer iris-secret-token-88"));
        let (m, u) = (r.method, r.url.as_str());
        if m == HttpMethod::Get && u.ends_with("/api/v2/alerts?per_page=1") {
            return ok(r#"{"data":[],"total":2}"#);
        }
        if m == HttpMethod::Get && u.ends_with("/api/v2/alerts?per_page=20") {
            return ok(r#"{"data":[{"alert_id":1413,"alert_title":"Suspicious Beacon","alert_description":"C2 198.51.100.7","alert_severity_id":5,"alert_status_id":1,"alert_source":"Wazuh","customer":{"customer_id":10,"customer_name":"Tenant-Alpha"},"iocs":[{"ioc_value":"198.51.100.7","ioc_type":{"type_name":"ip-dst"}}]},{"alert_id":1414,"alert_title":"Brute Force","alert_description":"Failed logins","alert_severity_id":3,"alert_status_id":3,"alert_customer_id":22}],"total":2}"#);
        }
        if m == HttpMethod::Get && u.ends_with("/api/v2/cases?per_page=10") {
            return ok(r#"{"data":[{"case_id":77,"case_name":"IR-2026-01","case_description":"Active IR","client_id":10,"customer_name":"Tenant-Alpha","state_name":"Open"}]}"#);
        }
        if m == HttpMethod::Post && u.ends_with("/alerts/escalate/1413") {
            if let Some(TransportBody::Json(v)) = &r.body {
                assert_eq!(v["iocs_import_list"], json!(["ioc-uuid-1"]));
            }
            return ok(r#"{"data":{"case_id":77}}"#);
        }
        if m == HttpMethod::Patch && u.ends_with("/api/v2/alerts/1413") {
            p2.lock().unwrap().push(r.url.clone());
            return ok(r#"{"status":"success"}"#);
        }
        if m == HttpMethod::Post && u.ends_with("/api/v2/cases/77/iocs") {
            return ok(r#"{"data":{"ioc_id":501},"message":"IOC created"}"#);
        }
        Ok(TransportResponse::new(404, format!("unexpected {u}")))
    });

    let c = DfirIrisConnector::new(cfg);
    let st = c.check_connection_with_transport(&mock).await.unwrap();
    assert!(st.contains("total_alerts=2"));
    let al = c.fetch_alerts_with_transport("ws_1", 20, &mock).await;
    let al = al.unwrap();
    assert_eq!((al.len(), al[0].source.clone()), (2, AlertSource::DfirIris));
    assert_eq!(al[0].tenant_id, "Tenant-Alpha");
    assert_eq!(al[1].tenant_id, "customer_22");
    let cs = c.search_cases_with_transport(10, &mock).await.unwrap();
    assert_eq!(cs[0].case_id, "77");

    let imp = vec!["ioc-uuid-1".into()];
    let esc = c.escalate_alert_to_case_with_transport("1413", "Escalated", &imp, &mock);
    let esc = esc.await.unwrap();
    assert!(esc.synced && esc.upstream_action == "escalate_to_case");
    let upd = c
        .update_alert_status_with_transport("1413", 6, "Closed TP", &mock)
        .await;
    assert!(upd.unwrap().synced && patched.lock().unwrap().len() == 1);
    let ioc = c
        .add_case_ioc_with_transport("77", "198.51.100.7", 76, "C2", &mock)
        .await;
    assert_eq!(ioc.unwrap().ioc_id, "501");

    let b1 = c.escalate_alert_to_case_with_transport("../1413", "X", &[], &mock);
    let b2 = c.update_alert_status_with_transport("1413/admin", 6, "n", &mock);
    let b3 = c.add_case_ioc_with_transport("77?x=1", "198.51.100.7", 76, "d", &mock);
    assert!(guard(b1.await) && guard(b2.await) && guard(b3.await));
    mock.inject_fault(MockResponse::Status(401, format!("invalid {key}")));
    assert!(!err_s(c.check_connection_with_transport(&mock).await).contains(key));
}

#[tokio::test]
async fn misp_raw_authorization_header_search_events_sightings_and_security() {
    let ser: MispConfig = serde_json::from_str("{}").unwrap();
    assert!(ser.verify_ssl && MispConfig::default().verify_ssl);
    let raw_key = "misprawauthkey0123456789abcdef0123456789";
    let cfg = MispConfig {
        base_url: "https://misp.example.com".into(),
        api_key: raw_key.into(),
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
    };
    assert!(!format!("{cfg:?}").contains(raw_key));

    let sightings = Arc::new(Mutex::new(Vec::<Value>::new()));
    let s2 = sightings.clone();
    let mock = MockJsonTransport::new();
    mock.set_handler(move |r| {
        // MISP MUST send RAW Authorization key (NO Bearer prefix!) + Accept: application/json
        let auth = r.header_value("authorization").unwrap_or("");
        assert_eq!(auth, raw_key, "MISP Authorization must be raw key without Bearer");
        assert!(!auth.starts_with("Bearer ") && r.header_value("accept") == Some("application/json"));
        let (m, u) = (r.method, r.url.as_str());
        if m == HttpMethod::Get && u.ends_with("/servers/getPyMISPVersion.json") {
            return ok(r#"{"version":"2.5.12"}"#);
        }
        if m == HttpMethod::Post && u.ends_with("/attributes/restSearch") {
            return ok(r#"{"response":{"Attribute":[{"id":"1001","uuid":"c99506a6-1255-4b71-afa5-7b8ba48c3b1b","event_id":"42","category":"Network activity","type":"ip-dst","value":"198.51.100.7","to_ids":true,"timestamp":"1735689600","comment":"C2","Event":{"info":"APT Beacon Campaign"}}]}}"#);
        }
        if m == HttpMethod::Post && u.ends_with("/events/restSearch") {
            return ok(r#"{"response":[{"Event":{"id":"42","uuid":"00000000-0000-4000-8000-000000000042","info":"APT Beacon Campaign","threat_level_id":"1","publish_timestamp":"1735689600","attribute_count":"1","Orgc":{"name":"CERT-Example"},"Attribute":[{"type":"ip-dst","value":"198.51.100.7","category":"Network activity"}]}}]}"#);
        }
        if m == HttpMethod::Post && u.ends_with("/sightings/add") {
            if let Some(TransportBody::Json(v)) = &r.body {
                s2.lock().unwrap().push(v.clone());
            }
            return ok(r#"{"id":"12345","type":"0"}"#);
        }
        Ok(TransportResponse::new(404, format!("unexpected {u}")))
    });

    let c = MispConnector::new(cfg);
    let st = c.check_connection_with_transport(&mock).await.unwrap();
    assert!(st.contains("2.5.12"));
    let at = c
        .search_attributes_with_transport("198.51.100.7", 25, &mock)
        .await;
    assert_eq!(at.unwrap()[0].event_info, "APT Beacon Campaign");
    let ev = c
        .fetch_recent_events_with_transport("ws_1", 10, &mock)
        .await;
    let ev = ev.unwrap();
    assert_eq!(ev[0].source, AlertSource::Misp);
    assert_eq!(ev[0].severity, "high");
    assert_eq!(ev[0].tenant_id, "CERT-Example");

    let uid = "c99506a6-1255-4b71-afa5-7b8ba48c3b1b";
    let w0 = c.add_sighting_with_transport("198.51.100.7", MISP_SIGHTING_POSITIVE, &mock);
    let w1 = c.add_sighting_with_transport(uid, MISP_SIGHTING_FALSE_POSITIVE, &mock);
    let w2 = c.add_sighting_with_transport("198.51.100.7", MISP_SIGHTING_EXPIRATION, &mock);
    assert_eq!(w0.await.unwrap().upstream_action, "add_sighting");
    assert_eq!(
        w1.await.unwrap().upstream_action,
        "add_false_positive_sighting"
    );
    assert_eq!(w2.await.unwrap().upstream_action, "add_expiration_sighting");
    let sent = sightings.lock().unwrap().clone();
    assert_eq!(sent[0]["values"], json!(["198.51.100.7"]));
    assert_eq!(sent[1]["uuid"], json!(uid));
    assert_eq!((&sent[1]["type"], &sent[2]["type"]), (&json!(1), &json!(2)));

    let b1 = c.add_sighting_with_transport("198.51.100.7", 3, &mock);
    let bad_k = MispConnector::new(MispConfig {
        base_url: "https://misp.example.com".into(),
        api_key: "Bearer accidental-prefix".into(),
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
    });
    assert!(guard(b1.await) && guard(bad_k.check_connection_with_transport(&mock).await));
    let m = RequestMatcher::new(HttpMethod::Get, "/servers/getPyMISPVersion.json");
    let resp = MockResponse::Status(401, format!("rejected key {raw_key}"));
    mock.enqueue(m, resp);
    assert!(!err_s(c.check_connection_with_transport(&mock).await).contains(raw_key));

    // Verify LOW #4: ca_bundle & https_proxy forward into ReqwestTransport across all 5 free configs
    let (ca, px) = (
        Some("/etc/ssl/corp.pem".into()),
        Some("https://proxy.example.com:8443".into()),
    );
    let mut w = WazuhConfig::default();
    (w.ca_bundle, w.https_proxy) = (ca.clone(), px.clone());
    let mut e = ElasticSecurityConfig::default();
    (e.ca_bundle, e.https_proxy) = (ca.clone(), px.clone());
    let mut o = OpenSearchSiemConfig::default();
    (o.ca_bundle, o.https_proxy) = (ca.clone(), px.clone());
    let mut i = DfirIrisConfig::default();
    (i.ca_bundle, i.https_proxy) = (ca.clone(), px.clone());
    let mut mp = MispConfig::default();
    (mp.ca_bundle, mp.https_proxy) = (ca.clone(), px.clone());
    for tx in [
        WazuhConnector::new(w).transport(),
        ElasticSecurityConnector::new(e).transport(),
        OpenSearchSiemConnector::new(o).transport(),
        DfirIrisConnector::new(i).transport(),
        MispConnector::new(mp).transport(),
    ] {
        assert_eq!((tx.ca_bundle, tx.https_proxy), (ca.clone(), px.clone()));
    }
}
