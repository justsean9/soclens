//! Opt-in live E2E tests for the 6 self-hosted Docker SOC labs in
//! `labs/e2e-free-soc/docker-compose.yml` (`opensearch`, `elastic`, `wazuh`,
//! `dfir-iris`, `misp`, `opencti`). Run ONE profile at a time, then `down -v`.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};
use soclens_connectors::{
    dfir_iris::{DfirIrisConfig, DfirIrisConnector},
    elastic_security::{ElasticSecurityConfig, ElasticSecurityConnector},
    misp::{MispConfig, MispConnector},
    opencti::{OpenCtiConfig, OpenCtiConnector},
    opensearch_siem::{OpenSearchSiemConfig, OpenSearchSiemConnector},
    transport::{HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest},
    wazuh::{WazuhConfig, WazuhConnector},
    ConnectorError,
};

fn env_opt(k: &str) -> Option<String> {
    std::env::var(k)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}
fn env_any(keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| env_opt(k))
}
fn env_or(k: &str, d: &str) -> String {
    env_opt(k).unwrap_or_else(|| d.to_string())
}
fn lab_tx() -> ReqwestTransport {
    ReqwestTransport {
        verify_ssl: true,
        ca_bundle: env_opt("SOCLENS_E2E_CA_BUNDLE"),
        allow_loopback_http: true,
        timeout_secs: 20,
        ..Default::default()
    }
}
fn basic_hdr(u: &str, p: &str) -> (String, String) {
    (
        "Authorization".into(),
        format!("Basic {}", B64.encode(format!("{u}:{p}"))),
    )
}
async fn seed_ok(
    tx: &ReqwestTransport,
    method: HttpMethod,
    url: String,
    headers: Vec<(String, String)>,
    body: Value,
) -> Value {
    let req = TransportRequest {
        method,
        url: url.clone(),
        headers,
        query: Vec::new(),
        body: Some(TransportBody::Json(body)),
    };
    let resp = tx
        .execute(req)
        .await
        .unwrap_or_else(|e| panic!("seed {url} failed: {e}"));
    assert!(
        matches!(resp.status, 200 | 201),
        "seed {url} returned HTTP {}",
        resp.status
    );
    resp.json().unwrap_or(Value::Null)
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_opensearch_security_analytics() {
    let no_sec = env_opt("OPENSEARCH_DISABLE_SECURITY_PLUGIN")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(true);
    let pass = env_opt("OPENSEARCH_INITIAL_ADMIN_PASSWORD");
    if !no_sec && pass.is_none() {
        eprintln!("[skip] live_e2e_opensearch: set OPENSEARCH_INITIAL_ADMIN_PASSWORD");
        return;
    }
    let (def, user, pwd) = if no_sec {
        ("http://127.0.0.1:19200", String::new(), String::new())
    } else {
        (
            "https://127.0.0.1:19200",
            env_or("OPENSEARCH_USERNAME", "admin"),
            pass.unwrap_or_default(),
        )
    };
    let mut os_cfg = OpenSearchSiemConfig::default();
    os_cfg.url = env_or("OPENSEARCH_URL", def);
    os_cfg.username = user;
    os_cfg.password = pwd;
    os_cfg.verify_ssl = true;
    os_cfg.ca_bundle = env_any(&["OPENSEARCH_CA_BUNDLE", "SOCLENS_E2E_CA_BUNDLE"]);
    let conn = OpenSearchSiemConnector::new(os_cfg);
    let st = conn
        .check_connection()
        .await
        .expect("OpenSearch check failed");
    assert!(st.contains("OpenSearch"));
    let dets = match conn.list_detectors().await {
        Ok(d) => d,
        Err(ConnectorError::Upstream { status: 404, .. }) => Vec::new(),
        Err(e) => panic!("list_detectors failed: {e}"),
    };
    let findings = match conn.list_findings(10).await {
        Ok(f) => f,
        Err(ConnectorError::Upstream { status: 404, .. }) => Vec::new(),
        Err(e) => panic!("list_findings failed: {e}"),
    };
    let alerts = conn
        .fetch_alerts("ws_e2e", Some("windows"), 10)
        .await
        .unwrap_or_default();
    if let (Some(d), Some(a)) = (dets.first(), alerts.first()) {
        let ack = conn
            .acknowledge_alerts(&d.id, std::slice::from_ref(&a.external_id))
            .await
            .expect("acknowledge_alerts failed");
        assert!(ack.synced);
    }
    assert!(matches!(
        conn.acknowledge_alerts("det-e2e", &[]).await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    eprintln!(
        "[ok] opensearch: {st} (det={}, find={}, alerts={})",
        dets.len(),
        findings.len(),
        alerts.len()
    );
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_elastic_security() {
    let (pass, key) = (env_opt("ELASTIC_PASSWORD"), env_opt("ELASTIC_API_KEY"));
    if pass.is_none() && key.is_none() {
        eprintln!("[skip] live_e2e_elastic: set ELASTIC_PASSWORD or ELASTIC_API_KEY");
        return;
    }
    let es_url = env_or("ELASTIC_ES_URL", "http://127.0.0.1:19201");
    let kbn_url = env_or("ELASTIC_KIBANA_URL", "http://127.0.0.1:15601");
    let user = env_or("ELASTIC_USERNAME", "elastic");
    let auth = match key.as_deref() {
        Some(k) => ("Authorization".into(), format!("ApiKey {k}")),
        None => basic_hdr(&user, pass.as_deref().unwrap_or_default()),
    };
    let seed_url = format!(
        "{}/.alerts-security.alerts-default/_doc/soclens-e2e-sig-1?refresh=true",
        es_url.trim_end_matches('/')
    );
    let doc = json!({
        "@timestamp": "2026-01-15T12:00:00Z",
        "kibana": {"alert": {
            "workflow_status": "open", "severity": "high", "risk_score": 73,
            "rule": {"name": "Synthetic E2E Beacon", "rule_id": "e2e-rule-1"}
        }},
        "host": {"name": "workstation-e2e.example.com"},
        "user": {"name": "analyst.e2e"},
        "source": {"ip": "198.51.100.42"}
    });
    seed_ok(&lab_tx(), HttpMethod::Put, seed_url, vec![auth], doc).await;

    let mut es_cfg = ElasticSecurityConfig::default();
    es_cfg.es_url = es_url.clone();
    es_cfg.api_key = key.clone().unwrap_or_default();
    es_cfg.username = user.clone();
    es_cfg.password = pass.clone().unwrap_or_default();
    es_cfg.verify_ssl = true;
    es_cfg.ca_bundle = env_any(&["ELASTIC_CA_BUNDLE", "SOCLENS_E2E_CA_BUNDLE"]);
    let es_conn = ElasticSecurityConnector::new(es_cfg);
    let st = es_conn
        .check_connection()
        .await
        .expect("Elastic ES check failed");
    let alerts = es_conn
        .fetch_alerts("ws_e2e", 10)
        .await
        .expect("fetch_alerts failed");
    assert!(!alerts.is_empty(), "expected seeded Elastic alert");
    let hits = es_conn
        .search_alerts(Some("workstation-e2e.example.com"), 10)
        .await
        .expect("search_alerts failed");
    assert!(!hits.is_empty(), "expected Elastic search hit");

    let mut kbn_cfg = ElasticSecurityConfig::default();
    kbn_cfg.es_url = es_url;
    kbn_cfg.kibana_url = kbn_url;
    kbn_cfg.api_key = key.unwrap_or_default();
    kbn_cfg.username = user;
    kbn_cfg.password = pass.unwrap_or_default();
    kbn_cfg.verify_ssl = true;
    kbn_cfg.ca_bundle = env_any(&["ELASTIC_CA_BUNDLE", "SOCLENS_E2E_CA_BUNDLE"]);
    let kbn = ElasticSecurityConnector::new(kbn_cfg);
    let _ = kbn.check_connection().await;
    if env_opt("SOCLENS_E2E_ELASTIC_WRITEBACK").as_deref() == Some("1") {
        let wb = kbn
            .update_alert_status(&["soclens-e2e-sig-1".into()], "acknowledged", Some("E2E"))
            .await
            .expect("Kibana update_alert_status failed");
        assert!(wb.synced);
    }
    eprintln!(
        "[ok] elastic: {st} (fetched={}, hits={})",
        alerts.len(),
        hits.len()
    );
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_wazuh_manager_and_indexer() {
    let (Some(m_pass), Some(i_pass)) = (
        env_opt("WAZUH_API_PASSWORD"),
        env_opt("WAZUH_INDEXER_PASSWORD"),
    ) else {
        eprintln!("[skip] live_e2e_wazuh: set WAZUH_API_PASSWORD & WAZUH_INDEXER_PASSWORD");
        return;
    };
    let m_url = env_or("WAZUH_MANAGER_URL", "https://127.0.0.1:55000");
    let m_user = env_or("WAZUH_API_USERNAME", "wazuh-wui");
    let i_url = env_or("WAZUH_INDEXER_URL", "https://127.0.0.1:19202");
    let i_user = env_or("WAZUH_INDEXER_USERNAME", "admin");
    let (tx, auth, ibase) = (
        lab_tx(),
        basic_hdr(&i_user, &i_pass),
        i_url.trim_end_matches('/'),
    );
    seed_ok(
        &tx,
        HttpMethod::Put,
        format!("{ibase}/wazuh-alerts-4.x-e2e/_doc/soclens-wz-1?refresh=true"),
        vec![auth.clone()],
        json!({
            "timestamp": "2026-01-15T12:00:00.000+0000",
            "rule": {"id": "100101", "level": 10, "description": "Synthetic E2E SSH Brute Force"},
            "agent": {"id": "000", "name": "endpoint01.example.com", "ip": "198.51.100.10"},
            "full_log": "Failed password from 198.51.100.50"
        }),
    )
    .await;
    seed_ok(
        &tx,
        HttpMethod::Put,
        format!("{ibase}/wazuh-states-vulnerabilities-e2e/_doc/soclens-vuln-1?refresh=true"),
        vec![auth],
        json!({
            "agent": {"id": "000", "name": "endpoint01.example.com"},
            "vulnerability": {"id": "CVE-2021-44228", "severity": "Critical"},
            "package": {"name": "log4j-core", "version": "2.14.1"}
        }),
    )
    .await;

    let conn = WazuhConnector::new(WazuhConfig {
        manager_url: m_url,
        manager_user: m_user,
        manager_password: m_pass,
        indexer_url: i_url,
        indexer_user: i_user,
        indexer_password: i_pass,
        verify_ssl: true,
        ca_bundle: env_any(&["WAZUH_CA_BUNDLE", "SOCLENS_E2E_CA_BUNDLE"]),
        https_proxy: None,
    });
    let st = conn.check_connection().await.unwrap();
    let agents = conn.list_agents(10, None).await.unwrap();
    let alerts = conn.fetch_alerts("ws_e2e", 10).await.unwrap();
    assert!(!alerts.is_empty(), "expected seeded Wazuh alert");
    let vulns = conn.search_vulns(Some("000"), 10).await.unwrap();
    assert!(!vulns.is_empty(), "expected seeded Wazuh CVE");
    assert!(matches!(
        conn.trigger_active_response("000", "bad\ncmd", None).await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    eprintln!(
        "[ok] wazuh: {st} (agents={}, alerts={}, vulns={})",
        agents.len(),
        alerts.len(),
        vulns.len()
    );
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_dfir_iris_alerts_cases_iocs() {
    let Some(api_key) = env_any(&["SOCLENS_E2E_IRIS_API_KEY", "DFIR_IRIS_API_KEY"]) else {
        eprintln!("[skip] live_e2e_dfir_iris: set SOCLENS_E2E_IRIS_API_KEY");
        return;
    };
    let base_url = env_or("DFIR_IRIS_URL", "https://127.0.0.1:18443");
    let hdr = ("Authorization".into(), format!("Bearer {api_key}"));
    let seeded = seed_ok(
        &lab_tx(),
        HttpMethod::Post,
        format!("{}/alerts/add", base_url.trim_end_matches('/')),
        vec![hdr],
        json!({
            "alert_title": "SOCLens E2E Alert (workstation.example.com)",
            "alert_description": "Synthetic RFC-5737 indicator 198.51.100.55",
            "alert_source": "soclens-e2e",
            "alert_severity_id": 4, "alert_status_id": 2, "alert_customer_id": 1
        }),
    )
    .await;
    let sid = seeded
        .pointer("/alert_id")
        .or_else(|| seeded.pointer("/data/alert_id"))
        .and_then(|v| {
            v.as_u64()
                .map(|n| n.to_string())
                .or_else(|| v.as_str().map(str::to_owned))
        });

    let conn = DfirIrisConnector::new(DfirIrisConfig {
        base_url,
        api_key,
        verify_ssl: true,
        ca_bundle: env_any(&["DFIR_IRIS_CA_BUNDLE", "SOCLENS_E2E_CA_BUNDLE"]),
        https_proxy: None,
    });
    let st = conn
        .check_connection()
        .await
        .expect("DFIR-IRIS check failed");
    let alerts = conn
        .fetch_alerts("ws_e2e", 20)
        .await
        .expect("fetch_alerts failed");
    let cases = conn.search_cases(20).await.expect("search_cases failed");
    if let Some(aid) = sid.or_else(|| alerts.first().map(|a| a.external_id.clone())) {
        assert!(
            conn.update_alert_status(&aid, 3, "Triaged by SOCLens E2E")
                .await
                .expect("update_alert_status failed")
                .synced
        );
        assert!(
            conn.escalate_alert_to_case(&aid, "SOCLens E2E Case", &["198.51.100.55".into()])
                .await
                .expect("escalate failed")
                .synced
        );
    }
    if let Some(c) = cases.first() {
        let ioc = conn
            .add_case_ioc(&c.case_id, "198.51.100.55", 76, "RFC 5737 E2E IOC")
            .await
            .expect("add_case_ioc failed");
        assert!(!ioc.ioc_value.is_empty());
    }
    eprintln!(
        "[ok] dfir_iris: {st} (alerts={}, cases={})",
        alerts.len(),
        cases.len()
    );
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_misp_events_attributes_sightings() {
    let Some(misp_key) = env_opt("MISP_ADMIN_KEY").or_else(|| env_opt("SOCLENS_E2E_MISP_API_KEY"))
    else {
        eprintln!("[skip] live_e2e_misp: set MISP_ADMIN_KEY");
        return;
    };
    let base_url = env_or("MISP_URL", "https://127.0.0.1:18444");
    let tx = lab_tx();
    let hdrs = vec![
        ("Authorization".into(), misp_key.clone()),
        ("Accept".into(), "application/json".into()),
    ];
    let created = seed_ok(
        &tx,
        HttpMethod::Post,
        format!("{}/events/add", base_url.trim_end_matches('/')),
        hdrs.clone(),
        json!({"Event": {
            "info": "SOCLens Live E2E Synthetic Event (example.com)",
            "threat_level_id": "2", "analysis": "1", "distribution": "0",
            "Attribute": [{"type": "ip-dst", "category": "Network activity",
                "value": "198.51.100.77", "comment": "RFC 5737 synthetic E2E IOC"}]
        }}),
    )
    .await;
    if let Some(eid) = created.pointer("/Event/id").and_then(Value::as_str) {
        let _ = seed_ok(
            &tx,
            HttpMethod::Post,
            format!("{}/events/publish/{eid}", base_url.trim_end_matches('/')),
            hdrs,
            json!({}),
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }

    let conn = MispConnector::new(MispConfig {
        base_url,
        api_key: misp_key,
        verify_ssl: true,
        ca_bundle: env_any(&["MISP_CA_BUNDLE", "SOCLENS_E2E_CA_BUNDLE"]),
        https_proxy: None,
    });
    let st = conn.check_connection().await.expect("MISP check failed");
    let evs = conn
        .fetch_recent_events("ws_e2e", 10)
        .await
        .expect("fetch_recent_events failed");
    assert!(!evs.is_empty(), "expected seeded MISP event");
    let attrs = conn
        .search_attributes("198.51.100.77", 10)
        .await
        .expect("search_attributes failed");
    assert!(!attrs.is_empty(), "expected seeded MISP attribute");
    let sight = conn
        .add_sighting("198.51.100.77", 0)
        .await
        .expect("add_sighting failed");
    assert!(sight.synced);
    eprintln!(
        "[ok] misp: {st} (events={}, attrs={})",
        evs.len(),
        attrs.len()
    );
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_opencti_graphql_observables_incidents_notes() {
    let Some(token) = env_any(&["OPENCTI_ADMIN_TOKEN", "SOCLENS_E2E_OPENCTI_TOKEN"]) else {
        eprintln!("[skip] live_e2e_opencti: set OPENCTI_ADMIN_TOKEN");
        return;
    };
    let base_url = env_or("OPENCTI_URL", "http://127.0.0.1:18080");
    let gql = format!("{}/graphql", base_url.trim_end_matches('/'));
    let auth = ("Authorization".into(), format!("Bearer {token}"));
    let tx = lab_tx();
    seed_ok(
        &tx,
        HttpMethod::Post,
        gql.clone(),
        vec![auth.clone()],
        json!({
            "query": "mutation ($t: String!, $i: IPv4AddrAddInput) { stixCyberObservableAdd(type: $t, IPv4Addr: $i) { id } }",
            "variables": {"t": "IPv4-Addr", "i": {"value": "198.51.100.88"}}
        }),
    )
    .await;
    let inc = seed_ok(
        &tx,
        HttpMethod::Post,
        gql,
        vec![auth],
        json!({
            "query": "mutation ($i: IncidentAddInput!) { incidentAdd(input: $i) { id name } }",
            "variables": {"i": {"name": "SOCLens E2E Synthetic Incident", "severity": "high"}}
        }),
    )
    .await;
    let inc_id = inc
        .pointer("/data/incidentAdd/id")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let mut octi_cfg = OpenCtiConfig::default();
    octi_cfg.base_url = base_url;
    octi_cfg.api_token = token;
    octi_cfg.verify_ssl = true;
    octi_cfg.ca_bundle = env_any(&["OPENCTI_CA_BUNDLE", "SOCLENS_E2E_CA_BUNDLE"]);
    let conn = OpenCtiConnector::new(octi_cfg);
    let st = conn.check_connection().await.expect("OpenCTI check failed");
    let obs = conn
        .search_observables("198.51.100.88", 10)
        .await
        .expect("search_observables failed");
    let incs = conn
        .fetch_incidents("ws_e2e", 10)
        .await
        .expect("fetch_incidents failed");
    assert!(!incs.is_empty(), "expected seeded OpenCTI incident");
    if let Some(id) = inc_id.or_else(|| incs.first().map(|i| i.external_id.clone())) {
        assert!(
            conn.add_note(&id, "SOCLens live E2E note")
                .await
                .expect("add_note failed")
                .synced
        );
    }
    eprintln!(
        "[ok] opencti: {st} (obs={}, incidents={})",
        obs["count"],
        incs.len()
    );
}
