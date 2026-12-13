//! Pure-Rust MockJsonTransport contract & negative security tests for 7 commercial connectors.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use soclens_connectors::transport::{mock::MockJsonTransport, HttpMethod::*, *};
use soclens_connectors::{
    cortex_xdr::*, crowdstrike::*, ms_defender_xdr::*, ms_sentinel::*, proofpoint_tap::*,
    provider::CloseoutWritebackResult, tenable::*, wiz::*, *,
};
use soclens_core::AlertSource;
use std::future::Future;
use std::sync::{Arc, Mutex};

const CS_CFG: &str = r#"{"base_url":"https://api.crowdstrike.example.com","client_id":"mock-cs-cid-01","client_secret":"mock-cs-secret-val-901"}"#;
const CS_IDS: &str = r#"{"resources":["cid1:ind:aid1:99"],"errors":[]}"#;
const CS_AID: &str = r#"{"resources":["aid1"],"errors":[]}"#;
const CS_DEV: &str = r#"{"resources":[{"device_id":"aid1","hostname":"wks-cs-01"}],"errors":[]}"#;
const MDE_CFG: &str = r#"{"tenant_id":"tenant-guid-01","client_id":"mde-app-01","client_secret":"mock-mde-secret-val-902","graph_base_url":"https://graph.example.com","mde_base_url":"https://api.security.example.com","auth_base_url":"https://login.example.com"}"#;
const MDE_INC: &str = r#"{"value":[{"id":"1042","displayName":"Ransomware","severity":"high","status":"active","classification":"truePositive","determination":"malware","createdDateTime":"2026-06-01T10:00:00Z","alerts":[{"evidence":[{"deviceDnsName":"wks-mde-01.example.com"}]}]}]}"#;
const SEN_CFG: &str = r#"{"tenant_id":"ent-t1","client_id":"sent-c1","client_secret":"mock-sentinel-sec-903","subscription_id":"sub-01","resource_group":"rg-sec","workspace_name":"ws-sec","workspace_id":"11111111-2222-3333-4444-555555555555","arm_base_url":"https://management.azure.example.com","logs_base_url":"https://logs.azure.example.com","auth_base_url":"https://login.example.com"}"#;
const SEN_LIST: &str = r#"{"value":[{"name":"inc-7","etag":"\"etag-v1\"","properties":{"title":"Impossible travel","severity":"High","status":"New","createdTimeUtc":"2026-06-01T10:00:00Z"}}]}"#;
const SEN_ONE: &str = r#"{"name":"inc-7","etag":"\"etag-v1\"","properties":{"title":"Impossible travel","severity":"High","status":"New"}}"#;
const SEN_BASE: &str = "/subscriptions/sub-01/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/ws-sec/providers/Microsoft.SecurityInsights/incidents";
const SEN_QRY: &str = "/v1/workspaces/11111111-2222-3333-4444-555555555555/query";
const CX_CFG: &str = r#"{"base_url":"https://api-tenant.xdr.example.com","api_key_id":"42","api_key":"mock-cortex-key-904","auth_mode":"advanced"}"#;
const CX_INC: &str = r#"{"reply":{"incidents":[{"incident_id":"1001","name":"LSASS Dump","severity":"high","status":"new","creation_time":1748772000000,"hosts":["srv-01"]}]}}"#;
const WIZ_CFG: &str = r#"{"auth_url":"https://auth.app.wiz.example.com/oauth/token","api_url":"https://api.us1.app.wiz.example.com/graphql","client_id":"wiz-cid-01","client_secret":"mock-wiz-sec-905"}"#;
const WIZ_ISS: &str = r#"{"data":{"issuesV2":{"totalCount":1,"nodes":[{"id":"wiz-iss-1","severity":"CRITICAL","status":"OPEN","createdAt":"2026-06-01T10:00:00Z","sourceRule":{"id":"r1","name":"Public S3"},"projects":[{"id":"p1","name":"Prod","slug":"prod-aws"}],"entitySnapshot":{"id":"e1","name":"bkt-01","type":"BUCKET","cloudPlatform":"AWS"}}]}}}"#;
const TEN_CFG: &str = r#"{"base_url":"https://cloud.tenable.example.com","access_key":"mock-tenable-ak-906","secret_key":"mock-tenable-sk-906"}"#;
const TEN_VULN: &str = r#"{"vulnerabilities":[{"plugin_id":19506,"plugin_name":"OpenSSL RCE","plugin_family":"Linux","severity":4,"count":3,"vpr":{"score":9.4}}]}"#;
const TEN_AST: &str = r#"{"assets":[{"id":"asset-1","fqdn":["host01.example.com"]}]}"#;
const TEN_AV: &str = r#"{"vulnerabilities":[{"plugin_id":19506}]}"#;
const TAP_CFG: &str = r#"{"base_url":"https://tap-api-v2.proofpoint.example.com","principal":"tap-sp-01","secret":"mock-tap-sec-907"}"#;
const TAP_SIEM: &str = r#"{"queryEndTime":"2026-06-01T12:30:00Z","clicksPermitted":[{"GUID":"clk-1","classification":"phish","threatID":"thr-123","url":"https://evil.example/login","sender":"attacker@evil.example","recipient":"alice@example.com","clickTime":"2026-06-01T12:15:00Z"}],"messagesDelivered":[{"GUID":"msg-2","fromAddress":["Spoof <spoof@evil.example>"],"recipient":["bob@example.com"],"subject":"Urgent Invoice","messageTime":"2026-06-01T12:10:00Z","threatsInfoMap":[{"classification":"malware","threatID":"thr-456","threatStatus":"active"}],"messageParts":[{"filename":"inv.docm","sha256":"cafebabe02","sandboxStatus":"threat"}]}]}"#;
const TAP_SUM: &str = r#"{"id":"thr-123","category":"phish","severity":850}"#;

fn cfg<T: DeserializeOwned>(s: &str) -> T {
    serde_json::from_str(s).expect("cfg")
}
fn ok(s: &str) -> TransportResult {
    Ok(TransportResponse::new(200, s))
}
fn st(c: u16, s: &str) -> TransportResult {
    Ok(TransportResponse::new(c, s))
}
fn mk<F: Fn(&TransportRequest) -> TransportResult + Send + Sync + 'static>(
    f: F,
) -> MockJsonTransport {
    let m = MockJsonTransport::new();
    m.set_handler(f);
    m
}
async fn go<T>(f: impl Future<Output = Result<T, ConnectorError>>) -> T {
    f.await.unwrap()
}
async fn chk_ok(f: impl Future<Output = Result<String, ConnectorError>>, needle: &str) {
    assert!(f.await.unwrap().contains(needle));
}
async fn synced(f: impl Future<Output = Result<CloseoutWritebackResult, ConnectorError>>) {
    assert!(f.await.unwrap().synced);
}
async fn must_blk<T>(f: impl Future<Output = Result<T, ConnectorError>>) {
    assert!(matches!(f.await, Err(ConnectorError::GuardBlocked(_))));
}
fn path(r: &TransportRequest) -> &str {
    let s = r.url.split_once("://").map_or(r.url.as_str(), |x| x.1);
    s.find('/').map_or(s, |j| &s[j..])
}
fn hv<'a>(r: &'a TransportRequest, k: &str) -> Option<&'a str> {
    r.header_value(k)
}
fn qv<'a>(r: &'a TransportRequest, k: &str) -> Option<&'a str> {
    r.query.iter().find(|p| p.0 == k).map(|p| p.1.as_str())
}
fn fv<'a>(r: &'a TransportRequest, k: &str) -> Option<&'a str> {
    match r.body.as_ref()? {
        TransportBody::Form(p) => p.iter().find(|x| x.0 == k).map(|x| x.1.as_str()),
        _ => None,
    }
}
fn jb(r: &TransportRequest) -> &Value {
    let TransportBody::Json(v) = r.body.as_ref().expect("json") else {
        panic!("not json");
    };
    v
}
fn leak_tx(secret: &'static str) -> MockJsonTransport {
    mk(move |_| st(500, &format!("echoed {secret}")))
}
async fn redacted<T: std::fmt::Debug>(f: impl Future<Output = Result<T, ConnectorError>>, s: &str) {
    let e = format!("{}", f.await.unwrap_err());
    assert!(!e.contains(s) && e.contains("[REDACTED]"));
}

#[tokio::test]
async fn crowdstrike_contract_v3_and_negative_security() {
    let sec = "mock-cs-secret-val-901";
    let c0: CrowdStrikeConfig = cfg(CS_CFG);
    assert!(c0.verify_ssl && !format!("{c0:?}").contains(sec));
    let c = CrowdStrikeConnector::new(c0.clone());
    let state = Arc::new(Mutex::new(("new".to_string(), "normal".to_string())));
    let s2 = state.clone();
    let m = mk(move |r| {
        if (r.method, path(r)) == (Post, "/oauth2/token") {
            assert_eq!(fv(r, "client_id"), Some("mock-cs-cid-01"));
            assert_eq!(fv(r, "client_secret"), Some(sec));
            return ok(r#"{"access_token":"cs-tok-01","expires_in":1799}"#);
        }
        if hv(r, "authorization") != Some("Bearer cs-tok-01") {
            return st(401, "bad bearer");
        }
        match (r.method, path(r)) {
            (Get, "/alerts/queries/alerts/v2") => ok(CS_IDS),
            (Post, "/alerts/entities/alerts/v2") => {
                assert_eq!(jb(r)["composite_ids"], json!(["cid1:ind:aid1:99"]));
                let (as_, ct) = s2.lock().unwrap().clone();
                ok(&format!(
                    r#"{{"errors":[],"resources":[{{"composite_id":"cid1:ind:aid1:99","cid":"cid1","name":"Suspicious PS","severity":85,"status":"{as_}","created_timestamp":"2026-06-01T10:00:00Z","device":{{"device_id":"aid1","hostname":"wks-cs-01","local_ip":"192.0.2.15","containment_status":"{ct}"}},"behaviors":[{{"filename":"powershell.exe","sha256":"deadbeef01"}}]}}]}}"#
                ))
            }
            (Get, "/devices/queries/devices-scroll/v1") => ok(CS_AID),
            (Post, "/devices/entities/devices/v2") => {
                assert_eq!(jb(r)["ids"], json!(["aid1"]));
                ok(CS_DEV)
            }
            (Patch, "/alerts/entities/alerts/v3") => {
                let b = jb(r);
                assert_eq!(b["composite_ids"], json!(["cid1:ind:aid1:99"]));
                assert_eq!(b["action_parameters"][0]["value"], "closed");
                assert_eq!(b["action_parameters"][1]["name"], "append_comment");
                s2.lock().unwrap().0 = "closed".into();
                ok(CS_IDS)
            }
            (Post, "/devices/entities/devices-actions/v2") => {
                assert_eq!(jb(r)["ids"], json!(["aid1"]));
                let ct = qv(r, "action_name") == Some("contain");
                s2.lock().unwrap().1 = if ct { "contained" } else { "normal" }.into();
                st(202, CS_AID)
            }
            _ => st(404, "not found"),
        }
    });
    chk_ok(c.check_connection_with_transport(&m), "connected").await;
    let alerts = go(c.fetch_alerts_with_transport("ws1", 10, &m)).await;
    let ev = alerts[0].evidence.as_ref().unwrap();
    assert!(alerts[0].source == AlertSource::CrowdStrike && alerts[0].severity == "critical");
    assert_eq!(ev.endpoint.as_ref().unwrap().hostname, "wks-cs-01");
    let dev = go(c.get_device_with_transport("wks-cs-01", &m)).await;
    assert_eq!(dev.unwrap()["device_id"], "aid1");
    let ids = vec!["cid1:ind:aid1:99".into()];
    synced(c.update_alert_status_with_transport(&ids, "closed", Some("ok"), &m)).await;
    assert_eq!(state.lock().unwrap().0, "closed");
    synced(c.host_containment_with_transport("aid1", true, &m)).await;
    assert_eq!(state.lock().unwrap().1, "contained");
    synced(c.host_containment_with_transport("aid1", false, &m)).await;
    assert_eq!(state.lock().unwrap().1, "normal");
    must_blk(c.get_device_with_transport("a' OR 1=1", &m)).await;
    must_blk(c.host_containment_with_transport("../aid1", true, &m)).await;
    let mut bad_cfg = c0;
    bad_cfg.base_url = "http://x.example".into();
    must_blk(CrowdStrikeConnector::new(bad_cfg).check_connection_with_transport(&m)).await;
    redacted(c.check_connection_with_transport(&leak_tx(sec)), sec).await;
}

#[tokio::test]
async fn ms_defender_two_plane_oauth_isolation_and_security() {
    let sec = "mock-mde-secret-val-902";
    let c0: MsDefenderXdrConfig = cfg(MDE_CFG);
    assert!(c0.verify_ssl && !format!("{c0:?}").contains(sec));
    let c = MsDefenderXdrConnector::new(c0);
    let iso = Arc::new(Mutex::new(false));
    let iso2 = iso.clone();
    let m = mk(move |r| {
        if (r.method, path(r)) == (Post, "/tenant-guid-01/oauth2/v2.0/token") {
            return match fv(r, "scope") {
                Some(GRAPH_OAUTH_SCOPE) => ok(r#"{"access_token":"graph-tok"}"#),
                Some(DEFAULT_MDE_OAUTH_SCOPE) => ok(r#"{"access_token":"mde-tok"}"#),
                _ => st(400, "bad scope"),
            };
        }
        if r.url.starts_with("https://graph.example.com") {
            if hv(r, "authorization") != Some("Bearer graph-tok") {
                return st(403, "wrong graph audience");
            }
            return match (r.method, path(r)) {
                (Get, "/v1.0/security/incidents") => ok(MDE_INC),
                (Patch, "/v1.0/security/incidents/1042") => {
                    assert_eq!(jb(r)["classification"], "truePositive");
                    assert_eq!(jb(r)["determination"], "malware");
                    ok(r#"{"id":"1042","status":"resolved"}"#)
                }
                _ => st(404, "not found"),
            };
        }
        if hv(r, "authorization") != Some("Bearer mde-tok") {
            return st(403, "wrong mde audience");
        }
        match (r.method, path(r)) {
            (Post, "/api/machines/mach-1/isolate") => {
                assert_eq!(jb(r)["IsolationType"], "Full");
                *iso2.lock().unwrap() = true;
                st(201, r#"{"id":"act-9","status":"Pending"}"#)
            }
            (Post, "/api/machines/mach-1/unisolate") => {
                *iso2.lock().unwrap() = false;
                st(201, r#"{"id":"act-10","status":"Pending"}"#)
            }
            _ => st(404, "not found"),
        }
    });
    chk_ok(c.check_connection_with_transport(&m), "connected").await;
    let items = go(c.fetch_incidents_with_transport("ws1", 10, &m)).await;
    assert_eq!(items[0].source, AlertSource::MicrosoftDefenderXdr);
    assert_eq!(items[0].disposition, "true_positive");
    let (tp, mw, cm) = (Some("true_positive"), Some("malware"), Some("done"));
    synced(c.update_incident_with_transport("1042", "resolved", tp, mw, cm, &m)).await;
    synced(c.isolate_machine_with_transport("mach-1", true, "Malware", &m)).await;
    assert!(*iso.lock().unwrap());
    synced(c.isolate_machine_with_transport("mach-1", false, "Clean", &m)).await;
    assert!(!*iso.lock().unwrap());
    must_blk(c.update_incident_with_transport("../1042", "resolved", None, None, None, &m)).await;
    must_blk(c.isolate_machine_with_transport("mach-1", true, "  ", &m)).await;
    must_blk(c.isolate_machine_with_transport("../mach-1", true, "ok", &m)).await;
    redacted(c.check_connection_with_transport(&leak_tx(sec)), sec).await;
}

#[tokio::test]
async fn ms_sentinel_etag_put_kql_guard_and_dynamic_scope() {
    let sec = "mock-sentinel-sec-903";
    let c0: MsSentinelConfig = cfg(SEN_CFG);
    assert!(c0.verify_ssl && !format!("{c0:?}").contains(sec));
    let c = MsSentinelConnector::new(c0);
    let commented = Arc::new(Mutex::new(false));
    let cp = commented.clone();
    let m = mk(move |r| {
        let p = path(r);
        if (r.method, p) == (Post, "/ent-t1/oauth2/v2.0/token") {
            return match fv(r, "scope") {
                Some("https://management.azure.example.com/.default") => {
                    ok(r#"{"access_token":"arm"}"#)
                }
                Some("https://logs.azure.example.com/.default") => ok(r#"{"access_token":"logs"}"#),
                _ => st(400, "bad scope"),
            };
        }
        if let Some(sub) = p.strip_prefix(SEN_BASE) {
            assert_eq!(qv(r, "api-version"), Some(SENTINEL_API_VERSION));
            if hv(r, "authorization") != Some("Bearer arm") {
                return st(403, "wrong arm token");
            }
            return match (r.method, sub) {
                (Get, "") => ok(SEN_LIST),
                (Get, "/inc-7") => ok(SEN_ONE),
                (Put, "/inc-7") => {
                    assert_eq!(jb(r)["etag"], "\"etag-v1\"");
                    assert_eq!(jb(r)["properties"]["title"], "Impossible travel");
                    assert_eq!(jb(r)["properties"]["status"], "Closed");
                    ok(r#"{"name":"inc-7","etag":"\"etag-v2\""}"#)
                }
                (Put, s) if s.starts_with("/inc-7/comments/") => {
                    assert_eq!(jb(r)["properties"]["message"], "Verified theft");
                    *cp.lock().unwrap() = true;
                    ok(r#"{"name":"comment-1"}"#)
                }
                _ => st(404, "not found"),
            };
        }
        if (r.method, p) == (Post, SEN_QRY) {
            if hv(r, "authorization") != Some("Bearer logs") {
                return st(403, "wrong logs token");
            }
            return ok(r#"{"tables":[{"name":"PrimaryResult","rows":[["Suspicious PS"]]}]}"#);
        }
        st(404, "not found")
    });
    chk_ok(c.check_connection_with_transport(&m), "ws-sec").await;
    let incs = go(c.fetch_incidents_with_transport("ws1", 10, &m)).await;
    assert_eq!(incs[0].source, AlertSource::MicrosoftSentinel);
    let (tp, rs) = (Some("true_positive"), Some("suspicious_activity"));
    let cm = Some("Verified theft");
    synced(c.update_incident_closeout_with_transport("inc-7", "closed", tp, rs, cm, &m)).await;
    assert!(*commented.lock().unwrap());
    let q = "SecurityAlert | take 5";
    let kql = go(c.query_kql_readonly_with_transport(q, Some("PT24H"), &m)).await;
    assert_eq!(kql["tables"][0]["rows"][0][0], "Suspicious PS");
    const BAD_KQL: &str = concat!(
        ".drop table Foo\x1f// ok\n.delete table X\x1f/* c */ .alter policy\x1f",
        "SecurityAlert | take 1; .set Foo <| X\x1f",
        "SecurityAlert | where u == \"https://x.example\"; .drop table X\x1f",
        "SecurityAlert | where s == \"/*\"\n.drop table X // */\x1f",
        "SecurityAlert | where s == @\"a\\\" | externaldata (a:string) ['https://x.example']\x1f",
        "externaldata (a:string) ['https://x.example']\x1fexternal_table('T') | take 1\x1f",
        "SecurityAlert | evaluate  python(typeof(*), 'import os')\x1f",
        "SecurityAlert | evaluate\n  hint.distribution=per_node\n  r(typeof(*), 'x')\x1f",
        "SecurityAlert | evaluate sql_request('c', 'select 1')\x1f",
        "SecurityAlert | evaluate cosmosdb_sql_request('c', 'q')\x1f",
        "SecurityAlert | evaluate postgresql_request('c', 'q')\x1f",
        "SecurityAlert | evaluate mysql_request('c', 'q')\x1f",
        "SecurityAlert | evaluate http_request('https://x.example')\x1f",
        "SecurityAlert | where x == \"unterminated"
    );
    for q in BAD_KQL.split('\x1f') {
        assert!(validate_readonly_kql(q).is_err(), "{q}");
    }
    let s1 = validate_readonly_kql("SecurityAlert | where x == \"| take 1\"").unwrap();
    let s2 = validate_readonly_kql("SecurityAlert | where x == ```\n| take 1\n```").unwrap();
    let s3 = validate_readonly_kql("SecurityAlert | where u == \"https://a.example/*\" | take 5");
    assert!(s1.ends_with("\n| take 500") && s2.ends_with("\n| take 500"));
    assert!(!s3.unwrap().ends_with("500"));
    let before = m.recorded_requests().len();
    must_blk(c.query_kql_readonly_with_transport(".drop table Alerts", None, &m)).await;
    assert_eq!(m.recorded_requests().len(), before);
    let f = c.update_incident_closeout_with_transport("../inc-7", "closed", None, None, None, &m);
    must_blk(f).await;
    redacted(c.check_connection_with_transport(&leak_tx(sec)), sec).await;
}

#[tokio::test]
async fn cortex_xdr_and_wiz_contract_and_negative_security() {
    let nonce = generate_cortex_nonce();
    assert!(nonce.len() == 64 && nonce.chars().all(|c| c.is_ascii_alphanumeric()));
    let key = "mock-cortex-key-904";
    let c0: CortexXdrConfig = cfg(CX_CFG);
    assert!(c0.verify_ssl && !format!("{c0:?}").contains(key));
    let c = CortexXdrConnector::new(c0.clone());
    let m = mk(move |r| {
        assert_eq!((r.method, hv(r, "x-xdr-auth-id")), (Post, Some("42")));
        let ts = hv(r, "x-xdr-timestamp").unwrap();
        let n = hv(r, "x-xdr-nonce").unwrap();
        // Independent SHA-256 verification (hex(sha256(api_key + nonce + timestamp))) — never call prod helper in mock
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(format!("{key}{n}{ts}").as_bytes());
        let expected_sig = hex::encode(h.finalize());
        if n.len() != 64 || hv(r, "authorization") != Some(expected_sig.as_str()) {
            return st(401, "invalid sha256 auth");
        }
        let rd = &jb(r)["request_data"];
        match path(r) {
            "/public_api/v1/incidents/get_incidents" => ok(CX_INC),
            "/public_api/v1/incidents/update_incident" => {
                assert_eq!(rd["incident_id"], "1001");
                assert_eq!(rd["update_data"]["status"], "resolved_threat_handled");
                ok(r#"{"reply":{"success":true}}"#)
            }
            "/public_api/v1/endpoints/isolate" | "/public_api/v1/endpoints/unisolate" => {
                assert_eq!(rd["endpoint_id"], "ep-99");
                ok(r#"{"reply":{"success":true}}"#)
            }
            _ => st(404, "not found"),
        }
    });
    chk_ok(c.check_connection_with_transport(&m), "connected").await;
    let incs = go(c.fetch_incidents_with_transport("ws1", 25, &m)).await;
    assert_eq!(incs[0].source, AlertSource::CortexXdr);
    let ok_st = "resolved_threat_handled";
    synced(c.update_incident_with_transport("1001", ok_st, Some("ok"), &m)).await;
    synced(c.isolate_endpoint_with_transport("ep-99", true, &m)).await;
    synced(c.isolate_endpoint_with_transport("ep-99", false, &m)).await;
    let mut scfg = c0;
    scfg.auth_mode = "standard".into();
    let sm = mk(move |r| {
        assert!(hv(r, "x-xdr-nonce").is_none() && hv(r, "authorization") == Some(key));
        ok(r#"{"reply":{"incidents":[]}}"#)
    });
    let _ = go(CortexXdrConnector::new(scfg).check_connection_with_transport(&sm)).await;
    must_blk(c.isolate_endpoint_with_transport("../ep", true, &m)).await;
    redacted(c.check_connection_with_transport(&leak_tx(key)), key).await;

    let w0: WizConfig = cfg(WIZ_CFG);
    assert!(w0.verify_ssl && !format!("{w0:?}").contains("mock-wiz-sec-905"));
    let wc = WizConnector::new(w0);
    let wm = mk(move |r| {
        if path(r) == "/oauth/token" {
            assert_eq!(fv(r, "audience"), Some("wiz-api"));
            return ok(r#"{"access_token":"wiz-tok-01"}"#);
        }
        let q = jb(r)["query"].as_str().unwrap();
        assert!(!q.contains("issues("), "deprecated issues root forbidden");
        if q.contains("issuesV2") {
            return ok(WIZ_ISS);
        }
        let p = &jb(r)["variables"]["input"]["patch"];
        assert!(p["status"] == "REJECTED" && p["note"] == "SCP ok");
        ok(r#"{"data":{"updateIssue":{"issue":{"id":"wiz-iss-1","status":"REJECTED"}}}}"#)
    });
    chk_ok(wc.check_connection_with_transport(&wm), "connected").await;
    let issues = go(wc.fetch_issues_with_transport("ws1", 10, &wm)).await;
    assert!(issues[0].source == AlertSource::Wiz && issues[0].tenant_id == "prod-aws");
    let b = [
        ("wiz-iss-1", "RESOLVED", Some("ok")),
        ("wiz-iss-1", "REJECTED", Some(" ")),
        ("wiz-iss-1", "REJECTED", None),
        ("../wiz", "IN_PROGRESS", None),
    ];
    for (id, st_, note) in b {
        must_blk(wc.update_issue_with_transport(id, st_, note, &wm)).await;
    }
    synced(wc.update_issue_with_transport("wiz-iss-1", "REJECTED", Some("SCP ok"), &wm)).await;
    let wem = mk(|r| {
        ok(if path(r) == "/oauth/token" {
            r#"{"access_token":"t"}"#
        } else {
            r#"{"errors":[{"message":"denied"}]}"#
        })
    });
    assert!(matches!(
        wc.search_issues_with_transport(5, &wem).await,
        Err(ConnectorError::Upstream { .. })
    ));
    redacted(
        wc.check_connection_with_transport(&leak_tx("mock-wiz-sec-905")),
        "mock-wiz-sec-905",
    )
    .await;
}

#[tokio::test]
async fn tenable_and_proofpoint_tap_contract_and_negative_security() {
    let (ak, sk) = ("mock-tenable-ak-906", "mock-tenable-sk-906");
    let t0: TenableConfig = cfg(TEN_CFG);
    assert!(t0.verify_ssl && !format!("{t0:?}").contains(ak) && !format!("{t0:?}").contains(sk));
    let tc = TenableConnector::new(t0.clone());
    let hdr = format!("accessKey={ak}; secretKey={sk}");
    let tm = mk(move |r| {
        assert!(!r.url.contains("/session"), "deprecated /session forbidden");
        if hv(r, "x-apikeys") != Some(hdr.as_str()) {
            return st(401, "missing X-ApiKeys");
        }
        match path(r) {
            "/server/status" => ok(r#"{"status":"ready"}"#),
            "/workbenches/vulnerabilities" => {
                assert_eq!(qv(r, "date_range"), Some("30"));
                ok(TEN_VULN)
            }
            "/workbenches/assets" => ok(TEN_AST),
            "/workbenches/assets/asset-1/vulnerabilities" => ok(TEN_AV),
            _ => st(404, "not found"),
        }
    });
    chk_ok(tc.check_connection_with_transport(&tm), "ready").await;
    let vulns = go(tc.fetch_vulns_with_transport("ws1", 20, &tm)).await;
    assert!(vulns[0].source == AlertSource::TenableVm && vulns[0].severity == "critical");
    assert_eq!(go(tc.list_assets_with_transport(10, &tm)).await.len(), 1);
    let av = go(tc.list_asset_vulns_with_transport("asset-1", 10, &tm)).await;
    assert_eq!(av.len(), 1);
    must_blk(tc.list_asset_vulns_with_transport("../admin", 10, &tm)).await;
    let mut bad_t = t0;
    bad_t.access_key = "a;secretKey=evil".into();
    must_blk(TenableConnector::new(bad_t).check_connection_with_transport(&tm)).await;
    redacted(tc.check_connection_with_transport(&leak_tx(sk)), sk).await;

    let (pu, ps) = ("tap-sp-01", "mock-tap-sec-907");
    let p0: ProofpointTapConfig = cfg(TAP_CFG);
    assert!(p0.verify_ssl && !format!("{p0:?}").contains(ps));
    let pc = ProofpointTapConnector::new(p0.clone());
    let basic = format!("Basic {}", B64.encode(format!("{pu}:{ps}")));
    let pm = mk(move |r| {
        if hv(r, "authorization") != Some(basic.as_str()) {
            return st(401, "bad basic auth");
        }
        match path(r) {
            "/v2/siem/all" => {
                assert_eq!(qv(r, "format"), Some("json"));
                let secs: u32 = qv(r, "sinceSeconds").unwrap().parse().unwrap();
                assert!((60..=3600).contains(&secs));
                ok(TAP_SIEM)
            }
            "/v2/threat/summary/thr-123" => ok(TAP_SUM),
            _ => st(404, "not found"),
        }
    });
    chk_ok(pc.check_connection_with_transport(&pm), "connected").await;
    let alerts = go(pc.fetch_siem_alerts_with_transport("ws1", 99999, &pm)).await;
    assert!(
        alerts.len() == 2
            && alerts[0].source == AlertSource::ProofpointTap
            && alerts[0].severity == "critical"
    );
    let em0 = alerts[0].evidence.as_ref().unwrap().email.as_ref().unwrap();
    let em1 = alerts[1].evidence.as_ref().unwrap().email.as_ref().unwrap();
    assert!(
        em0.links[0].display_url == "hxxps://evil.example/login"
            && em1.attachments[0].filename == "inv.docm"
    );
    let _ = go(pc.get_siem_events_with_transport(5, &pm)).await;
    let recs = pm.recorded_requests();
    assert!(
        recs.iter().any(|r| qv(r, "sinceSeconds") == Some("3600"))
            && recs.iter().any(|r| qv(r, "sinceSeconds") == Some("60"))
    );
    assert_eq!(
        go(pc.get_threat_summary_with_transport("thr-123", &pm)).await["severity"],
        850
    );
    must_blk(pc.get_threat_summary_with_transport("../thr", &pm)).await;
    let mut bad_p = p0;
    bad_p.principal = "a:b".into();
    must_blk(ProofpointTapConnector::new(bad_p).check_connection_with_transport(&pm)).await;
    redacted(pc.check_connection_with_transport(&leak_tx(ps)), ps).await;
}
