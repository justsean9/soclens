//! Pure-Rust `MockJsonTransport` contract & negative security tests for Free-10 B:
//! OpenCTI 6.x, Jira Cloud, Okta, Cloudflare, and GitHub Security (zero sockets / HTTP servers).

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde_json::{json, Value};
use soclens_connectors::{
    cloudflare::{CloudflareConfig, CloudflareConnector},
    github_security::{GitHubSecurityConfig, GitHubSecurityConnector},
    jira::{ensure_bounded_jql, JiraCloudConfig, JiraCloudConnector},
    okta::{OktaConfig, OktaConnector},
    opencti::{OpenCtiConfig, OpenCtiConnector},
    transport::{
        mock::MockJsonTransport, HttpMethod as M, TransportBody, TransportRequest,
        TransportResponse,
    },
    ConnectorError,
};
use soclens_core::AlertSource;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

fn synth_secret() -> String {
    ["ghp_", "0123456789abcdefghij0123456789012345"].concat()
}
fn jbody(r: &TransportRequest) -> Value {
    match &r.body {
        Some(TransportBody::Json(v)) => v.clone(),
        _ => Value::Null,
    }
}
fn ok_s(s: impl Into<String>) -> Result<TransportResponse, ConnectorError> {
    Ok(TransportResponse::new(200, s))
}
fn qv<'a>(r: &'a TransportRequest, k: &str) -> Option<&'a str> {
    r.query.iter().find(|p| p.0 == k).map(|p| p.1.as_str())
}
fn assert_guard<T>(r: Result<T, ConnectorError>) {
    assert!(matches!(r, Err(ConnectorError::GuardBlocked(_))));
}
fn assert_upstream<T>(r: Result<T, ConnectorError>) {
    assert!(matches!(r, Err(ConnectorError::Upstream { .. })));
}
fn assert_redacted<T: std::fmt::Debug>(cfg: &T, s: &str) {
    assert!(format!("{cfg:?}").contains("[REDACTED]") && !format!("{cfg:?}").contains(s));
}

#[tokio::test]
async fn opencti_contract_graphql_errors_and_redaction() {
    assert!(OpenCtiConfig::default().verify_ssl);
    let (leak, tok) = (synth_secret(), "octi-mock-token-9988");
    let mut cfg = OpenCtiConfig::default();
    cfg.base_url = "https://opencti.example.com/".into();
    cfg.api_token = tok.into();
    assert_redacted(&cfg, tok);
    let c = OpenCtiConnector::new(cfg);

    let m = MockJsonTransport::new();
    let l1 = leak.clone();
    m.set_handler(move |req| {
        assert_eq!(req.method, M::Post);
        assert_eq!(req.url, "https://opencti.example.com/graphql");
        assert_eq!(req.header_value("authorization"), Some("Bearer octi-mock-token-9988"));
        let b = jbody(req);
        let q = b["query"].as_str().unwrap_or("");
        if q.contains("about { version }") {
            ok_s(r#"{"data":{"about":{"version":"6.5.1"}}}"#)
        } else if q.contains("stixCyberObservables") {
            let f = &b["variables"]["filters"];
            assert_eq!(f["mode"], json!("and"));
            assert!(f["filters"].is_array() && f["filterGroups"].is_array());
            ok_s(format!(
                r#"{{"data":{{"stixCyberObservables":{{"edges":[{{"node":{{"id":"obs-1","entity_type":"IPv4-Addr","observable_value":"1.1.1.1 {l1}","created_at":"2026-01-02T00:00:00Z"}}}}],"pageInfo":{{"hasNextPage":false,"endCursor":"c1"}}}}}}}}"#
            ))
        } else if q.contains("incidents(") {
            ok_s(format!(
                r#"{{"data":{{"incidents":{{"edges":[{{"node":{{"id":"inc-42","standard_id":"incident--42","name":"Credential Stuffing","description":"Source 1.1.1.1 leaked {l1}","created_at":"2026-01-02T01:00:00Z"}}}}],"pageInfo":{{"hasNextPage":false}}}}}}}}"#
            ))
        } else if q.contains("noteAdd") {
            assert_eq!(b["variables"]["input"]["objects"], json!(["inc-42"]));
            ok_s(r#"{"data":{"noteAdd":{"id":"note-7","standard_id":"note--7"}}}"#)
        } else {
            Ok(TransportResponse::new(400, "unexpected query"))
        }
    });

    let ver = c.check_connection_with_transport(&m).await.unwrap();
    let obs = c
        .search_observables_with_transport("1.1.1.1", 10, &m)
        .await
        .unwrap();
    let alerts = c
        .fetch_incidents_with_transport("ws1", 5, &m)
        .await
        .unwrap();
    let note = c
        .add_note_with_transport("inc-42", "Triaged clean", &m)
        .await
        .unwrap();
    assert!(ver.contains("6.5.1") && obs["count"] == json!(1) && !obs.to_string().contains(&leak));
    assert!(alerts.len() == 1 && alerts[0].source == AlertSource::OpenCti);
    assert!(!alerts[0].summary.contains(&leak) && !alerts[0].raw_json.to_string().contains(&leak));
    assert!(alerts[0].entities.iter().any(|e| e == "1.1.1.1"));
    assert!(note.synced && note.upstream_action == "noteAdd");

    // Negative: GraphQL errors on HTTP 200 fail closed & redact secrets; traversal & bad URLs blocked
    let l2 = leak.clone();
    m.set_handler(move |_| {
        ok_s(format!(
            r#"{{"data":null,"errors":[{{"message":"Denied {l2}"}}]}}"#
        ))
    });
    let err = c.check_connection_with_transport(&m).await.unwrap_err();
    assert!(matches!(err, ConnectorError::Upstream { .. }) && !err.to_string().contains(&leak));
    assert_guard(c.add_note_with_transport("../admin", "x", &m).await);
    for u in "http://opencti.example.com,https://u:p@opencti.example.com".split(',') {
        let mut bc = OpenCtiConfig::default();
        (bc.base_url, bc.api_token) = (u.into(), tok.into());
        assert_guard(
            OpenCtiConnector::new(bc)
                .check_connection_with_transport(&m)
                .await,
        );
    }
}

#[tokio::test]
async fn jira_cloud_search_jql_adf_204_transitions_and_guards() {
    assert!(JiraCloudConfig::default().verify_ssl);
    assert_eq!(
        ensure_bounded_jql("", "SEC"),
        "project = \"SEC\" ORDER BY updated DESC"
    );
    assert_eq!(
        ensure_bounded_jql("ORDER BY created DESC", ""),
        "updated >= -30d ORDER BY created DESC"
    );
    let (leak, tok) = (synth_secret(), "jira-mock-token-7788");
    let mut cfg = JiraCloudConfig::default();
    (cfg.base_url, cfg.email) = ("https://jira.example.com/".into(), "soc@example.com".into());
    (cfg.api_token, cfg.project_key) = (tok.into(), "SEC".into());
    assert_redacted(&cfg, tok);
    let auth = format!("Basic {}", BASE64.encode(format!("soc@example.com:{tok}")));
    let (c, m, hits) = (
        JiraCloudConnector::new(cfg),
        MockJsonTransport::new(),
        Arc::new(AtomicUsize::new(0)),
    );
    let (hc, ac, lc) = (hits.clone(), auth.clone(), leak.clone());
    m.set_handler(move |req| {
        assert_eq!(req.header_value("authorization"), Some(ac.as_str()));
        assert!(!req.url.ends_with("/rest/api/3/search"), "Deprecated /search forbidden");
        let (b, u) = (jbody(req), req.url.as_str());
        if req.method == M::Get && u.ends_with("/rest/api/3/myself") {
            ok_s(r#"{"displayName":"SOC Bot","accountId":"acc-1"}"#)
        } else if req.method == M::Post && u.ends_with("/rest/api/3/search/jql") {
            assert!(b["maxResults"].as_u64().unwrap() <= 100);
            assert!(b["fields"].as_array().is_some_and(|a| !a.is_empty()));
            if hc.fetch_add(1, Ordering::SeqCst) == 0 {
                ok_s(format!(
                    r#"{{"issues":[{{"key":"SEC-101","fields":{{"summary":"Alert 1.1.1.1","status":{{"name":"In Progress"}},"priority":{{"name":"High"}},"assignee":{{"displayName":"Analyst One"}},"description":{{"type":"doc","version":1,"content":[{{"type":"paragraph","content":[{{"type":"text","text":"Seen {lc}"}}]}}]}},"created":"2026-01-03T10:00:00Z"}}}}],"nextPageToken":"p2","isLast":false}}"#
                ))
            } else {
                ok_s(r#"{"issues":[{"key":"SEC-102","fields":{"summary":"Page two"}}],"isLast":true}"#)
            }
        } else if req.method == M::Post && u.ends_with("/rest/api/3/issue") {
            let d = &b["fields"]["description"];
            assert!(d["type"] == json!("doc") && d["version"] == json!(1) && !b.to_string().contains(&lc));
            ok_s(r#"{"id":"10042","key":"SEC-200"}"#)
        } else if req.method == M::Post && u.ends_with("/rest/api/3/issue/SEC-101/comment") {
            assert!(b["body"]["type"] == json!("doc") && b["body"]["version"] == json!(1));
            ok_s(r#"{"id":"c-1"}"#)
        } else if req.method == M::Get && u.ends_with("/rest/api/3/issue/SEC-101/transitions") {
            ok_s(r#"{"transitions":[{"id":"31","name":"Done","to":{"name":"Done"}}]}"#)
        } else if req.method == M::Post && u.ends_with("/rest/api/3/issue/SEC-101/transitions") {
            assert_eq!(b["transition"]["id"], json!("31"));
            Ok(TransportResponse::new(204, ""))
        } else {
            Ok(TransportResponse::new(404, "unhandled"))
        }
    });

    let who = c.check_connection_with_transport(&m).await.unwrap();
    let issues = c.fetch_issues_with_transport("ws1", 10, &m).await.unwrap();
    assert!(
        who.contains("SOC Bot") && issues.len() == 2 && issues[0].source == AlertSource::JiraCloud
    );
    assert!(
        issues[0].external_id == "SEC-101"
            && !issues[0].summary.contains(&leak)
            && !issues[0].raw_json.to_string().contains(&leak)
    );
    let _ = c.search_issues_with_transport("", 500, &m).await.unwrap();

    let (sum, desc) = (format!("Alert {leak}"), format!("Desc {leak}"));
    let created = c
        .create_issue_with_transport("", "", &sum, &desc, Some("High"), &m)
        .await
        .unwrap();
    let cm = c
        .add_comment_with_transport("SEC-101", "Investigated", &m)
        .await
        .unwrap();
    let tr = c
        .transition_issue_with_transport("SEC-101", "Done", &m)
        .await
        .unwrap();
    assert!(
        created["key"] == json!("SEC-200")
            && cm.synced
            && tr.synced
            && tr.upstream_action == "transition:31"
    );

    assert_guard(c.add_comment_with_transport("../SEC-1", "hi", &m).await);
    assert_guard(c.add_comment_with_transport("SEC-101", "   ", &m).await);
    assert_guard(
        c.transition_issue_with_transport("SEC-101", "Missing", &m)
            .await,
    );
}

#[tokio::test]
async fn okta_ssws_logs_204_revoke_suspend_and_guards() {
    assert!(OktaConfig::default().verify_ssl);
    let (leak, tok) = (synth_secret(), "okta-mock-ssws-token-4455");
    let mut cfg = OktaConfig::default();
    (cfg.domain_url, cfg.api_token) = ("https://okta.example.com/".into(), tok.into());
    assert_redacted(&cfg, tok);
    assert_eq!(cfg.auth_header().unwrap(), format!("SSWS {tok}"));
    let mut bcfg = OktaConfig::default();
    bcfg.domain_url = "https://okta.example.com".into();
    bcfg.api_token = "Bearer okta-oauth-demo-token".into();
    assert_eq!(bcfg.auth_header().unwrap(), "Bearer okta-oauth-demo-token");

    let (c, m, lc) = (
        OktaConnector::new(cfg),
        MockJsonTransport::new(),
        leak.clone(),
    );
    m.set_handler(move |req| {
        assert_eq!(req.header_value("authorization"), Some("SSWS okta-mock-ssws-token-4455"));
        let u = req.url.as_str();
        if req.method == M::Get && u.ends_with("/api/v1/users") {
            assert_eq!(qv(req, "limit"), Some("1"));
            ok_s(r#"[{"id":"00u1","status":"ACTIVE"}]"#)
        } else if req.method == M::Get && u.ends_with("/api/v1/logs") {
            let body = format!(
                r#"[{{"uuid":"ev-ok","eventType":"user.session.start","severity":"INFO","outcome":{{"result":"SUCCESS"}},"displayMessage":"Sign in"}},{{"uuid":"ev-fail","eventType":"user.authentication.sso","severity":"WARN","outcome":{{"result":"FAILURE","reason":"LOCKED_OUT {lc}"}},"displayMessage":"Failed SSO","actor":{{"id":"00u9","alternateId":"target@example.com"}},"client":{{"ipAddress":"1.1.1.1"}},"published":"2026-01-04T00:00:00Z"}}]"#
            );
            let mut r = TransportResponse::new(200, body);
            let lnk = r#"<https://okta.example.com/api/v1/logs?after=c2>; rel="next""#;
            r.headers.insert("link".into(), lnk.into());
            Ok(r)
        } else if req.method == M::Get && u.ends_with("/api/v1/users/analyst%40soc.example.com") {
            ok_s(r#"{"id":"00u9","profile":{"login":"analyst@soc.example.com"}}"#)
        } else if req.method == M::Delete && u.ends_with("/api/v1/users/00u9/sessions") {
            assert_eq!(qv(req, "oauthTokens"), Some("true"));
            Ok(TransportResponse::new(204, ""))
        } else if req.method == M::Post && u.ends_with("/api/v1/users/00u9/lifecycle/suspend") {
            ok_s("{}")
        } else {
            Ok(TransportResponse::new(404, "unhandled"))
        }
    });

    let chk = c.check_connection_with_transport(&m).await.unwrap();
    let f = r#"eventType eq "user.session.start""#;
    let scim = c.search_logs_with_transport(f, 20, &m).await.unwrap();
    let _ = c.search_logs_with_transport("mfa", 20, &m).await.unwrap();
    assert!(
        chk.contains("Okta connected") && scim["next_link"].as_str().unwrap().contains("after=c2")
    );
    assert_eq!(qv(&m.recorded_requests()[1], "filter"), Some(f));
    assert_eq!(qv(&m.recorded_requests()[2], "q"), Some("mfa"));

    let alerts = c
        .fetch_security_logs_with_transport("ws1", 50, &m)
        .await
        .unwrap();
    assert_eq!((alerts.len(), &alerts[0].source), (1, &AlertSource::Okta));
    assert!(alerts[0].external_id == "ev-fail" && !alerts[0].summary.contains(&leak));

    let u = c
        .get_user_with_transport("analyst@soc.example.com", &m)
        .await
        .unwrap();
    let rv = c
        .revoke_user_sessions_with_transport("00u9", &m)
        .await
        .unwrap();
    let sp = c.suspend_user_with_transport("00u9", &m).await.unwrap();
    let loc = c
        .writeback_closeout_with_transport("close_false_positive", None, "ok", &m)
        .await
        .unwrap();
    assert!(u["id"] == json!("00u9") && rv.synced && sp.synced && !loc.synced);

    assert_guard(c.get_user_with_transport("../admin", &m).await);
    let bad_act = c
        .writeback_closeout_with_transport("delete_all", Some("00u9"), "", &m)
        .await;
    assert_guard(bad_act);
    m.set_handler(move |_| Ok(TransportResponse::new(401, format!("bad token {tok}"))));
    let err = c.check_connection_with_transport(&m).await.unwrap_err();
    assert!(!err.to_string().contains(tok));
}

#[tokio::test]
async fn cloudflare_graphql_ip_access_rules_and_ssrf_guards() {
    let d = CloudflareConfig::default();
    assert!(
        d.verify_ssl
            && d.api_base_url.starts_with("https://")
            && d.api_base_url.ends_with("/client/v4")
    );
    let (leak, tok) = (synth_secret(), "cf-mock-bearer-6677");
    let mut cfg = CloudflareConfig::default();
    (cfg.api_token, cfg.zone_id) = (tok.into(), "zone123456".into());
    cfg.api_base_url = "https://cf.example.com/client/v4".into();
    assert_redacted(&cfg, tok);
    let (c, m, lc) = (
        CloudflareConnector::new(cfg),
        MockJsonTransport::new(),
        leak.clone(),
    );
    m.set_handler(move |req| {
        assert_eq!(req.header_value("authorization"), Some("Bearer cf-mock-bearer-6677"));
        let (b, u) = (jbody(req), req.url.as_str());
        if req.method == M::Get && u.ends_with("/user/tokens/verify") {
            ok_s(r#"{"success":true,"errors":[],"result":{"status":"active"}}"#)
        } else if req.method == M::Post && u.ends_with("/graphql") {
            assert!(b["query"].as_str().unwrap().contains("firewallEventsAdaptive"));
            assert_eq!(b["variables"]["zoneTag"], json!("zone123456"));
            ok_s(format!(
                r#"{{"data":{{"viewer":{{"zones":[{{"firewallEventsAdaptive":[{{"rayName":"ray-99","datetime":"2026-01-05T12:00:00Z","action":"block","source":"firewallManaged","ruleId":"r-42","clientIP":"1.1.1.1","clientCountryName":"US","clientASNDescription":"ExampleNet","clientRequestHTTPHost":"app.example.com","clientRequestPath":"/login?k={lc}"}}]}}]}}}},"errors":null}}"#
            ))
        } else if req.method == M::Post && u.ends_with("/zones/zone123456/firewall/access_rules/rules") {
            assert_eq!(b["configuration"]["target"], json!("ip"));
            ok_s(r#"{"success":true,"errors":[],"result":{"id":"rule-abc"}}"#)
        } else {
            Ok(TransportResponse::new(404, "unhandled"))
        }
    });

    let chk = c.check_connection_with_transport(&m).await.unwrap();
    let alerts = c
        .fetch_security_events_with_transport("ws1", 25, &m)
        .await
        .unwrap();
    let ev = alerts[0].evidence.as_ref().unwrap();
    assert!(chk.contains("active") && alerts.len() == 1 && !alerts[0].summary.contains(&leak));
    assert_eq!(
        (
            &alerts[0].source,
            ev.network.as_ref().unwrap().src_ip.as_str()
        ),
        (&AlertSource::Cloudflare, "1.1.1.1")
    );

    for (ip, mode) in [("1.1.1.1", "block"), ("2606:4700:4700::1111", "whitelist")] {
        let r = c
            .create_ip_access_rule_with_transport(ip, mode, "WAF", &m)
            .await
            .unwrap();
        assert!(r.synced && r.upstream_action == format!("ip_access_rule:{mode}"));
    }

    // Negative: invalid mode, non-public/RFC1918/loopback/doc/obfuscated IPs, inactive token, traversal zone
    let bad = "1.1.1.1:allow,10.0.0.1:block,192.168.1.1:block,127.0.0.1:block,169.254.169.254:block,::1:block,010.0.0.1:block,192.0.2.1:block";
    for pair in bad.split(',') {
        let (ip, mode) = pair.rsplit_once(':').unwrap();
        let r = c
            .create_ip_access_rule_with_transport(ip, mode, "x", &m)
            .await;
        assert_guard(r);
    }
    for body in [
        r#"{"success":false,"errors":[{"message":"Token invalid"}]}"#,
        r#"{"success":true,"errors":[],"result":{"status":"disabled"}}"#,
    ] {
        m.set_handler(move |_| ok_s(body));
        assert_upstream(c.check_connection_with_transport(&m).await);
    }
    let mut bz = CloudflareConfig::default();
    (bz.api_token, bz.zone_id) = (tok.into(), "../evil".into());
    bz.api_base_url = "https://cf.example.com/client/v4".into();
    let bc = CloudflareConnector::new(bz);
    let r = bc
        .create_ip_access_rule_with_transport("1.1.1.1", "block", "x", &m)
        .await;
    assert_guard(r);
}

#[tokio::test]
async fn github_security_alerts_secret_scrub_and_distinct_patch_enums() {
    let def = GitHubSecurityConfig::default();
    assert!(def.verify_ssl && def.api_base_url == "https://api.github.com");
    let tok = synth_secret();
    let leaked_cred = ["sk-", "live-", "abcdef0123456789abcdef0123456789"].concat();
    let mut cfg = GitHubSecurityConfig::default();
    (cfg.token, cfg.owner, cfg.repo) = (tok.clone(), "org-example".into(), "app-repo".into());
    assert_redacted(&cfg, &tok);
    let c = GitHubSecurityConnector::new(cfg);

    let m = MockJsonTransport::new();
    let (bearer, cred_cl) = (format!("Bearer {tok}"), leaked_cred.clone());
    m.set_handler(move |req| {
        assert_eq!(req.header_value("authorization"), Some(bearer.as_str()));
        assert_eq!(req.header_value("accept"), Some("application/vnd.github+json"));
        assert_eq!(req.header_value("x-github-api-version"), Some("2022-11-28"));
        let (b, u) = (jbody(req), req.url.as_str());
        if req.method == M::Get && u.ends_with("/repos/org-example/app-repo") {
            ok_s(r#"{"full_name":"org-example/app-repo"}"#)
        } else if req.method == M::Get && u.ends_with("/dependabot/alerts") {
            assert_eq!(qv(req, "state"), Some("open"));
            assert!(qv(req, "page").is_none());
            ok_s(r#"[{"number":7,"created_at":"2026-01-06T00:00:00Z","dependency":{"package":{"name":"openssl"}},"security_advisory":{"cve_id":"CVE-2026-0001","severity":"high","summary":"Buffer bug"}}]"#)
        } else if req.method == M::Get && u.ends_with("/code-scanning/alerts") {
            ok_s(r#"[{"number":12,"created_at":"2026-01-06T01:00:00Z","rule":{"id":"rust/sql-inj","security_severity_level":"critical","description":"SQLi"},"most_recent_instance":{"location":{"path":"src/db.rs"}}}]"#)
        } else if req.method == M::Get && u.ends_with("/secret-scanning/alerts") {
            ok_s(format!(
                r#"[{{"number":3,"created_at":"2026-01-06T02:00:00Z","secret_type":"custom_api_key","secret_type_display_name":"Custom API Key","validity":"active","secret":"{cred_cl}"}}]"#
            ))
        } else if req.method == M::Patch && u.ends_with("/dependabot/alerts/7") {
            assert!(b["state"] == json!("dismissed") && b["dismissed_reason"] == json!("tolerable_risk"));
            ok_s(r#"{"state":"dismissed"}"#)
        } else if req.method == M::Patch && u.ends_with("/code-scanning/alerts/12") {
            assert!(b["state"] == json!("dismissed") && b["dismissed_reason"] == json!("false positive"));
            ok_s(r#"{"state":"dismissed"}"#)
        } else if req.method == M::Patch && u.ends_with("/secret-scanning/alerts/3") {
            assert!(b["state"] == json!("resolved") && b["resolution"] == json!("revoked") && b.get("dismissed_reason").is_none());
            ok_s(r#"{"state":"resolved"}"#)
        } else {
            Ok(TransportResponse::new(404, "unhandled"))
        }
    });

    let chk = c.check_connection_with_transport(&m).await.unwrap();
    let listed = c
        .list_security_alerts_with_transport(None, 50, &m)
        .await
        .unwrap();
    let alerts = c
        .fetch_all_security_alerts_with_transport("ws1", 50, &m)
        .await
        .unwrap();
    assert!(chk.contains("org-example/app-repo") && listed["count"] == json!(3));
    assert!(!listed.to_string().contains(&leaked_cred) && alerts.len() == 3);
    assert!(alerts
        .iter()
        .all(|a| a.source == AlertSource::GitHubSecurity));
    let ss = &alerts[2];
    assert!(
        ss.external_id == "secret_scanning:3"
            && ss.raw_json["secret"] == json!("[REDACTED_SECRET]")
    );
    assert!(!ss.summary.contains(&leaked_cred) && !ss.raw_json.to_string().contains(&leaked_cred));

    let cases = "dependabot:7:tolerable_risk:1,code_scanning:12:false positive:1,secret_scanning:3:revoked:1,code_scanning:12:false_positive:0,dependabot:7:revoked:0,secret_scanning:3:tolerable_risk:0,dependabot:0:inaccurate:0,unknown_kind:1:inaccurate:0";
    for row in cases.split(',') {
        let p: Vec<&str> = row.split(':').collect();
        let r = c
            .dismiss_alert_with_transport(p[0], p[1].parse().unwrap(), p[2], "ok", &m)
            .await;
        if p[3] == "1" {
            assert!(r.unwrap().synced);
        } else {
            assert_guard(r);
        }
    }
    let mut br = GitHubSecurityConfig::default();
    (br.token, br.owner, br.repo) = (tok, "../evil".into(), "app".into());
    let brc = GitHubSecurityConnector::new(br);
    assert_guard(brc.check_connection_with_transport(&m).await);
}
