use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::{
    HttpMethod::*, TransportBody, TransportRequest, TransportResponse, TransportResult,
};
use soclens_connectors::{servicenow::*, slack::*, xmatters::*, ConnectorError};
use soclens_core::AlertSource;
use std::future::Future;
use std::sync::{Arc, Mutex};

const SID: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
const SNOW_URL: &str = "https://dev12345.service-now.example.com";
const XM_URL: &str = "https://acme.xmatters.example.com";
const SLACK_URL: &str = "https://slack.example.com/api";

fn slack_tok() -> String {
    format!(
        "{}-111111111111-222222222222-testtok9999",
        concat!("xox", "b")
    )
}
fn sk_tok() -> String {
    format!("{}0123456789abcdef0123456789", concat!("sk-", "proj-"))
}
fn qv<'a>(r: &'a TransportRequest, k: &str) -> Option<&'a str> {
    r.query.iter().find(|p| p.0 == k).map(|p| p.1.as_str())
}
fn ok(body: impl Into<String>) -> TransportResult {
    Ok(TransportResponse::new(200, body))
}
fn res(code: u16, body: impl Into<String>) -> TransportResult {
    Ok(TransportResponse::new(code, body))
}
fn body_str(req: &TransportRequest) -> String {
    match &req.body {
        Some(TransportBody::Json(v)) => v.to_string(),
        Some(TransportBody::Text(t)) => t.clone(),
        Some(TransportBody::Form(p)) => format!("{p:?}"),
        None => String::new(),
    }
}
async fn go<T>(f: impl Future<Output = Result<T, ConnectorError>>) -> T {
    f.await.unwrap()
}
async fn blk<T>(f: impl Future<Output = Result<T, ConnectorError>>) {
    assert!(matches!(f.await, Err(ConnectorError::GuardBlocked(_))));
}
async fn es<T: std::fmt::Debug>(f: impl Future<Output = Result<T, ConnectorError>>) -> String {
    f.await.unwrap_err().to_string()
}
fn is_up(e: &ConnectorError, code: u16, sub: &str) -> bool {
    matches!(e, ConnectorError::Upstream { status, detail } if *status == code && detail.contains(sub))
}
fn mk<F: Fn(&TransportRequest) -> TransportResult + Send + Sync + 'static>(
    f: F,
) -> MockJsonTransport {
    let m = MockJsonTransport::new();
    m.set_handler(f);
    m
}
fn fj<T: DeserializeOwned>(s: &str) -> T {
    serde_json::from_str(s).expect("fixture json")
}
fn mk_snow(u: &str, m: &str) -> ServiceNowConfig {
    let pw = sk_tok();
    fj(&format!(
        r#"{{"instance_url":"{u}","auth_mode":"{m}","username":"svc_soc","password":"{pw}","client_id":"cid-1","client_secret":"csec-secret-val"}}"#
    ))
}
fn mk_xm(u: &str, m: &str) -> XMattersConfig {
    let t = "https://acme.xmatters.example.com/api/integration/1/functions/secret-uuid-1/triggers";
    fj(&format!(
        r#"{{"base_url":"{u}","auth_mode":"{m}","api_key":"mykey","api_secret":"mysecret","username":"janalyst","password":"xm-password-03","client_id":"xm-cid","default_group":"SOC-OnCall","flow_trigger_url":"{t}"}}"#
    ))
}
fn mk_slack(a: &str, t: &str, w: &str) -> SlackConfig {
    fj(&format!(
        r#"{{"api_base_url":"{a}","bot_token":"{t}","webhook_url":"{w}","alert_channel_id":"C01","default_escalation_channel_id":"C01"}}"#
    ))
}
const ROUTES: &str = r#"cmdb_ci|{"result":[{"sys_id":"ci1","name":"srv-web-01","ip_address":"198.51.100.10","fqdn":"srv-web-01.corp.example.com"}]}
sys_user|{"result":[{"sys_id":"u1","user_name":"janalyst","name":"Jane","email":"jane@acme.example.com","active":"true"}]}
sys_user_group|{"result":[{"sys_id":"g1","name":"SOC T2","email":"soc@acme.example.com","active":"true"}]}
events|{"data":[{"id":"ev-1","eventId":"5001","priority":"HIGH","status":"ACTIVE"}]}
groups|{"data":[{"id":"g-1","targetName":"SOC-OnCall","status":"ACTIVE","site":{"name":"HQ"}}]}
members|{"data":[{"member":{"id":"p-1","targetName":"janalyst","recipientType":"PERSON"}}]}
people|{"data":[{"id":"p-1","targetName":"janalyst","status":"ACTIVE","devices":{"data":[{"deviceType":"EMAIL","emailAddress":"jane@acme.example.com"}]}}]}
auth.test|{"ok":true,"team":"AcmeSOC","team_id":"T01","user":"soclens_bot","user_id":"U0BOT"}
conversations.history|{"ok":true,"messages":[{"ts":"1733500000.000100","user":"U1","text":"[HIGH] C2 203.0.113.99","reply_count":2}]}
conversations.replies|{"ok":true,"messages":[{"ts":"1733500000.000100","text":"Parent"},{"ts":"1733500010.000200","text":"Reply"}]}
users.lookupByEmail|{"ok":true,"user":{"id":"U11","name":"jane","profile":{"email":"jane@acme.example.com"}}}
users_info|{"ok":true,"user":{"id":"U11","name":"jane","profile":{"email":"jane@acme.example.com"}}}
conversations.create|{"ok":true,"channel":{"id":"C99WAR","name":"inc-sev1-lateral-move","is_private":true}}
conversations.setTopic|{"ok":true,"channel":{"id":"C99WAR"}}
conversations.invite|{"ok":true,"channel":{"id":"C99WAR"}}"#;

fn static_reply(u: &str) -> Option<&'static str> {
    let seg = u.rsplit('/').next().unwrap_or("");
    let alt = seg.replace('.', "_");
    ROUTES.lines().find_map(|l| {
        l.split_once('|')
            .filter(|(k, _)| *k == seg || *k == alt)
            .map(|(_, v)| v)
    })
}

#[tokio::test]
async fn servicenow_full_contract_and_writebacks() {
    let log = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let log_ref = log.clone();
    let (leak, leak_row) = (sk_tok(), sk_tok());
    let m = mk(move |req| {
        let (u, meth) = (req.url.as_str(), req.method);
        let seg = u.rsplit('/').next().unwrap_or("");
        if (meth, seg) == (Post, "oauth_token.do") {
            let Some(TransportBody::Form(p)) = &req.body else {
                return res(400, "no form");
            };
            let gt = p.iter().find(|x| x.0 == "grant_type").map(|x| x.1.as_str());
            assert!(matches!(gt, Some("client_credentials" | "password")));
            return ok(r#"{"access_token":"snow-tok-01","token_type":"Bearer"}"#);
        }
        let auth = req.header_value("authorization").unwrap_or("");
        assert!(auth == "Bearer snow-tok-01" || auth.starts_with("Basic "));
        let push = |k: &str| log_ref.lock().unwrap().push((k.into(), body_str(req)));
        if meth == Get {
            if let Some(b) = static_reply(u) {
                return ok(b);
            }
            return match seg {
                "incident" if qv(req, "sysparm_limit") == Some("1") => ok(format!(
                    r#"{{"result":[{{"sys_id":"{SID}","number":"INC0010001"}}]}}"#
                )),
                "incident" => ok(format!(
                    r#"{{"result":[{{"sys_id":"{SID}","number":"INC0010001","short_description":"Lateral 203.0.113.42","description":"CVE-2025-12345 {leak_row}","state":{{"value":"2","display_value":"In Progress"}},"priority":"1","assignment_group":{{"display_value":"SOC T2"}},"assigned_to":{{"display_value":"Jane"}},"cmdb_ci":{{"display_value":"srv-web-01.corp.example.com"}},"company":{{"display_value":"acme"}},"sys_created_on":"2026-12-01 10:00:00","sys_updated_on":"2026-12-01 10:15:00"}}]}}"#
                )),
                s if s == SID => ok(format!(
                    r#"{{"result":{{"sys_id":"{SID}","number":"INC0010001","short_description":"Lateral","state":"2","priority":"1","work_notes":""}}}}"#
                )),
                "sys_journal_field" => {
                    assert!(qv(req, "sysparm_query").unwrap_or("").contains(SID));
                    ok(format!(
                        r#"{{"result":[{{"sys_id":"j1","element":"work_notes","value":"Contained {leak_row}","sys_created_by":"janalyst"}}]}}"#
                    ))
                }
                _ => res(404, "not found"),
            };
        }
        match (meth, seg) {
            (Post, "sn_si_incident") => {
                push("create");
                res(
                    201,
                    r#"{"result":{"sys_id":"sir999","number":"SIR0000042"}}"#,
                )
            }
            (Patch, _) if u.contains("/api/now/table/") => {
                push("patch");
                ok(format!(r#"{{"result":{{"sys_id":"{SID}","state":"6"}}}}"#))
            }
            (Post, "file") => {
                push("att");
                let f = qv(req, "file_name").unwrap_or("");
                ok(format!(
                    r#"{{"result":{{"sys_id":"att1","file_name":"{f}","size_bytes":"42"}}}}"#
                ))
            }
            _ => res(404, "not found"),
        }
    });

    let c = ServiceNowConnector::new(mk_snow(SNOW_URL, "oauth2_client_credentials"));
    let chk = go(c.check_connection_with(&m)).await;
    let alerts = go(c.fetch_incidents_with(&m, "ws1", 10)).await;
    let a = &alerts[0];
    assert!(c.config.verify_ssl && chk.contains("table=incident") && alerts.len() == 1);
    assert!(a.source == AlertSource::ServiceNow && a.severity == "critical");
    assert!(a.status == "in_progress" && a.tenant_id == "acme");
    assert!(a.entities.iter().any(|e| e == "203.0.113.42"));
    assert!(a.entities.iter().any(|e| e == "CVE-2025-12345"));
    assert!(!a.raw_json.to_string().contains(&leak) && !a.summary.contains(&leak));

    let det = go(c.get_incident_with(&m, SID)).await;
    let by_num = go(c.get_incident_with(&m, "INC0010001")).await;
    let srch = go(c.search_incidents_with(&m, "lateral^ORactive=false", 5)).await;
    let cis = go(c.lookup_ci_with(&m, "srv-web-01", 5)).await;
    let ul = go(c.lookup_user_with(&m, "jane", 5)).await;
    assert!(det.journal_entries.len() == 1 && !det.journal_entries[0].value.contains(&leak));
    assert!(by_num.incident.number == "INC0010001" && srch.len() == 1);
    assert!(cis[0].ip_address == "198.51.100.10" && ul.groups[0].name == "SOC T2");
    assert_eq!(ul.users[0].email, "jane@acme.example.com");

    let cj = format!(
        r#"{{"short_description":"Escalate","description":"Key {leak}","table":"sn_si_incident","priority":"1"}}"#
    );
    let wj = format!(
        r#"{{"sys_id":"{SID}","status":"resolved","disposition":"true_positive","work_notes":"Isolated"}}"#
    );
    let cr = go(c.create_incident_with(&m, &fj(&cj))).await;
    let wb = go(c.update_closeout_with(&m, &fj(&wj))).await;
    assert!(cr.number == "SIR0000042" && wb.synced && wb.upstream_action == "incident:state=6");
    let ms = |s, d| map_servicenow_closeout_state("sn_si_incident", s, d).unwrap();
    assert_eq!(
        (
            ms("analysis", ""),
            ms("closed", "false_positive"),
            ms("closed", "true_positive")
        ),
        ("16", "7", "3")
    );

    let n = format!("Note {leak}");
    let u =
        c.upload_attachment_text_with(&m, "incident", SID, "triage report.txt", "text/plain", &n);
    let att = go(u).await;
    let entries = log.lock().unwrap().clone();
    assert!(att.file_name == "triage_report.txt" && entries.iter().all(|x| !x.1.contains(&leak)));
    assert!(entries
        .iter()
        .any(|x| x.0 == "patch" && x.1.contains("\"state\":\"6\"")));
    for mode in ["basic", "oauth2_password"] {
        let alt = ServiceNowConnector::new(mk_snow(SNOW_URL, mode));
        let _ = go(alt.check_connection_with(&m)).await;
    }
}

#[tokio::test]
async fn xmatters_full_contract_and_writebacks() {
    let exp_basic = format!("Basic {}", BASE64.encode("x-api-key-mykey:mysecret"));
    let acts = Arc::new(Mutex::new(Vec::<String>::new()));
    let act_ref = acts.clone();
    let leak = sk_tok();
    let m = mk(move |req| {
        let (u, meth) = (req.url.as_str(), req.method);
        if meth == Post && u.ends_with("/oauth2/token") {
            return ok(r#"{"access_token":"xm-oauth-tok","token_type":"bearer"}"#);
        }
        if meth == Post && u.contains("/api/integration/1/functions/") {
            act_ref.lock().unwrap().push("flow".into());
            assert!(!body_str(req).contains("sk-proj-"));
            return res(202, r#"{"requestId":"req-77"}"#);
        }
        let auth = req.header_value("authorization").unwrap_or("");
        assert!(auth == exp_basic || auth == "Bearer xm-oauth-tok");
        if meth == Get {
            if let Some(b) = static_reply(u) {
                return ok(b);
            }
            if u.ends_with("/api/xm/1/on-call") {
                assert!(
                    qv(req, "groups") == Some("SOC-OnCall")
                        && qv(req, "membersPerShift") == Some("5")
                );
                assert_eq!(qv(req, "embed"), Some("shift,members,members.owner"));
                return ok(
                    r#"{"data":[{"group":{"id":"g-1","targetName":"SOC-OnCall"},"shift":{"id":"s-1","name":"Primary"},"members":{"data":[{"position":1,"delay":0,"escalationType":"NONE","member":{"id":"p-1","targetName":"janalyst","firstName":"Jane","lastName":"Analyst","recipientType":"PERSON"}}]}}]}"#,
                );
            }
            if u.ends_with("/api/xm/1/incidents") {
                return ok(if qv(req, "offset").unwrap_or("0") == "0" {
                    r#"{"data":[{"id":"xm-1","incidentId":"INC-101","summary":"Ransomware 198.51.100.7","status":"OPEN","severity":"CRITICAL","commander":{"targetName":"janalyst"},"createdDateTime":"2026-12-01T12:00:00Z"}],"links":{"next":"/api/xm/1/incidents?offset=1&limit=10"}}"#
                } else {
                    r#"{"data":[{"id":"xm-2","incidentId":"INC-102","summary":"Phish","status":"IN_PROGRESS","severity":"HIGH"}]}"#
                });
            }
        }
        let rec = |k: &str| act_ref.lock().unwrap().push(k.into());
        match (meth, u.rsplit('/').next().unwrap_or("")) {
            (Post, "incidents") => {
                rec("create");
                res(
                    201,
                    r#"{"id":"xm-3","incidentId":"INC-103","summary":"New","status":"OPEN","severity":"HIGH"}"#,
                )
            }
            (Post, "timeline-entries") => {
                rec("tl");
                res(201, r#"{"id":"tl-1","text":"Contained"}"#)
            }
            (Patch, "xm-1") => {
                rec("patch");
                ok(r#"{"id":"xm-1","status":"RESOLVED"}"#)
            }
            (Post, "events") => {
                let Some(TransportBody::Json(v)) = &req.body else {
                    return res(400, "no json");
                };
                assert!(v["id"] == json!("ev-1") && v["status"] == json!("TERMINATED"));
                rec("term");
                res(202, r#"{"id":"ev-1","status":"TERMINATED"}"#)
            }
            _ => res(404, "not found"),
        }
    });

    let c = XMattersConnector::new(mk_xm(XM_URL, "api_key"));
    assert!(c.config.verify_ssl && go(c.check_connection_with(&m)).await.contains("xMatters"));
    let shifts = go(c.list_on_call_with(&m, &[], Some(5))).await;
    let alerts = go(c.fetch_incidents_with(&m, "ws1", 10)).await;
    assert!(shifts[0].members[0].target_name == "janalyst" && alerts.len() == 2);
    assert!(alerts[0].source == AlertSource::XMatters);
    assert!(alerts[0].entities.iter().any(|e| e == "198.51.100.7"));
    let evs = go(c.list_events_with(&m, Some("ACTIVE"), 10)).await;
    let grps = go(c.search_groups_with(&m, "SOC", 10)).await;
    let mems = go(c.get_group_members_with(&m, "g-1", 10)).await;
    let ppl = go(c.search_people_with(&m, "jane", 10)).await;
    assert!(evs[0].event_id == "5001" && grps[0].site_name == "HQ");
    assert!(mems[0].target_name == "janalyst" && ppl[0].email == "jane@acme.example.com");

    let ci_j = r#"{"summary":"Escalation","severity":"HIGH"}"#;
    let c_inc = go(c.create_incident_with(&m, &fj(ci_j))).await;
    let tl = go(c.add_timeline_entry_with(&m, "xm-1", "Contained")).await;
    assert!(c_inc.incident_id == "INC-103" && tl.id == "tl-1");
    let w1 = r#"{"action":"resolve_incident","target_id":"xm-1","comment":"Done"}"#;
    let w2 = r#"{"action":"terminate_event","target_id":"ev-1"}"#;
    assert!(go(c.writeback_closeout_with(&m, &fj(w1))).await.synced);
    assert!(go(c.writeback_closeout_with(&m, &fj(w2))).await.synced);
    let fl = format!(r#"{{"summary":"Page {leak}","severity":"CRITICAL"}}"#);
    let trig = go(c.trigger_flow_alert_with(&m, &fj(&fl))).await;
    assert!(trig.accepted && trig.request_id == "req-77" && acts.lock().unwrap().len() == 5);
    let _ = go(XMattersConnector::new(mk_xm(XM_URL, "oauth2")).check_connection_with(&m)).await;

    let ssrf = mk(|_| ok(r#"{"data":[],"links":{"next":"https://evil.example.com/steal"}}"#));
    blk(c.list_incidents_with(&ssrf, None, 10)).await;
}

#[tokio::test]
async fn slack_full_contract_and_writebacks() {
    let (bot_tok, leak_sk) = (slack_tok(), sk_tok());
    let exp_bearer = format!("Bearer {bot_tok}");
    let posted = Arc::new(Mutex::new(Vec::<Value>::new()));
    let pb = posted.clone();
    let m = mk(move |req| {
        let u = req.url.as_str();
        let save = || {
            if let Some(TransportBody::Json(v)) = &req.body {
                pb.lock().unwrap().push(v.clone());
            }
        };
        if u.contains("hooks.slack.example.com/services/") {
            save();
            return ok("ok");
        }
        assert_eq!(req.header_value("authorization"), Some(exp_bearer.as_str()));
        if let Some(b) = static_reply(u) {
            return ok(b);
        }
        match u.rsplit('/').next().unwrap_or("") {
            "conversations.list" => ok(if qv(req, "cursor").is_none() {
                r#"{"ok":true,"channels":[{"id":"C01","name":"soc-alerts"}],"response_metadata":{"next_cursor":"c2"}}"#
            } else {
                r#"{"ok":true,"channels":[{"id":"C02","name":"soc-war"}],"response_metadata":{"next_cursor":""}}"#
            }),
            "chat.postMessage" => {
                save();
                ok(r#"{"ok":true,"channel":"C01","ts":"1733500099.000300"}"#)
            }
            "reactions.add" => {
                assert!(!body_str(req).contains(":eyes:"));
                ok(r#"{"ok":true}"#)
            }
            _ => res(404, "not found"),
        }
    });

    let c = SlackConnector::new(mk_slack(SLACK_URL, &bot_tok, ""));
    assert!(c.config.verify_ssl && go(c.check_connection_with(&m)).await.contains("AcmeSOC"));
    let chs = go(c.list_channels_with(&m, None, 10)).await;
    let alerts = go(c.fetch_channel_alerts_with(&m, "ws1", None, 10)).await;
    let th = go(c.read_thread_with(&m, "C01", "1733500000.000100", 10)).await;
    let u1 = go(c.lookup_user_with(&m, "jane@acme.example.com")).await;
    let u2 = go(c.lookup_user_with(&m, "U11")).await;
    assert!(chs.len() == 2 && th.len() == 2 && u1.id == "U11" && u2.name == "jane");
    assert!(alerts[0].source == AlertSource::Slack && alerts[0].severity == "high");
    assert!(alerts[0].entities.iter().any(|e| e == "203.0.113.99"));

    let ej = format!(
        r#"{{"alert_title":"Beacon","severity":"high","summary":"Leak {leak_sk}","fields":[{{"label":"Host","value":"srv-01"}}],"thread_ts":"1733500000.000100"}}"#
    );
    let pm = go(c.post_alert_escalation_with(&m, &fj(&ej))).await;
    let fp = posted.lock().unwrap()[0].clone();
    assert!(!pm.used_webhook && !fp.to_string().contains(&leak_sk) && fp["blocks"].is_array());
    go(c.add_reaction_with(&m, "C01", "1733500000.000100", ":eyes:")).await;
    let ch_name = sanitize_slack_channel_name("inc-", "SEV1 Lateral Move!@#").unwrap();
    let wr_j = r#"{"slug":"SEV1 Lateral Move","topic":"Containment","invite_user_ids":["U11","U22"],"is_private":true,"briefing_summary":"Triage"}"#;
    let room = go(c.create_war_room_with(&m, &fj(wr_j))).await;
    assert!(ch_name == "inc-sev1-lateral-move" && room.channel_id == "C99WAR");
    assert_eq!(room.invited_count, 2);
    let cl_j = r#"{"action":"post_closeout","external_id":"C01:1733500000.000100","alert_title":"Beacon","status":"closed","disposition":"true_positive","comment":"Done"}"#;
    assert!(go(c.writeback_closeout_with(&m, &fj(cl_j))).await.synced);
    let wh_u = "https://hooks.slack.example.com/services/T00/B00/mockhookval";
    let wh_c = SlackConnector::new(mk_slack(SLACK_URL, "", wh_u));
    let wh_j = r#"{"alert_title":"WH","severity":"critical","summary":"Fallback"}"#;
    let wh_r = go(wh_c.post_alert_escalation_with(&m, &fj(wh_j))).await;
    assert!(wh_r.used_webhook);

    let em1 = mk(|_| ok(r#"{"ok":false,"error":"invalid_auth"}"#));
    let e1 = c.check_connection_with(&em1).await.unwrap_err();
    assert!(is_up(&e1, 200, "invalid_auth"));
    let em2 = mk(|_| {
        let mut r = TransportResponse::new(429, "rate_limited");
        r.headers.insert("retry-after".into(), "12".into());
        Ok(r)
    });
    let e2 = c.check_connection_with(&em2).await.unwrap_err();
    assert!(is_up(&e2, 429, "12s"));
}

#[tokio::test]
async fn trio_negative_security_guards_and_secret_redaction() {
    let m = MockJsonTransport::new();
    let (tok, sk) = (slack_tok(), sk_tok());
    let snow_cfg = mk_snow(SNOW_URL, "oauth2_client_credentials");
    let xm_cfg = mk_xm(XM_URL, "api_key");
    let wh = "https://hooks.slack.example.com/services/T01/B01/secretwebhook99";
    let slack_cfg = mk_slack(SLACK_URL, &tok, wh);
    let dbg = format!("{snow_cfg:?} {xm_cfg:?} {slack_cfg:?}");
    let fixed = "csec-secret-val,mykey,mysecret,xm-password-03,secret-uuid-1,secretwebhook99";
    for s in fixed.split(',').chain([sk.as_str(), tok.as_str()]) {
        assert!(!dbg.contains(s), "Secret leaked in Debug: {s}");
    }

    let fl_min: XMattersFlowTriggerRequest = fj(r#"{"summary":"x"}"#);
    let hs = ServiceNowConnector::new(mk_snow("http://dev1.service-now.example.com", "basic"));
    let hx = XMattersConnector::new(mk_xm("http://acme.xmatters.example.com", "api_key"));
    let hsl = SlackConnector::new(mk_slack("http://slack.example.com/api", &tok, ""));
    blk(hs.check_connection_with(&m)).await;
    blk(hx.check_connection_with(&m)).await;
    blk(hsl.check_connection_with(&m)).await;

    let snow = ServiceNowConnector::new(snow_cfg);
    let xm = XMattersConnector::new(xm_cfg);
    let slack = SlackConnector::new(slack_cfg);
    for bad in ["../admin", "foo/bar", "id?x=1", "id#frag"] {
        blk(snow.get_incident_with(&m, bad)).await;
        blk(xm.get_group_members_with(&m, bad, 5)).await;
        blk(slack.read_channel_history_with(&m, bad, 5)).await;
    }
    let att_bad = [
        ("incident", "../../etc/passwd"),
        ("sys_user_password", "a.txt"),
    ];
    for (t, f) in att_bad {
        blk(snow.upload_attachment_text_with(&m, t, "abc", f, "text/plain", "x")).await;
    }

    let em_msg = format!("err Authorization: Bearer {tok} {sk}");
    let em = mk(move |_| res(500, em_msg.clone()));
    let err = es(slack.check_connection_with(&em)).await;
    assert!(!err.contains(&tok) && !err.contains(&sk));

    // HIGH #2 & LOW #5: Block HTTP + private/metadata/CGNAT SSRF on xMatters flow & Slack webhooks
    let ssrf = "http://acme.xmatters.example.com/t,https://10.0.0.5/h,https://169.254.169.254/m,https://100.64.0.1/h,https://127.0.0.1/h";
    for u in ssrf.split(',') {
        let mut xc = xm.config.clone();
        xc.flow_trigger_url = u.into();
        blk(XMattersConnector::new(xc).trigger_flow_alert_with(&m, &fl_min)).await;
        let sc = SlackConnector::new(mk_slack(SLACK_URL, "", u));
        blk(sc.post_webhook_message_with(&m, "hi", None)).await;
    }
    // HIGH #2: Cross-origin override blocked; cross-origin configured flow omits Authorization
    let ov_j = r#"{"summary":"x","trigger_url_override":"https://evil.example.com/hook"}"#;
    blk(xm.trigger_flow_alert_with(&m, &fj(ov_j))).await;
    let mut xo = xm.config.clone();
    xo.flow_trigger_url = "https://flows.other.example.com/trigger".into();
    let xo_m = mk(|req| {
        assert!(req.header_value("authorization").is_none());
        res(202, r#"{"requestId":"xo-1"}"#)
    });
    let xo_r = go(XMattersConnector::new(xo).trigger_flow_alert_with(&xo_m, &fl_min)).await;
    assert!(xo_r.accepted);

    // MEDIUM #2: webhook_url, flow_trigger_url, and Trio creds scrubbed from transport errors
    let fm = mk(|r| {
        let msg = format!("{} xm-password-03 csec-secret-val", r.url);
        Err(ConnectorError::Http(msg))
    });
    let e_wh = es(slack.post_webhook_message_with(&fm, "hi", None)).await;
    let e_fl = es(xm.trigger_flow_alert_with(&fm, &fl_min)).await;
    let e_sn = es(snow.check_connection_with(&fm)).await;
    assert!(!e_wh.contains(wh) && e_wh.contains("[REDACTED]"));
    assert!(!e_fl.contains("secret-uuid-1") && !e_fl.contains("xm-password-03"));
    assert!(e_fl.contains("[REDACTED]") && !e_sn.contains("csec-secret-val"));

    // LOW #3: XMattersIncident.raw & SlackMessage.raw redact secrets at parse time
    let sk_c = sk.clone();
    let rm = mk(move |r| {
        let s = if r.url.ends_with("/incidents") {
            format!(r#"{{"data":[{{"id":"x1","summary":"ok","extra":"{sk_c}"}}]}}"#)
        } else {
            format!(r#"{{"ok":true,"messages":[{{"ts":"1.1","text":"ok","meta":"{sk_c}"}}]}}"#)
        };
        ok(s)
    });
    let xi = go(xm.list_incidents_with(&rm, None, 1)).await;
    let sm = go(slack.read_channel_history_with(&rm, "C01", 1)).await;
    assert!(!xi[0].raw.to_string().contains(&sk) && !sm[0].raw.to_string().contains(&sk));
}
