//! Pure-Rust in-memory MockJsonTransport tests for ServiceNow Issue #11:
//! - Separated Web Portal Base URL vs API Endpoint deep-links, event_links, & URL validation
//! - HTTP 429 rate-limit retries (with Retry-After), transient 5xx GET retries, non-idempotent write safety
//! - OAuth2 401 token cache invalidation & single refresh retry + secret scrubbing (incl. attachments)
//! - Malformed JSON, timeout, and redirect (302) error propagation
//! - Full ticket lifecycle: update_record (CSM + Change), assign_record, post_journal_note, list_attachments

use chrono::Utc;
use serde_json::{json, Value};
use soclens_connectors::event_links::build_alert_event_url;
use soclens_connectors::servicenow::{
    validate_servicenow_table, ServiceNowAuthMode, ServiceNowConfig, ServiceNowConnector,
    ServiceNowCreateChangeRequest, ServiceNowCreateRecordRequest, ServiceNowUpdateRecordRequest,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse};
use soclens_connectors::transport::{
    HttpMethod::*, TransportBody, TransportRequest, TransportResponse, TransportResult,
};
use soclens_connectors::ConnectorError;
use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const API_URL: &str = "https://api.service-now.example.com";
const PORTAL_URL: &str = "https://portal.service-now.example.com";
const CASE_ID: &str = "11223344556677889900aabbccddeeff";
const USER_ID: &str = "aabbccddeeff00112233445566778899";

fn base_cfg(mode: ServiceNowAuthMode) -> ServiceNowConfig {
    ServiceNowConfig {
        instance_url: API_URL.into(),
        web_portal_url: Some(PORTAL_URL.into()),
        auth_mode: mode,
        username: "soc_bot".into(),
        password: "super-secret-pass-99".into(),
        client_id: "snow-cid".into(),
        client_secret: "snow-csec-99".into(),
        table: "incident".into(),
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        timeout_secs: 20,
        max_retries: 2,
        retry_base_delay_ms: 0,
    }
}

fn body_json(req: &TransportRequest) -> Value {
    match &req.body {
        Some(TransportBody::Json(v)) => v.clone(),
        _ => Value::Null,
    }
}

fn ok_json(val: Value) -> TransportResult {
    Ok(TransportResponse::new(200, val.to_string()))
}

#[tokio::test]
async fn separated_web_portal_url_used_for_deep_links_and_event_links() {
    let m = MockJsonTransport::new();
    m.set_handler(move |req| {
        if req.method == Post && req.url.ends_with("/oauth_token.do") {
            return ok_json(json!({"access_token": "tok-portal", "expires_in": "1800"}));
        }
        if req.method == Post && req.url.ends_with("/api/now/table/sn_customerservice_case") {
            return ok_json(json!({
                "result": {
                    "sys_id": {"value": CASE_ID},
                    "number": {"display_value": "CS0099100"}
                }
            }));
        }
        if req.method == Post && req.url.ends_with("/api/now/table/change_request") {
            return ok_json(json!({
                "result": {
                    "sys_id": {"value": CASE_ID},
                    "number": {"display_value": "CHG0044100"}
                }
            }));
        }
        if req.method == Get && req.url.ends_with("/api/now/table/sn_customerservice_case") {
            return ok_json(json!({
                "result": [{
                    "sys_id": {"value": CASE_ID},
                    "number": {"display_value": "CS0099100"},
                    "short_description": {"display_value": "Portal link check"}
                }]
            }));
        }
        Ok(TransportResponse::new(404, "not found"))
    });

    let conn = ServiceNowConnector::new(base_cfg(ServiceNowAuthMode::OAuth2ClientCredentials));
    let created = conn
        .create_record_with(
            &m,
            &ServiceNowCreateRecordRequest {
                table: Some("sn_customerservice_case".into()),
                short_description: "Portal link check".into(),
                ..ServiceNowCreateRecordRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(created.url.starts_with(PORTAL_URL));
    assert!(!created.url.starts_with(API_URL));

    let chg = conn
        .create_change_request_with(
            &m,
            &ServiceNowCreateChangeRequest {
                short_description: "Portal link CHG".into(),
                ..ServiceNowCreateChangeRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(chg.url.starts_with(PORTAL_URL));
    assert!(chg.url.contains("change_request.do"));

    let found = conn
        .search_records_with(&m, Some("sn_customerservice_case"), "Portal", 5)
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert!(found[0].url.starts_with(PORTAL_URL));

    // event_links::build_alert_event_url prefers servicenow_web_portal_url and table metadata
    let mut settings = ConnectorSettings::default();
    settings
        .custom_fields
        .insert("servicenow_instance_url".into(), API_URL.into());
    settings
        .custom_fields
        .insert("servicenow_web_portal_url".into(), PORTAL_URL.into());
    settings
        .custom_fields
        .insert("servicenow_table".into(), "incident".into());
    let alert = AlertQueueItem {
        id: "snow_1".into(),
        workspace_id: "ws_1".into(),
        source: AlertSource::ServiceNow,
        external_id: CASE_ID.into(),
        title: "Case".into(),
        raw_json: json!({"table": "sn_customerservice_case", "url": "https://evil.invalid/phish"}),
        occurred_at: Utc::now(),
        updated_at: Utc::now(),
        ..AlertQueueItem::default()
    };
    let deep = build_alert_event_url(&alert, &settings, &[]).unwrap();
    assert!(deep.starts_with(PORTAL_URL));
    assert!(deep.contains("sn_customerservice_case.do"));
    assert!(!deep.contains("evil.invalid"));

    // Empty raw_json["table"] MUST NOT override settings["servicenow_table"]
    assert!(matches!(
        validate_servicenow_table(""),
        Err(ConnectorError::GuardBlocked(_))
    ));
    settings
        .custom_fields
        .insert("servicenow_table".into(), "sn_si_incident".into());
    let blank_tbl_alert = AlertQueueItem {
        raw_json: json!({"table": ""}),
        ..alert
    };
    let deep_sir = build_alert_event_url(&blank_tbl_alert, &settings, &[]).unwrap();
    assert!(deep_sir.contains("sn_si_incident.do"));

    // event_links rejects poisoned portal URLs & preserves corporate sub-paths
    settings.custom_fields.insert(
        "servicenow_web_portal_url".into(),
        "https://10.20.30.40/snow/".into(),
    );
    let sub_url = build_alert_event_url(&blank_tbl_alert, &settings, &[]).unwrap();
    assert!(sub_url.starts_with("https://10.20.30.40/snow/nav_to.do?"));
}

#[test]
fn strict_url_validation_blocks_creds_queries_bidi_and_cloud_imds() {
    let mut cfg = base_cfg(ServiceNowAuthMode::Basic);
    for bad in [
        "https://user:pass@portal.service-now.example.com",
        "https://@portal.service-now.example.com",
        "javascript:alert(1)",
        "http://remote.service-now.example.com",
        "https://portal.service-now.example.com?next=https://evil.invalid",
        "https://portal.service-now.example.com#frag",
        "https://portal.service-now\u{202E}.example.com",
        "https://169.254.169.254",
        "https://100.100.100.200",
        "https://168.63.129.16",
        "https://[fd00:ec2::254]",
        "https://[::ffff:169.254.169.254]",
        "https://[64:ff9b::169.254.169.254]",
        "https://[64:ff9b:1::169.254.169.254]",
        "https://[2002:a9fe:a9fe::]",
        "https://[2001::1]",
        "https://metadata.google.internal",
        "https://metadata.goog.",
    ] {
        cfg.web_portal_url = Some(bad.into());
        assert!(
            matches!(
                cfg.validated_portal_base_url(),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected GuardBlocked for web_portal_url={bad:?}"
        );
        cfg.instance_url = bad.into();
        assert!(
            matches!(
                cfg.validated_base_url(),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected GuardBlocked for instance_url={bad:?}"
        );

        let mut bad_settings = ConnectorSettings::default();
        bad_settings
            .custom_fields
            .insert("servicenow_instance_url".into(), API_URL.into());
        bad_settings
            .custom_fields
            .insert("servicenow_web_portal_url".into(), bad.into());
        let alert = AlertQueueItem {
            id: "snow_bad".into(),
            workspace_id: "ws_1".into(),
            source: AlertSource::ServiceNow,
            external_id: CASE_ID.into(),
            title: "Bad URL".into(),
            occurred_at: Utc::now(),
            updated_at: Utc::now(),
            ..AlertQueueItem::default()
        };
        assert!(
            matches!(
                build_alert_event_url(&alert, &bad_settings, &[]),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected event_links GuardBlocked for web_portal_url={bad:?}"
        );
    }

    // Valid loopback HTTP and corporate RFC 1918 HTTPS remain permitted
    for ok in ["http://127.0.0.1:8080/", "https://10.20.30.40/snow/"] {
        cfg.instance_url = ok.into();
        cfg.web_portal_url = None;
        assert!(cfg.validated_base_url().is_ok(), "expected ok for {ok:?}");
    }
}

#[tokio::test]
async fn retries_http_429_and_transient_5xx_on_get_but_never_duplicates_writes() {
    let get_calls = Arc::new(AtomicUsize::new(0));
    let get_calls_c = get_calls.clone();
    let post_calls = Arc::new(AtomicUsize::new(0));
    let post_calls_c = post_calls.clone();
    let patch_calls = Arc::new(AtomicUsize::new(0));
    let patch_calls_c = patch_calls.clone();

    let m = MockJsonTransport::new();
    m.set_handler(move |req| {
        if req.method == Get && req.url.contains("/api/now/table/incident") {
            let n = get_calls_c.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                let mut r = TransportResponse::new(429, "rate limited");
                r.headers.insert("Retry-After".into(), "1".into());
                return Ok(r);
            }
            if n == 1 {
                return Ok(TransportResponse::new(503, "upstream busy"));
            }
            return ok_json(json!({"result": [{"sys_id": CASE_ID, "number": "INC0001234"}]}));
        }
        if req.method == Post && req.url.contains("/api/now/table/incident") {
            post_calls_c.fetch_add(1, Ordering::SeqCst);
            return Ok(TransportResponse::new(503, "service unavailable"));
        }
        if req.method == Patch && req.url.contains(&format!("/incident/{CASE_ID}")) {
            patch_calls_c.fetch_add(1, Ordering::SeqCst);
            return Ok(TransportResponse::new(502, "bad gateway"));
        }
        Ok(TransportResponse::new(404, "not found"))
    });

    let mut cfg = base_cfg(ServiceNowAuthMode::Basic);
    cfg.retry_base_delay_ms = 1;
    let conn = ServiceNowConnector::new(cfg);
    let rows = conn
        .search_records_with(&m, Some("incident"), "", 5)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].number, "INC0001234");
    assert_eq!(get_calls.load(Ordering::SeqCst), 3);

    let post_err = conn
        .create_record_with(
            &m,
            &ServiceNowCreateRecordRequest {
                table: Some("incident".into()),
                short_description: "Do not duplicate".into(),
                ..ServiceNowCreateRecordRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        post_err,
        ConnectorError::Upstream { status: 503, .. }
    ));
    assert_eq!(
        post_calls.load(Ordering::SeqCst),
        1,
        "POST must not retry on 503"
    );

    let patch_err = conn
        .assign_record_with(&m, Some("incident"), CASE_ID, Some(USER_ID), None)
        .await
        .unwrap_err();
    assert!(matches!(
        patch_err,
        ConnectorError::Upstream { status: 502, .. }
    ));
    assert_eq!(
        patch_calls.load(Ordering::SeqCst),
        1,
        "PATCH must not retry on 502"
    );

    // Exhausted retries fail cleanly with Upstream
    let m_exhaust = MockJsonTransport::new();
    let exhaust_calls = Arc::new(AtomicUsize::new(0));
    let exhaust_calls_c = exhaust_calls.clone();
    m_exhaust.set_handler(move |_| {
        exhaust_calls_c.fetch_add(1, Ordering::SeqCst);
        Ok(TransportResponse::new(504, "gateway timeout"))
    });
    let err = ServiceNowConnector::new(base_cfg(ServiceNowAuthMode::Basic))
        .search_records_with(&m_exhaust, Some("incident"), "", 5)
        .await
        .unwrap_err();
    assert!(matches!(err, ConnectorError::Upstream { status: 504, .. }));
    assert_eq!(exhaust_calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn oauth_401_invalidates_cache_refreshes_once_and_scrubs_errors() {
    let tok_calls = Arc::new(AtomicUsize::new(0));
    let tok_calls_c = tok_calls.clone();
    let m = MockJsonTransport::new();
    m.set_handler(move |req| {
        if req.method == Post && req.url.ends_with("/oauth_token.do") {
            let n = tok_calls_c.fetch_add(1, Ordering::SeqCst);
            let tok = if n == 0 {
                "tok-expired-111"
            } else {
                "tok-fresh-222"
            };
            return ok_json(json!({"access_token": tok, "expires_in": "1800"}));
        }
        if req.method == Get && req.url.ends_with("/api/now/table/incident") {
            if req.header_value("authorization") == Some("Bearer tok-expired-111") {
                return Ok(TransportResponse::new(401, "expired token tok-expired-111"));
            }
            if req.header_value("authorization") == Some("Bearer tok-fresh-222") {
                return ok_json(json!({"result": [{"sys_id": CASE_ID, "number": "INC0007777"}]}));
            }
        }
        if req.method == Post && req.url.ends_with("/api/now/attachment/file") {
            if req.header_value("authorization") == Some("Bearer tok-expired-111") {
                return Ok(TransportResponse::new(401, "expired attachment token"));
            }
            return ok_json(
                json!({"result": {"sys_id": "att1", "file_name": "notes.txt", "size_bytes": "12"}}),
            );
        }
        Ok(TransportResponse::new(401, "unauthorized snow-csec-99"))
    });

    let cfg = base_cfg(ServiceNowAuthMode::OAuth2ClientCredentials);
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("super-secret-pass-99"));
    assert!(!dbg.contains("snow-csec-99"));

    let conn = ServiceNowConnector::new(cfg);
    let rows = conn
        .search_records_with(&m, Some("incident"), "", 5)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(tok_calls.load(Ordering::SeqCst), 2);

    // Attachment upload also refreshes expired OAuth token once and succeeds
    let att_tok_calls = Arc::new(AtomicUsize::new(0));
    let att_tok_c = att_tok_calls.clone();
    let m_att = MockJsonTransport::new();
    m_att.set_handler(move |req| {
        if req.method == Post && req.url.ends_with("/oauth_token.do") {
            let n = att_tok_c.fetch_add(1, Ordering::SeqCst);
            let tok = if n == 0 {
                "tok-expired-att"
            } else {
                "tok-fresh-att"
            };
            return ok_json(json!({"access_token": tok, "expires_in": "1800"}));
        }
        if req.method == Post && req.url.ends_with("/api/now/attachment/file") {
            if req.header_value("authorization") == Some("Bearer tok-expired-att") {
                return Ok(TransportResponse::new(401, "expired attachment token"));
            }
            if req.header_value("authorization") == Some("Bearer tok-fresh-att") {
                return ok_json(
                    json!({"result": {"sys_id": "att1", "file_name": "notes.txt", "size_bytes": "12"}}),
                );
            }
        }
        Ok(TransportResponse::new(401, "unauthorized"))
    });
    let mut cfg_att = base_cfg(ServiceNowAuthMode::OAuth2ClientCredentials);
    cfg_att.client_id = "snow-att-client".into();
    let att = ServiceNowConnector::new(cfg_att)
        .upload_attachment_text_with(
            &m_att,
            "incident",
            CASE_ID,
            "notes.txt",
            "text/plain",
            "hello-att",
        )
        .await
        .unwrap();
    assert_eq!(att.sys_id, "att1");
    assert_eq!(att_tok_calls.load(Ordering::SeqCst), 2);

    // Persistent 401 never loops infinitely and scrubs secret + token; unbounded expires_in never panics
    let m_perm = MockJsonTransport::new();
    let perm_tok = Arc::new(AtomicUsize::new(0));
    let perm_tok_c = perm_tok.clone();
    m_perm.set_handler(move |req| {
        if req.method == Post && req.url.ends_with("/oauth_token.do") {
            let n = perm_tok_c.fetch_add(1, Ordering::SeqCst);
            return ok_json(
                json!({"access_token": format!("tok-perm-{n}"), "expires_in": u64::MAX}),
            );
        }
        Ok(TransportResponse::new(
            401,
            "denied tok-perm-1 snow-csec-99",
        ))
    });
    let perm_conn = ServiceNowConnector::new(base_cfg(ServiceNowAuthMode::OAuth2ClientCredentials));
    let perm_err = perm_conn
        .check_connection_with(&m_perm)
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(perm_tok.load(Ordering::SeqCst), 2);
    assert!(!perm_err.contains("snow-csec-99"));
    assert!(!perm_err.contains("tok-perm-1"));

    // Basic auth scrubs password
    let m_err = MockJsonTransport::new();
    m_err.set_handler(|_| {
        Ok(TransportResponse::new(
            401,
            "auth failed for super-secret-pass-99",
        ))
    });
    let basic_conn = ServiceNowConnector::new(base_cfg(ServiceNowAuthMode::Basic));
    let err = basic_conn
        .check_connection_with(&m_err)
        .await
        .unwrap_err()
        .to_string();
    assert!(!err.contains("super-secret-pass-99"));
}

#[tokio::test]
async fn handles_malformed_json_timeout_and_redirect_errors() {
    let conn = ServiceNowConnector::new(base_cfg(ServiceNowAuthMode::Basic));

    let m_bad_json = MockJsonTransport::new();
    m_bad_json.inject_fault(MockResponse::MalformedJson("{not-valid-json".into()));
    assert!(matches!(
        conn.check_connection_with(&m_bad_json).await,
        Err(ConnectorError::Http(_))
    ));

    let m_timeout = MockJsonTransport::new();
    m_timeout.inject_fault(MockResponse::Timeout("connect timed out".into()));
    assert!(matches!(
        conn.check_connection_with(&m_timeout).await,
        Err(ConnectorError::Http(_))
    ));

    let m_redir = MockJsonTransport::new();
    m_redir.inject_fault(MockResponse::Redirect(
        302,
        "https://evil.invalid/steal".into(),
    ));
    assert!(matches!(
        conn.check_connection_with(&m_redir).await,
        Err(ConnectorError::GuardBlocked(_))
    ));
}

#[tokio::test]
async fn update_assign_post_notes_and_list_attachments_work_cleanly() {
    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let captured_c = captured.clone();
    let m = MockJsonTransport::new();
    m.set_handler(move |req| {
        if req.method == Patch
            && (req
                .url
                .ends_with(&format!("/sn_customerservice_case/{CASE_ID}"))
                || req.url.ends_with(&format!("/change_request/{CASE_ID}")))
        {
            captured_c.lock().unwrap().push(body_json(req));
            return ok_json(json!({
                "result": {
                    "sys_id": {"value": CASE_ID},
                    "number": {"display_value": "CS0055500"},
                    "state": {"value": "6", "display_value": "Resolved"},
                    "assigned_to": {"value": USER_ID, "display_value": "Alice Analyst"},
                    "assignment_group": {"value": "grp1", "display_value": "SOC Tier 2"}
                }
            }));
        }
        if req.method == Get && req.url.ends_with("/api/now/table/sys_attachment") {
            return ok_json(json!({
                "result": [{
                    "sys_id": {"value": "att001"},
                    "file_name": {"display_value": "triage_summary.txt"},
                    "table_name": {"value": "sn_customerservice_case"},
                    "table_sys_id": {"value": CASE_ID},
                    "content_type": {"value": "text/plain"},
                    "size_bytes": {"value": "2048"}
                }]
            }));
        }
        Ok(TransportResponse::new(404, "not found"))
    });

    let conn = ServiceNowConnector::new(base_cfg(ServiceNowAuthMode::Basic));

    let assigned = conn
        .assign_record_with(
            &m,
            Some("sn_customerservice_case"),
            CASE_ID,
            Some(USER_ID),
            Some("grp1"),
        )
        .await
        .unwrap();
    assert_eq!(assigned.number, "CS0055500");
    assert_eq!(assigned.assigned_to, "Alice Analyst");
    assert!(assigned.url.starts_with(PORTAL_URL));

    let _ = conn
        .post_journal_note_with(
            &m,
            Some("sn_customerservice_case"),
            CASE_ID,
            "Internal triage note",
            false,
        )
        .await
        .unwrap();
    let _ = conn
        .post_journal_note_with(
            &m,
            Some("sn_customerservice_case"),
            CASE_ID,
            "Customer update",
            true,
        )
        .await
        .unwrap();

    let mut extra = BTreeMap::new();
    extra.insert("u_soc_disposition".into(), "contained".into());
    let updated = conn
        .update_record_with(
            &m,
            &ServiceNowUpdateRecordRequest {
                sys_id: CASE_ID.into(),
                table: Some("sn_customerservice_case".into()),
                state: Some("resolved".into()),
                disposition: Some("true_positive".into()),
                close_notes: Some("Endpoint isolated".into()),
                extra_fields: extra,
                ..ServiceNowUpdateRecordRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.state, "6");
    assert_eq!(updated.state_label, "Resolved");

    let _ = conn
        .update_record_with(
            &m,
            &ServiceNowUpdateRecordRequest {
                sys_id: CASE_ID.into(),
                table: Some("change_request".into()),
                state: Some("cancelled".into()),
                close_notes: Some("Window aborted".into()),
                ..ServiceNowUpdateRecordRequest::default()
            },
        )
        .await
        .unwrap();

    let atts = conn
        .list_attachments_with(&m, "sn_customerservice_case", CASE_ID)
        .await
        .unwrap();
    assert_eq!(atts.len(), 1);
    assert_eq!(atts[0].file_name, "triage_summary.txt");
    assert_eq!(atts[0].size_bytes, 2048);

    let sent = captured.lock().unwrap().clone();
    assert_eq!(sent[1]["work_notes"], json!("Internal triage note"));
    assert!(sent[1].get("comments").is_none());
    assert_eq!(sent[2]["comments"], json!("Customer update"));
    assert!(sent[2].get("work_notes").is_none());
    assert_eq!(sent[3]["state"], json!("6"));
    assert_eq!(sent[3]["resolution_code"], json!("Solved (Permanently)"));
    assert_eq!(sent[3]["u_soc_disposition"], json!("contained"));
    assert_eq!(sent[4]["state"], json!("4"));
    assert_eq!(sent[4]["close_code"], json!("unsuccessful"));

    assert!(matches!(
        conn.post_journal_note_with(&m, Some("incident"), CASE_ID, "   ", false)
            .await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(matches!(
        conn.update_record_with(
            &m,
            &ServiceNowUpdateRecordRequest {
                sys_id: CASE_ID.into(),
                table: Some("incident".into()),
                ..ServiceNowUpdateRecordRequest::default()
            }
        )
        .await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(matches!(
        conn.list_attachments_with(&m, "incident", "INC0001").await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(matches!(
        conn.update_record_with(
            &m,
            &ServiceNowUpdateRecordRequest {
                sys_id: "INC0001".into(),
                table: Some("incident".into()),
                work_notes: Some("bad id".into()),
                ..ServiceNowUpdateRecordRequest::default()
            }
        )
        .await,
        Err(ConnectorError::GuardBlocked(_))
    ));
}

#[tokio::test]
async fn create_paths_reject_bad_portal_before_post_and_exact_identity_preserves_at() {
    let write_and_read_hits = Arc::new(AtomicUsize::new(0));
    let write_hits_c = write_and_read_hits.clone();
    let seen_queries = Arc::new(Mutex::new(Vec::<Vec<(String, String)>>::new()));
    let seen_queries_c = seen_queries.clone();
    let m = MockJsonTransport::new();
    m.set_handler(move |req| {
        if matches!(req.method, Post | Patch) || req.url.ends_with("/api/now/table/incident") {
            write_hits_c.fetch_add(1, Ordering::SeqCst);
            return ok_json(json!({"result": {"sys_id": CASE_ID, "number": "INC1"}}));
        }
        if req.method == Get && req.url.ends_with("/api/now/table/sys_user") {
            seen_queries_c.lock().unwrap().push(req.query.clone());
            return ok_json(json!({"result": [{"sys_id": USER_ID, "user_name": "alice.analyst@example.com", "email": "alice.analyst@example.com", "active": "true"}]}));
        }
        Ok(TransportResponse::new(404, "not found"))
    });

    // Poisoned web_portal_url must fail closed BEFORE any POST/PATCH/GET request
    let mut bad_cfg = base_cfg(ServiceNowAuthMode::Basic);
    bad_cfg.web_portal_url = Some("https://169.254.169.254".into());
    let bad_conn = ServiceNowConnector::new(bad_cfg);
    assert!(matches!(
        bad_conn
            .create_record_with(
                &m,
                &ServiceNowCreateRecordRequest {
                    table: Some("incident".into()),
                    short_description: "test".into(),
                    ..ServiceNowCreateRecordRequest::default()
                }
            )
            .await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(matches!(
        bad_conn
            .create_change_request_with(
                &m,
                &ServiceNowCreateChangeRequest {
                    short_description: "chg".into(),
                    ..ServiceNowCreateChangeRequest::default()
                }
            )
            .await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(matches!(
        bad_conn
            .create_ritm_with(
                &m,
                &ServiceNowCreateRecordRequest {
                    table: Some("sc_req_item".into()),
                    short_description: "ritm".into(),
                    cat_item: Some(CASE_ID.into()),
                    ..ServiceNowCreateRecordRequest::default()
                }
            )
            .await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(matches!(
        bad_conn
            .update_record_with(
                &m,
                &ServiceNowUpdateRecordRequest {
                    sys_id: CASE_ID.into(),
                    table: Some("incident".into()),
                    work_notes: Some("blocked".into()),
                    ..ServiceNowUpdateRecordRequest::default()
                }
            )
            .await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(matches!(
        bad_conn
            .create_incident_with(
                &m,
                &soclens_connectors::servicenow::ServiceNowCreateIncidentRequest {
                    short_description: "inc".into(),
                    ..Default::default()
                }
            )
            .await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert!(matches!(
        bad_conn
            .search_records_with(&m, Some("incident"), "", 5)
            .await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    assert_eq!(write_and_read_hits.load(Ordering::SeqCst), 0);

    // Exact assignee lookup preserves '@' and uses limit=2, while blocking query/script injection & >128 chars
    let conn = ServiceNowConnector::new(base_cfg(ServiceNowAuthMode::Basic));
    let exact = conn
        .find_active_assignees_exact_with(&m, "alice.analyst@example.com")
        .await
        .unwrap();
    assert_eq!(exact.len(), 1);
    let q = seen_queries.lock().unwrap()[0].clone();
    assert!(q
        .iter()
        .any(|(k, v)| k == "sysparm_query" && v == "active=true^user_name=alice.analyst@example.com^ORemail=alice.analyst@example.com"));
    assert!(q.iter().any(|(k, v)| k == "sysparm_limit" && v == "2"));
    let over_len = "a".repeat(129);
    for bad_ident in [
        "alice^active=false",
        "alice=bob",
        "alice!bob",
        "alice~bob",
        "alice;bob",
        "alice*bob",
        "alice%bob",
        "RLQUERYx",
        "SUBQUERYx",
        "javascript:alert(1)",
        "alice bob",
        "alice\u{202E}bob",
        "alice@example.com^active=false",
        over_len.as_str(),
    ] {
        assert!(
            matches!(
                conn.find_active_assignees_exact_with(&m, bad_ident).await,
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected GuardBlocked for exact identity {bad_ident:?}"
        );
    }
}
