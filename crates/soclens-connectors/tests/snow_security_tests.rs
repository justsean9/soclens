//! Adversarial security regression tests for ServiceNow connector hardening (#87):
//! - HIGH #1: Cross-tenant RITM `company` & `requested_for.company` extraction + writeback
//! - HIGH #2: Split-token `sanitize_snow_query_term` bypasses + expanded BiDi/invisible Unicode
//! - HIGH #3: Fail-closed `extra_fields` restriction strictly to `u_*` custom columns
//! - MEDIUM #5: Bare Basic base64 & raw OAuth access token scrubbing on upstream errors
//! - LOW #7: Percent-encoding/validation of upstream `sys_id` in `nav_to.do` URLs

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde_json::{json, Value};
use soclens_connectors::servicenow::*;
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::{
    HttpMethod::*, TransportBody, TransportRequest, TransportResponse, TransportResult,
};
use soclens_connectors::ConnectorError;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const URL: &str = "https://acme.service-now.example.com";
const ACCT_ID: &str = "3d8c9a124f201200a5b1f0018110c7ab";
const CAT_ID: &str = "04b7e94b4f7b4200086eeed18110c7fd";
const REQ_ID: &str = "5072074b871d8d104a9487f90cbb35bf";
const RITM_ID: &str = "6183185c982e9e215ba598fa1dcc46c0";

fn qv<'a>(r: &'a TransportRequest, k: &str) -> Option<&'a str> {
    r.query.iter().find(|p| p.0 == k).map(|p| p.1.as_str())
}
fn ok_s(body: impl Into<String>) -> TransportResult {
    Ok(TransportResponse::new(200, body))
}
fn st(code: u16, body: impl Into<String>) -> TransportResult {
    Ok(TransportResponse::new(code, body))
}
fn body_json(req: &TransportRequest) -> Value {
    match &req.body {
        Some(TransportBody::Json(v)) => v.clone(),
        _ => Value::Null,
    }
}
fn cfg_oauth(table: &str) -> ServiceNowConfig {
    serde_json::from_str(&format!(
        r#"{{"instance_url":"{URL}","auth_mode":"oauth2_client_credentials","client_id":"cid","client_secret":"csec-val-99","table":"{table}"}}"#
    ))
    .unwrap()
}

#[tokio::test]
async fn high1_ritm_populates_and_extracts_company_for_tenant_isolation() {
    let seen = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    let seen_c = seen.clone();
    let m = MockJsonTransport::new();
    m.set_handler(move |req| {
        let u = req.url.as_str();
        if req.method == Post && u.ends_with("/oauth_token.do") {
            return ok_s(r#"{"access_token":"tok-ritm-tenant","expires_in":1800}"#);
        }
        if req.method == Get && u.ends_with("/api/now/table/sc_req_item") {
            let fields = qv(req, "sysparm_fields").unwrap_or("");
            assert!(fields.contains("company") && fields.contains("requested_for.company"));
            if qv(req, "sysparm_query").unwrap_or("").starts_with("request=") {
                return ok_s(format!(
                    r#"{{"result":[{{"sys_id":{{"value":"{RITM_ID}"}},"number":{{"display_value":"RITM001"}},"cat_item":{{"value":"{CAT_ID}"}}}}]}}"#
                ));
            }
            return ok_s(format!(
                r#"{{"result":[
                    {{"sys_id":"{RITM_ID}","number":"RITM001","short_description":"Tenant A direct","company":{{"value":"{ACCT_ID}","display_value":"tenant-alpha"}}}},
                    {{"sys_id":"{REQ_ID}","number":"RITM002","short_description":"Tenant B dotwalk","requested_for.company":{{"display_value":"tenant-beta"}}}}
                ]}}"#
            ));
        }
        if req.method == Post && u.ends_with(&format!("/items/{CAT_ID}/order_now")) {
            return ok_s(format!(r#"{{"result":{{"request_id":"{REQ_ID}","request_number":"REQ001"}}}}"#));
        }
        if req.method == Patch && u.ends_with(&format!("/sc_req_item/{RITM_ID}")) {
            seen_c.lock().unwrap().push(("patch".into(), body_json(req)));
            return ok_s(format!(r#"{{"result":{{"sys_id":"{RITM_ID}","number":"RITM001"}}}}"#));
        }
        if req.method == Post && u.ends_with("/api/now/table/sc_request") {
            seen_c.lock().unwrap().push(("req".into(), body_json(req)));
            return ok_s(format!(r#"{{"result":{{"sys_id":"{REQ_ID}","number":"REQ002"}}}}"#));
        }
        if req.method == Post && u.ends_with("/api/now/table/sc_req_item") {
            seen_c.lock().unwrap().push(("ritm".into(), body_json(req)));
            return ok_s(format!(r#"{{"result":{{"sys_id":"{RITM_ID}","number":"RITM002"}}}}"#));
        }
        st(404, "not found")
    });

    let c = ServiceNowConnector::new(cfg_oauth("sc_req_item"));
    let rows = c
        .search_records_with(&m, Some("sc_req_item"), "", 10)
        .await
        .unwrap();
    assert_eq!(rows[0].company, "tenant-alpha");
    assert_eq!(rows[1].company, "tenant-beta");

    let alerts = c.fetch_incidents_with(&m, "ws1", 10).await.unwrap();
    assert_eq!(
        (alerts[0].tenant_id.as_str(), alerts[1].tenant_id.as_str()),
        ("tenant-alpha", "tenant-beta")
    );

    // Order_now PATCH + direct fallback both populate `company` from `req.account`
    let req_cat = ServiceNowCreateRecordRequest {
        table: Some("sc_req_item".into()),
        short_description: "Tenant scoped RITM".into(),
        account: Some(ACCT_ID.into()),
        cat_item: Some(CAT_ID.into()),
        ..Default::default()
    };
    let _ = c.create_ritm_with(&m, &req_cat).await.unwrap();
    let req_direct = ServiceNowCreateRecordRequest {
        table: Some("sc_req_item".into()),
        short_description: "Direct scoped RITM".into(),
        account: Some(ACCT_ID.into()),
        ..Default::default()
    };
    let _ = c.create_ritm_with(&m, &req_direct).await.unwrap();

    let log = seen.lock().unwrap();
    assert_eq!(log[0].1["company"], json!(ACCT_ID));
    assert_eq!(log[1].1["company"], json!(ACCT_ID));
    assert_eq!(log[2].1["company"], json!(ACCT_ID));
}

#[tokio::test]
async fn high2_and_high3_block_split_token_query_bypasses_and_privileged_extra_fields() {
    for bypass in [
        "java^script:gs.getUserID()",
        "java*script:gs.log(1)",
        "java%script:gs.log(1)",
        "j@a^v*a%s^c*r%i@p^t:1",
        "rl^query_sys_user",
        "rl*query",
        "sub*query",
        "sub%query",
        "alm\u{061C}spoof",
        "ls\u{2028}break",
        "ps\u{2029}break",
        "shy\u{00AD}hidden",
    ] {
        assert!(
            matches!(
                sanitize_snow_query_term(bypass),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected GuardBlocked for {bypass:?}"
        );
    }

    for privileged in [
        "state",
        "active",
        "opened_by",
        "closed_by",
        "resolved_by",
        "opened_at",
        "approval",
        "stage",
        "request",
        "cat_item",
        "quantity",
        "price",
        "company",
        "account",
        "sys_id",
        "u_",
        "u_BadCase",
        "u_bad-dash",
    ] {
        assert!(
            matches!(
                validate_extra_field_name(privileged),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "expected extra_field '{privileged}' blocked"
        );
    }
    for ok_custom in ["u_customer_tier", "u_soc_tenant", "u_tier_1"] {
        assert_eq!(validate_extra_field_name(ok_custom).unwrap(), ok_custom);
    }

    let c = ServiceNowConnector::new(cfg_oauth("sc_req_item"));
    let m = MockJsonTransport::new();
    for bad_col in ["approval", "stage", "state", "active", "opened_by"] {
        let req = ServiceNowCreateRecordRequest {
            table: Some("sc_req_item".into()),
            short_description: "Attempt injection".into(),
            extra_fields: BTreeMap::from([(bad_col.into(), "approved".into())]),
            ..Default::default()
        };
        assert!(matches!(
            c.create_record_with(&m, &req).await,
            Err(ConnectorError::GuardBlocked(_))
        ));
    }
    assert!(
        m.recorded_requests().is_empty(),
        "blocked before any network call"
    );
}

#[tokio::test]
async fn medium5_and_low7_scrub_auth_tokens_in_errors_and_encode_nav_urls() {
    // Basic auth bare Base64 token echoed in error must be scrubbed
    let basic_cfg: ServiceNowConfig = serde_json::from_str(&format!(
        r#"{{"instance_url":"{URL}","auth_mode":"basic","username":"svc_soc","password":"PlainPassValue42"}}"#
    ))
    .unwrap();
    let expected_b64 = BASE64.encode("svc_soc:PlainPassValue42");
    let b64_echo = expected_b64.clone();
    let m_basic = MockJsonTransport::new();
    m_basic.set_handler(move |_| {
        st(
            500,
            format!("echoed bare cred {b64_echo} and PlainPassValue42"),
        )
    });
    let err_basic = ServiceNowConnector::new(basic_cfg)
        .search_records_with(&m_basic, Some("incident"), "test", 5)
        .await
        .unwrap_err()
        .to_string();
    assert!(!err_basic.contains(&expected_b64));
    assert!(!err_basic.contains("PlainPassValue42"));
    assert!(err_basic.contains("[REDACTED]"));

    // OAuth2 bare access_token (without "Bearer " prefix) echoed on send_json & attachment upload
    let raw_tok = "snow_raw_oauth_opaque_token_xyz987654321";
    let m_oauth = MockJsonTransport::new();
    m_oauth.set_handler(move |req| {
        if req.url.ends_with("/oauth_token.do") {
            return ok_s(format!(
                r#"{{"access_token":"{raw_tok}","expires_in":1800}}"#
            ));
        }
        st(403, format!("upstream rejected raw token {raw_tok}"))
    });
    let c_oauth = ServiceNowConnector::new(cfg_oauth("incident"));
    let e_get = c_oauth
        .search_records_with(&m_oauth, Some("incident"), "x", 5)
        .await
        .unwrap_err()
        .to_string();
    let e_att = c_oauth
        .upload_attachment_text_with(
            &m_oauth,
            "incident",
            RITM_ID,
            "note.txt",
            "text/plain",
            "hi",
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(!e_get.contains(raw_tok) && e_get.contains("[REDACTED]"));
    assert!(!e_att.contains(raw_tok) && e_att.contains("[REDACTED]"));

    // LOW #7: malicious upstream sys_id in nav_to.do URL is strictly percent-encoded
    let evil_row = json!({"sys_id": "abc&uri=javascript:alert(1)#frag", "number": "CS001"});
    let parsed = parse_servicenow_incident(&evil_row, "sn_customerservice_case", URL);
    assert!(parsed.url.starts_with(&format!(
        "{URL}/nav_to.do?uri=sn_customerservice_case.do?sys_id="
    )));
    assert!(!parsed.url.contains("&uri="));
    assert!(!parsed.url.contains('#'));

    // LOW-1: build_snow_record_url fails closed on disallowed table names
    for bad_tbl in [
        "sys_user",
        "../incident",
        "incident&uri=javascript:alert(1)",
    ] {
        let bad_parsed = parse_servicenow_incident(&evil_row, bad_tbl, URL);
        assert!(
            bad_parsed.url.is_empty(),
            "expected empty URL for disallowed table {bad_tbl:?}"
        );
    }
}

#[tokio::test]
async fn low1_create_record_rejects_invalid_scale_digits_before_http() {
    let c_case = ServiceNowConnector::new(cfg_oauth("sn_customerservice_case"));
    let c_ritm = ServiceNowConnector::new(cfg_oauth("sc_req_item"));
    let m = MockJsonTransport::new();

    for bad_val in ["0", "6", "99", "high", "1;DROP"] {
        let bad_impact = ServiceNowCreateRecordRequest {
            table: Some("sn_customerservice_case".into()),
            short_description: "Test impact".into(),
            impact: Some(bad_val.into()),
            ..Default::default()
        };
        assert!(matches!(
            c_case.create_record_with(&m, &bad_impact).await,
            Err(ConnectorError::GuardBlocked(_))
        ));

        let bad_urgency = ServiceNowCreateRecordRequest {
            table: Some("incident".into()),
            short_description: "Test urgency".into(),
            urgency: Some(bad_val.into()),
            ..Default::default()
        };
        assert!(matches!(
            c_case.create_record_with(&m, &bad_urgency).await,
            Err(ConnectorError::GuardBlocked(_))
        ));

        let bad_priority = ServiceNowCreateRecordRequest {
            table: Some("sc_req_item".into()),
            short_description: "Test priority".into(),
            priority: Some(bad_val.into()),
            ..Default::default()
        };
        assert!(matches!(
            c_ritm.create_record_with(&m, &bad_priority).await,
            Err(ConnectorError::GuardBlocked(_))
        ));
    }
    assert!(
        m.recorded_requests().is_empty(),
        "invalid scale digits must be rejected before any network call"
    );
}
