use serde_json::{json, Value};
use soclens_connectors::provider::builtin_provider_descriptors;
use soclens_connectors::servicenow::*;
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::{
    HttpMethod::*, TransportBody, TransportRequest, TransportResponse, TransportResult,
};
use soclens_connectors::ConnectorError;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const URL: &str = "https://acme.service-now.example.com";
const ACCT_ID: &str = "3d8c9a124f201200a5b1f0018110c7ab";
const CONTACT_ID: &str = "9a1b2c3d4e5f60718293a4b5c6d7e8f9";
const PROD_ID: &str = "7c8d9e0f1a2b3c4d5e6f708192a3b4c5";
const CASE_ID: &str = "11223344556677889900aabbccddeeff";
const CAT_ID: &str = "04b7e94b4f7b4200086eeed18110c7fd";
const REQ_ID: &str = "5072074b871d8d104a9487f90cbb35bf";
const RITM_ID: &str = "6183185c982e9e215ba598fa1dcc46c0";

fn sk_tok() -> String {
    format!("{}0123456789abcdef0123456789", concat!("sk-", "proj-"))
}
fn qv<'a>(r: &'a TransportRequest, k: &str) -> Option<&'a str> {
    r.query.iter().find(|p| p.0 == k).map(|p| p.1.as_str())
}
fn ok_s(body: impl Into<String>) -> TransportResult {
    Ok(TransportResponse::new(200, body))
}
fn st(code: u16, body: &str) -> TransportResult {
    Ok(TransportResponse::new(code, body))
}
fn mk_cfg(table: &str) -> ServiceNowConfig {
    fj(&format!(
        r#"{{"instance_url":"{URL}","auth_mode":"oauth2_client_credentials","client_id":"cid-snow","client_secret":"csec-super-secret","table":"{table}"}}"#
    ))
}
fn body_json(req: &TransportRequest) -> Value {
    match &req.body {
        Some(TransportBody::Json(v)) => v.clone(),
        _ => Value::Null,
    }
}
fn fj<T: serde::de::DeserializeOwned>(s: &str) -> T {
    serde_json::from_str(s).expect("fixture json")
}
fn assert_guard<T>(res: Result<T, ConnectorError>) {
    assert!(matches!(res, Err(ConnectorError::GuardBlocked(_))));
}

#[tokio::test]
async fn csm_case_create_fetch_and_resolution_code_closeout() {
    let tok = sk_tok();
    let seen = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    let seen_c = seen.clone();
    let m = MockJsonTransport::new();
    m.set_handler(move |req| {
        let seg = req.url.rsplit('/').next().unwrap_or("");
        if req.method == Post && seg == "oauth_token.do" {
            return ok_s(r#"{"access_token":"tok-csm","expires_in":1800}"#);
        }
        assert_eq!(req.header_value("authorization"), Some("Bearer tok-csm"));
        assert_eq!(qv(req, "sysparm_display_value"), Some("all"));
        assert_eq!(qv(req, "sysparm_exclude_reference_link"), Some("true"));
        match (req.method, seg) {
            (Post, "sn_customerservice_case") => {
                seen_c.lock().unwrap().push(("post".into(), body_json(req)));
                ok_s(format!(
                    r#"{{"result":{{"sys_id":{{"value":"{CASE_ID}","display_value":"{CASE_ID}"}},"number":{{"value":"CS0010042","display_value":"CS0010042"}}}}}}"#
                ))
            }
            (Get, "sn_customerservice_case") => ok_s(format!(
                r#"{{"result":[{{"sys_id":{{"value":"{CASE_ID}"}},"number":{{"display_value":"CS0010042"}},"short_description":{{"display_value":"Suspicious OAuth app"}},"description":{{"display_value":"Alert 203.0.113.9"}},"state":{{"value":"10","display_value":"Open"}},"priority":{{"value":"2","display_value":"2 - High"}},"account":{{"value":"{ACCT_ID}","display_value":"Acme Corp"}},"contact":{{"value":"{CONTACT_ID}","display_value":"Alice Smith"}},"product":{{"value":"{PROD_ID}","display_value":"SOCLens Enterprise"}},"resolution_code":{{"display_value":"Solved (Permanently)"}}}}]}}"#
            )),
            (Patch, s) if s == CASE_ID || s == RITM_ID => {
                seen_c.lock().unwrap().push((req.url.clone(), body_json(req)));
                ok_s(format!(r#"{{"result":{{"sys_id":"{s}","state":"6"}}}}"#))
            }
            _ => st(404, "not found"),
        }
    });

    let c = ServiceNowConnector::new(mk_cfg("sn_customerservice_case"));
    let req: ServiceNowCreateRecordRequest = fj(&format!(
        r#"{{"table":"sn_customerservice_case","short_description":"OAuth alert {tok}","description":"Revoke token {tok}","account":"{ACCT_ID}","contact":"{CONTACT_ID}","product":"{PROD_ID}","asset":"{CASE_ID}","cmdb_ci":"{CASE_ID}","category":"security","subcategory":"oauth","contact_type":"web","assignment_group":"grp1","assigned_to":"usr1","urgency":"2","impact":"2","correlation_id":"alert-42","work_notes":"Internal note","comments":"Customer update","extra_fields":{{"u_customer_tier":"gold"}}}}"#
    ));
    let created = c.create_record_with(&m, &req).await.unwrap();
    assert_eq!(
        (created.number.as_str(), created.table.as_str()),
        ("CS0010042", "sn_customerservice_case")
    );
    assert!(created.url.contains("sn_customerservice_case.do?sys_id="));

    let alerts = c.fetch_incidents_with(&m, "ws1", 10).await.unwrap();
    assert_eq!(
        (
            alerts.len(),
            alerts[0].tenant_id.as_str(),
            alerts[0].status.as_str()
        ),
        (1, "Acme Corp", "in_progress")
    );

    let close_case: ServiceNowCloseoutRequest = fj(&format!(
        r#"{{"sys_id":"{CASE_ID}","table":"sn_customerservice_case","status":"resolved","disposition":"true_positive","work_notes":"Fixed {tok}","close_notes":"Revoked OAuth grant"}}"#
    ));
    let wb = c.update_closeout_with(&m, &close_case).await.unwrap();
    assert!(wb.synced && wb.upstream_action == "sn_customerservice_case:state=6");

    let close_ritm: ServiceNowCloseoutRequest = fj(&format!(
        r#"{{"sys_id":"{RITM_ID}","table":"sc_req_item","status":"closed_complete","disposition":"true_positive","work_notes":"Fulfilled","close_code":"ignored_for_ritm","close_notes":"Firewall rule applied"}}"#
    ));
    let rwb = c.update_closeout_with(&m, &close_ritm).await.unwrap();
    assert!(rwb.synced && rwb.upstream_action == "sc_req_item:state=3");

    let log = seen.lock().unwrap();
    let post_b = &log[0].1;
    assert_eq!(post_b["account"], json!(ACCT_ID));
    assert_eq!(post_b["product"], json!(PROD_ID));
    assert_eq!(post_b["u_customer_tier"], json!("gold"));
    assert_eq!(post_b["correlation_display"], json!("SOCLens"));
    assert!(post_b.get("case_type").is_none());
    assert!(!post_b.to_string().contains(&tok));

    let case_patch = &log[1].1;
    assert_eq!(case_patch["state"], json!("6"));
    assert_eq!(case_patch["resolution_code"], json!("Solved (Permanently)"));
    assert!(case_patch.get("close_code").is_none());
    assert_eq!(case_patch["close_notes"], json!("Revoked OAuth grant"));
    assert!(!case_patch.to_string().contains(&tok));

    let ritm_patch = &log[2].1;
    assert_eq!(ritm_patch["state"], json!("3"));
    assert!(ritm_patch.get("close_code").is_none());
    assert!(ritm_patch.get("resolution_code").is_none());
    assert_eq!(ritm_patch["close_notes"], json!("Firewall rule applied"));

    for (tbl, st_in, disp, exp) in [
        ("incident", "on_hold", "", "3"),
        ("incident", "cancelled", "", "8"),
        ("sn_si_incident", "contain", "", "18"),
        ("sn_si_incident", "closed", "false_positive", "7"),
        ("sn_customerservice_case", "open", "", "10"),
        ("sn_customerservice_case", "awaiting_info", "", "18"),
        ("sn_customerservice_case", "closed", "", "3"),
        ("sc_req_item", "pending", "", "-5"),
        ("sc_req_item", "wip", "", "2"),
        ("sc_req_item", "closed_incomplete", "", "4"),
        ("sc_req_item", "closed_skipped", "", "7"),
    ] {
        assert_eq!(
            map_servicenow_closeout_state(tbl, st_in, disp).unwrap(),
            exp
        );
    }
    let snow_desc = builtin_provider_descriptors()
        .into_iter()
        .find(|d| d.id == "servicenow")
        .unwrap();
    for act in ["escalate_case", "escalate_ritm", "escalate_sir"] {
        assert!(snow_desc.actions.iter().any(|a| a.id == act));
    }
}

#[tokio::test]
async fn ritm_order_now_enrichment_recursive_vars_and_direct_fallback() {
    let tok = sk_tok();
    let patched = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    let patched_c = patched.clone();
    let sn_sc_403 = Arc::new(AtomicUsize::new(0));
    let sn_sc_403_c = sn_sc_403.clone();
    let m = MockJsonTransport::new();
    m.set_handler(move |req| {
        let u = req.url.as_str();
        if req.method == Post && u.ends_with("/oauth_token.do") {
            return ok_s(r#"{"access_token":"tok-cat","expires_in":1800}"#);
        }
        if req.method == Get && u.ends_with(&format!("/api/sn_sc/servicecatalog/items/{CAT_ID}")) {
            return ok_s(format!(
                r#"{{"result":{{"sys_id":"{CAT_ID}","name":"Firewall Rule Change","short_description":"Modify perimeter firewall","category":{{"sys_id":"cat1","title":"Security"}},"variables":[{{"sys_id":"v1","name":"requested_for","label":"Requested For","type":8,"friendly_type":"reference","mandatory":true,"reference":"sys_user"}},{{"sys_id":"v2","name":"outer_box","type":19,"friendly_type":"container_start","children":[{{"sys_id":"v3","name":"action_mode","label":"Action","type":5,"friendly_type":"select_box","mandatory":true,"choices":[{{"value":"block","label":"Block IP"}}]}},{{"sys_id":"v4","name":"inner_box","type":19,"children":[{{"sys_id":"v5","name":"emergency","label":"Emergency","type":7,"value":"true"}}]}}]}}]}}}}"#
            ));
        }
        if req.method == Post && u.ends_with(&format!("/items/{CAT_ID}/order_now")) {
            if sn_sc_403_c.load(Ordering::SeqCst) > 0 {
                return st(403, "sn_sc disabled");
            }
            patched_c.lock().unwrap().push(("order_now".into(), body_json(req)));
            return ok_s(format!(
                r#"{{"result":{{"request_id":"{REQ_ID}","request_number":"REQ0283951","table":"sc_request"}}}}"#
            ));
        }
        if req.method == Get && u.ends_with("/api/now/table/sc_req_item") {
            assert_eq!(qv(req, "sysparm_query"), Some(format!("request={REQ_ID}").as_str()));
            assert_eq!(qv(req, "sysparm_display_value"), Some("all"));
            return ok_s(format!(
                r#"{{"result":[{{"sys_id":{{"value":"{RITM_ID}"}},"number":{{"display_value":"RITM0099123"}},"cat_item":{{"value":"{CAT_ID}"}}}}]}}"#
            ));
        }
        if req.method == Patch && u.ends_with(&format!("/api/now/table/sc_req_item/{RITM_ID}")) {
            patched_c.lock().unwrap().push(("ritm_patch".into(), body_json(req)));
            return ok_s(format!(r#"{{"result":{{"sys_id":"{RITM_ID}","number":"RITM0099123"}}}}"#));
        }
        if req.method == Post && u.ends_with("/api/now/table/sc_request") {
            patched_c.lock().unwrap().push(("sc_request".into(), body_json(req)));
            return ok_s(format!(r#"{{"result":{{"sys_id":"{REQ_ID}","number":"REQ0283999"}}}}"#));
        }
        if req.method == Post && u.ends_with("/api/now/table/sc_req_item") {
            patched_c.lock().unwrap().push(("sc_req_item".into(), body_json(req)));
            return ok_s(format!(r#"{{"result":{{"sys_id":"{RITM_ID}","number":"RITM0099999"}}}}"#));
        }
        if req.method == Get && u.ends_with("/api/sn_sc/servicecatalog/items") {
            return st(403, "catalog list forbidden");
        }
        if req.method == Get && u.ends_with("/api/now/table/sc_cat_item") {
            assert!(qv(req, "sysparm_query").unwrap_or("").contains("active=true"));
            return ok_s(format!(
                r#"{{"result":[{{"sys_id":"{CAT_ID}","name":"Firewall Rule Change","short_description":"Block C2","category":{{"display_value":"Security"}}}}]}}"#
            ));
        }
        st(404, "not found")
    });

    let c = ServiceNowConnector::new(mk_cfg("sc_req_item"));
    let items = c.list_catalog_items_with(&m, "firewall", 10).await.unwrap();
    assert_eq!((items.len(), items[0].category.as_str()), (1, "Security"));

    let item = c.get_catalog_item_with(&m, CAT_ID).await.unwrap();
    let var_names: Vec<&str> = item.variables.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(var_names, vec!["requested_for", "action_mode", "emergency"]);
    assert_eq!(item.variables[2].field_type, "check_box");

    let req = ServiceNowCreateRecordRequest {
        table: Some("sc_req_item".into()),
        short_description: format!("Block C2 IP {tok}"),
        description: "Block 203.0.113.42".into(),
        cat_item: Some(CAT_ID.into()),
        requested_for: Some(CONTACT_ID.into()),
        assignment_group: Some("netsec".into()),
        urgency: Some("1".into()),
        catalog_variables: BTreeMap::from([
            ("action_mode".into(), "block".into()),
            ("justification".into(), format!("Leaked {tok}")),
        ]),
        ..Default::default()
    };
    let ordered = c.create_record_with(&m, &req).await.unwrap();
    assert_eq!(
        (
            ordered.number.as_str(),
            ordered.request_number.as_str(),
            ordered.used_fallback
        ),
        ("RITM0099123", "REQ0283951", false)
    );

    sn_sc_403.store(1, Ordering::SeqCst);
    let fb = c.create_ritm_with(&m, &req).await.unwrap();
    assert!(fb.used_fallback && fb.number == "RITM0099999" && fb.request_number == "REQ0283999");
    assert!(!fb.warnings.is_empty());

    let no_cat = ServiceNowCreateRecordRequest {
        table: Some("sc_req_item".into()),
        short_description: "Generic SOC request".into(),
        ..Default::default()
    };
    let direct = c.create_ritm_with(&m, &no_cat).await.unwrap();
    assert!(direct.used_fallback && direct.number == "RITM0099999");

    let log = patched.lock().unwrap();
    assert!(!log[0].1.to_string().contains(&tok));
    assert_eq!(log[0].1["sysparm_quantity"], json!("1"));
    assert_eq!(log[0].1["sysparm_requested_for"], json!(CONTACT_ID));
    assert_eq!(log[1].1["assignment_group"], json!("netsec"));
    assert!(!log[1].1.to_string().contains(&tok));
    let fb_ritm = &log[3].1;
    assert_eq!(fb_ritm["request"], json!(REQ_ID));
    assert!(fb_ritm["work_notes"]
        .as_str()
        .unwrap()
        .contains("action_mode: block"));
    assert!(!fb_ritm.to_string().contains(&tok));
}

#[tokio::test]
async fn live_hydration_fallbacks_scoping_choices_and_token_cache() {
    let oauth_hits = Arc::new(AtomicUsize::new(0));
    let oauth_hits_c = oauth_hits.clone();
    let m = MockJsonTransport::new();
    m.set_handler(move |req| {
        let seg = req.url.rsplit('/').next().unwrap_or("");
        let sq = qv(req, "sysparm_query").unwrap_or("");
        if req.method == Post && seg == "oauth_token.do" {
            oauth_hits_c.fetch_add(1, Ordering::SeqCst);
            return ok_s(r#"{"access_token":"cached-tok","expires_in":1800}"#);
        }
        match seg {
            "customer_account" => {
                assert!(!sq.contains("active=true"));
                st(403, "CSM account plugin disabled")
            }
            "core_company" => {
                assert!(!sq.contains("active=true"));
                ok_s(format!(r#"{{"result":[{{"sys_id":"{ACCT_ID}","name":{{"display_value":"Acme Corp"}}}}]}}"#))
            }
            "customer_contact" => {
                assert!(sq.starts_with(&format!("account={ACCT_ID}^active=true")));
                ok_s(format!(r#"{{"result":[{{"sys_id":"{CONTACT_ID}","name":"Alice Contact","email":"alice@acme.example.com","account":{{"value":"{ACCT_ID}","display_value":"Acme Corp"}}}}]}}"#))
            }
            "sys_user" => {
                if sq.contains("company=") {
                    assert!(sq.starts_with(&format!("company={ACCT_ID}^active=true")));
                }
                ok_s(format!(r#"{{"result":[{{"sys_id":"{CONTACT_ID}","name":"Alice Duplicate","email":"alice@acme.example.com"}},{{"sys_id":"22223333444455556666777788889999","name":"Bob Analyst","email":"bob@acme.example.com"}}]}}"#))
            }
            "cmdb_model" => ok_s(format!(r#"{{"result":[{{"sys_id":"{PROD_ID}","name":"SOCLens","display_name":"SOCLens v4 Enterprise","model_number":"SL-400","manufacturer":{{"display_value":"Acme"}},"sys_class_name":"cmdb_software_product_model"}}]}}"#)),
            "sys_user_group" => {
                assert!(sq.starts_with("active=true"));
                ok_s(r#"{"result":[{"sys_id":"grp1","name":"SOC Tier 2","active":"true"}]}"#)
            }
            "cmdb_ci" => st(403, "cmdb_ci ACL restricted"),
            "sys_choice" => {
                assert!(sq.contains("nameINsn_customerservice_case,task"));
                assert!(sq.contains("inactive=false^ORinactiveISEMPTY^ORDERBYsequence"));
                ok_s(r#"{"result":[{"name":"task","element":"category","value":"old_task","label":"Task Cat","sequence":"1","inactive":"false"},{"name":"sn_customerservice_case","element":"category","value":"sec","label":"Security","sequence":"1","inactive":""},{"name":"sn_customerservice_case","element":"category","value":"skip","label":"Inactive","sequence":"2","inactive":"true"},{"name":"sn_customerservice_case","element":"category","value":"fr_cat","label":"Securite","sequence":"3","language":"fr"},{"name":"sn_customerservice_case","element":"subcategory","value":"phish","label":"Phishing","dependent_value":"sec","sequence":"1"},{"name":"task","element":"impact","value":"1","label":"1 - High","sequence":"1"}]}"#)
            }
            _ => st(404, "not found"),
        }
    });

    let c = ServiceNowConnector::new(mk_cfg("sn_customerservice_case"));
    let bundle = c
        .hydrate_options_with(
            &m,
            Some("sn_customerservice_case"),
            Some("alice"),
            Some(ACCT_ID),
            10,
        )
        .await
        .unwrap();
    assert_eq!(bundle.accounts[0].source_table, "core_company");
    assert_eq!(
        (
            bundle.contacts.len(),
            bundle.contacts[0].source_table.as_str()
        ),
        (2, "customer_contact")
    );
    assert_eq!(bundle.contacts[0].account_sys_id, ACCT_ID);
    assert_eq!(bundle.products[0].display_name, "SOCLens v4 Enterprise");
    assert_eq!(bundle.groups[0].name, "SOC Tier 2");
    assert!(bundle.warnings.iter().any(|w| w.contains("cmdb_ci")));

    let cats = &bundle.choices["category"];
    assert_eq!((cats.len(), cats[0].value.as_str()), (1, "sec"));
    assert_eq!(bundle.choices["subcategory"][0].dependent_value, "sec");
    assert_eq!(bundle.choices["impact"][0].source_table, "task");

    let _ = c.search_products_with(&m, "SOCLens", 5).await.unwrap();
    assert_eq!(oauth_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn closing_note_dv_pair_and_negative_security_guards() {
    let tok = sk_tok();
    assert_eq!(
        format_escalated_closing_note("OAuth grant revoked...  ", "Fallback", "CS0010042"),
        "OAuth grant revoked. Escalated via CS0010042"
    );
    assert_eq!(
        format_escalated_closing_note("  ", "Fallback alert.", "RITM0099123"),
        "Fallback alert. Escalated via RITM0099123"
    );
    let redacted = format_escalated_closing_note(&format!("Exposed {tok}."), "", "INC001");
    assert!(!redacted.contains(&tok) && redacted.ends_with(". Escalated via INC001"));

    let dv_row = json!({"state": {"value": "10", "display_value": "Open"}, "plain": "hello"});
    assert_eq!(
        extract_dv_pair(&dv_row, "state"),
        ("10".into(), "Open".into())
    );
    assert_eq!(
        extract_dv_pair(&dv_row, "plain"),
        ("hello".into(), "hello".into())
    );

    for bad_q in [
        "foo^NQsys_idISNOTEMPTY",
        "x^RLQUERYsys_user_has_role.user,>=1",
        "x^SUBQUERYsys_user",
        "javascript:gs.getUserID()",
        "@JavaScript:gs.log(1)",
        "line1\nline2",
        "null\0byte",
        "spoof\u{202E}admin",
        "zwsp\u{200B}test",
        "tag\u{E0001}char",
    ] {
        assert!(matches!(
            sanitize_snow_query_term(bad_q),
            Err(ConnectorError::GuardBlocked(_))
        ));
    }
    assert_eq!(
        sanitize_snow_query_term("abc^ORdef%@*").unwrap(),
        "abcORdef"
    );

    for bad_tbl in [
        "sys_user",
        "sys_user_password",
        "incident;drop",
        "../cmdb_ci",
    ] {
        assert!(matches!(
            validate_servicenow_table(bad_tbl),
            Err(ConnectorError::GuardBlocked(_))
        ));
    }
    assert_eq!(
        validate_servicenow_reference_table("cmdb_model").unwrap(),
        "cmdb_model"
    );
    assert!(validate_servicenow_reference_table("sys_user_password").is_err());

    for bad_field in [
        "sys_id",
        "sys_class_name",
        "number",
        "script",
        "BadCase",
        "a;b",
        "1bad",
        "",
    ] {
        assert!(matches!(
            validate_extra_field_name(bad_field),
            Err(ConnectorError::GuardBlocked(_))
        ));
    }
    assert_eq!(
        validate_extra_field_name("u_customer_tier").unwrap(),
        "u_customer_tier"
    );

    let c = ServiceNowConnector::new(mk_cfg("sn_customerservice_case"));
    let m = MockJsonTransport::new();
    assert_guard(
        c.get_record_with(&m, Some("sn_customerservice_case"), "CS001^OR1=1")
            .await,
    );
    assert_guard(c.get_catalog_item_with(&m, "../admin").await);
    assert_guard(
        c.search_contacts_with(&m, "a", Some("not-a-32-hex"), 5)
            .await,
    );
    assert_guard(sanitize_attachment_filename("ok\u{202E}txt"));

    let bad_extra = ServiceNowCreateRecordRequest {
        table: Some("sn_customerservice_case".into()),
        short_description: "Test".into(),
        extra_fields: BTreeMap::from([("sys_id".into(), "evil".into())]),
        ..Default::default()
    };
    assert_guard(c.create_record_with(&m, &bad_extra).await);
}
