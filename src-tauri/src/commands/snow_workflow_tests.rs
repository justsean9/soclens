//! End-to-end & negative security tests for ServiceNow live hydration, Service Catalog
//! variable lookup, and one-click Escalate-to-SNOW + Close-Source-Portal orchestration.

use crate::commands::top25_contract_tests::{hydrate_top25, synthetic_openai_key, TempDirGuard};
use crate::commands::trio_actions_snow::*;
use crate::state::AppState;
use serde_json::json;
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{HttpMethod, TransportBody};
use soclens_core::{AlertQueueItem, AlertSource};
use soclens_storage::{audit_repo, queue_repo};
use std::collections::BTreeMap;

const ACCT_HEX: &str = "11111111111111111111111111111111";
const USER_HEX: &str = "22222222222222222222222222222222";
const CAT_HEX: &str = "33333333333333333333333333333333";
const REQ_HEX: &str = "44444444444444444444444444444444";
const RITM_HEX: &str = "55555555555555555555555555555555";
const CASE_HEX: &str = "66666666666666666666666666666666";

async fn setup_snow_state(prefix: &str) -> (TempDirGuard, AppState) {
    let dir = TempDirGuard::new(prefix);
    let state = AppState::new_for_test(dir.0.clone()).await;
    let (mut settings, secrets, _) = hydrate_top25();
    settings.custom_fields.insert(
        "servicenow_default_assignment_group".into(),
        "SOC Tier-2 Escalations".into(),
    );
    settings
        .custom_fields
        .insert("servicenow_default_category".into(), "security".into());
    *state.settings.lock().unwrap() = settings;
    *state.secrets.lock().unwrap() = secrets;
    state.preferences.lock().unwrap().manual_analyst_id = Some("analyst.snow".into());
    (dir, state)
}

fn enq(m: &MockJsonTransport, method: HttpMethod, p: &str, code: u16, body: serde_json::Value) {
    m.enqueue(
        RequestMatcher::new(method, p),
        MockResponse::json(code, body),
    );
}

fn enq_get(m: &MockJsonTransport, p: &str, body: serde_json::Value) {
    enq(m, HttpMethod::Get, p, 200, body);
}

async fn run_esc(
    st: &AppState,
    input: SnowEscalateAndCloseInput,
    mock: &MockJsonTransport,
) -> Result<ServiceNowEscalateAndCloseResult, String> {
    escalate_to_servicenow_and_close_source_with_transport(st, input, Some(mock)).await
}

fn base_input(alert_id: &str, table: &str, short_desc: &str) -> SnowEscalateAndCloseInput {
    SnowEscalateAndCloseInput {
        alert_id: alert_id.into(),
        table: table.into(),
        short_description: short_desc.into(),
        description: "Investigated alert telemetry".into(),
        ..SnowEscalateAndCloseInput::default()
    }
}

async fn seed_alert(state: &AppState, id: &str, source: AlertSource, ext_id: &str) {
    let item = AlertQueueItem {
        id: id.into(),
        workspace_id: "ws_default".into(),
        source: source.clone(),
        external_id: ext_id.into(),
        title: format!("Alert {id}"),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        tenant_id: "acme-corp".into(),
        summary: "Suspicious encoded PowerShell execution".into(),
        source_label: source.default_display_label(),
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&state.storage.pool, &item)
        .await
        .unwrap();
}

#[test]
fn lib_rs_registers_snow_commands_and_camel_case_contracts() {
    let lib_src = include_str!("../lib.rs");
    for cmd in [
        "commands::trio_actions_snow::hydrate_servicenow_options",
        "commands::trio_actions_snow::get_servicenow_catalog_item",
        "commands::trio_actions_snow::escalate_to_servicenow_and_close_source",
    ] {
        assert!(lib_src.contains(cmd), "lib.rs missing '{cmd}'");
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HydrateArgs {
        table: Option<String>,
        query: Option<String>,
        account_sys_id: Option<String>,
        limit: Option<usize>,
    }
    let ha: HydrateArgs = serde_json::from_value(json!({
        "table": "sn_customerservice_case",
        "query": "acme",
        "accountSysId": ACCT_HEX,
        "limit": 20
    }))
    .unwrap();
    assert_eq!(ha.table.as_deref(), Some("sn_customerservice_case"));
    assert_eq!(ha.query.as_deref(), Some("acme"));
    assert_eq!(ha.account_sys_id.as_deref(), Some(ACCT_HEX));
    assert_eq!(ha.limit, Some(20));

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CatArgs {
        cat_item_sys_id: String,
    }
    let ca: CatArgs = serde_json::from_value(json!({ "catItemSysId": CAT_HEX })).unwrap();
    assert_eq!(ca.cat_item_sys_id, CAT_HEX);
}

#[tokio::test]
async fn csm_case_escalate_and_close_source_persists_exact_closing_note_and_redacts() {
    let (_dir, st) = setup_snow_state("snow_csm_e2e").await;
    seed_alert(&st, "alert_es_csm_1", AlertSource::SplunkEs, "ES-9901").await;
    let tok = synthetic_openai_key();
    let mock = MockJsonTransport::new();

    enq(
        &mock,
        HttpMethod::Post,
        "/api/now/table/sn_customerservice_case",
        201,
        json!({ "result": { "sys_id": CASE_HEX, "number": "CS0012345" } }),
    );

    let mut input = base_input(
        "alert_es_csm_1",
        "sn_customerservice_case",
        &format!("[HIGH] PowerShell C2 {tok}"),
    );
    input.description = format!("Observed beacon with {tok}");
    input.ai_description = Some(format!(
        "Confirmed PowerShell C2 on WS-FIN-042.example ({tok})."
    ));
    input.account_sys_id = Some(ACCT_HEX.into());
    input.contact_sys_id = Some(USER_HEX.into());
    input.urgency = Some("1".into());
    input.impact = Some("2".into());
    input.extra_fields = Some(BTreeMap::from([(
        "u_soc_tenant".into(),
        format!("acme {tok}"),
    )]));
    input.close_source = true;
    input.source_action_id = Some("close_true_positive".into());
    input.source_status = Some("closed".into());
    input.source_disposition = Some("true_positive".into());

    let res = run_esc(&st, input, &mock).await.unwrap();
    assert!(res.ok && res.snow_ok && res.source_closed);
    assert_eq!(
        (
            res.snow_table.as_str(),
            res.snow_sys_id.as_str(),
            res.snow_number.as_str()
        ),
        ("sn_customerservice_case", CASE_HEX, "CS0012345")
    );
    assert!(
        res.closing_note.ends_with(". Escalated via CS0012345")
            && !res.closing_note.contains(".. Escalated via")
            && !res.closing_note.contains(&tok)
    );

    let reqs = mock.recorded_requests();
    assert_eq!(reqs.len(), 1);
    let Some(TransportBody::Json(body)) = &reqs[0].body else {
        panic!("expected JSON body");
    };
    assert_eq!(
        (
            &body["assignment_group"],
            &body["category"],
            &body["correlation_id"]
        ),
        (
            &json!("SOC Tier-2 Escalations"),
            &json!("security"),
            &json!("alert_es_csm_1")
        )
    );
    assert!(!body.to_string().contains(&tok));

    let closed_alert = queue_repo::get_queue_item(&st.storage.pool, "alert_es_csm_1")
        .await
        .unwrap()
        .unwrap();
    assert!(closed_alert.status == "closed" && closed_alert.disposition == "true_positive");
    assert!(
        closed_alert.closeout_note == res.closing_note
            && closed_alert.notes[0].text == res.closing_note
    );

    let logs = audit_repo::list_audit_logs(&st.storage.pool, 30)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "servicenow_record_created" && l.detail.contains("CS0012345")));
    assert!(logs
        .iter()
        .any(|l| l.action == "servicenow_escalate_and_close" && l.status == "ok"));
    assert!(logs
        .iter()
        .any(|l| l.action == "provider_action_executed"
            && l.detail.contains("Escalated via CS0012345")));
    assert!(logs.iter().all(|l| !l.detail.contains(&tok)));
}

#[tokio::test]
async fn ritm_order_now_lookup_patch_and_close_source_workflow_succeeds() {
    let (_dir, st) = setup_snow_state("snow_ritm_e2e").await;
    seed_alert(&st, "alert_demo_ritm_1", AlertSource::Demo, "DEMO-77").await;
    let mock = MockJsonTransport::new();

    enq(
        &mock,
        HttpMethod::Post,
        &format!("/api/sn_sc/servicecatalog/items/{CAT_HEX}/order_now"),
        200,
        json!({ "result": { "request_id": REQ_HEX, "request_number": "REQ0012345" } }),
    );
    enq(
        &mock,
        HttpMethod::Get,
        "/api/now/table/sc_req_item",
        200,
        json!({ "result": [{ "sys_id": RITM_HEX, "number": "RITM0012345", "cat_item": { "value": CAT_HEX } }] }),
    );
    enq(
        &mock,
        HttpMethod::Patch,
        &format!("/api/now/table/sc_req_item/{RITM_HEX}"),
        200,
        json!({ "result": { "sys_id": RITM_HEX, "number": "RITM0012345" } }),
    );

    let mut input = base_input("alert_demo_ritm_1", "sc_req_item", "Endpoint Containment");
    input.ai_description = Some("Verified C2 beaconing requiring host containment".into());
    input.requested_for_sys_id = Some(USER_HEX.into());
    input.cat_item_sys_id = Some(CAT_HEX.into());
    input.catalog_variables = Some(BTreeMap::from([(
        "target_host".into(),
        "WS-FIN-042.example".into(),
    )]));
    input.close_source = true;

    let res = run_esc(&st, input, &mock).await.unwrap();
    assert!(res.ok && res.snow_ok && res.source_closed);
    assert!(
        res.snow_table == "sc_req_item"
            && res.snow_sys_id == RITM_HEX
            && res.snow_number == "RITM0012345"
            && res.snow_request_number == "REQ0012345"
    );
    assert_eq!(
        res.closing_note,
        "Verified C2 beaconing requiring host containment. Escalated via RITM0012345"
    );
    assert_eq!(mock.recorded_requests().len(), 3);

    let closed_alert = queue_repo::get_queue_item(&st.storage.pool, "alert_demo_ritm_1")
        .await
        .unwrap()
        .unwrap();
    assert!(closed_alert.status == "closed" && closed_alert.closeout_note == res.closing_note);
}

#[tokio::test]
async fn hydrate_options_and_get_catalog_item_round_trip_with_class_name_and_flattening() {
    let (_dir, st) = setup_snow_state("snow_hydrate_e2e").await;
    let mock = MockJsonTransport::new();
    enq_get(
        &mock,
        "/api/now/table/customer_account",
        json!({"result": [{"sys_id": ACCT_HEX, "name": "Acme Corp", "number": "ACCT001"}]}),
    );
    enq_get(
        &mock,
        "/api/now/table/customer_contact",
        json!({"result": [{"sys_id": USER_HEX, "name": "Jordan Doe", "email": "j@acme.example", "account": {"value": ACCT_HEX, "display_value": "Acme Corp"}}]}),
    );
    enq_get(&mock, "/api/now/table/sys_user", json!({"result": []}));
    enq_get(
        &mock,
        "/api/now/table/cmdb_model",
        json!({"result": [{"sys_id": "p1", "display_name": "Managed EDR", "model_number": "MDR-1", "manufacturer": "SentinelOne", "sys_class_name": "cmdb_software_product_model"}]}),
    );
    enq_get(
        &mock,
        "/api/now/table/sys_user_group",
        json!({"result": [{"sys_id": "g1", "name": "SOC Tier-2", "description": "Escalations"}]}),
    );
    enq_get(
        &mock,
        "/api/now/table/sys_user",
        json!({"result": [{"sys_id": "u1", "name": "Elena Vance", "email": "elena@soc.example", "title": "Lead IR"}]}),
    );
    enq_get(
        &mock,
        "/api/now/table/cmdb_ci",
        json!({"result": [{"sys_id": "ci1", "name": "WS-01", "fqdn": "ws-01.acme.example", "ip_address": "198.51.100.10", "sys_class_name": "cmdb_ci_computer"}]}),
    );
    enq_get(
        &mock,
        "/api/sn_sc/servicecatalog/items",
        json!({"result": [{"sys_id": CAT_HEX, "name": "Endpoint Isolation", "short_description": "Isolate host", "category": {"title": "Security"}}]}),
    );
    enq_get(
        &mock,
        "/api/now/table/sys_choice",
        json!({"result": [{"name": "sc_req_item", "element": "category", "value": "security", "label": "Security", "dependent_value": "", "sequence": "10"}]}),
    );

    let hyd = hydrate_servicenow_options_with_transport(
        &st,
        Some("sc_req_item".into()),
        None,
        Some(ACCT_HEX.into()),
        Some(10),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(hyd.ok && hyd.table == "sc_req_item" && !hyd.choices.is_empty());
    assert_eq!(
        hyd.accounts.len()
            + hyd.contacts.len()
            + hyd.products.len()
            + hyd.groups.len()
            + hyd.assignees.len(),
        5
    );
    assert!(hyd.cis[0].class_name == "cmdb_ci_computer" && hyd.catalog_items[0].sys_id == CAT_HEX);

    let cat_body = json!({"result": {"sys_id": CAT_HEX, "name": "Endpoint Isolation", "short_description": "Isolate host", "variables": [{"name": "grp_container", "type": 19, "children": [{"name": "target_host", "label": "Target Host", "friendly_type": "single_line_text", "mandatory": true, "reference": "cmdb_ci"}]}]}});
    enq_get(
        &mock,
        &format!("/api/sn_sc/servicecatalog/items/{CAT_HEX}"),
        cat_body,
    );
    let cat = get_servicenow_catalog_item_with_transport(&st, CAT_HEX.into(), Some(&mock))
        .await
        .unwrap();
    assert!(cat.ok && cat.name == "Endpoint Isolation" && cat.variables.len() == 1);
    assert!(cat.variables[0].name == "target_host" && cat.variables[0].mandatory);
}

#[tokio::test]
async fn negative_security_gates_deny_unconfirmed_sir_destructive_source_and_bad_inputs() {
    let (_dir, st) = setup_snow_state("snow_neg_sec").await;
    for (id, src, ext) in [
        ("alert_okta_1", AlertSource::Okta, "okta-1"),
        ("alert_misp_1", AlertSource::Misp, "misp-1"),
        ("alert_wiz_1", AlertSource::Wiz, "wiz-1"),
        ("alert_cp_1", AlertSource::CheckpointHarmonyEmail, "cp-1"),
    ] {
        seed_alert(&st, id, src, ext).await;
    }
    let mock = MockJsonTransport::new();

    // 1. Unverified "system" identity denied across all 3 commands.
    st.preferences.lock().unwrap().manual_analyst_id = Some("system".into());
    let (h_unauth, c_unauth, e_unauth) = (
        hydrate_servicenow_options_with_transport(&st, None, None, None, None, Some(&mock)).await,
        get_servicenow_catalog_item_with_transport(&st, CAT_HEX.into(), Some(&mock)).await,
        run_esc(
            &st,
            base_input("alert_okta_1", "sn_customerservice_case", "Test"),
            &mock,
        )
        .await,
    );
    assert!(h_unauth.is_err() && c_unauth.is_err() && e_unauth.is_err());

    st.preferences.lock().unwrap().manual_analyst_id = Some("analyst.snow".into());

    // 2. Unconfirmed sn_si_incident denied + audited "denied" BEFORE hitting SNOW.
    let mut sir_in = base_input("alert_okta_1", "sn_si_incident", "SIR Escalation");
    sir_in.confirmed_snow = Some(false);
    assert!(run_esc(&st, sir_in, &mock)
        .await
        .unwrap_err()
        .contains("Confirmation required"));

    // 3. Unconfirmed destructive action & disposition/status triggers denied BEFORE SNOW!
    for (aid, act, status, disp) in [
        ("alert_okta_1", Some("suspend_user"), None, None),
        (
            "alert_misp_1",
            Some("add_sighting"),
            Some("closed"),
            Some("false_positive"),
        ),
        (
            "alert_wiz_1",
            Some("close_true_positive"),
            Some("rejected"),
            Some("true_positive"),
        ),
        ("alert_cp_1", None, Some("closed"), Some("false_positive")),
    ] {
        let mut r = base_input(aid, "sn_customerservice_case", "Close with guard");
        r.close_source = true;
        r.source_action_id = act.map(str::to_string);
        r.source_status = status.map(str::to_string);
        r.source_disposition = disp.map(str::to_string);
        r.confirmed_source = Some(false);
        let err = run_esc(&st, r, &mock).await.unwrap_err();
        assert!(
            err.contains("Confirmation required"),
            "guard missing for {aid}: {err}"
        );
    }

    // 4. Invalid table, extra_fields, catalog_variables, urgency, and sys_ids rejected.
    let mut bad_extra = base_input("alert_okta_1", "sn_customerservice_case", "Bad extra");
    bad_extra.extra_fields = Some(BTreeMap::from([("sys_created_by".into(), "x".into())]));
    let mut bad_var = base_input("alert_okta_1", "sc_req_item", "Bad var");
    bad_var.catalog_variables = Some(BTreeMap::from([("javascript".into(), "x".into())]));
    let mut bad_urg = base_input("alert_okta_1", "sn_customerservice_case", "Bad urg");
    bad_urg.urgency = Some("9".into());
    for bad in [
        base_input("alert_okta_1", "sys_user", "Bad table"),
        bad_extra,
        bad_var,
        bad_urg,
    ] {
        assert!(run_esc(&st, bad, &mock).await.is_err());
    }
    let h_bad = hydrate_servicenow_options_with_transport(
        &st,
        Some("sys_user".into()),
        None,
        None,
        None,
        Some(&mock),
    )
    .await;
    let c_bad =
        get_servicenow_catalog_item_with_transport(&st, "../sys_user".into(), Some(&mock)).await;
    assert!(h_bad.is_err() && c_bad.is_err() && mock.recorded_requests().is_empty());

    // LOW #8: dispatch_snow_create_action validates urgency/impact fail-closed.
    let settings = st.settings.lock().unwrap().clone();
    let secrets = st.effective_secrets_snapshot().unwrap();
    let conn = crate::commands::connectors_top25::build_servicenow_connector(&settings, &secrets);
    let sample = queue_repo::get_queue_item(&st.storage.pool, "alert_okta_1")
        .await
        .unwrap()
        .unwrap();
    let bad_disp = dispatch_snow_create_action(
        &conn,
        &settings,
        &sample,
        "sn_customerservice_case",
        "note",
        Some(&json!({"urgency": "9"})),
    )
    .await;
    assert!(!bad_disp.0 && bad_disp.1.contains("invalid ServiceNow urgency"));

    let logs = audit_repo::list_audit_logs(&st.storage.pool, 30)
        .await
        .unwrap();
    for target in ["alert_okta_1", "alert_misp_1", "alert_wiz_1", "alert_cp_1"] {
        assert!(logs
            .iter()
            .any(|l| l.action == "servicenow_escalate_and_close"
                && l.status == "denied"
                && l.target == target));
    }

    // 5. Partial-failure transparency: SNOW succeeds, missing alert fails closeout -> still returns snow_number!
    enq(
        &mock,
        HttpMethod::Post,
        "/api/now/table/sn_customerservice_case",
        201,
        json!({ "result": { "sys_id": CASE_HEX, "number": "CS0099999" } }),
    );
    let mut part_in = base_input("missing_alert_404", "sn_customerservice_case", "Partial");
    part_in.close_source = true;
    let partial = run_esc(&st, part_in, &mock).await.unwrap();
    assert!(!partial.ok && partial.snow_ok && !partial.source_closed);
    assert_eq!(partial.snow_number, "CS0099999");
    assert!(partial.source_message.contains("Not found"));
}
