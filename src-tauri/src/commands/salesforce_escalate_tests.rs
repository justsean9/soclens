//! Security, RBAC, dual-confirmation, and end-to-end mocked tests for
//! `escalate_to_salesforce_and_close_source`.

use crate::commands::salesforce::{save_salesforce_instances_inner, SalesforceInstanceSecretInput};
use crate::commands::salesforce_escalate::{
    escalate_to_salesforce_and_close_source_with_transport, SalesforceEscalateAndCloseInput,
};
use crate::commands::salesforce_tests::{sample_sf_instance, TempDirGuard};
use crate::commands::top25_contract_tests::synthetic_openai_key;
use crate::state::AppState;
use serde_json::json;
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::HttpMethod;
use soclens_core::tools::is_forbidden_mutating_method;
use soclens_core::{AlertQueueItem, AlertSource};
use soclens_storage::{audit_repo, queue_repo};
use std::collections::HashMap;

async fn setup_sf_escalate_state(prefix: &str) -> (TempDirGuard, AppState) {
    let dir = TempDirGuard::new(prefix);
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    let mut sec_map = HashMap::new();
    sec_map.insert(
        "primary".into(),
        SalesforceInstanceSecretInput {
            access_token: Some("sf-mock-bearer-tok-123".into()),
            ..Default::default()
        },
    );
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![sample_sf_instance("primary", "https://sf.example.com")],
        Some(sec_map),
        false,
    )
    .await
    .unwrap();
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("salesforce_enabled".into(), "true".into());
            snap.preferences.manual_analyst_id = Some("analyst.sf".into());
        })
        .unwrap();
    (dir, state)
}

async fn seed_alert(state: &AppState, id: &str, source: AlertSource) {
    let item = AlertQueueItem {
        id: id.into(),
        workspace_id: "default".into(),
        source,
        external_id: format!("ext-{id}"),
        title: "Suspicious Encoded PowerShell".into(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        tenant_id: "contoso".into(),
        summary: "Detected encoded PowerShell C2 cradle".into(),
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&state.storage.pool, &item)
        .await
        .unwrap();
}

#[tokio::test]
async fn salesforce_escalate_and_close_enforces_rbac_confirmation_and_prevalidation() {
    assert!(is_forbidden_mutating_method(
        "escalate_to_salesforce_and_close_source"
    ));

    let (_dir, st) = setup_sf_escalate_state("sf_esc_sec").await;
    seed_alert(&st, "al_sf_1", AlertSource::CheckpointHarmonyEmail).await;
    let mock = MockJsonTransport::new();

    // 1. Unverified/system actor denied
    st.update_snapshot(|snap| {
        snap.preferences.manual_analyst_id = Some("system".into());
    })
    .unwrap();
    let base = SalesforceEscalateAndCloseInput {
        alert_id: "al_sf_1".into(),
        subject: "Escalated PowerShell Alert".into(),
        description: "Evidence details".into(),
        close_source: true,
        confirmed_salesforce: Some(true),
        confirmed_source: Some(true),
        ..Default::default()
    };
    assert!(
        escalate_to_salesforce_and_close_source_with_transport(&st, base.clone(), Some(&mock))
            .await
            .is_err()
    );
    assert!(mock.recorded_requests().is_empty());

    // 2. Unconfirmed Salesforce write denied before any HTTP call
    st.update_snapshot(|snap| {
        snap.preferences.manual_analyst_id = Some("analyst.sf".into());
    })
    .unwrap();
    let unconf_sf = SalesforceEscalateAndCloseInput {
        confirmed_salesforce: Some(false),
        ..base.clone()
    };
    let err_sf =
        escalate_to_salesforce_and_close_source_with_transport(&st, unconf_sf, Some(&mock))
            .await
            .unwrap_err();
    assert!(err_sf.contains("Confirmation required"));
    assert!(mock.recorded_requests().is_empty());

    // 3. Destructive source action without confirmed_source MUST fail BEFORE creating SF Case
    let unconf_src = SalesforceEscalateAndCloseInput {
        source_action_id: Some("restore_quarantine".into()),
        source_status: Some("resolved".into()),
        source_disposition: Some("false_positive".into()),
        confirmed_source: Some(false),
        ..base.clone()
    };
    let err_src =
        escalate_to_salesforce_and_close_source_with_transport(&st, unconf_src, Some(&mock))
            .await
            .unwrap_err();
    assert!(err_src.contains("Confirmation required"));
    assert!(
        mock.recorded_requests().is_empty(),
        "must not create orphan Salesforce Case when source closeout confirmation is missing"
    );

    // 4. Disabled salesforce_enabled fails closed
    st.update_snapshot(|snap| {
        snap.settings
            .custom_fields
            .insert("salesforce_enabled".into(), "false".into());
    })
    .unwrap();
    assert!(
        escalate_to_salesforce_and_close_source_with_transport(&st, base, Some(&mock))
            .await
            .is_err()
    );
    assert!(mock.recorded_requests().is_empty());
}

#[tokio::test]
async fn salesforce_escalate_and_close_creates_case_redacts_and_closes_source_alert() {
    let (_dir, st) = setup_sf_escalate_state("sf_esc_ok").await;
    seed_alert(&st, "al_sf_2", AlertSource::SplunkEs).await;

    let leak = synthetic_openai_key();
    let mock = MockJsonTransport::new();
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/data/v60.0/sobjects/Case"),
        MockResponse::json(
            201,
            json!({ "id": "500000000000777AAA", "success": true, "errors": [] }),
        ),
    );

    let res = escalate_to_salesforce_and_close_source_with_transport(
        &st,
        SalesforceEscalateAndCloseInput {
            alert_id: "al_sf_2".into(),
            subject: format!("PowerShell C2 leak={leak}"),
            description: "Confirmed C2 beacon".into(),
            priority: Some("High".into()),
            ai_description: Some("Confirmed C2 beacon on workstation".into()),
            close_source: true,
            source_action_id: Some("close_true_positive".into()),
            source_status: Some("closed".into()),
            source_disposition: Some("true_positive".into()),
            confirmed_salesforce: Some(true),
            confirmed_source: Some(true),
            ..Default::default()
        },
        Some(&mock),
    )
    .await
    .expect("salesforce escalate & close ok");

    assert!(res.ok);
    assert!(res.salesforce_ok);
    assert_eq!(res.case_id, "500000000000777AAA");
    assert!(res.source_closed);
    assert!(res.closing_note.contains("SF Case 500000000000777AAA"));
    assert!(!res.closing_note.contains(&leak));

    // Verify outbound Case payload redacted the secret
    let reqs = mock.recorded_requests();
    assert_eq!(reqs.len(), 1);
    let body_str = format!("{:?}", reqs[0].body);
    assert!(!body_str.contains(&leak));

    // Verify queue alert was closed locally with the closing note
    let updated = queue_repo::get_queue_item(&st.storage.pool, "al_sf_2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.status, "closed");
    assert_eq!(updated.disposition, "true_positive");
    assert!(updated.closeout_note.contains("SF Case 500000000000777AAA"));

    // Verify forensic audit logs recorded
    let logs = audit_repo::list_audit_logs(&st.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "salesforce_escalate_and_close" && l.status == "ok"));
}
