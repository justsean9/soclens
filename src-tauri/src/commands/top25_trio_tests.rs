//! Company Trio IPC negative security tests (RBAC, validation, backend confirmation gates)
//! and mocked end-to-end tests with outbound & forensic audit secret redaction.

use crate::commands::top25_contract_tests::{hydrate_top25, synthetic_openai_key, TempDirGuard};
use crate::commands::trio_actions::*;
use crate::state::AppState;
use serde_json::json;
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{HttpMethod, TransportBody};
use soclens_storage::audit_repo;

async fn setup_trio_state(prefix: &str) -> (TempDirGuard, AppState) {
    let dir = TempDirGuard::new(prefix);
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    let (settings, secrets, _) = hydrate_top25();
    state
        .update_snapshot(|snap| {
            snap.settings = settings;
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            snap.secrets = secrets
                .into_iter()
                .map(|(k, v)| (k, zeroize::Zeroizing::new(v)))
                .collect();
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("analyst.trio".into());
        })
        .unwrap();
    (dir, state)
}

fn enq(m: &MockJsonTransport, method: HttpMethod, p: &str, code: u16, body: serde_json::Value) {
    m.enqueue(
        RequestMatcher::new(method, p),
        MockResponse::json(code, body),
    );
}

#[tokio::test]
async fn trio_ipc_enforces_rbac_validation_and_backend_confirmation_gates() {
    let (_dir, st) = setup_trio_state("trio_neg").await;
    let sn = |t: Option<&str>, u: Option<&str>, conf: Option<bool>| {
        let (ts, us) = (t.map(str::to_string), u.map(str::to_string));
        escalate_alert_to_servicenow_with_transport(
            &st,
            "a-1".into(),
            ts,
            "S".into(),
            "D".into(),
            us,
            None,
            conf,
            None,
        )
    };
    st.update_snapshot(|snap| {
        snap.preferences.manual_analyst_id = Some("system".into());
    })
    .unwrap();
    assert!(sn(None, None, Some(true)).await.is_err());

    st.update_snapshot(|snap| {
        snap.preferences.manual_analyst_id = Some("analyst.trio".into());
    })
    .unwrap();
    assert!(sn(Some("sys_user"), None, Some(true)).await.is_err());
    assert!(sn(None, Some("9"), Some(true)).await.is_err());
    assert!(page_on_call_xmatters_with_transport(
        &st,
        " ".into(),
        None,
        "Sum".into(),
        "high".into(),
        false,
        Some(true),
        None
    )
    .await
    .is_err());
    assert!(slack_escalate_or_war_room_with_transport(
        &st,
        "a-1".into(),
        "delete_all".into(),
        None,
        None,
        None,
        None,
        "Sum".into(),
        Some(true),
        None
    )
    .await
    .is_err());

    // Unconfirmed sn_si_incident (explicit & default), page_on_call_xmatters, and create_war_room
    // MUST fail closed and record "denied" forensic audit entries.
    assert!(sn(Some("sn_si_incident"), None, None)
        .await
        .unwrap_err()
        .contains("Confirmation required"));
    assert!(sn(None, None, Some(false))
        .await
        .unwrap_err()
        .contains("Confirmation required"));
    let xm_unconf = page_on_call_xmatters_with_transport(
        &st,
        "a-1".into(),
        None,
        "Page".into(),
        "critical".into(),
        false,
        None,
        None,
    )
    .await;
    assert!(xm_unconf.unwrap_err().contains("Confirmation required"));
    let sl_unconf = slack_escalate_or_war_room_with_transport(
        &st,
        "a-1".into(),
        "create_war_room".into(),
        None,
        Some("inc-1".into()),
        None,
        None,
        "Brief".into(),
        Some(false),
        None,
    )
    .await;
    assert!(sl_unconf.unwrap_err().contains("Confirmation required"));

    let logs = audit_repo::list_audit_logs(&st.storage.pool, 20)
        .await
        .unwrap();
    for act in [
        "servicenow_escalation",
        "xmatters_on_call_paged",
        "slack_war_room_created",
    ] {
        assert!(
            logs.iter().any(|l| l.action == act && l.status == "denied"),
            "missing denied audit for '{act}'"
        );
    }
}

#[tokio::test]
async fn trio_servicenow_xmatters_and_slack_mocked_e2e_with_redaction() {
    let (_dir, st) = setup_trio_state("trio_e2e").await;
    let tok = synthetic_openai_key();
    let mock = MockJsonTransport::new();
    let (get, post) = (HttpMethod::Get, HttpMethod::Post);

    enq(
        &mock,
        post,
        "/api/now/table/sn_si_incident",
        201,
        json!({"result": {"sys_id": "abc123def456", "number": "SIR001042"}}),
    );
    let sn = escalate_alert_to_servicenow_with_transport(
        &st,
        "alert-42".into(),
        Some("sn_si_incident".into()),
        format!("C2 {tok}"),
        format!("Ev {tok}"),
        Some("1".into()),
        Some("2".into()),
        Some(true),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(sn.ok && sn.number == "SIR001042" && sn.sys_id == "abc123def456");

    let oc_body = json!({"data": [{"group": {"targetName": "SOC-Tier2-OnCall"}, "shift": {"name": "Night"}, "members": {"data": [
        {"position": 2, "member": {"targetName": "bob.s", "firstName": "Bob", "lastName": "Sec"}},
        {"position": 1, "member": {"targetName": "alice.s", "firstName": "Alice", "lastName": "Ops"}}
    ]}}]});
    enq(&mock, get, "/api/xm/1/on-call", 200, oc_body);
    let oc = get_xmatters_on_call_with_transport(&st, None, Some(&mock))
        .await
        .unwrap();
    assert!(oc.ok && oc.responders.len() == 2 && oc.responders[0].target_name == "alice.s");

    enq(&mock, get, "/api/xm/1/on-call", 200, json!({"data": []}));
    enq(
        &mock,
        post,
        "/triggers",
        202,
        json!({"requestId": "xm-req-77"}),
    );
    let pg = page_on_call_xmatters_with_transport(
        &st,
        "alert-42".into(),
        Some("SOC-Tier2-OnCall".into()),
        format!("Page {tok}"),
        "critical".into(),
        false,
        Some(true),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(pg.ok && pg.id == "xm-req-77");

    let ch_body = json!({"ok": true, "channels": [
        {"id": "C1", "name": "soc-alerts", "is_private": false, "is_archived": false},
        {"id": "C2", "name": "old-room", "is_private": true, "is_archived": true}
    ]});
    enq(&mock, get, "/conversations.list", 200, ch_body);
    let ch = list_slack_channels_with_transport(&st, Some(&mock))
        .await
        .unwrap();
    assert!(ch.ok && ch.channels.len() == 1 && ch.channels[0].id == "C1");

    enq(
        &mock,
        post,
        "/chat.postMessage",
        200,
        json!({"ok": true, "channel": "C1", "ts": "1700.01"}),
    );
    let pm = slack_escalate_or_war_room_with_transport(
        &st,
        "alert-42".into(),
        "post_alert".into(),
        Some("C1".into()),
        None,
        None,
        None,
        format!("Esc {tok}"),
        None,
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(pm.ok && pm.channel_id == "C1" && pm.ts == "1700.01");

    enq(
        &mock,
        post,
        "/conversations.create",
        200,
        json!({"ok": true, "channel": {"id": "C99", "name": "inc-alert-42"}}),
    );
    enq(
        &mock,
        post,
        "/conversations.setTopic",
        200,
        json!({"ok": true}),
    );
    enq(
        &mock,
        post,
        "/chat.postMessage",
        200,
        json!({"ok": true, "channel": "C99", "ts": "1700.02"}),
    );
    let rm = slack_escalate_or_war_room_with_transport(
        &st,
        "alert-42".into(),
        "create_war_room".into(),
        None,
        Some("inc-alert-42".into()),
        Some(format!("Topic {tok}")),
        None,
        format!("Brief {tok}"),
        Some(true),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(rm.ok && rm.channel_id == "C99" && rm.channel_name == "inc-alert-42");

    for req in mock.recorded_requests() {
        assert!(!req.url.contains(&tok));
        if let Some(TransportBody::Json(v)) = req.body {
            assert!(!v.to_string().contains(&tok));
        }
    }
    let logs = audit_repo::list_audit_logs(&st.storage.pool, 20)
        .await
        .unwrap();
    for act in [
        "servicenow_escalation",
        "xmatters_on_call_paged",
        "slack_alert_escalated",
        "slack_war_room_created",
    ] {
        assert!(
            logs.iter().any(|l| l.action == act && l.status == "ok"),
            "missing audit '{act}'"
        );
    }
    assert!(logs.iter().all(|l| !l.detail.contains(&tok)));
}
