//! Tauri IPC security, RBAC, confirmation-gate, kill-switch, and mocked delivery tests
//! for Slack and Microsoft Teams outbound notifications (#14).

use crate::commands::notifications::{
    evaluate_notification_routing_inner, list_notification_targets_inner,
    send_slack_notification_with_transport, send_teams_notification_with_transport,
    send_test_notification_with_transport,
};
use crate::commands::top25_contract_tests::{synthetic_openai_key, TempDirGuard};
use crate::hydration::is_notification_target_secret_key;
use crate::state::AppState;
use soclens_connectors::slack::SlackNotificationRequest;
use soclens_connectors::teams::{RoutingAlertContext, TeamsNotificationRequest};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{HttpMethod, TransportBody, TransportResponse};
use soclens_core::settings_specs::is_secret_setting_key;
use soclens_core::tools::is_forbidden_mutating_method;
use soclens_storage::audit_repo;

async fn setup_notif_state(prefix: &str) -> (TempDirGuard, AppState) {
    let dir = TempDirGuard::new(prefix);
    let state = AppState::new_for_test(dir.0.clone()).await;
    {
        let mut settings = state.settings.lock().unwrap();
        settings
            .custom_fields
            .insert("slack_enabled".into(), "true".into());
        settings
            .custom_fields
            .insert("teams_enabled".into(), "true".into());
        settings
            .custom_fields
            .insert("teams_delivery_mode".into(), "workflow_webhook".into());
        settings.custom_fields.insert(
            "teams_targets_json".into(),
            r#"[{"id":"soc-ir","name":"SOC IR Channel","delivery_mode":"workflow_webhook","enabled":true}]"#.into(),
        );
        settings.custom_fields.insert(
            "notification_routing_rules_json".into(),
            r#"[{"id":"rule-crit","name":"Critical Teams","enabled":true,"platform":"teams","target_id":"soc-ir","severities":["critical"],"cooldown_secs":60}]"#.into(),
        );
    }
    {
        let mut secrets = state.secrets.lock().unwrap();
        secrets.insert(
            "slack_webhook_url".into(),
            format!(
                "https://hooks.slack.example.com/{}/T01/B02/MockWebhookToken12345",
                "services"
            ),
        );
        secrets.insert(
            "teams_webhook_url".into(),
            "https://prod-01.westus.logic.example.com:443/workflows/abc123/triggers/manual/paths/invoke?sig=MockTeamsSig1234567890".into(),
        );
        secrets.insert(
            "teams_target_soc-ir_webhook_url".into(),
            "https://prod-02.westus.logic.example.com:443/workflows/def456/triggers/manual/paths/invoke?sig=MockIrSig9876543210".into(),
        );
    }
    state.preferences.lock().unwrap().manual_analyst_id = Some("analyst.notify".into());
    (dir, state)
}

#[tokio::test]
async fn notification_ipc_enforces_rbac_confirmation_and_ai_forbidden_methods() {
    let (_dir, st) = setup_notif_state("notif_rbac").await;

    // AI agents are strictly forbidden from calling Slack/Teams outbound send methods.
    for forbidden in [
        "slack_send_notification",
        "slack_post_webhook",
        "teams_send_notification",
        "teams_post_webhook",
        "teams_post_channel_message",
        "send_slack_notification",
        "send_teams_notification",
    ] {
        assert!(
            is_forbidden_mutating_method(forbidden),
            "AI must be blocked from '{forbidden}'"
        );
    }

    // Secret classification & dynamic target secret hydration keys
    assert!(is_secret_setting_key("teams_webhook_url"));
    assert!(is_secret_setting_key("teams_graph_access_token"));
    assert!(is_secret_setting_key("slack_target_soc-ir_webhook_url"));
    assert!(is_notification_target_secret_key(
        "slack_target_soc-ir_webhook_url"
    ));
    assert!(is_notification_target_secret_key(
        "teams_target_soc-ir_graph_token"
    ));
    assert!(!is_notification_target_secret_key(
        "teams_target_BAD!_webhook_url"
    ));

    // Unverified/system actor denied
    st.preferences.lock().unwrap().manual_analyst_id = Some("system".into());
    let sl_req = SlackNotificationRequest {
        title: "Alert".into(),
        summary: "Summary".into(),
        ..SlackNotificationRequest::default()
    };
    assert!(
        send_slack_notification_with_transport(&st, sl_req.clone(), Some(true), None)
            .await
            .is_err()
    );

    // Verified actor without explicit confirmation denied + audited
    st.preferences.lock().unwrap().manual_analyst_id = Some("analyst.notify".into());
    let sl_err = send_slack_notification_with_transport(&st, sl_req, Some(false), None)
        .await
        .unwrap_err();
    assert!(sl_err.contains("Confirmation required"));

    let tm_req = TeamsNotificationRequest {
        title: "Alert".into(),
        summary: "Summary".into(),
        ..TeamsNotificationRequest::default()
    };
    let tm_err = send_teams_notification_with_transport(&st, tm_req, None, None)
        .await
        .unwrap_err();
    assert!(tm_err.contains("Confirmation required"));

    let logs = audit_repo::list_audit_logs(&st.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "slack_notification_sent" && l.status == "denied"));
    assert!(logs
        .iter()
        .any(|l| l.action == "teams_notification_sent" && l.status == "denied"));
}

#[tokio::test]
async fn notification_ipc_mocked_delivery_redaction_and_kill_switch() {
    let (_dir, st) = setup_notif_state("notif_e2e").await;
    let leak = synthetic_openai_key();

    // 1. Target listing never exposes raw webhook URLs or tokens
    let listed = list_notification_targets_inner(&st).await.unwrap();
    assert!(listed.ok);
    assert!(listed
        .targets
        .iter()
        .any(|t| t.platform == "teams" && t.id == "soc-ir" && t.configured));
    let listed_json = serde_json::to_string(&listed).unwrap();
    assert!(!listed_json.contains("MockWebhookToken"));
    assert!(!listed_json.contains("MockTeamsSig"));

    // 2. Mocked Slack & Teams delivery + test notification
    let mock = MockJsonTransport::new();
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "hooks.slack.example.com/services/"),
        MockResponse::Status(200, "ok".into()),
    );
    let sl_res = send_slack_notification_with_transport(
        &st,
        SlackNotificationRequest {
            prefer_webhook: true,
            title: format!("Suspicious Login {leak}"),
            severity: "high".into(),
            summary: format!("Leaked key {leak}"),
            ..SlackNotificationRequest::default()
        },
        Some(true),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(sl_res.ok);
    assert_eq!(sl_res.delivery_mode, "incoming_webhook");

    let mut wf_resp = TransportResponse::new(202, "");
    wf_resp
        .headers
        .insert("x-ms-workflow-run-id".into(), "run-ir-77".into());
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "prod-02.westus.logic.example.com"),
        MockResponse::Response(wf_resp),
    );
    let tm_res = send_teams_notification_with_transport(
        &st,
        TeamsNotificationRequest {
            target_id: Some("soc-ir".into()),
            title: format!("Escalation {leak}"),
            severity: "critical".into(),
            summary: format!("Summary {leak}"),
            ..TeamsNotificationRequest::default()
        },
        Some(true),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(tm_res.ok);
    assert_eq!(tm_res.target_id, "soc-ir");
    assert_eq!(tm_res.status_code, 202);

    // Test notification
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "prod-01.westus.logic.example.com"),
        MockResponse::Status(202, "".into()),
    );
    let test_res =
        send_test_notification_with_transport(&st, "teams".into(), None, None, Some(&mock))
            .await
            .unwrap();
    assert!(test_res.ok);

    // Outbound payloads contain zero unredacted secrets
    for r in mock.recorded_requests() {
        if let Some(TransportBody::Json(v)) = r.body {
            assert!(
                !v.to_string().contains(&leak),
                "secret leaked in outbound payload"
            );
        }
    }

    // 3. Emergency AI Kill Switch blocks policy-gated routing
    st.kill_switch.set_engaged(true);
    let ctx = RoutingAlertContext {
        alert_id: "alert-ks-1".into(),
        fingerprint: "fp-ks-1".into(),
        source: "splunk".into(),
        tenant: "acme".into(),
        severity: "critical".into(),
        verdict: "true_positive".into(),
    };
    let blocked = evaluate_notification_routing_inner(&st, ctx.clone())
        .await
        .unwrap();
    assert!(!blocked.ok && blocked.kill_switch_engaged && blocked.matched.is_empty());

    st.kill_switch.set_engaged(false);
    let allowed = evaluate_notification_routing_inner(&st, ctx).await.unwrap();
    assert!(allowed.ok && !allowed.kill_switch_engaged && allowed.matched.len() == 1);

    let logs = audit_repo::list_audit_logs(&st.storage.pool, 30)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "slack_notification_sent" && l.status == "ok"));
    assert!(logs
        .iter()
        .any(|l| l.action == "teams_notification_sent" && l.status == "ok"));
    assert!(logs
        .iter()
        .any(|l| l.action == "notification_test_sent" && l.status == "ok"));
    assert!(
        logs.iter()
            .any(|l| l.action == "notification_routing_evaluated"
                && l.status == "blocked_kill_switch")
    );
}
