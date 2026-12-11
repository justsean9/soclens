//! Tauri IPC security, RBAC, confirmation-gate, kill-switch, and mocked delivery tests
//! for Slack and Microsoft Teams outbound notifications (#14).

use crate::commands::notifications::{
    evaluate_notification_routing_inner, list_notification_targets_inner,
    send_slack_notification_with_transport, send_teams_notification_with_transport,
    send_test_notification_with_transport,
};
use crate::commands::queue_v2_validate::validate_custom_auth_secret_key;
use crate::commands::rbac::{is_privileged_setting_key, is_secret_store_key, CallerRole};
use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
use crate::commands::settings_store::save_structured_settings_inner;
use crate::commands::top25_contract_tests::{synthetic_openai_key, TempDirGuard};
use crate::hydration::{
    apply_effective_to_runtime, is_dynamic_secret_key, is_notification_target_secret_key,
    summarize_configured_secrets,
};
use crate::state::{apply_profile_to_runtime, AppState};
use soclens_connectors::slack::SlackNotificationRequest;
use soclens_connectors::teams::{RoutingAlertContext, TeamsNotificationRequest};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{HttpMethod, TransportBody, TransportResponse};
use soclens_core::settings_specs::is_secret_setting_key;
use soclens_core::tools::is_forbidden_mutating_method;
use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings};
use soclens_storage::audit_repo;
use std::collections::HashMap;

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

    // Test notification (requires confirmed = Some(true))
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "prod-01.westus.logic.example.com"),
        MockResponse::Status(202, "".into()),
    );
    let test_res = send_test_notification_with_transport(
        &st,
        "teams".into(),
        None,
        None,
        Some(true),
        Some(&mock),
    )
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

#[test]
fn nt_b1_dynamic_notification_secrets_hydrate_and_scrub_from_custom_fields() {
    let mut profile = HashMap::from([
        (
            "slack_target_soc-ir_webhook_url".into(),
            "https://hooks.slack.example.com/services/T1/B1/dynhook01".into(),
        ),
        (
            "slack_target_soc-ir_bot_token".into(),
            "mock-dyn-slack-bot-tok-01".into(),
        ),
        (
            "teams_target_soc-ir_webhook_url".into(),
            "https://prod-01.westus.logic.example.com/workflows/1/triggers/manual?sig=dyn01".into(),
        ),
        (
            "teams_target_soc-ir_graph_token".into(),
            "mock-dyn-teams-graph-tok-01".into(),
        ),
        ("slack_enabled".into(), "true".into()),
    ]);
    let mut settings = ConnectorSettings::default();
    // Pre-seed custom_fields to verify stale/injected dynamic secrets are scrubbed.
    settings.custom_fields.insert(
        "slack_target_soc-ir_webhook_url".into(),
        "stale-leak-in-cf".into(),
    );
    settings.custom_fields.insert(
        "teams_target_soc-ir_graph_token".into(),
        "stale-graph-in-cf".into(),
    );
    let mut secrets = HashMap::new();
    let mut prefs = AppPreferences::default();

    apply_profile_to_runtime(&profile, &[], &mut settings, &mut secrets, &mut prefs);

    let dyn_keys = [
        "slack_target_soc-ir_webhook_url",
        "slack_target_soc-ir_bot_token",
        "teams_target_soc-ir_webhook_url",
        "teams_target_soc-ir_graph_token",
    ];
    for key in dyn_keys {
        assert!(is_dynamic_secret_key(key));
        assert!(is_secret_store_key(key));
        assert!(
            secrets.get(key).is_some_and(|v| !v.is_empty()),
            "Expected '{key}' to hydrate into secrets"
        );
        assert!(
            !settings.custom_fields.contains_key(key),
            "Secret '{key}' must be scrubbed from custom_fields"
        );
    }
    assert_eq!(
        settings
            .custom_fields
            .get("slack_enabled")
            .map(String::as_str),
        Some("true")
    );

    // summarize_configured_secrets surfaces dynamic notification secret key names (never values)
    let mut secret_sources = HashMap::new();
    let mut policy = AIPolicyConfig::default();
    apply_effective_to_runtime(
        &profile,
        &[],
        &[],
        &mut settings,
        &mut secrets,
        &mut secret_sources,
        &mut prefs,
        &mut policy,
    );
    let (configured_keys, _) = summarize_configured_secrets(&secrets, &secret_sources);
    for key in dyn_keys {
        assert!(
            configured_keys.iter().any(|k| k == key),
            "summarize_configured_secrets missing '{key}'"
        );
    }

    // pam:// values and cleared_keys must scrub secrets without storing literal pam:// URI
    profile.insert(
        "teams_target_soc-ir_graph_token".into(),
        "pam://secret/data/teams#graph".into(),
    );
    apply_profile_to_runtime(
        &profile,
        &["slack_target_soc-ir_bot_token".into()],
        &mut settings,
        &mut secrets,
        &mut prefs,
    );
    assert!(!secrets.contains_key("teams_target_soc-ir_graph_token"));
    assert!(secrets.contains_key("teams_target_soc-ir_webhook_url"));

    profile.remove("slack_target_soc-ir_bot_token");
    apply_profile_to_runtime(
        &profile,
        &["slack_target_soc-ir_bot_token".into()],
        &mut settings,
        &mut secrets,
        &mut prefs,
    );
    assert!(!secrets.contains_key("slack_target_soc-ir_bot_token"));

    // Custom providers cannot reference dynamic notification secret keys
    assert!(
        validate_custom_auth_secret_key("acme_feed", "slack_target_soc_ir_webhook_url").is_err()
    );
    assert!(
        validate_custom_auth_secret_key("acme_feed", "teams_target_soc_ir_graph_token").is_err()
    );
}

#[tokio::test]
async fn nt_b3_routing_rbac_test_confirmation_and_routing_audit_logs() {
    let (_dir, st) = setup_notif_state("notif_ntb3").await;
    assert!(is_privileged_setting_key("notification_routing_rules_json"));

    // 1. Non-admin cannot add, edit, or delete notification_routing_rules_json via save_settings
    // or save_structured_settings (fail closed + audited).
    st.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    let mut edit_payload = SaveSettingsPayload {
        settings: st.settings.lock().unwrap().clone(),
        policy: st.policy.lock().unwrap().clone(),
        preferences: st.preferences.lock().unwrap().clone(),
        branding: st.branding.lock().unwrap().clone(),
        secrets: None,
        vault_passphrase: None,
    };
    edit_payload.settings.custom_fields.insert(
        "notification_routing_rules_json".into(),
        r#"[{"id":"evil","enabled":true,"platform":"slack","target_id":"default"}]"#.into(),
    );
    let edit_err = save_settings_inner(&st, edit_payload).await.unwrap_err();
    assert!(edit_err.contains("Permission denied"));

    let mut del_payload = SaveSettingsPayload {
        settings: st.settings.lock().unwrap().clone(),
        policy: st.policy.lock().unwrap().clone(),
        preferences: st.preferences.lock().unwrap().clone(),
        branding: st.branding.lock().unwrap().clone(),
        secrets: None,
        vault_passphrase: None,
    };
    del_payload
        .settings
        .custom_fields
        .remove("notification_routing_rules_json");
    let del_err = save_settings_inner(&st, del_payload).await.unwrap_err();
    assert!(del_err.contains("Permission denied"));

    let struct_err = save_structured_settings_inner(
        &st,
        "default".into(),
        HashMap::from([(
            "notification_routing_rules_json".into(),
            r#"[{"id":"evil","enabled":true,"platform":"slack","target_id":"default"}]"#.into(),
        )]),
        Vec::new(),
        false,
    )
    .await
    .unwrap_err();
    assert!(struct_err.contains("Permission denied"));

    // Admin CAN update notification_routing_rules_json, while invalid targets/URLs still fail closed.
    st.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let mut bad_url_payload = SaveSettingsPayload {
        settings: st.settings.lock().unwrap().clone(),
        policy: st.policy.lock().unwrap().clone(),
        preferences: st.preferences.lock().unwrap().clone(),
        branding: st.branding.lock().unwrap().clone(),
        secrets: None,
        vault_passphrase: None,
    };
    bad_url_payload.settings.custom_fields.insert(
        "slack_api_base_url".into(),
        "https://evil.example.com/api".into(),
    );
    assert!(save_settings_inner(&st, bad_url_payload)
        .await
        .unwrap_err()
        .contains("Validation error"));

    let mut admin_ok = SaveSettingsPayload {
        settings: st.settings.lock().unwrap().clone(),
        policy: st.policy.lock().unwrap().clone(),
        preferences: st.preferences.lock().unwrap().clone(),
        branding: st.branding.lock().unwrap().clone(),
        secrets: None,
        vault_passphrase: None,
    };
    admin_ok.settings.custom_fields.insert(
        "notification_routing_rules_json".into(),
        r#"[{"id":"rule-ntb3","name":"NT-B3 Teams","enabled":true,"platform":"teams","target_id":"soc-ir","severities":["critical"],"cooldown_secs":60}]"#.into(),
    );
    save_settings_inner(&st, admin_ok).await.unwrap();

    // 2. send_test_notification requires confirmed == Some(true) (no HTTP on None / Some(false))
    let mock = MockJsonTransport::new();
    for unconfirmed in [None, Some(false)] {
        let err = send_test_notification_with_transport(
            &st,
            "teams".into(),
            None,
            None,
            unconfirmed,
            Some(&mock),
        )
        .await
        .unwrap_err();
        assert!(err.contains("Confirmation required"));
    }
    assert!(
        mock.recorded_requests().is_empty(),
        "Unconfirmed test notification must not send any HTTP request"
    );

    // 3. evaluate_notification_routing emits forensic audit logs for matched, cooldown, and no_match
    let match_ctx = RoutingAlertContext {
        alert_id: "alert-ntb3-match".into(),
        fingerprint: "fp-ntb3-unique-1".into(),
        source: "splunk".into(),
        tenant: "acme".into(),
        severity: "critical".into(),
        verdict: "true_positive".into(),
    };
    let r1 = evaluate_notification_routing_inner(&st, match_ctx.clone())
        .await
        .unwrap();
    assert!(r1.ok && r1.matched.len() == 1 && !r1.matched[0].suppressed_by_cooldown);

    let r2 = evaluate_notification_routing_inner(&st, match_ctx)
        .await
        .unwrap();
    assert!(r2.ok && r2.matched.len() == 1 && r2.matched[0].suppressed_by_cooldown);

    let nomatch_ctx = RoutingAlertContext {
        alert_id: "alert-ntb3-nomatch".into(),
        fingerprint: "fp-ntb3-nomatch-1".into(),
        source: "splunk".into(),
        tenant: "acme".into(),
        severity: "low".into(),
        verdict: "benign".into(),
    };
    let r3 = evaluate_notification_routing_inner(&st, nomatch_ctx)
        .await
        .unwrap();
    assert!(r3.ok && r3.matched.is_empty());

    let logs = audit_repo::list_audit_logs(&st.storage.pool, 50)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "save_settings" && l.status == "denied"));
    assert!(logs
        .iter()
        .any(|l| l.action == "notification_test_sent" && l.status == "denied"));
    assert!(logs.iter().any(|l| {
        l.action == "notification_routing_evaluated"
            && l.target == "alert-ntb3-match"
            && l.status == "matched"
            && l.detail.contains("rule-ntb3:teams:soc-ir(active)")
    }));
    assert!(logs.iter().any(|l| {
        l.action == "notification_routing_evaluated"
            && l.target == "alert-ntb3-match"
            && l.status == "suppressed_cooldown"
            && l.detail.contains("rule-ntb3:teams:soc-ir(cooldown)")
    }));
    assert!(logs.iter().any(|l| {
        l.action == "notification_routing_evaluated"
            && l.target == "alert-ntb3-nomatch"
            && l.status == "no_match"
    }));
}
