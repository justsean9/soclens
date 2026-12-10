//! Unit, RBAC, audit, and pure-Rust mock transport tests for Outbound Webhooks
//! and xMatters notification Tauri IPC commands.

use crate::commands::rbac::CallerRole;
use crate::commands::webhooks::{
    evaluate_notification_rules_with_transport, list_notification_rules_inner,
    list_webhook_targets_inner, list_xmatters_recipients_with_transport,
    save_notification_rules_inner, save_webhook_targets_inner,
    send_webhook_notification_with_transport, test_webhook_target_with_transport,
    WebhookTargetInput, WebhookTargetSecretInput,
};
use crate::hydration::is_webhook_target_secret_key;
use crate::state::AppState;
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::{TransportBody, TransportRequest, TransportResponse};
use soclens_connectors::webhooks::{
    verify_hmac_sha256_signature, NotificationContext, NotificationCooldownTracker,
    NotificationRule, DEFAULT_SIGNATURE_HEADER,
};
use soclens_storage::audit_repo;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("soclens_{prefix}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample_target_input(id: &str, url: &str) -> WebhookTargetInput {
    WebhookTargetInput {
        id: id.into(),
        name: format!("Target {id}"),
        kind: "generic".into(),
        url: url.into(),
        method: "POST".into(),
        auth_mode: "bearer".into(),
        signature_header: DEFAULT_SIGNATURE_HEADER.into(),
        custom_headers: vec![("X-Team".into(), "soc".into())],
        timeout_secs: 15,
        max_retries: 1,
        enabled: true,
        ..WebhookTargetInput::default()
    }
}

#[tokio::test]
async fn save_list_test_and_send_webhook_with_confirmation_and_audit() {
    let dir = TempDirGuard::new("webhooks_ipc");
    let state = AppState::new_for_test(dir.0.clone()).await;

    assert!(is_webhook_target_secret_key(
        "webhook_target_soc1_auth_token"
    ));
    assert!(is_webhook_target_secret_key(
        "webhook_target_soc1_signing_secret"
    ));
    assert!(is_webhook_target_secret_key("webhook_target_soc1_url"));
    assert!(!is_webhook_target_secret_key("webhook_targets_json"));

    let mut secrets = HashMap::new();
    secrets.insert(
        "soc-hook".to_string(),
        WebhookTargetSecretInput {
            auth_token: Some("mock-bearer-tok-99".into()),
            signing_secret: Some("mock-sign-sec-99".into()),
            ..WebhookTargetSecretInput::default()
        },
    );
    let target = sample_target_input("soc-hook", "https://hooks.example.com/alerts");
    save_webhook_targets_inner(&state, "default".into(), vec![target], Some(secrets), false)
        .await
        .expect("save webhook targets");

    let listed = list_webhook_targets_inner(&state).expect("list targets");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, "soc-hook");
    assert!(listed[0].has_auth_token);
    assert!(listed[0].has_signing_secret);

    // Unconfirmed send fails closed and audits denial
    let ctx = NotificationContext {
        event_key: "evt-ipc-1".into(),
        source: "splunk_es".into(),
        tenant: "acme".into(),
        severity: "high".into(),
        title: "Lateral Movement".into(),
        summary: "Confirmed PsExec execution".into(),
        ..NotificationContext::default()
    };
    let denied = send_webhook_notification_with_transport(
        &state,
        "soc-hook".into(),
        ctx.clone(),
        Some(false),
        None,
    )
    .await
    .unwrap_err();
    assert!(denied.contains("Confirmation required"));

    // Confirmed send + test dispatch over MockJsonTransport
    let mock = MockJsonTransport::new();
    let sig_seen = Arc::new(Mutex::new(false));
    let sig_ref = sig_seen.clone();
    mock.set_handler(move |req: &TransportRequest| {
        assert_eq!(
            req.header_value("authorization"),
            Some("Bearer mock-bearer-tok-99")
        );
        let sig = req.header_value(DEFAULT_SIGNATURE_HEADER).unwrap_or("");
        if let Some(TransportBody::Text(body)) = &req.body {
            if verify_hmac_sha256_signature(b"mock-sign-sec-99", body.as_bytes(), sig) {
                *sig_ref.lock().unwrap() = true;
            }
        }
        Ok(TransportResponse::new(200, r#"{"requestId":"ipc-req-1"}"#))
    });

    let test_res = test_webhook_target_with_transport(&state, "soc-hook".into(), Some(&mock))
        .await
        .expect("test webhook");
    assert!(test_res.ok);
    assert!(test_res.signed);
    assert!(*sig_seen.lock().unwrap());

    let send_res = send_webhook_notification_with_transport(
        &state,
        "soc-hook".into(),
        ctx,
        Some(true),
        Some(&mock),
    )
    .await
    .expect("confirmed send");
    assert!(send_res.ok);
    assert_eq!(send_res.request_id, "ipc-req-1");

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "webhook_notification_sent" && l.status == "denied"));
    assert!(logs
        .iter()
        .any(|l| l.action == "webhook_notification_sent" && l.status == "ok"));
    assert!(logs
        .iter()
        .any(|l| l.action == "webhook_test_sent" && l.status == "ok"));
    // Verify no secret leaked into audit logs
    for log in &logs {
        assert!(!log.detail.contains("mock-bearer-tok-99"));
        assert!(!log.detail.contains("mock-sign-sec-99"));
    }
}

#[tokio::test]
async fn rbac_blocks_non_admin_ssrf_opt_in_and_rule_mutations() {
    let dir = TempDirGuard::new("webhooks_rbac");
    let state = AppState::new_for_test(dir.0.clone()).await;
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let mut priv_target = sample_target_input("internal-hook", "https://10.0.0.5/hook");
    priv_target.allow_private_network = true;
    let err = save_webhook_targets_inner(&state, "default".into(), vec![priv_target], None, false)
        .await
        .unwrap_err();
    assert!(err.contains("Permission denied"));

    let rule = NotificationRule {
        id: "r1".into(),
        name: "Auto Crit".into(),
        enabled: true,
        target_ids: vec!["soc-hook".into()],
        min_severity: "high".into(),
        ..NotificationRule::default()
    };
    let r_err = save_notification_rules_inner(&state, "default".into(), vec![rule], false)
        .await
        .unwrap_err();
    assert!(r_err.contains("Permission denied"));
}

#[tokio::test]
async fn rule_evaluation_enforces_kill_switch_and_xmatters_recipient_hydration() {
    let dir = TempDirGuard::new("webhooks_rules");
    let state = AppState::new_for_test(dir.0.clone()).await;

    let xm_target = WebhookTargetInput {
        id: "xm-flow".into(),
        name: "xMatters Flow".into(),
        kind: "xmatters_flow".into(),
        url: "https://acme.xmatters.example.com/api/integration/1/functions/mock-id/triggers"
            .into(),
        auth_mode: "signed_url".into(),
        default_recipients: "SOC-OnCall".into(),
        enabled: true,
        ..WebhookTargetInput::default()
    };
    save_webhook_targets_inner(&state, "default".into(), vec![xm_target], None, false)
        .await
        .unwrap();
    // Signed URL must be masked in list summary
    let listed = list_webhook_targets_inner(&state).unwrap();
    assert_eq!(listed[0].url, "[REDACTED_SIGNED_URL]");
    assert!(listed[0].has_signed_url);

    let rule = NotificationRule {
        id: "crit-rule".into(),
        name: "Critical Alerts".into(),
        enabled: true,
        target_ids: vec!["xm-flow".into()],
        sources: vec!["splunk_es".into()],
        min_severity: "high".into(),
        cooldown_secs: 300,
        ..NotificationRule::default()
    };
    save_notification_rules_inner(&state, "default".into(), vec![rule], false)
        .await
        .unwrap();
    assert_eq!(list_notification_rules_inner(&state).unwrap().len(), 1);

    let mock = MockJsonTransport::new();
    mock.set_handler(|req: &TransportRequest| {
        if req.url.contains("/groups") {
            return Ok(TransportResponse::new(
                200,
                r#"{"data":[{"id":"g1","targetName":"SOC-OnCall","status":"ACTIVE","site":{"name":"HQ"}}]}"#,
            ));
        }
        if req.url.contains("/people") {
            return Ok(TransportResponse::new(
                200,
                r#"{"data":[{"id":"p1","targetName":"janalyst","firstName":"Jane","lastName":"Doe","status":"ACTIVE"}]}"#,
            ));
        }
        Ok(TransportResponse::new(202, r#"{"requestId":"xm-rule-1"}"#))
    });

    let ctx = NotificationContext {
        event_key: "evt-rule-1".into(),
        source: "splunk_es".into(),
        tenant: "acme".into(),
        severity: "critical".into(),
        title: "Ransomware Canary Triggered".into(),
        summary: "Immediate containment required".into(),
        ..NotificationContext::default()
    };
    let tracker = Mutex::new(NotificationCooldownTracker::new());

    // Kill switch engaged -> suppressed, zero deliveries
    state.kill_switch.set_engaged(true);
    let ks_rep =
        evaluate_notification_rules_with_transport(&state, ctx.clone(), &tracker, Some(&mock))
            .await
            .unwrap();
    assert!(ks_rep.kill_switch_active);
    assert!(ks_rep.deliveries.is_empty());
    assert_eq!(
        ks_rep.decisions[0].suppressed_reason.as_deref(),
        Some("kill_switch_active")
    );

    // Disengage kill switch -> dispatches
    state.kill_switch.set_engaged(false);
    let ok_rep = evaluate_notification_rules_with_transport(&state, ctx, &tracker, Some(&mock))
        .await
        .unwrap();
    assert!(!ok_rep.kill_switch_active);
    assert_eq!(ok_rep.deliveries.len(), 1);
    assert!(ok_rep.deliveries[0].ok);

    // xMatters recipient hydration when REST credentials are configured
    {
        let mut s = state.settings.lock().unwrap();
        s.custom_fields.insert(
            "xmatters_base_url".into(),
            "https://acme.xmatters.example.com".into(),
        );
        s.custom_fields
            .insert("xmatters_enabled".into(), "true".into());
        let mut sec = state.secrets.lock().unwrap();
        sec.insert("xmatters_api_key".into(), "mock-xm-key".into());
        sec.insert("xmatters_api_secret".into(), "mock-xm-sec".into());
    }
    let recips = list_xmatters_recipients_with_transport(&state, Some("SOC".into()), Some(&mock))
        .await
        .unwrap();
    assert!(recips.ok);
    assert_eq!(recips.recipients.len(), 2);
}
