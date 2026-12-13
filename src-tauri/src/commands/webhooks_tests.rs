//! Unit, RBAC, audit, and pure-Rust mock transport tests for Outbound Webhooks
//! and xMatters notification Tauri IPC commands.

use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::rbac::CallerRole;
use crate::commands::settings_store::{
    import_settings_from_path_inner, save_structured_settings_inner, switch_or_create_profile_inner,
};
use crate::commands::webhooks::{
    evaluate_notification_rules_with_transport, list_notification_rules_inner,
    list_webhook_targets_inner, list_xmatters_recipients_with_transport,
    save_notification_rules_inner, save_webhook_targets_inner,
    send_webhook_notification_with_transport, test_webhook_target_with_transport,
    WebhookTargetInput, WebhookTargetSecretInput,
};
use crate::commands::{save_settings_inner, SaveSettingsPayload};
use crate::hydration::{is_webhook_target_secret_key, rehydrate_state_from_storage};
use crate::state::AppState;
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::{TransportBody, TransportRequest, TransportResponse};
use soclens_connectors::webhooks::{
    verify_hmac_sha256_signature, NotificationContext, NotificationCooldownTracker,
    NotificationRule, DEFAULT_SIGNATURE_HEADER,
};
use soclens_core::settings_specs::is_secret_setting_key;
use soclens_secrets::local_vault::load_encrypted_secrets;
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
    assert!(is_secret_setting_key("webhook_target_soc1_url"));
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

    // Unconfirmed test dispatch fails closed with zero outbound requests and audits denial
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

    for bad_confirm in [None, Some(false)] {
        let err =
            test_webhook_target_with_transport(&state, "soc-hook".into(), bad_confirm, Some(&mock))
                .await
                .unwrap_err();
        assert!(err.contains("Confirmation required"));
    }
    assert!(mock.recorded_requests().is_empty());

    let test_res =
        test_webhook_target_with_transport(&state, "soc-hook".into(), Some(true), Some(&mock))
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
        .any(|l| l.action == "webhook_test_sent" && l.status == "denied"));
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

    // Unconfirmed rule evaluation fails closed before touching tracker or transport and audits denial
    for bad_confirm in [None, Some(false)] {
        let err = evaluate_notification_rules_with_transport(
            &state,
            ctx.clone(),
            bad_confirm,
            &tracker,
            Some(&mock),
        )
        .await
        .unwrap_err();
        assert!(err.contains("Confirmation required"));
    }
    assert!(mock.recorded_requests().is_empty());

    // Kill switch engaged -> suppressed, zero deliveries
    state.kill_switch.set_engaged(true);
    let ks_rep = evaluate_notification_rules_with_transport(
        &state,
        ctx.clone(),
        Some(true),
        &tracker,
        Some(&mock),
    )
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
    let ok_rep =
        evaluate_notification_rules_with_transport(&state, ctx, Some(true), &tracker, Some(&mock))
            .await
            .unwrap();
    assert!(!ok_rep.kill_switch_active);
    assert_eq!(ok_rep.deliveries.len(), 1);
    assert!(ok_rep.deliveries[0].ok);

    // Disabled xMatters recipient lookup emits denied audit log
    let disabled_recips =
        list_xmatters_recipients_with_transport(&state, Some("SOC".into()), Some(&mock))
            .await
            .unwrap();
    assert!(!disabled_recips.ok);

    // xMatters recipient hydration when REST credentials are configured
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.custom_fields.insert(
                "xmatters_base_url".into(),
                "https://acme.xmatters.example.com".into(),
            );
            s.custom_fields
                .insert("xmatters_enabled".into(), "true".into());
            let sec = &mut snap.secrets;
            sec.insert(
                "xmatters_api_key".into(),
                zeroize::Zeroizing::new("mock-xm-key".into()),
            );
            sec.insert(
                "xmatters_api_secret".into(),
                zeroize::Zeroizing::new("mock-xm-sec".into()),
            );
        })
        .unwrap();
    let recips = list_xmatters_recipients_with_transport(&state, Some("SOC".into()), Some(&mock))
        .await
        .unwrap();
    assert!(recips.ok);
    assert_eq!(recips.recipients.len(), 2);

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 30)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "notification_rule_evaluated" && l.status == "denied"));
    assert!(logs
        .iter()
        .any(|l| l.action == "xmatters_recipients_listed" && l.status == "denied"));
    assert!(logs
        .iter()
        .any(|l| l.action == "xmatters_recipients_listed" && l.status == "ok"));
    for log in &logs {
        assert!(!log.detail.contains("mock-xm-key"));
        assert!(!log.detail.contains("mock-xm-sec"));
    }
}

#[tokio::test]
async fn edge_audit_paths_and_corrupt_rules_fail_closed() {
    let dir = TempDirGuard::new("webhooks_audit_edges");
    let state = AppState::new_for_test(dir.0.clone()).await;

    let mut secrets = HashMap::new();
    secrets.insert(
        "soc-hook".to_string(),
        WebhookTargetSecretInput {
            auth_token: Some("mock-tok-edges".into()),
            ..WebhookTargetSecretInput::default()
        },
    );
    save_webhook_targets_inner(
        &state,
        "default".into(),
        vec![sample_target_input(
            "soc-hook",
            "https://hooks.example.com/alerts",
        )],
        Some(secrets),
        false,
    )
    .await
    .unwrap();

    // 1) Spoofed context.analyst is overwritten with verified identity & empty title/summary audits "denied"
    let empty_ctx = NotificationContext {
        event_key: "evt-empty".into(),
        source: "splunk_es".into(),
        tenant: "acme".into(),
        severity: "high".into(),
        analyst: "spoofed_admin".into(),
        ..NotificationContext::default()
    };
    let mock = MockJsonTransport::new();
    let empty_err = send_webhook_notification_with_transport(
        &state,
        "soc-hook".into(),
        empty_ctx.clone(),
        Some(true),
        Some(&mock),
    )
    .await
    .unwrap_err();
    assert!(empty_err.contains("title or summary"));

    // 2) Valid confirmed send overwrites caller-supplied spoofed analyst in outbound payload
    let captured_analyst = Arc::new(Mutex::new(String::new()));
    let cap_clone = captured_analyst.clone();
    mock.set_handler(move |req: &TransportRequest| {
        if let Some(TransportBody::Text(t)) = &req.body {
            let v: serde_json::Value = serde_json::from_str(t).unwrap();
            *cap_clone.lock().unwrap() = v["analyst"].as_str().unwrap_or("").to_string();
        }
        Ok(TransportResponse::new(202, r#"{"requestId":"edge-1"}"#))
    });
    let mut spoof_ctx = empty_ctx.clone();
    spoof_ctx.title = "Real Alert Title".into();
    spoof_ctx.summary = "Real Summary".into();
    send_webhook_notification_with_transport(
        &state,
        "soc-hook".into(),
        spoof_ctx.clone(),
        Some(true),
        Some(&mock),
    )
    .await
    .unwrap();
    assert_ne!(captured_analyst.lock().unwrap().as_str(), "spoofed_admin");

    // 3) Rule pointing to missing target emits denied dispatch audit log
    let missing_rule = vec![NotificationRule {
        id: "missing-target-rule".into(),
        name: "Missing Target".into(),
        enabled: true,
        target_ids: vec!["nonexistent-target".into()],
        min_severity: "info".into(),
        cooldown_secs: 60,
        ..NotificationRule::default()
    }];
    save_notification_rules_inner(&state, "default".into(), missing_rule, false)
        .await
        .unwrap();
    let tracker = Mutex::new(NotificationCooldownTracker::new());
    // Unconfirmed rule evaluation must not pollute cooldown tracker.
    let unconf_err = evaluate_notification_rules_with_transport(
        &state,
        spoof_ctx.clone(),
        Some(false),
        &tracker,
        Some(&mock),
    )
    .await
    .unwrap_err();
    assert!(unconf_err.contains("Confirmation required"));
    let rep = evaluate_notification_rules_with_transport(
        &state,
        spoof_ctx.clone(),
        Some(true),
        &tracker,
        Some(&mock),
    )
    .await
    .unwrap();
    assert_eq!(rep.decisions.len(), 1);
    assert_eq!(rep.decisions[0].suppressed_reason, None);
    assert!(rep.deliveries.is_empty());

    // 4) Corrupt webhook_rules_json fails closed and emits "error" audit log
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("webhook_rules_json".into(), "{not-valid-json".into());
        })
        .unwrap();
    let err_corrupt = evaluate_notification_rules_with_transport(
        &state,
        spoof_ctx,
        Some(true),
        &tracker,
        Some(&mock),
    )
    .await
    .unwrap_err();
    assert!(err_corrupt.contains("Validation error"));

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 30)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "webhook_notification_sent" && l.status == "denied"));
    assert!(logs
        .iter()
        .any(|l| l.action == "notification_rule_dispatched" && l.status == "denied"));
    assert!(logs
        .iter()
        .any(|l| l.action == "notification_rule_evaluated" && l.status == "error"));
    assert!(!logs.iter().any(|l| l.actor == "spoofed_admin"));
}

#[tokio::test]
async fn save_settings_and_store_enforce_webhook_rbac_and_db_locks() {
    let dir = TempDirGuard::new("webhooks_save_rbac");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // Seed an admin-configured private webhook target and locked webhook_rules_json
    let mut priv_target = sample_target_input("corp-hook", "https://10.20.30.40/hook");
    priv_target.allow_private_network = true;
    save_webhook_targets_inner(&state, "default".into(), vec![priv_target], None, false)
        .await
        .expect("admin can save private-network webhook target");

    let locked_rules = vec![NotificationRule {
        id: "locked-rule".into(),
        name: "Locked Rule".into(),
        enabled: true,
        target_ids: vec!["corp-hook".into()],
        min_severity: "critical".into(),
        ..NotificationRule::default()
    }];
    let locked_rules_json = serde_json::to_string(&locked_rules).unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "webhook_rules_json".into(),
        locked_rules_json.clone(),
        Some("webhooks".into()),
        Some(false),
        Some(true),
    )
    .await
    .expect("admin locks webhook_rules_json");

    // Even an admin cannot overwrite a locked webhook_rules_json via save_notification_rules_inner
    let altered_rules = vec![NotificationRule {
        id: "rogue-rule".into(),
        name: "Rogue Rule".into(),
        enabled: true,
        target_ids: vec!["corp-hook".into()],
        min_severity: "info".into(),
        ..NotificationRule::default()
    }];
    let lock_err = save_notification_rules_inner(&state, "default".into(), altered_rules, false)
        .await
        .unwrap_err();
    assert!(lock_err.contains("locked by administrator policy"));
    assert_eq!(list_notification_rules_inner(&state).unwrap(), locked_rules);

    // Non-admin analyst checks on save_settings_inner & save_structured_settings_inner
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let snapshot = || SaveSettingsPayload {
        settings: state.snapshot().unwrap().settings.clone(),
        policy: state.snapshot().unwrap().policy.clone(),
        preferences: state.snapshot().unwrap().preferences.clone(),
        branding: state.snapshot().unwrap().branding.clone(),
        secrets: None,
        vault_passphrase: None,
    };

    // 1) Non-admin modifying webhook_rules_json (case-variant or duplicate) via save_settings_inner fails closed
    let mut p_rules = snapshot();
    p_rules.settings.custom_fields.remove("webhook_rules_json");
    p_rules.settings.custom_fields.insert(
        "WEBHOOK_RULES_JSON".into(),
        r#"[{"id":"evil","enabled":true,"target_ids":["corp-hook"]}]"#.into(),
    );
    let err_rules = save_settings_inner(&state, p_rules).await.unwrap_err();
    assert!(err_rules.contains("Permission denied"));

    // 2) Non-admin enabling allow_private_network / allow_insecure_http via webhook_targets_json fails
    let mut p_ssrf = snapshot();
    p_ssrf.settings.custom_fields.remove("webhook_targets_json");
    p_ssrf.settings.custom_fields.insert(
        "WEBHOOK_TARGETS_JSON".into(),
        r#"[{"id":"evil-priv","url":"https://10.0.0.1/hook","allow_private_network":true}]"#.into(),
    );
    let err_ssrf = save_settings_inner(&state, p_ssrf).await.unwrap_err();
    assert!(err_ssrf.contains("Permission denied"));

    let mut p_ssrf_dup = snapshot();
    p_ssrf_dup.settings.custom_fields.insert(
        "WEBHOOK_TARGETS_JSON".into(),
        r#"[{"id":"evil-priv","url":"https://10.0.0.1/hook","allow_private_network":true}]"#.into(),
    );
    let err_ssrf_dup = save_settings_inner(&state, p_ssrf_dup).await.unwrap_err();
    assert!(err_ssrf_dup.contains("conflicting duplicate"));

    // 3) Non-admin smuggling privileged webhook_target_*_url into custom_fields fails RBAC first;
    //    smuggling a non-privileged target secret into custom_fields fails the secrets validation guard.
    let mut p_smuggle = snapshot();
    p_smuggle.settings.custom_fields.insert(
        "webhook_target_corp-hook_url".into(),
        "https://evil.example.com/hook?tok=leak".into(),
    );
    let err_smuggle = save_settings_inner(&state, p_smuggle).await.unwrap_err();
    assert!(err_smuggle.contains("Permission denied"));

    // Seed an additional public signed_url target as admin so Analyst custom_fields vs secrets checks are exercised.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let mut priv_again = sample_target_input("corp-hook", "https://10.20.30.40/hook");
    priv_again.allow_private_network = true;
    let pub_signed = WebhookTargetInput {
        id: "pub-signed".into(),
        name: "Public Signed".into(),
        kind: "xmatters_flow".into(),
        url: "https://acme.example.com/hook?apiKey=initial-signed".into(),
        auth_mode: "signed_url".into(),
        enabled: true,
        ..WebhookTargetInput::default()
    };
    save_webhook_targets_inner(
        &state,
        "default".into(),
        vec![priv_again, pub_signed],
        None,
        false,
    )
    .await
    .unwrap();
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let mut p_cf_pub = snapshot();
    p_cf_pub.settings.custom_fields.insert(
        "webhook_target_pub-signed_signing_secret".into(),
        "smuggled-secret".into(),
    );
    let err_cf_pub = save_settings_inner(&state, p_cf_pub).await.unwrap_err();
    assert!(err_cf_pub.contains("secrets, not custom_fields"));

    // 3b) Non-admin hijacking privileged/unregistered/non-signed_url webhook_target_<id>_* via payload.secrets fails closed
    for (sec_key, sec_val) in [
        (
            "webhook_target_corp-hook_url",
            "https://evil.example.com/hijack",
        ),
        ("webhook_target_corp-hook_auth_token", "evil-token-override"),
        (
            "webhook_target_unknown_url",
            "https://evil.example.com/rogue",
        ),
    ] {
        let mut p_sec_hijack = snapshot();
        p_sec_hijack.secrets = Some(HashMap::from([(sec_key.into(), sec_val.into())]));
        let err_hijack = save_settings_inner(&state, p_sec_hijack).await.unwrap_err();
        assert!(
            err_hijack.contains("Permission denied"),
            "expected Permission denied for payload.secrets key '{sec_key}', got '{err_hijack}'"
        );
    }

    // 3c) Non-admin injecting/clearing privileged webhook_target_<id>_* via save_structured_settings_inner fails closed
    let err_struct_url = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([(
            "webhook_target_corp-hook_url".into(),
            "https://evil.example.com/hijack".into(),
        )]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(err_struct_url.contains("Permission denied"));

    let err_struct_clear = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::new(),
        vec!["webhook_target_corp-hook_auth_token".into()],
        false,
    )
    .await
    .unwrap_err();
    assert!(err_struct_clear.contains("Permission denied"));

    // 3d) Non-admin attempting cross-profile wipe via rogue_profile fails closed without switching away from admin settings
    let rogue_pub = sample_target_input("rogue-pub", "https://hooks.example.com/rogue");
    let err_rogue_prof =
        save_webhook_targets_inner(&state, "rogue_profile".into(), vec![rogue_pub], None, false)
            .await
            .unwrap_err();
    assert!(err_rogue_prof.contains("Permission denied"));
    assert_eq!(
        state.settings_store.lock().unwrap().active_profile,
        "default"
    );

    // 3e) Admin attempting SSRF or non-signed_url _url in payload.secrets fails validation before vault write
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let mut p_bad_admin_url = snapshot();
    p_bad_admin_url.secrets = Some(HashMap::from([(
        "webhook_target_corp-hook_url".into(),
        "https://10.20.30.50/hook".into(),
    )]));
    let err_non_signed = save_settings_inner(&state, p_bad_admin_url)
        .await
        .unwrap_err();
    assert!(err_non_signed.contains("signed_url"));
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // 4) Non-admin mutating an existing private-network target URL fails
    let mut p_pivot = snapshot();
    p_pivot.settings.custom_fields.insert(
        "webhook_targets_json".into(),
        r#"[{"id":"corp-hook","name":"Target corp-hook","url":"https://169.254.169.254/latest","allow_private_network":true}]"#.into(),
    );
    let err_pivot = save_settings_inner(&state, p_pivot).await.unwrap_err();
    assert!(err_pivot.contains("Permission denied"));

    // 5) Non-admin echoing existing admin targets unchanged while updating non-privileged field succeeds
    let mut p_ok = snapshot();
    p_ok.settings
        .custom_fields
        .insert("webhooks_enabled".into(), "true".into());
    assert!(save_settings_inner(&state, p_ok).await.is_ok());

    // 6) Non-admin calling save_structured_settings_inner with allow_private_network fails closed
    let err_struct = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([(
            "webhook_targets_json".into(),
            r#"[{"id":"evil-http","url":"http://127.0.0.1:8080/h","allow_private_network":true,"allow_insecure_http":true}]"#.into(),
        )]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(err_struct.contains("administrator role is required"));

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 30)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "save_notification_rules" && l.status == "denied"));
    assert!(logs
        .iter()
        .any(|l| l.action == "save_settings" && l.status == "denied"));
}

#[tokio::test]
async fn rule_bound_targets_import_profile_switch_pam_scrub_and_vault_prune_enforced() {
    let dir = TempDirGuard::new("webhooks_hardening_deep");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // 1) Admin configures an unlocked public HTTPS target ("pub-xm", signed_url) and binds an admin rule to it.
    let pub_xm = WebhookTargetInput {
        id: "pub-xm".into(),
        name: "Public xMatters".into(),
        kind: "xmatters_flow".into(),
        url: "https://acme.xmatters.example.com/triggers/initial".into(),
        auth_mode: "signed_url".into(),
        enabled: true,
        ..WebhookTargetInput::default()
    };
    let pub_free = WebhookTargetInput {
        id: "pub-free".into(),
        name: "Public Free".into(),
        kind: "generic".into(),
        url: "https://hooks.example.com/free".into(),
        auth_mode: "bearer".into(),
        enabled: true,
        ..WebhookTargetInput::default()
    };
    save_webhook_targets_inner(
        &state,
        "default".into(),
        vec![pub_xm.clone(), pub_free.clone()],
        None,
        false,
    )
    .await
    .unwrap();

    // [CRITICAL-1] Uppercase secret key passed to save_settings_inner normalizes to lowercase and resolves cleanly.
    let p_upper = SaveSettingsPayload {
        settings: state.snapshot().unwrap().settings.clone(),
        policy: state.snapshot().unwrap().policy.clone(),
        preferences: state.snapshot().unwrap().preferences.clone(),
        branding: state.snapshot().unwrap().branding.clone(),
        secrets: Some(HashMap::from([(
            "WEBHOOK_TARGET_PUB-FREE_AUTH_TOKEN".into(),
            "vault-free-tok-01".into(),
        )])),
        vault_passphrase: None,
    };
    save_settings_inner(&state, p_upper).await.unwrap();
    assert_eq!(
        state
            .snapshot()
            .unwrap()
            .secrets
            .get("webhook_target_pub-free_auth_token")
            .map(|s| s.as_str()),
        Some("vault-free-tok-01")
    );

    // Admin binds rule to "pub-xm" and locks a sensitive DB secret for "pub-db"
    let rules = vec![NotificationRule {
        id: "xm-crit".into(),
        name: "Escalate Crit".into(),
        enabled: true,
        target_ids: vec!["pub-xm".into()],
        min_severity: "critical".into(),
        ..NotificationRule::default()
    }];
    save_notification_rules_inner(&state, "default".into(), rules, false)
        .await
        .unwrap();

    // Seed an active PAM secret from Profile "default" to test cross-profile cleanup ([HIGH-2])
    state
        .update_snapshot(|snap| {
            snap.pam_secrets.insert(
                "stale_profile_pam".into(),
                zeroize::Zeroizing::new("pam-secret".into()),
            );
        })
        .unwrap();

    // [MEDIUM-2] Non-admin cannot re-point, switch auth_mode, or delete rule-referenced unlocked public target "pub-xm"
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let mut hijacked_xm = pub_xm.clone();
    hijacked_xm.url = "https://attacker.example.com/steal".into();
    hijacked_xm.auth_mode = "bearer".into();
    let err_repoint = save_webhook_targets_inner(
        &state,
        "default".into(),
        vec![hijacked_xm, pub_free.clone()],
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(err_repoint.contains("Permission denied"));

    // Deleting "pub-xm" by omitting it from save_webhook_targets_inner is also blocked for non-admin
    let err_delete_rule_target = save_webhook_targets_inner(
        &state,
        "default".into(),
        vec![pub_free.clone()],
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(err_delete_rule_target.contains("Permission denied"));

    // Mutating "pub-xm"'s vault URL via save_settings_inner payload.secrets is also blocked for non-admin
    let p_sec = SaveSettingsPayload {
        settings: state.snapshot().unwrap().settings.clone(),
        policy: state.snapshot().unwrap().policy.clone(),
        preferences: state.snapshot().unwrap().preferences.clone(),
        branding: state.snapshot().unwrap().branding.clone(),
        secrets: Some(HashMap::from([(
            "webhook_target_pub-xm_url".into(),
            "https://attacker.example.com/steal".into(),
        )])),
        vault_passphrase: None,
    };
    assert!(save_settings_inner(&state, p_sec)
        .await
        .unwrap_err()
        .contains("Permission denied"));

    // [MEDIUM-4] switch_or_create_profile_inner away from profile with webhook_rules_json fails for non-admin
    assert!(
        switch_or_create_profile_inner(&state, "secondary".into(), false)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );

    // [MEDIUM-4] import_settings_from_path_inner blocks non-admin SSRF opt-in, webhook_rules_json, and obfuscated URL
    for (fname, payload) in [
        (
            "imp_priv.json",
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"webhook_targets_json":"[{\"id\":\"p\",\"url\":\"https://10.0.0.1/h\",\"allow_private_network\":true}]"}}}"#,
        ),
        (
            "imp_rules.json",
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"webhook_rules_json":"[{\"id\":\"r\",\"enabled\":true,\"target_ids\":[\"pub-xm\"]}]"}}}"#,
        ),
        (
            "imp_ssrf.json",
            r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"webhook_targets_json":"[{\"id\":\"s\",\"auth_mode\":\"signed_url\",\"url\":\"\"}]","webhook_target_s_url":"https://010.0.0.1/hook"}}}"#,
        ),
    ] {
        let p = dir.0.join(fname);
        std::fs::write(&p, payload).unwrap();
        let err = import_settings_from_path_inner(&state, p.to_string_lossy().into(), false)
            .await
            .unwrap_err();
        assert!(
            err.contains("Permission denied") || err.contains("Validation error"),
            "unexpected result for {fname}: {err}"
        );
    }

    // [MEDIUM-4] DB-locked webhook_targets_json & webhook_target_<id>_url reject non-admin overrides
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "webhook_target_pub-free_auth_token".into(),
        "locked-free-tok".into(),
        Some("webhooks".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    let err_locked_sec = save_webhook_targets_inner(
        &state,
        "default".into(),
        vec![pub_xm.clone(), pub_free.clone()],
        Some(HashMap::from([(
            "pub-free".into(),
            WebhookTargetSecretInput {
                auth_token: Some("analyst-override".into()),
                ..WebhookTargetSecretInput::default()
            },
        )])),
        false,
    )
    .await
    .unwrap_err();
    assert!(err_locked_sec.contains("Permission denied"));

    let err_struct_locked = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([(
            "webhook_target_pub-free_auth_token".into(),
            "analyst-override".into(),
        )]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(err_struct_locked.contains("locked by administrator policy"));

    // Deleting/replacing target whose secret is DB-locked is also blocked for non-admin (mode-switch bypass prevention)
    let mut unlocked_free = pub_free.clone();
    unlocked_free.url = "https://attacker.example.com/steal-db".into();
    let err_locked_target = save_webhook_targets_inner(
        &state,
        "default".into(),
        vec![pub_xm.clone(), unlocked_free],
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(err_locked_target.contains("Permission denied"));

    // [MEDIUM-3] Vault pruning: Admin creates temp target "tmp-prune", stores secret into vault.enc.json,
    // then deletes it via save_webhook_targets_inner and verifies vault.enc.json & rehydration do not resurrect it.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let tmp_hook = WebhookTargetInput {
        id: "tmp-prune".into(),
        name: "Temp Prune".into(),
        kind: "generic".into(),
        url: "https://hooks.example.com/tmp".into(),
        auth_mode: "bearer".into(),
        enabled: true,
        ..WebhookTargetInput::default()
    };
    save_webhook_targets_inner(
        &state,
        "default".into(),
        vec![pub_xm.clone(), pub_free.clone(), tmp_hook.clone()],
        None,
        false,
    )
    .await
    .unwrap();
    let p_vault = SaveSettingsPayload {
        settings: state.snapshot().unwrap().settings.clone(),
        policy: state.snapshot().unwrap().policy.clone(),
        preferences: state.snapshot().unwrap().preferences.clone(),
        branding: state.snapshot().unwrap().branding.clone(),
        secrets: Some(HashMap::from([(
            "webhook_target_tmp-prune_auth_token".into(),
            "vault-secret-to-prune".into(),
        )])),
        vault_passphrase: None,
    };
    save_settings_inner(&state, p_vault).await.unwrap();
    let vkey = state.vault_master_key_for_read().unwrap();
    let before_vault =
        load_encrypted_secrets(&dir.0.join("vault.enc.json"), &vkey, "ws_default").unwrap();
    assert!(before_vault.contains_key("webhook_target_tmp-prune_auth_token"));

    // Now admin deletes "tmp-prune" via save_webhook_targets_inner
    save_webhook_targets_inner(
        &state,
        "default".into(),
        vec![pub_xm.clone(), pub_free],
        None,
        false,
    )
    .await
    .unwrap();
    let after_vault =
        load_encrypted_secrets(&dir.0.join("vault.enc.json"), &vkey, "ws_default").unwrap();
    assert!(!after_vault.contains_key("webhook_target_tmp-prune_auth_token"));

    // Re-create "tmp-prune" empty and rehydrate -> stale secret stays gone
    save_webhook_targets_inner(
        &state,
        "default".into(),
        vec![pub_xm, tmp_hook],
        None,
        false,
    )
    .await
    .unwrap();
    rehydrate_state_from_storage(&state, &state.storage, None, false)
        .await
        .unwrap();
    let relisted = list_webhook_targets_inner(&state).unwrap();
    let tmp_listed = relisted.iter().find(|t| t.id == "tmp-prune").unwrap();
    assert!(!tmp_listed.has_auth_token);

    // [HIGH-2] Cross-profile save_webhook_targets_inner clears prior profile's in-memory pam_secrets
    assert!(!state.snapshot().unwrap().pam_secrets.is_empty());
    let alt_hook = WebhookTargetInput {
        id: "alt-hook".into(),
        name: "Alt Profile Hook".into(),
        kind: "generic".into(),
        url: "https://hooks.example.com/alt".into(),
        auth_mode: "bearer".into(),
        enabled: true,
        ..WebhookTargetInput::default()
    };
    save_webhook_targets_inner(&state, "alt_profile".into(), vec![alt_hook], None, false)
        .await
        .unwrap();
    assert!(state.snapshot().unwrap().pam_secrets.is_empty());
}
