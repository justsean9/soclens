use crate::commands::closeout_alert_inner;
use crate::commands::connectors::test_connector_health_mode_inner;
use crate::commands::queue_v2::{
    add_alert_note_inner, bulk_closeout_alerts_inner, delete_custom_provider_inner,
    execute_provider_action_inner, fetch_alert_notes_inner, find_similar_alerts_inner,
    import_alert_payload_inner, list_alert_providers_inner, refine_closeout_note_inner,
    resolve_custom_provider_secret, run_alert_ai_triage_inner, save_custom_provider_inner,
};
use crate::commands::settings_store::{
    get_ui_prefs_inner, save_queue_ui_prefs_inner, save_ui_prefs_inner,
    save_workspace_ui_state_inner,
};
use crate::state::{apply_profile_to_runtime, AppState};
use soclens_connectors::splunk::parse_reviewstatuses_payload;
use soclens_core::{
    AiTriageAssessment, AlertNote, AlertQueueItem, AlertSource, AppPreferences, ConnectorSettings,
    CustomProviderConfig, CustomProviderFieldMap,
};
use soclens_storage::{admin_settings_repo, audit_repo, knowledge_repo, queue_repo};
use std::collections::HashMap;
use std::path::PathBuf;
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

fn custom_cfg(id: &str, poll_url: &str) -> CustomProviderConfig {
    let field_map = CustomProviderFieldMap {
        external_id: "GUID".into(),
        title: "subject".into(),
        severity: "severity".into(),
        tenant_id: "cluster".into(),
        sender: "sender".into(),
        recipients: "recipient".into(),
        subject: "subject".into(),
        summary: "threatsInfoMap.0.threat".into(),
        ..Default::default()
    };
    CustomProviderConfig {
        id: id.into(),
        display_name: "Proofpoint TAP".into(),
        short_badge: "PP-TAP".into(),
        category: "email_security".into(),
        ui_card_type: "email_security".into(),
        accent_color: "amber".into(),
        poll_url: poll_url.into(),
        auth_header: "Authorization".into(),
        items_path: "messagesBlocked".into(),
        field_map,
        ..Default::default()
    }
}

async fn import_one(
    state: &AppState,
    raw: &str,
    hint: Option<&str>,
    prov: Option<&str>,
    tenant: Option<&str>,
    triage: bool,
) -> AlertQueueItem {
    let items = import_alert_payload_inner(
        state,
        raw.into(),
        hint.map(str::to_string),
        prov.map(str::to_string),
        tenant.map(str::to_string),
        Some(triage),
    )
    .await
    .unwrap();
    assert_eq!(items.len(), 1);
    items.into_iter().next().unwrap()
}

#[tokio::test]
async fn import_triage_closeout_and_teach_knowledge_end_to_end() {
    let dir = TempDirGuard::new("qv2_e2e");
    let state = AppState::new_for_test(dir.0.clone()).await;
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("analyst.zero".into());
        })
        .unwrap();
    state.rbac.lock().unwrap().role_override = Some(crate::commands::rbac::CallerRole::Admin);

    let cfg = custom_cfg("custom_mail_gw", "https://tap.example.com/v2/siem/all");
    let desc = save_custom_provider_inner(&state, cfg).await.unwrap();
    assert!(desc.id == "custom_mail_gw" && desc.supports_polling);
    let providers = list_alert_providers_inner(&state).await.unwrap();
    let ids: Vec<&str> = providers.iter().map(|p| p.id.as_str()).collect();
    for want in [
        "checkpoint_harmony_email",
        "knowbe4_phisher",
        "proofpoint_tap",
        "custom_mail_gw",
    ] {
        assert!(ids.contains(&want), "missing provider {want}");
    }

    let eml = "From: Billing <billing@spoof-acme.example>\r\nTo: ap@acme.example\r\nReply-To: wire@external.example\r\nSubject: URGENT Wire\r\nAuthentication-Results: mx.acme.example; spf=fail; dkim=none; dmarc=fail\r\nMessage-ID: <m1@spoof-acme.example>\r\n\r\nWire via https://login-verify.example/auth.";
    let eml_a = import_one(&state, eml, Some("eml"), None, Some("acme-corp"), true).await;
    assert_eq!(
        eml_a.ai_triage.as_ref().map(|t| t.status.as_str()),
        Some("ready")
    );

    let cp_raw = r#"{"responseData":[{"entityId":"cp-ev-1","senderEmail":"ceo@lookalike.example","recipients":["cfo@acme.example"],"subject":"Payroll Update","quarantineStatus":"quarantined","threatType":"Phishing","severity":"high","tenant":"acme-corp"}]}"#;
    let cp_a = import_one(&state, cp_raw, None, None, None, true).await;
    assert_eq!(cp_a.source.as_str(), "checkpoint_harmony_email");

    let kb4_raw = r#"{"data":{"phisherMessages":{"nodes":[{"id":"kb4-1","subject":"Reported Invoice","from":"v@fake.example","reportedBy":"u@acme.example","category":"THREAT","actionStatus":"RECEIVED","severity":"HIGH","headers":[{"header":"X-PHISH-TEST","data":"false"}]}]}}}"#;
    let kb4_a = import_one(&state, kb4_raw, None, None, Some("acme-corp"), false).await;
    assert_eq!(kb4_a.source.as_str(), "knowbe4_phisher");
    let kb4_t = run_alert_ai_triage_inner(&state, kb4_a.id.clone(), Some(true))
        .await
        .unwrap();
    assert!(kb4_t.ai_triage.is_some());

    let pp_raw = r#"{"messagesBlocked":[{"GUID":"pp-99","subject":"Cred Harvest","severity":"critical","cluster":"acme-corp","sender":"phish@bad.example","recipient":"alice@acme.example","threatsInfoMap":[{"threat":"https://harvest.example/login"}]}]}"#;
    let pp_a = import_one(
        &state,
        pp_raw,
        Some("custom_json"),
        Some("custom_mail_gw"),
        None,
        true,
    )
    .await;
    assert_eq!(pp_a.source.as_str(), "custom_mail_gw");

    let (tok_a, tok_b, tok_c) = (
        "super_secret_token_1234567890abcd",
        "secret_tok_abcdef1234567890",
        "prior_tok_9876543210abcdef",
    );
    let refined = refine_closeout_note_inner(
        &state,
        cp_a.id.clone(),
        format!("Found Bearer {tok_a}"),
        "executive".into(),
        "true_positive".into(),
    )
    .await
    .unwrap();
    assert!(!refined.contains(tok_a) && refined.contains("[REDACTED]"));

    let note = format!(
        "Confirmed lookalike.example spoof with Bearer {tok_b}.\nConsider checking other accounts."
    );
    let res = execute_provider_action_inner(
        &state,
        cp_a.id.clone(),
        "close_malicious_keep_quarantined".into(),
        "closed".into(),
        "true_positive".into(),
        note,
        Some(true),
        None,
    )
    .await
    .unwrap();
    assert!(!res.upstream_synced && res.learning_created && res.alert.status == "closed");
    assert!(
        res.alert.closeout_note.contains("[REDACTED]") && !res.alert.closeout_note.contains(tok_b)
    );

    let lrns = knowledge_repo::query_relevant_learnings(&state.pool(), Some("acme-corp"), None)
        .await
        .unwrap();
    let taught = lrns.iter().find(|e| e.source == "queue_closeout").unwrap();
    assert!(
        taught.tenant_id == "acme-corp"
            && !taught.lesson.contains(tok_b)
            && !taught.lesson.contains("Consider checking")
    );

    let bulk_ids = vec![eml_a.id.clone(), pp_a.id.clone()];
    let bulk = bulk_closeout_alerts_inner(&state, bulk_ids, None, None, None, Some(true))
        .await
        .unwrap();
    assert!(bulk.len() == 2 && bulk.iter().all(|r| !r.alert.closeout_note.is_empty()));

    closeout_alert_inner(
        &state,
        kb4_a.id.clone(),
        "closed".into(),
        "threat".into(),
        format!("Bearer {tok_c}"),
    )
    .await
    .unwrap();
    let closed = queue_repo::get_queue_item(&state.pool(), &kb4_a.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        closed.status == "closed"
            && closed.closeout_note.contains("[REDACTED]")
            && !closed.closeout_note.contains(tok_c)
    );

    let audits = audit_repo::list_audit_logs(&state.pool(), 50)
        .await
        .unwrap();
    let acts: Vec<&str> = audits.iter().map(|a| a.action.as_str()).collect();
    for act in [
        "custom_provider_saved",
        "alert_payload_imported",
        "alert_ai_triage",
        "provider_action_executed",
        "bulk_alert_closeout",
        "alert_closeout",
    ] {
        assert!(acts.contains(&act), "Missing audit: {act}");
    }
}

#[tokio::test]
async fn find_similar_alerts_enforces_strict_cross_tenant_isolation() {
    let dir = TempDirGuard::new("qv2_tenant");
    let state = AppState::new_for_test(dir.0.clone()).await;
    let mk = |id, tenant| {
        format!(
            r#"{{"responseData":[{{"entityId":"{id}","senderEmail":"phish@lookalike.example","recipients":["u@acme.example"],"subject":"Q4 Wire","quarantineStatus":"quarantined","threatType":"Phishing","severity":"high","tenant":"{tenant}"}}]}}"#
        )
    };
    let a1 = import_one(&state, &mk("ev-a1", "acme-corp"), None, None, None, false).await;
    let a2 = import_one(&state, &mk("ev-a2", "acme-corp"), None, None, None, false).await;
    let c1 = import_one(
        &state,
        &mk("ev-c1", "contoso-corp"),
        None,
        None,
        None,
        false,
    )
    .await;

    let similar = find_similar_alerts_inner(&state, a1.id.clone())
        .await
        .unwrap();
    assert!(similar.iter().any(|i| i.id == a2.id));
    assert!(!similar.iter().any(|i| i.id == c1.id), "Cross-tenant leak!");
}

#[tokio::test]
async fn negative_security_guards_slug_secret_scope_headers_ssrf_and_db_lock() {
    let dir = TempDirGuard::new("qv2_sec");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // 1. Invalid & reserved slugs
    for slug in [
        "",
        "a",
        "BadSlug",
        "../escape",
        "bad slug",
        "a__b",
        "1lead",
        "splunk_es",
        "demo",
    ] {
        let err = save_custom_provider_inner(&state, custom_cfg(slug, ""))
            .await
            .unwrap_err();
        assert!(err.contains("Validation error"), "Slug '{slug}': {err}");
    }

    // 2. Built-in & non-namespaced auth_secret_key rejected on save AND secret resolution
    for bad_key in [
        "splunk_token",
        "s1_token",
        "s1_api_token",
        "rf_llm_api_key",
        "llm_api_key",
        "checkpoint_email_client_secret",
        "custom_provider_other_vendor_tok",
        "custom_provider_safe_vendor_",
    ] {
        let mut c = custom_cfg("safe_vendor", "https://alerts.example.com/v1");
        c.auth_secret_key = bad_key.into();
        let err = save_custom_provider_inner(&state, c.clone())
            .await
            .unwrap_err();
        assert!(
            err.contains("Validation error"),
            "Secret key '{bad_key}': {err}"
        );
        let secrets = HashMap::from([(bad_key.into(), "vault-secret-val".into())]);
        assert!(resolve_custom_provider_secret(&c, &secrets).is_err());
    }
    let mut ok_sec_cfg = custom_cfg("safe_vendor", "https://alerts.example.com/v1");
    ok_sec_cfg.auth_secret_key = "custom_provider_safe_vendor_token".into();
    let secrets = HashMap::from([(
        "custom_provider_safe_vendor_token".into(),
        "scoped-token".into(),
    )]);
    assert_eq!(
        resolve_custom_provider_secret(&ok_sec_cfg, &secrets)
            .unwrap()
            .as_deref(),
        Some("scoped-token")
    );

    // 3. Forbidden auth_header names & field bounds
    for bad_hdr in [
        "Cookie",
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Proxy-Authorization",
    ] {
        let mut c = custom_cfg("safe_vendor", "");
        c.auth_header = bad_hdr.into();
        assert!(save_custom_provider_inner(&state, c)
            .await
            .unwrap_err()
            .contains("Validation error"));
    }
    let mut long_fm = custom_cfg("safe_vendor", "");
    long_fm.field_map.title = "x".repeat(257);
    assert!(save_custom_provider_inner(&state, long_fm)
        .await
        .unwrap_err()
        .contains("Validation error"));

    // 4. SSRF & trailing-dot & extended non-public IP rejection
    for url in [
        "http://alerts.example.com/v1",
        "https://127.0.0.1/events",
        "https://localhost/events",
        "https://localhost./events",
        "https://metadata./latest",
        "https://169.254.169.254/latest/meta-data",
        "https://0.1.2.3/events",
        "https://198.18.0.1/events",
        "https://240.0.0.1/events",
        "https://[::1]/events",
        "https://[::ffff:127.0.0.1]/events",
        "https://[::127.0.0.1]/events",
        "https://[64:ff9b::127.0.0.1]/events",
        "https://[fec0::1]/events",
        "https://10.0.0.5/events",
        "https://192.168.1.25/events",
        "https://u:p@alerts.example.com/e",
        "https://metadata/latest",
    ] {
        let err = save_custom_provider_inner(&state, custom_cfg("safe_vendor", url))
            .await
            .unwrap_err();
        assert!(err.contains("Validation error"), "URL '{url}': {err}");
    }

    // 5. Live DB admin-lock refresh (NOT relying on stale in-memory cache)
    admin_settings_repo::upsert_admin_controlled_setting(
        &state.pool(),
        Some("default"),
        "custom_alert_providers",
        "[]",
        Some("workspace"),
        Some(false),
        Some(true),
        "secops-admin",
    )
    .await
    .unwrap();
    let lock_err = save_custom_provider_inner(&state, ok_sec_cfg.clone())
        .await
        .unwrap_err();
    assert!(lock_err.contains("Permission denied"));

    admin_settings_repo::delete_admin_controlled_setting(
        &state.pool(),
        Some("default"),
        "custom_alert_providers",
    )
    .await
    .unwrap();
    save_custom_provider_inner(&state, ok_sec_cfg)
        .await
        .unwrap();
    delete_custom_provider_inner(&state, "safe_vendor".into())
        .await
        .unwrap();

    // 6. Oversized import payload (> 2 MiB) & merged ui_prefs > 64 KiB cap & preservation
    let huge = "A".repeat(2 * 1024 * 1024 + 1);
    let sz_err = import_alert_payload_inner(&state, huge, None, None, None, Some(false))
        .await
        .unwrap_err();
    assert!(sz_err.contains("2 MiB"));

    save_ui_prefs_inner(&state, "midnight".into(), Some(1.1), Some(1.05))
        .await
        .unwrap();
    let merged = save_queue_ui_prefs_inner(
        &state,
        serde_json::json!({ "density": "compact", "autoTriage": true }),
    )
    .await
    .unwrap();
    assert_eq!(merged["analyst_theme"], "midnight");
    assert_eq!(merged["queue_prefs"]["density"], "compact");

    save_ui_prefs_inner(&state, "slate".into(), Some(1.0), Some(1.0))
        .await
        .unwrap();
    let after = get_ui_prefs_inner(&state).await.unwrap();
    assert_eq!(after["analyst_theme"], "slate");
    assert_eq!(after["queue_prefs"]["density"], "compact");
    assert_eq!(after["queue_prefs"]["autoTriage"], true);

    save_queue_ui_prefs_inner(&state, serde_json::json!({ "pad1": "a".repeat(40 * 1024) }))
        .await
        .unwrap();
    let merge_cap_err =
        save_queue_ui_prefs_inner(&state, serde_json::json!({ "pad2": "b".repeat(40 * 1024) }))
            .await
            .unwrap_err();
    assert!(merge_cap_err.contains("64 KiB"));

    // 7. save_workspace_ui_state_inner: validation, section-merge, preservation, and 64 KiB cap
    let non_obj_err = save_workspace_ui_state_inner(&state, serde_json::json!(["bad"]))
        .await
        .unwrap_err();
    assert!(non_obj_err.contains("JSON object"));

    let huge_ws_err = save_workspace_ui_state_inner(
        &state,
        serde_json::json!({ "chat": { "blob": "x".repeat(65 * 1024) } }),
    )
    .await
    .unwrap_err();
    assert!(huge_ws_err.contains("64 KiB"));

    // Clear large pad1 so subsequent workspace_ui_state writes fit under 64 KiB
    save_queue_ui_prefs_inner(&state, serde_json::json!({ "pad1": "" }))
        .await
        .unwrap();

    let ws_1 = save_workspace_ui_state_inner(
        &state,
        serde_json::json!({
            "shell": { "activeView": "free-chat", "activeChannelId": "ch_1" },
            "chat": { "layoutPreset": "4", "sidebarOpen": false }
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        ws_1["workspace_ui_state"]["shell"]["activeView"],
        "free-chat"
    );
    assert_eq!(ws_1["workspace_ui_state"]["chat"]["layoutPreset"], "4");

    // Section-level merge: updating chat.sidebarOpen preserves chat.layoutPreset and shell.*
    let ws_2 = save_workspace_ui_state_inner(
        &state,
        serde_json::json!({
            "chat": { "sidebarOpen": true },
            "swarm": { "chatSplitPct": 42 },
            "tools": { "activeTab": "osint" }
        }),
    )
    .await
    .unwrap();
    assert_eq!(ws_2["workspace_ui_state"]["chat"]["layoutPreset"], "4");
    assert_eq!(ws_2["workspace_ui_state"]["chat"]["sidebarOpen"], true);
    assert_eq!(
        ws_2["workspace_ui_state"]["shell"]["activeChannelId"],
        "ch_1"
    );
    assert_eq!(
        ws_2["workspace_ui_state"]["swarm"]["chatSplitPct"].as_f64(),
        Some(42.0)
    );
    // Obsolete tools.activeTab is stripped on persist per Adaline redesign contract.
    assert!(ws_2["workspace_ui_state"]["tools"]["activeTab"].is_null());

    // Preserved across save_ui_prefs_inner
    save_ui_prefs_inner(&state, "midnight".into(), Some(1.0), Some(1.0))
        .await
        .unwrap();
    let after_ws = get_ui_prefs_inner(&state).await.unwrap();
    assert_eq!(after_ws["analyst_theme"], "midnight");
    assert_eq!(after_ws["workspace_ui_state"]["chat"]["layoutPreset"], "4");
    assert_eq!(
        after_ws["workspace_ui_state"]["swarm"]["chatSplitPct"].as_f64(),
        Some(42.0)
    );
    assert!(after_ws["workspace_ui_state"]["tools"]["activeTab"].is_null());
}

#[tokio::test]
async fn destructive_action_confirmation_and_bulk_downgrade_guards() {
    let dir = TempDirGuard::new("qv2_destr");
    let state = AppState::new_for_test(dir.0.clone()).await;

    let cp_raw = r#"{"responseData":[{"entityId":"cp-destr-1","senderEmail":"sender@partner.example","recipients":["u@acme.example"],"subject":"Newsletter","quarantineStatus":"quarantined","threatType":"Spam","severity":"medium","tenant":"acme-corp"}]}"#;
    let alert = import_one(&state, cp_raw, None, None, None, false).await;

    // 1. Unconfirmed destructive actions fail closed (both action_id and extra_params flags)
    for (act, extra) in [
        ("restore", None),
        ("close_threat_phishrip", None),
        (
            "close_threat",
            Some(serde_json::json!({ "run_phishrip": true })),
        ),
    ] {
        let err = execute_provider_action_inner(
            &state,
            alert.id.clone(),
            act.into(),
            "closed".into(),
            "false_positive".into(),
            "test".into(),
            Some(false),
            extra,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("explicit confirmation"),
            "Action '{act}' not blocked: {err}"
        );
    }
    let audits = audit_repo::list_audit_logs(&state.pool(), 20)
        .await
        .unwrap();
    assert!(audits
        .iter()
        .any(|a| a.action == "destructive_action_blocked"));

    // 2. Confirmed destructive action succeeds locally when Check Point creds are unset
    let ok = execute_provider_action_inner(
        &state,
        alert.id.clone(),
        "restore".into(),
        "closed".into(),
        "false_positive".into(),
        "Verified false positive".into(),
        Some(false),
        Some(serde_json::json!({ "confirm_destructive": true })),
    )
    .await
    .unwrap();
    assert_eq!(ok.alert.status, "closed");

    // 3. Bulk closeout NEVER executes destructive AI-recommended action (even if creds exist)
    let cp_raw2 = r#"{"responseData":[{"entityId":"cp-destr-2","senderEmail":"sender@partner.example","recipients":["u2@acme.example"],"subject":"Newsletter 2","quarantineStatus":"quarantined","threatType":"Spam","severity":"medium","tenant":"acme-corp"}]}"#;
    let alert2 = import_one(&state, cp_raw2, None, None, None, false).await;
    queue_repo::update_alert_ai_triage(
        &state.pool(),
        &alert2.id,
        &AiTriageAssessment {
            status: "ready".into(),
            verdict: "false_positive".into(),
            recommended_status: "closed".into(),
            recommended_disposition: "false_positive".into(),
            recommended_action_id: Some("restore".into()),
            draft_closeout_note: "AI draft FP note".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.custom_fields
                .insert("checkpoint_email_client_id".into(), "cid-test".into());
            s.custom_fields
                .insert("checkpoint_email_enabled".into(), "true".into());
            snap.secrets.insert(
                "checkpoint_email_client_secret".into(),
                zeroize::Zeroizing::new("sec-test".into()),
            );
        })
        .unwrap();
    let bulk = bulk_closeout_alerts_inner(
        &state,
        vec![alert2.id.clone()],
        None,
        None,
        None,
        Some(true),
    )
    .await
    .unwrap();
    assert_eq!(bulk.len(), 1);
    assert!(!bulk[0].upstream_synced);
    assert!(bulk[0]
        .upstream_message
        .contains("explicit confirmed 'restore'"));
}

#[tokio::test]
async fn checkpoint_knowbe4_hydration_health_and_lib_registration() {
    let (mut settings, mut secrets, mut prefs) = (
        ConnectorSettings::default(),
        HashMap::new(),
        AppPreferences::default(),
    );
    let profile: HashMap<String, String> = [
        ("checkpoint_email_api_url", "https://cp.example.com"),
        ("checkpoint_email_client_id", "cid-demo"),
        ("checkpoint_email_client_secret", "csec-demo"),
        ("checkpoint_email_enabled", "true"),
        ("knowbe4_phisher_api_url", "https://kb4.example.com/graphql"),
        ("knowbe4_phisher_api_token", "kb4-tok-demo"),
        ("knowbe4_enabled", "true"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();
    apply_profile_to_runtime(&profile, &[], &mut settings, &mut secrets, &mut prefs);
    assert_eq!(
        secrets
            .get("checkpoint_email_client_secret")
            .map(String::as_str),
        Some("csec-demo")
    );
    assert_eq!(
        secrets.get("knowbe4_phisher_api_token").map(String::as_str),
        Some("kb4-tok-demo")
    );

    let dir = TempDirGuard::new("qv2_health");
    let state = AppState::new_for_test(dir.0.clone()).await;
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
    let health = test_connector_health_mode_inner(&state, false)
        .await
        .unwrap();
    assert!(health
        .iter()
        .any(|c| c["id"] == "checkpoint_harmony_email" && c["ok"] == true));
    assert!(health
        .iter()
        .any(|c| c["id"] == "knowbe4_phisher" && c["ok"] == true));

    let lib_src = include_str!("../lib.rs");
    for cmd in [
        "commands::queue_v2::list_alert_providers",
        "commands::queue_v2::save_custom_provider",
        "commands::queue_v2::delete_custom_provider",
        "commands::queue_v2::import_alert_payload",
        "commands::queue_v2::run_alert_ai_triage",
        "commands::queue_v2::refine_closeout_note",
        "commands::queue_v2::execute_provider_action",
        "commands::queue_v2::bulk_closeout_alerts",
        "commands::queue_v2::find_similar_alerts",
        "commands::queue_v2::fetch_alert_notes",
        "commands::queue_v2::add_alert_note",
        "commands::es_workflow::refresh_es_workflow_metadata",
        "commands::settings_store::save_queue_ui_prefs",
        "commands::settings_store::save_workspace_ui_state",
    ] {
        assert!(lib_src.contains(cmd), "Missing invoke_handler entry: {cmd}");
    }
}

#[tokio::test]
async fn add_alert_note_redacts_preserves_status_and_hydrates_es_schema_cache() {
    let dir = TempDirGuard::new("qv2_notes_es");
    let state = AppState::new_for_test(dir.0.clone()).await;
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("analyst.notes".into());
        })
        .unwrap();

    let alert = AlertQueueItem {
        id: "splunk_note_test_1".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: "evt-123@@notable@@time1".into(),
        title: "Custom Status Notable".into(),
        severity: "high".into(),
        status: "6".into(),
        status_label: "CUSTOM - Escalated to Client (Malicious)".into(),
        disposition: "disposition:7".into(),
        disposition_label: "CUSTOM - True Positive (Confirmed Malicious)".into(),
        notes: vec![AlertNote {
            id: "orig_n1".into(),
            text: "Initial synced note".into(),
            title: String::new(),
            author: "es_admin".into(),
            created_at: "2026-12-06T10:00:00Z".into(),
            source: "splunk_mc".into(),
            kind: "note".into(),
        }],
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&state.pool(), &alert)
        .await
        .unwrap();

    // Re-upserting with empty notes preserves notes_json while updating status_label/disposition_label.
    let mut repoll = alert.clone();
    repoll.notes = Vec::new();
    repoll.status = "9".into();
    repoll.status_label = "CUSTOM - Closed (SOC Verified)".into();
    queue_repo::upsert_queue_item(&state.pool(), &repoll)
        .await
        .unwrap();
    let after_repoll = queue_repo::get_queue_item(&state.pool(), &alert.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_repoll.notes.len(), 1);
    assert_eq!(after_repoll.status_label, "CUSTOM - Closed (SOC Verified)");

    // Reject empty and oversized (> 10,000 byte) notes before redaction.
    assert!(add_alert_note_inner(&state, alert.id.clone(), "   ".into())
        .await
        .unwrap_err()
        .contains("cannot be empty"));
    assert!(
        add_alert_note_inner(&state, alert.id.clone(), "x".repeat(10_001))
            .await
            .unwrap_err()
            .contains("10,000")
    );
    // Reject NUL, disallowed control chars, invisible Unicode, and BiDi overrides.
    for bad_note in [
        "bad\0note",
        "bad\x07note",
        "bad\u{200B}note",
        "bad\u{202E}note",
        "bad\u{E0001}note",
    ] {
        assert!(
            add_alert_note_inner(&state, alert.id.clone(), bad_note.into())
                .await
                .is_err(),
            "expected note validation failure for {bad_note:?}"
        );
    }

    // fetch_alert_notes_inner must fail closed when verified analyst identity is missing/empty.
    {
        let prev_rbac = {
            let mut rbac = state.rbac.lock().unwrap();
            let prev = rbac.clone();
            rbac.shared_db_mode = true;
            rbac.db_session_user = None;
            rbac.os_identity.analyst_id = String::new();
            prev
        };
        let err = fetch_alert_notes_inner(&state, alert.id.clone())
            .await
            .unwrap_err();
        assert!(
            err.contains("Permission denied") || err.contains("identity"),
            "unexpected error: {err}"
        );
        *state.rbac.lock().unwrap() = prev_rbac;
    }

    // Add note with secret: redacts secret, appends note, preserves status/disposition/closed_at, audits!
    let secret = ["sk-proj-", "abcdefghijklmnopqrstuvwxyz1234"].concat();
    let res = add_alert_note_inner(
        &state,
        alert.id.clone(),
        format!("Followed up with client; key {secret}"),
    )
    .await
    .unwrap();
    assert_eq!(res.alert.status, "9");
    assert_eq!(res.alert.disposition, "disposition:7");
    assert!(res.alert.closed_at.is_none());
    assert_eq!(res.alert.notes.len(), 2);
    assert!(!res.alert.notes[0].text.contains(&secret));
    assert!(res.alert.notes[0].text.contains("[REDACTED_API_KEY]"));

    let audits = audit_repo::list_audit_logs(&state.pool(), 20)
        .await
        .unwrap();
    let note_aud = audits
        .iter()
        .find(|a| a.action == "alert_note_added")
        .expect("alert_note_added audit");
    assert!(!note_aud.detail.contains(&secret));

    let fetched = fetch_alert_notes_inner(&state, alert.id.clone())
        .await
        .unwrap();
    assert_eq!(fetched.notes.len(), 2);

    // Live EsClosingSchema cache injection into list_alert_providers_inner + invalidation.
    state
        .update_snapshot(|snap| {
            snap.settings.splunk_base_url = "https://splunk.example.test:8089".into();
            snap.secrets.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("demo-splunk-tok".into()),
            );
        })
        .unwrap();
    let schema = parse_reviewstatuses_payload(
        &serde_json::json!({
            "entry": [
                {"name": "5", "content": {"status_type": "notable", "label": "Closed", "end": "1"}},
                {"name": "9", "content": {"status_type": "notable", "label": "CUSTOM - Closed (SOC Verified)", "end": "1"}},
                {"name": "disposition:7", "content": {"status_type": "disposition", "label": "CUSTOM - True Positive (Confirmed Malicious)"}}
            ]
        }),
        "SA-ThreatIntelligence",
    );
    state.set_cached_es_schema("https://splunk.example.test:8089", "", schema);
    let providers = list_alert_providers_inner(&state).await.unwrap();
    let es = providers.iter().find(|p| p.id == "splunk_es").unwrap();
    assert!(es
        .statuses
        .iter()
        .any(|s| s.value == "9" && s.is_closed && s.is_custom));
    assert!(es.dispositions.iter().any(|d| d.value == "disposition:7"));
    let s1 = providers.iter().find(|p| p.id == "sentinel_one").unwrap();
    assert!(!s1.actions.iter().any(|a| a.id == "resolve_and_isolate"));

    state.invalidate_es_schema_cache();
    assert!(state
        .get_cached_es_schema("https://splunk.example.test:8089", "")
        .is_none());
}

#[tokio::test]
async fn bulk_closeout_preserves_upstream_synced_when_local_db_save_fails() {
    use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};

    let dir = TempDirGuard::new("bulk_upstream_preserved");
    let state = AppState::new_for_test(dir.0.clone()).await;
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("cloudflare_account_id".into(), "cf-acct-test".into());
            snap.settings
                .custom_fields
                .insert("cloudflare_enabled".into(), "true".into());
            snap.secrets.insert(
                "cloudflare_api_token".into(),
                zeroize::Zeroizing::new("cf-tok-test".into()),
            );
        })
        .unwrap();

    let alert = AlertQueueItem {
        id: "alert_bulk_db_fail_1".into(),
        external_id: "cf_alert_1".into(),
        source: AlertSource::Cloudflare,
        title: "Simulated DB failure after upstream writeback".into(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        tenant_id: "default".into(),
        raw_json: serde_json::json!({ "ip": "8.8.8.8" }),
        ai_triage: Some(AiTriageAssessment {
            status: "ready".into(),
            verdict: "false_positive".into(),
            confidence: 95,
            recommended_status: "closed".into(),
            recommended_disposition: "false_positive".into(),
            recommended_action_id: Some("unblock_ip".into()),
            draft_closeout_note: "Unblock verified IP".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    queue_repo::upsert_queue_item(&state.pool(), &alert)
        .await
        .unwrap();

    let mock_tx = MockJsonTransport::new();
    mock_tx.enqueue(
        RequestMatcher::default(),
        MockResponse::json(
            200,
            serde_json::json!({ "success": true, "result": { "id": "cf-blk-77" } }),
        ),
    );

    // Force the subsequent local DB update to fail after upstream writeback succeeds.
    if let soclens_storage::DbPool::Sqlite(sqlite) = &state.pool() {
        sqlx::query(
            "CREATE TRIGGER fail_alert_update BEFORE UPDATE ON queue_items
             BEGIN
                 SELECT RAISE(ABORT, 'simulated local db write failure');
             END;",
        )
        .execute(sqlite)
        .await
        .unwrap();
    } else {
        panic!("expected sqlite test pool");
    }

    let err = crate::commands::queue_v2::execute_provider_action_core(
        &state,
        alert.id.clone(),
        "block_ip".into(),
        "closed".into(),
        "true_positive".into(),
        "Confirmed C2".into(),
        Some(false),
        Some(serde_json::json!({"ip": "8.8.8.8", "duration_days": 7, "confirm_destructive": true})),
        Some(&mock_tx),
    )
    .await
    .expect_err("expected local DB trigger failure after upstream writeback");

    let mapped = crate::commands::queue_v2::map_bulk_action_failure(alert, err);
    assert_eq!(mapped.alert.status, "error");
    assert!(
        mapped.upstream_synced,
        "upstream_synced must remain true when upstream writeback succeeded before local DB save failed; msg={}",
        mapped.upstream_message
    );
    assert!(mapped.upstream_message.contains("local DB save failed"));
}

#[tokio::test]
async fn non_closing_in_progress_and_reopen_preserve_disposition_and_omit_upstream_disposition() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let dir = TempDirGuard::new("qv2_disp_preserve");
    let state = AppState::new_for_test(dir.0.clone()).await;
    let server = MockServer::start().await;

    let mut schema = parse_reviewstatuses_payload(
        &serde_json::json!({
            "entry": [
                {"name": "1", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "New", "default": "1", "end": "0"}},
                {"name": "2", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "In-progress", "end": "0"}},
                {"name": "5", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Closed", "end": "1"}},
                {"name": "6", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Escalated to Client - sus", "end": "1"}},
                {"name": "disposition:6", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "Undetermined", "default": "1"}},
                {"name": "disposition:7", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "Confirmed Malicious - Escalated"}},
                {
                    "name": "transitioner:ess_analyst",
                    "acl": {"app": "SA-ThreatIntelligence"},
                    "content": {
                        "transition_reviewstatus-1_to_2": "enabled",
                        "transition_reviewstatus-2_to_6": "enabled",
                        "transition_reviewstatus-6_to_2": "enabled"
                    }
                }
            ]
        }),
        "SA-ThreatIntelligence",
    );
    schema.comment_policy.require_disposition = true;
    schema.caller_roles = vec!["ess_analyst".into()];

    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("analyst.workflow".into());
            snap.settings.splunk_base_url = server.uri();
            snap.settings
                .custom_fields
                .insert("splunk_es_user".into(), "soc_analyst".into());
            snap.secrets.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("vault-tok-test".into()),
            );
            snap.secret_sources
                .insert("splunk_token".into(), "vault".into());
        })
        .unwrap();
    state.set_cached_es_schema(&server.uri(), "", schema);

    Mock::given(method("GET"))
        .and(path("/services/authentication/current-context"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entry": [{"content": {"username": "soc_analyst", "roles": ["ess_analyst"]}}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "message": "Success",
            "results": [{"id": "evt-reopen-1@@notable@@time1", "status": "In-progress"}]
        })))
        .mount(&server)
        .await;

    // 1. Reopen a closed custom End Status alert with empty disposition -> MUST preserve disposition:7,
    //    clear closed_at/closed_by, AND omit "disposition" from upstream JSON payload!
    let closed_alert = AlertQueueItem {
        id: "es_reopen_test_1".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: "evt-reopen-1@@notable@@time1".into(),
        title: "Escalated Finding".into(),
        severity: "high".into(),
        status: "6".into(),
        status_label: "Escalated to Client - sus".into(),
        disposition: "disposition:7".into(),
        disposition_label: "Confirmed Malicious - Escalated".into(),
        closed_at: Some(chrono::Utc::now()),
        closed_by: Some("soc_analyst".into()),
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&state.pool(), &closed_alert)
        .await
        .unwrap();

    let reopened = execute_provider_action_inner(
        &state,
        closed_alert.id.clone(),
        "reopen_in_progress".into(),
        "in_progress".into(),
        String::new(),
        String::new(),
        Some(false),
        None,
    )
    .await
    .expect("reopen to In-progress succeeds");
    assert!(reopened.upstream_synced);
    assert_eq!(reopened.alert.status, "in_progress");
    assert_eq!(reopened.alert.status_label, "In-progress");
    assert_eq!(
        reopened.alert.disposition, "disposition:7",
        "reopen must NOT clobber existing disposition to undetermined"
    );
    assert_eq!(
        reopened.alert.disposition_label,
        "Confirmed Malicious - Escalated"
    );
    assert!(reopened.alert.closed_at.is_none());
    assert!(reopened.alert.closed_by.is_none());

    // Verify upstream Splunk POST omitted "disposition" key!
    let reqs = server.received_requests().await.unwrap();
    let bulk_req = reqs
        .iter()
        .find(|r| r.url.path().ends_with("/investigations/bulk_update"))
        .expect("bulk_update called");
    let body: serde_json::Value = serde_json::from_slice(&bulk_req.body).unwrap();
    assert_eq!(body["status"], "In-progress");
    assert!(
        body.get("disposition").is_none(),
        "upstream non-closing payload must omit disposition, got: {body}"
    );

    // 2. Direct closeout_alert_inner closes to custom End Status "6" with labels, closed_at, AND notes_json!
    let secret = ["sk-proj-", "directcloseoutnote1234567890ab"].concat();
    closeout_alert_inner(
        &state,
        closed_alert.id.clone(),
        "6".into(),
        "disposition:7".into(),
        format!("Escalated with verified IOC {secret}"),
    )
    .await
    .expect("direct closeout to custom End Status succeeds");
    let after_direct = queue_repo::get_queue_item(&state.pool(), &closed_alert.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_direct.status, "6");
    assert_eq!(after_direct.status_label, "Escalated to Client - sus");
    assert_eq!(after_direct.disposition, "disposition:7");
    assert_eq!(
        after_direct.disposition_label,
        "Confirmed Malicious - Escalated"
    );
    assert!(after_direct.closed_at.is_some());
    assert!(after_direct.closed_by.is_some());
    assert_eq!(after_direct.notes.len(), 1);
    assert!(!after_direct.notes[0].text.contains(&secret));
    assert!(after_direct.notes[0].text.contains("[REDACTED_API_KEY]"));

    // 3. Bulk move New -> In-progress with disposition=None also preserves existing disposition!
    let new_alert = AlertQueueItem {
        id: "es_bulk_start_1".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: "evt-start-1@@notable@@time2".into(),
        title: "New Finding".into(),
        severity: "medium".into(),
        status: "new".into(),
        disposition: "disposition:7".into(),
        disposition_label: "Confirmed Malicious - Escalated".into(),
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&state.pool(), &new_alert)
        .await
        .unwrap();
    let bulk_res = bulk_closeout_alerts_inner(
        &state,
        vec![new_alert.id.clone()],
        Some("in_progress".into()),
        None,
        None,
        Some(false),
    )
    .await
    .expect("bulk Start In-progress succeeds");
    assert_eq!(bulk_res.len(), 1);
    assert_eq!(bulk_res[0].alert.status, "in_progress");
    assert_eq!(bulk_res[0].alert.disposition, "disposition:7");
    assert!(bulk_res[0].alert.closed_at.is_none());
}

#[tokio::test]
async fn splunk_sync_enriches_notables_with_es_schema_and_uses_200_limit() {
    use crate::commands::connectors::sync_connectors_detailed_inner;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let dir = TempDirGuard::new("qv2_splunk_sync_enrich");
    let state = AppState::new_for_test(dir.0.clone()).await;
    let server = MockServer::start().await;

    state
        .update_snapshot(|snap| {
            snap.settings.splunk_base_url = server.uri();
            snap.settings
                .custom_fields
                .insert("splunk_es_tenant_field".into(), "org_fi".into());
            snap.secrets.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("sync-tok-test".into()),
            );
        })
        .unwrap();

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entry": [
                {"name": "1", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "New", "end": "0"}},
                {"name": "6", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Escalated to Client - sus", "end": "1"}},
                {"name": "9", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Custom Active Watch", "end": "0"}},
                {"name": "disposition:7", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "Confirmed Malicious - Escalated"}}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path_regex(r"/search/jobs/oneshot$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [
                {"event_id":"ev-sync-6@@notable@@time1","rule_title":"Custom End Notable","status":"6","disposition":"disposition:7","urgency":"high","org_fi":"FI_1042","owner":"soc_analyst","_time":"2026-12-19T12:00:00Z"},
                {"event_id":"ev-sync-9@@notable@@time2","rule_title":"Non-End Custom Nine","status":"9","disposition":"disposition:7","urgency":"medium","org_fi":"FI_2088","_time":"2026-12-19T12:05:00Z"}
            ]
        })))
        .mount(&server)
        .await;

    let report = sync_connectors_detailed_inner(&state)
        .await
        .expect("sync succeeds");
    assert_eq!(report.total_synced, 2);

    // Verify search query used limit 200 (not 50).
    let reqs = server.received_requests().await.unwrap();
    let oneshot_req = reqs
        .iter()
        .find(|r| r.url.path().ends_with("/search/jobs/oneshot"))
        .expect("oneshot query sent");
    let oneshot_body = String::from_utf8_lossy(&oneshot_req.body);
    assert!(
        oneshot_body.contains("head+200")
            || oneshot_body.contains("head%20200")
            || oneshot_body.contains("head 200"),
        "expected sync limit 200 in SPL oneshot body, got: {oneshot_body}"
    );

    let items = queue_repo::list_queue_items(&state.pool(), "ws_default")
        .await
        .unwrap();
    let item6 = items
        .iter()
        .find(|i| i.external_id == "ev-sync-6@@notable@@time1")
        .expect("synced custom End Status 6");
    assert_eq!(item6.status_label, "Escalated to Client - sus");
    assert_eq!(item6.disposition_label, "Confirmed Malicious - Escalated");
    assert!(
        item6.closed_at.is_some(),
        "custom End Status 6 (end=1) must be marked closed on sync"
    );

    let item9 = items
        .iter()
        .find(|i| i.external_id == "ev-sync-9@@notable@@time2")
        .expect("synced custom non-end status 9");
    assert_eq!(item9.status_label, "Custom Active Watch");
    assert_eq!(item9.disposition_label, "Confirmed Malicious - Escalated");
    assert!(
        item9.closed_at.is_none(),
        "custom status 9 with end=0 must NOT be marked closed on sync"
    );
}

#[tokio::test]
async fn epoch_bump_during_delayed_bulk_update_aborts_local_db_notes_and_audits() {
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Duration;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for mode in ["execute_provider_action", "closeout_alert"] {
        let dir = TempDirGuard::new(&format!("qv2_epoch_{mode}"));
        let state = Arc::new(AppState::new_for_test(dir.0.clone()).await);
        let server = MockServer::start().await;

        let mut schema = parse_reviewstatuses_payload(
            &serde_json::json!({
                "entry": [
                    {"name": "1", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "New", "default": "1", "end": "0"}},
                    {"name": "2", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "In-progress", "end": "0"}},
                    {"name": "5", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Closed", "end": "1"}},
                    {"name": "disposition:1", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "True Positive"}},
                    {"name": "disposition:6", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "Undetermined", "default": "1"}},
                    {
                        "name": "transitioner:ess_analyst",
                        "acl": {"app": "SA-ThreatIntelligence"},
                        "content": {
                            "transition_reviewstatus-2_to_5": "enabled"
                        }
                    }
                ]
            }),
            "SA-ThreatIntelligence",
        );
        schema.comment_policy.require_disposition = true;
        schema.caller_roles = vec!["ess_analyst".into()];

        state
            .update_snapshot(|snap| {
                snap.preferences.manual_analyst_id = Some("analyst.epoch".into());
                snap.settings.splunk_base_url = server.uri();
                snap.settings
                    .custom_fields
                    .insert("splunk_es_user".into(), "soc_analyst".into());
                snap.secrets.insert(
                    "splunk_token".into(),
                    zeroize::Zeroizing::new("vault-tok-epoch".into()),
                );
                snap.secret_sources
                    .insert("splunk_token".into(), "vault".into());
            })
            .unwrap();
        state.set_cached_es_schema(&server.uri(), "", schema);

        Mock::given(method("GET"))
            .and(path("/services/authentication/current-context"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entry": [{"content": {"username": "soc_analyst", "roles": ["ess_analyst"]}}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(
                "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(180))
                    .set_body_json(serde_json::json!({
                        "message": "Success",
                        "results": [{"id": "evt-epoch-1@@notable@@time1", "status": "Closed"}]
                    })),
            )
            .mount(&server)
            .await;

        let alert = AlertQueueItem {
            id: format!("es_bulk_epoch_{mode}"),
            workspace_id: "ws_default".into(),
            source: AlertSource::SplunkEs,
            external_id: "evt-epoch-1@@notable@@time1".into(),
            title: "Delayed Bulk Update Epoch Test".into(),
            severity: "high".into(),
            status: "in_progress".into(),
            disposition: "undetermined".into(),
            tenant_id: "acme-corp".into(),
            ..AlertQueueItem::default()
        };
        queue_repo::upsert_queue_item(&state.pool(), &alert)
            .await
            .unwrap();

        let bumper_state = Arc::clone(&state);
        let bumper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            bumper_state.auth_epoch.fetch_add(1, Ordering::SeqCst);
        });

        let err = if mode == "execute_provider_action" {
            execute_provider_action_inner(
                &state,
                alert.id.clone(),
                "close_true_positive".into(),
                "closed".into(),
                "true_positive".into(),
                "Verified malicious execution on host-01.example".into(),
                Some(true),
                None,
            )
            .await
            .map(|_| ())
        } else {
            closeout_alert_inner(
                &state,
                alert.id.clone(),
                "closed".into(),
                "true_positive".into(),
                "Verified malicious execution on host-01.example".into(),
            )
            .await
        }
        .expect_err(&format!(
            "{mode}: epoch bump during delayed bulk_update must return Err"
        ));
        bumper.await.unwrap();

        let low = err.to_ascii_lowercase();
        assert!(
            low.contains("locked") || low.contains("epoch") || low.contains("permission denied"),
            "{mode}: unexpected epoch error: {err}"
        );

        let after = queue_repo::get_queue_item(&state.pool(), &alert.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.status, "in_progress", "{mode}: local status mutated");
        assert_eq!(
            after.disposition, "undetermined",
            "{mode}: local disposition mutated"
        );
        assert!(after.closed_at.is_none(), "{mode}: closed_at mutated");
        assert!(
            after.closeout_note.is_empty(),
            "{mode}: closeout_note mutated"
        );
        assert!(after.notes.is_empty(), "{mode}: notes mutated");

        let lrns = knowledge_repo::query_relevant_learnings(&state.pool(), Some("acme-corp"), None)
            .await
            .unwrap();
        assert!(
            lrns.is_empty(),
            "{mode}: learning must NOT be recorded after epoch bump"
        );

        let audits = audit_repo::list_audit_logs(&state.pool(), 20)
            .await
            .unwrap();
        assert!(
            !audits.iter().any(|a| matches!(
                a.action.as_str(),
                "provider_action_executed" | "alert_closeout"
            )),
            "{mode}: closeout audit must NOT be written after epoch bump, got: {:?}",
            audits.iter().map(|a| &a.action).collect::<Vec<_>>()
        );
    }
}

#[tokio::test]
async fn sync_splunk_connectors_aborts_db_writes_on_epoch_bump_mid_fetch() {
    use crate::commands::connectors::sync_connectors_detailed_inner;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Duration;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let dir = TempDirGuard::new("qv2_splunk_sync_epoch");
    let state = Arc::new(AppState::new_for_test(dir.0.clone()).await);
    let server = MockServer::start().await;

    state
        .update_snapshot(|snap| {
            snap.settings.splunk_base_url = server.uri();
            snap.secrets.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("sync-tok-epoch".into()),
            );
        })
        .unwrap();

    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(180))
                .set_body_json(serde_json::json!({
                    "entry": [
                        {"name": "1", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "New", "end": "0"}}
                    ]
                })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path_regex(r"/search/jobs/oneshot$"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(180))
                .set_body_json(serde_json::json!({
                    "results": [
                        {"event_id":"ev-sync-epoch-1@@notable@@time1","rule_title":"Stale Sync Alert","status":"1","urgency":"high","_time":"2026-12-19T12:00:00Z"}
                    ]
                })),
        )
        .mount(&server)
        .await;

    let bumper_state = Arc::clone(&state);
    let bumper = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        bumper_state.auth_epoch.fetch_add(1, Ordering::SeqCst);
    });

    let report = sync_connectors_detailed_inner(&state).await.unwrap();
    bumper.await.unwrap();

    assert_eq!(
        report.total_synced, 0,
        "stale Splunk notables must NOT be recorded after epoch bump"
    );
    assert!(
        report.sources.is_empty(),
        "stale Splunk source summary must NOT be pushed after epoch bump"
    );
    let items = queue_repo::list_queue_items(&state.pool(), "ws_default")
        .await
        .unwrap();
    assert!(
        !items.iter().any(|i| {
            i.source == AlertSource::SplunkEs || i.external_id == "ev-sync-epoch-1@@notable@@time1"
        }),
        "no Splunk ES alert may be persisted when auth_epoch bumped during Splunk sync"
    );
    assert!(
        state.get_cached_es_schema(&server.uri(), "").is_none(),
        "es_schema_cache must remain empty when auth_epoch bumped during Splunk sync"
    );
}
