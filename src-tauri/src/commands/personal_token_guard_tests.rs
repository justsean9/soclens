use crate::commands::closeout_alert_inner;
use crate::commands::queue_v2::{
    add_alert_note_inner, bulk_closeout_alerts_inner, execute_provider_action_inner,
};
use crate::commands::test_support::TestWorkspace;
use crate::hydration::apply_effective_to_runtime_with_vault;
use chrono::Utc;
use soclens_core::{
    AIPolicyConfig, AlertQueueItem, AlertSource, AppPreferences, ConnectorSettings,
};
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use soclens_storage::{audit_repo, queue_repo};
use std::collections::HashMap;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

fn make_alert(
    id: &str,
    source: AlertSource,
    external_id: &str,
    instance_id: &str,
) -> AlertQueueItem {
    AlertQueueItem {
        id: id.into(),
        workspace_id: "ws_default".into(),
        source,
        external_id: external_id.into(),
        instance_id: instance_id.into(),
        title: "Encoded PowerShell Activity".into(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        tenant_id: "acme-corp".into(),
        occurred_at: Utc::now(),
        updated_at: Utc::now(),
        ..AlertQueueItem::default()
    }
}

#[tokio::test]
async fn splunk_rejects_non_vault_and_basic_auth_sources_without_http_or_db_mutation() {
    let ws = TestWorkspace::new("ptg_splunk_non_vault");
    let state = ws.state().await;
    let server = MockServer::start().await;

    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let alert = make_alert(
        "sp_non_vault",
        AlertSource::SplunkEs,
        "evt-100@@notable@@1",
        "",
    );
    queue_repo::upsert_queue_item(&state.pool(), &alert)
        .await
        .unwrap();

    // 1. Test non-vault token sources: db_admin, pam, settings_file, empty source.
    for src in ["db_admin", "pam", "settings_file", ""] {
        let tok = format!("tok-splunk-secret-{src}-123456");
        state
            .update_snapshot(|snap| {
                snap.preferences.manual_analyst_id = Some("daniel.brooks".into());
                snap.settings.splunk_base_url = server.uri();
                snap.settings.allow_insecure_certs = true;
                snap.settings
                    .custom_fields
                    .insert("splunk_es_user".into(), "daniel.brooks".into());
                snap.secrets
                    .insert("splunk_token".into(), Zeroizing::new(tok.clone()));
                snap.secret_sources.clear();
                if !src.is_empty() {
                    snap.secret_sources
                        .insert("splunk_token".into(), src.to_string());
                }
            })
            .unwrap();

        let err_note = add_alert_note_inner(&state, alert.id.clone(), "Investigated host".into())
            .await
            .unwrap_err();
        assert!(
            err_note.contains("Personal Splunk ES token required"),
            "src={src:?}: {err_note}"
        );
        assert!(!err_note.contains(&tok), "raw token leaked in error");

        let err_exec = execute_provider_action_inner(
            &state,
            alert.id.clone(),
            "close_true_positive".into(),
            "closed".into(),
            "true_positive".into(),
            "Closing with comment".into(),
            Some(false),
            None,
        )
        .await
        .unwrap_err();
        assert!(err_exec.contains("Personal Splunk ES token required"));
        assert!(!err_exec.contains(&tok));

        let err_closeout = closeout_alert_inner(
            &state,
            alert.id.clone(),
            "closed".into(),
            "true_positive".into(),
            "Closeout comment".into(),
        )
        .await
        .unwrap_err();
        assert!(err_closeout.contains("Personal Splunk ES token required"));

        let bulk = bulk_closeout_alerts_inner(
            &state,
            vec![alert.id.clone()],
            Some("closed".into()),
            Some("true_positive".into()),
            Some("Bulk comment".into()),
            Some(false),
        )
        .await
        .unwrap();
        assert_eq!(bulk.len(), 1);
        assert_eq!(bulk[0].alert.status, "error");
        assert!(bulk[0]
            .upstream_message
            .contains("Personal Splunk ES token required"));
    }

    // 2. Basic-auth-only (username+password, no splunk_token) must also fail closed.
    state
        .update_snapshot(|snap| {
            snap.secrets.clear();
            snap.secret_sources.clear();
            snap.settings
                .custom_fields
                .insert("splunk_username".into(), "admin".into());
            snap.secrets.insert(
                "splunk_password".into(),
                Zeroizing::new("basic-pw-secret".into()),
            );
            snap.secret_sources
                .insert("splunk_password".into(), "db_admin".into());
        })
        .unwrap();
    let err_basic = add_alert_note_inner(&state, alert.id.clone(), "Basic auth test".into())
        .await
        .unwrap_err();
    assert!(err_basic.contains("Personal Splunk ES token required"));

    // Alert in DB must remain completely unmodified.
    let saved = queue_repo::get_queue_item(&state.pool(), &alert.id)
        .await
        .unwrap()
        .unwrap();
    assert!(saved.notes.is_empty());
    assert_eq!(saved.status, "new");
    assert_eq!(saved.disposition, "undetermined");
    assert!(saved.closed_at.is_none());

    let audits = audit_repo::list_audit_logs(&state.pool(), 50)
        .await
        .unwrap();
    assert!(audits
        .iter()
        .any(|a| a.action == "note_personal_token_denied" && a.status == "denied"));
    assert!(!audits
        .iter()
        .any(|a| a.detail.contains("tok-splunk-secret")));
}

#[tokio::test]
async fn splunk_vault_token_belonging_to_admin_is_rejected_and_errors_fail_closed() {
    let ws = TestWorkspace::new("ptg_splunk_identity_mismatch");
    let state = ws.state().await;
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/services/authentication/current-context"))
        .and(query_param("output_mode", "json"))
        .and(header("authorization", "Bearer tok-admin-in-vault"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entry": [{ "content": { "username": "admin" } }]
        })))
        .mount(&server)
        .await;

    // Must never reach note POST or bulk_update POST.
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let alert = make_alert(
        "sp_mismatch",
        AlertSource::SplunkEs,
        "evt-200@@notable@@1",
        "",
    );
    queue_repo::upsert_queue_item(&state.pool(), &alert)
        .await
        .unwrap();

    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("daniel.brooks".into());
            snap.settings.splunk_base_url = server.uri();
            snap.settings.allow_insecure_certs = true;
            snap.settings
                .custom_fields
                .insert("splunk_es_user".into(), "daniel.brooks".into());
            snap.secrets.insert(
                "splunk_token".into(),
                Zeroizing::new("tok-admin-in-vault".into()),
            );
            snap.secret_sources
                .insert("splunk_token".into(), "vault".into());
        })
        .unwrap();

    let err = add_alert_note_inner(&state, alert.id.clone(), "Triaged host".into())
        .await
        .unwrap_err();
    assert!(
        err.contains("admin") && err.contains("daniel.brooks"),
        "{err}"
    );

    let err_close = execute_provider_action_inner(
        &state,
        alert.id.clone(),
        "close_true_positive".into(),
        "closed".into(),
        "true_positive".into(),
        "Closing comment".into(),
        Some(false),
        None,
    )
    .await
    .unwrap_err();
    assert!(err_close.contains("admin") && err_close.contains("daniel.brooks"));

    // /current-context returning 401/500/empty also fails closed with 0 POSTs.
    let s_err = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/authentication/current-context"))
        .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized"))
        .mount(&s_err)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&s_err)
        .await;

    state
        .update_snapshot(|snap| {
            snap.settings.splunk_base_url = s_err.uri();
            snap.secrets
                .insert("splunk_token".into(), Zeroizing::new("tok-bad-401".into()));
        })
        .unwrap();
    let err_401 = add_alert_note_inner(&state, alert.id.clone(), "Note".into())
        .await
        .unwrap_err();
    assert!(err_401.contains("current-context"), "{err_401}");
    assert!(!err_401.contains("tok-bad-401"));

    let saved = queue_repo::get_queue_item(&state.pool(), &alert.id)
        .await
        .unwrap()
        .unwrap();
    assert!(saved.notes.is_empty());
    assert_eq!(saved.status, "new");
}

#[tokio::test]
async fn splunk_matching_personal_vault_token_succeeds_caches_identity_and_ignores_stale_username()
{
    let ws = TestWorkspace::new("ptg_splunk_match");
    let state = ws.state().await;
    let server = MockServer::start().await;

    // Expect /current-context to be called twice total: once initially, then once after cache invalidation.
    Mock::given(method("GET"))
        .and(path("/services/authentication/current-context"))
        .and(query_param("output_mode", "json"))
        .and(header("authorization", "Bearer tok-daniel-personal"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entry": [{ "content": { "username": "daniel.brooks" } }]
        })))
        .expect(2)
        .mount(&server)
        .await;

    // Force MC /notes to 404 so fallback bulk_update runs (which uses conn.username for safe_author).
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/evt-300%40%40notable%40%401/notes",
        ))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .and(header("authorization", "Bearer tok-daniel-personal"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "success": true
        })))
        .mount(&server)
        .await;

    let alert = make_alert("sp_match", AlertSource::SplunkEs, "evt-300@@notable@@1", "");
    queue_repo::upsert_queue_item(&state.pool(), &alert)
        .await
        .unwrap();

    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("daniel.brooks".into());
            snap.settings.splunk_base_url = server.uri();
            snap.settings.allow_insecure_certs = true;
            snap.settings
                .custom_fields
                .insert("splunk_es_user".into(), "daniel.brooks".into());
            // Stale org splunk_username="admin" must NEVER override verified author!
            snap.settings
                .custom_fields
                .insert("splunk_username".into(), "admin".into());
            snap.secrets.insert(
                "splunk_token".into(),
                Zeroizing::new("tok-daniel-personal".into()),
            );
            snap.secret_sources
                .insert("splunk_token".into(), "vault".into());
        })
        .unwrap();
    state.set_cached_es_schema(
        &server.uri(),
        "",
        soclens_connectors::splunk::EsClosingSchema::default(),
    );

    let note_res = add_alert_note_inner(&state, alert.id.clone(), "First verified note".into())
        .await
        .unwrap();
    assert!(note_res.upstream_synced);
    assert_eq!(note_res.alert.notes[0].author, "daniel.brooks");

    // Second call hits TTL cache (no extra /current-context call).
    let close_res = execute_provider_action_inner(
        &state,
        alert.id.clone(),
        "close_true_positive".into(),
        "closed".into(),
        "true_positive".into(),
        "Closed with verified personal token".into(),
        Some(false),
        None,
    )
    .await
    .unwrap();
    assert!(close_res.upstream_synced);
    assert_eq!(close_res.alert.status, "closed");
    assert_eq!(close_res.alert.notes[0].author, "daniel.brooks");

    // Invalidate cache -> next call re-fetches /current-context.
    state.invalidate_es_schema_cache();
    let note_res_2 =
        add_alert_note_inner(&state, alert.id.clone(), "Post-invalidation note".into())
            .await
            .unwrap();
    assert!(note_res_2.upstream_synced);
}

#[tokio::test]
async fn splunk_closeout_with_empty_comment_skips_personal_token_gate() {
    let ws = TestWorkspace::new("ptg_splunk_empty_comment");
    let state = ws.state().await;
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "success": true
        })))
        .mount(&server)
        .await;

    let alert = make_alert(
        "sp_empty_cmt",
        AlertSource::SplunkEs,
        "evt-400@@notable@@1",
        "",
    );
    queue_repo::upsert_queue_item(&state.pool(), &alert)
        .await
        .unwrap();

    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("daniel.brooks".into());
            snap.settings.splunk_base_url = server.uri();
            snap.settings.allow_insecure_certs = true;
            snap.settings
                .custom_fields
                .insert("splunk_es_user".into(), "daniel.brooks".into());
            snap.secrets.insert(
                "splunk_token".into(),
                Zeroizing::new("tok-org-admin".into()),
            );
            snap.secret_sources
                .insert("splunk_token".into(), "db_admin".into());
        })
        .unwrap();
    state.set_cached_es_schema(
        &server.uri(),
        "",
        soclens_connectors::splunk::EsClosingSchema::default(),
    );

    let res = execute_provider_action_inner(
        &state,
        alert.id.clone(),
        "close_true_positive".into(),
        "closed".into(),
        "true_positive".into(),
        "   ".into(),
        Some(false),
        None,
    )
    .await
    .unwrap();
    assert_eq!(res.alert.status, "closed");
}

#[tokio::test]
async fn sentinelone_and_recorded_future_enforce_personal_vault_token() {
    let ws = TestWorkspace::new("ptg_s1_rf");
    let state = ws.state().await;
    let s1_server = MockServer::start().await;
    let rf_server = MockServer::start().await;

    let s1_alert = make_alert("s1_ptg", AlertSource::SentinelOne, "thr-42", "");
    let rf_alert = make_alert("rf_ptg", AlertSource::RecordedFuture, "rf-99", "");
    queue_repo::upsert_queue_item(&state.pool(), &s1_alert)
        .await
        .unwrap();
    queue_repo::upsert_queue_item(&state.pool(), &rf_alert)
        .await
        .unwrap();

    // Non-vault tokens rejected with 0 HTTP calls.
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&s1_server)
        .await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&rf_server)
        .await;

    for src in ["db_admin", "pam", "settings_file"] {
        state
            .update_snapshot(|snap| {
                snap.preferences.manual_analyst_id = Some("daniel.brooks".into());
                snap.settings.s1_base_url = s1_server.uri();
                snap.settings.rf_base_url = rf_server.uri();
                snap.settings.allow_insecure_certs = true;
                snap.secrets
                    .insert("s1_api_token".into(), Zeroizing::new("tok-s1-org".into()));
                snap.secrets
                    .insert("rf_api_token".into(), Zeroizing::new("tok-rf-org".into()));
                snap.secret_sources
                    .insert("s1_api_token".into(), src.into());
                snap.secret_sources
                    .insert("rf_api_token".into(), src.into());
            })
            .unwrap();

        assert!(
            add_alert_note_inner(&state, s1_alert.id.clone(), "S1 note".into())
                .await
                .unwrap_err()
                .contains("Personal SentinelOne token required")
        );
        assert!(execute_provider_action_inner(
            &state,
            s1_alert.id.clone(),
            "close_true_positive".into(),
            "closed".into(),
            "true_positive".into(),
            "S1 closeout note".into(),
            Some(false),
            None,
        )
        .await
        .unwrap_err()
        .contains("Personal SentinelOne token required"));

        assert!(
            add_alert_note_inner(&state, rf_alert.id.clone(), "RF note".into())
                .await
                .unwrap_err()
                .contains("Personal Recorded Future token required")
        );
        assert!(execute_provider_action_inner(
            &state,
            rf_alert.id.clone(),
            "close_true_positive".into(),
            "closed".into(),
            "true_positive".into(),
            "RF closeout note".into(),
            Some(false),
            None,
        )
        .await
        .unwrap_err()
        .contains("Personal Recorded Future token required"));
    }

    // Now configure vault tokens and mount live wiremock success endpoints.
    // First verify that a pam_secrets overlay on the alias `s1_token` overrides a `"vault"` `s1_api_token` and fails closed.
    state
        .update_snapshot(|snap| {
            snap.secrets
                .insert("s1_api_token".into(), Zeroizing::new("tok-s1-vault".into()));
            snap.secret_sources
                .insert("s1_api_token".into(), "vault".into());
            snap.pam_secrets
                .insert("s1_token".into(), Zeroizing::new("tok-s1-pam".into()));
        })
        .unwrap();
    let pam_alias_err =
        add_alert_note_inner(&state, s1_alert.id.clone(), "S1 PAM alias test".into())
            .await
            .unwrap_err();
    assert!(
        pam_alias_err.contains("Personal SentinelOne token required")
            && pam_alias_err.contains("pam"),
        "{pam_alias_err}"
    );
    state
        .update_snapshot(|snap| {
            snap.pam_secrets.clear();
        })
        .unwrap();

    let s1_ok = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/web/api/v2.1/threats/notes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": { "id": "s1-n-1", "text": "S1 personal note" }
        })))
        .mount(&s1_ok)
        .await;

    let rf_ok = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/alert/v2/update"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "ok"
        })))
        .mount(&rf_ok)
        .await;

    state
        .update_snapshot(|snap| {
            snap.settings.s1_base_url = s1_ok.uri();
            snap.settings.rf_base_url = rf_ok.uri();
            snap.secrets
                .insert("s1_api_token".into(), Zeroizing::new("tok-s1-vault".into()));
            snap.secrets
                .insert("rf_api_token".into(), Zeroizing::new("tok-rf-vault".into()));
            snap.secret_sources
                .insert("s1_api_token".into(), "vault".into());
            snap.secret_sources
                .insert("rf_api_token".into(), "vault".into());
        })
        .unwrap();

    let s1_res = add_alert_note_inner(&state, s1_alert.id.clone(), "S1 personal note".into())
        .await
        .unwrap();
    assert!(s1_res.upstream_synced);
    let rf_res = add_alert_note_inner(&state, rf_alert.id.clone(), "RF personal note".into())
        .await
        .unwrap();
    assert!(rf_res.upstream_synced);
}

#[tokio::test]
async fn multi_instance_isolation_and_hydration_preserve_instance_secret_sources() {
    let ws = TestWorkspace::new("ptg_multi_inst");
    let state = ws.state().await;
    let mssp_server = MockServer::start().await;

    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&mssp_server)
        .await;

    let mssp_alert = make_alert("sp_mssp", AlertSource::SplunkEs, "evt-mssp-1", "mssp");
    queue_repo::upsert_queue_item(&state.pool(), &mssp_alert)
        .await
        .unwrap();

    let inst_json = serde_json::json!([{
        "id": "mssp",
        "name": "MSSP",
        "enabled": true,
        "settings": { "splunk_host": mssp_server.uri() }
    }])
    .to_string();

    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("daniel.brooks".into());
            snap.settings.splunk_base_url = "https://primary.example.test:8089".into();
            snap.settings
                .custom_fields
                .insert("splunk_es_user".into(), "daniel.brooks".into());
            snap.settings
                .custom_fields
                .insert("splunk_instances_json".into(), inst_json);
            // Default has a personal vault token, but mssp has a db_admin token!
            snap.secrets.insert(
                "splunk_token".into(),
                Zeroizing::new("tok-default-vault".into()),
            );
            snap.secret_sources
                .insert("splunk_token".into(), "vault".into());
            snap.secrets.insert(
                "splunk_instance_mssp_splunk_token".into(),
                Zeroizing::new("tok-mssp-org".into()),
            );
            snap.secret_sources.insert(
                "splunk_instance_mssp_splunk_token".into(),
                "db_admin".into(),
            );
        })
        .unwrap();

    let err = add_alert_note_inner(&state, mssp_alert.id.clone(), "MSSP note".into())
        .await
        .unwrap_err();
    assert!(
        err.contains("Personal Splunk ES token required") && err.contains("db_admin"),
        "{err}"
    );

    // Hydration test: db_admin instance secret retains "db_admin" source, and unlocked vault override becomes "vault".
    let local_profile = HashMap::new();
    let db_rows = vec![AdminControlledSettingRow {
        profile_name: "default".into(),
        key: "splunk_instance_mssp_splunk_token".into(),
        value_text: "org-mssp-token".into(),
        category: "splunk".into(),
        is_sensitive: true,
        locked_for_analysts: false,
        updated_by: "admin".into(),
        updated_at: 1_700_000_000.0,
    }];
    let mut settings = ConnectorSettings::default();
    let mut secrets = HashMap::new();
    let mut secret_sources = HashMap::new();
    let mut prefs = AppPreferences::default();
    let mut policy = AIPolicyConfig::default();

    apply_effective_to_runtime_with_vault(
        &local_profile,
        &db_rows,
        &[],
        None,
        &mut settings,
        &mut secrets,
        &mut secret_sources,
        &mut prefs,
        &mut policy,
    );
    assert_eq!(
        secret_sources
            .get("splunk_instance_mssp_splunk_token")
            .map(String::as_str),
        Some("db_admin")
    );

    let vault_baseline = HashMap::from([(
        "splunk_instance_mssp_splunk_token".to_string(),
        "personal-mssp-token".to_string(),
    )]);
    apply_effective_to_runtime_with_vault(
        &local_profile,
        &db_rows,
        &[],
        Some(&vault_baseline),
        &mut settings,
        &mut secrets,
        &mut secret_sources,
        &mut prefs,
        &mut policy,
    );
    assert_eq!(
        secrets
            .get("splunk_instance_mssp_splunk_token")
            .map(String::as_str),
        Some("personal-mssp-token")
    );
    assert_eq!(
        secret_sources
            .get("splunk_instance_mssp_splunk_token")
            .map(String::as_str),
        Some("vault")
    );
}

#[tokio::test]
async fn update_auth_preferences_never_launders_db_admin_org_secrets_into_vault() {
    use crate::auth_state::UnlockMode;
    use crate::commands::auth_preferences::{
        update_auth_preferences_inner, UpdateAuthPreferencesPayload,
    };
    use crate::commands::rbac::CallerRole;
    use crate::hydration::rehydrate_state_from_storage;
    use soclens_secrets::local_vault::load_encrypted_secrets_async;

    let ws = TestWorkspace::new("ptg_no_vault_launder");
    let state = ws.state().await;
    let s1_server = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&s1_server)
        .await;

    let s1_alert = make_alert("s1_launder", AlertSource::SentinelOne, "thr-launder", "");
    queue_repo::upsert_queue_item(&state.pool(), &s1_alert)
        .await
        .unwrap();

    // Seed unlocked db_admin org tokens in admin_controlled_settings + rehydrate.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    let admin_key = state.admin_key_clone();
    for (k, v, cat) in [
        ("s1_console_url", s1_server.uri(), "sentinelone"),
        (
            "s1_api_token",
            "org-s1-shared-secret".to_string(),
            "sentinelone",
        ),
        (
            "rf_api_token",
            "org-rf-shared-secret".to_string(),
            "recorded_future",
        ),
        (
            "sentinelone_instance_mssp_s1_api_token",
            "org-s1-mssp-shared".to_string(),
            "sentinelone",
        ),
    ] {
        soclens_storage::admin_settings_repo::upsert_admin_controlled_setting_with_key(
            &state.pool(),
            Some("default"),
            k,
            &v,
            Some(cat),
            Some(k != "s1_console_url"),
            Some(false),
            "admin",
            admin_key.as_ref(),
        )
        .await
        .unwrap();
    }
    let storage = state.storage();
    rehydrate_state_from_storage(&state, &storage, Some("default"), false)
        .await
        .unwrap();

    assert_eq!(
        state
            .effective_secret_sources_snapshot()
            .unwrap()
            .get("s1_api_token")
            .map(String::as_str),
        Some("db_admin")
    );
    assert!(add_alert_note_inner(
        &state,
        s1_alert.id.clone(),
        "Blocked before pref change".into()
    )
    .await
    .is_err());

    // Non-admin analyst switches to MasterPassphrase -> must NOT copy db_admin secrets into vault.enc.json!
    let pass = "correct-horse-battery-staple-99";
    update_auth_preferences_inner(
        &state,
        UpdateAuthPreferencesPayload {
            unlock_mode: UnlockMode::MasterPassphrase,
            current_passphrase: None,
            new_master_passphrase: Some(pass.into()),
        },
    )
    .await
    .unwrap();

    let vault_disk = load_encrypted_secrets_async(
        state.workspace_dir.join("vault.enc.json"),
        Zeroizing::new(pass.to_string()),
        "ws_default".to_string(),
    )
    .await
    .unwrap();
    assert!(!vault_disk.contains_key("s1_api_token"));
    assert!(!vault_disk.contains_key("s1_token"));
    assert!(!vault_disk.contains_key("rf_api_token"));
    assert!(!vault_disk.contains_key("sentinelone_instance_mssp_s1_api_token"));

    rehydrate_state_from_storage(&state, &storage, Some("default"), false)
        .await
        .unwrap();
    assert_eq!(
        state
            .effective_secret_sources_snapshot()
            .unwrap()
            .get("s1_api_token")
            .map(String::as_str),
        Some("db_admin")
    );
    assert!(add_alert_note_inner(
        &state,
        s1_alert.id.clone(),
        "Still blocked after rehydrate".into()
    )
    .await
    .unwrap_err()
    .contains("Personal SentinelOne token required"));
}

#[tokio::test]
async fn opaque_token_reflection_and_admin_scope_guards_fail_closed() {
    use crate::commands::splunk_owner::SPLUNK_OWNER_REQUIRED_ERR;

    let ws = TestWorkspace::new("ptg_opaque_and_scope");
    let state = ws.state().await;
    let server = MockServer::start().await;

    let opaque_tok = "opaque_splunk_tok_987654321";
    Mock::given(method("GET"))
        .and(path("/services/authentication/current-context"))
        .respond_with(
            ResponseTemplate::new(401).set_body_string(format!("Invalid credential {opaque_tok}")),
        )
        .mount(&server)
        .await;

    let alert = make_alert("sp_opaque", AlertSource::SplunkEs, "evt-op-1", "");
    queue_repo::upsert_queue_item(&state.pool(), &alert)
        .await
        .unwrap();

    // 1. Unset splunk_es_user with admin splunk_username="svc_splunk" MUST fail closed before /current-context.
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("daniel.brooks".into());
            snap.settings.splunk_base_url = server.uri();
            snap.settings.allow_insecure_certs = true;
            snap.settings
                .custom_fields
                .insert("splunk_username".into(), "svc_splunk".into());
            snap.secrets
                .insert("splunk_token".into(), Zeroizing::new(opaque_tok.into()));
            snap.secret_sources
                .insert("splunk_token".into(), "vault".into());
        })
        .unwrap();
    let owner_err = add_alert_note_inner(&state, alert.id.clone(), "No personal owner".into())
        .await
        .unwrap_err();
    assert_eq!(owner_err, SPLUNK_OWNER_REQUIRED_ERR);

    // 2. With splunk_es_user set, 401 echoing opaque_tok MUST scrub opaque_tok from IPC error & audit_logs.
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("splunk_es_user".into(), "daniel.brooks".into());
        })
        .unwrap();
    let err_401 = add_alert_note_inner(&state, alert.id.clone(), "Opaque scrub check".into())
        .await
        .unwrap_err();
    assert!(
        !err_401.contains(opaque_tok),
        "raw opaque token leaked: {err_401}"
    );
    let audits = audit_repo::list_audit_logs(&state.pool(), 20)
        .await
        .unwrap();
    assert!(!audits.iter().any(|a| a.detail.contains(opaque_tok)));

    // 3. Locked admin-scoped SECRET_KEY_PAIRS (servicenow_password) in vault MUST NOT override locked db_admin.
    let db_rows = vec![AdminControlledSettingRow {
        profile_name: "default".into(),
        key: "servicenow_password".into(),
        value_text: "org-snow-rotated-secret".into(),
        category: "servicenow".into(),
        is_sensitive: true,
        locked_for_analysts: true,
        updated_by: "admin".into(),
        updated_at: 1_700_000_000.0,
    }];
    let vault_baseline = HashMap::from([(
        "servicenow_password".to_string(),
        "stale-local-snow-secret".to_string(),
    )]);
    let mut settings = ConnectorSettings::default();
    let mut secrets = HashMap::new();
    let mut secret_sources = HashMap::new();
    let mut prefs = AppPreferences::default();
    let mut policy = AIPolicyConfig::default();

    apply_effective_to_runtime_with_vault(
        &HashMap::new(),
        &db_rows,
        &[],
        Some(&vault_baseline),
        &mut settings,
        &mut secrets,
        &mut secret_sources,
        &mut prefs,
        &mut policy,
    );
    assert_eq!(
        secrets.get("servicenow_password").map(String::as_str),
        Some("org-snow-rotated-secret")
    );
    assert_eq!(
        secret_sources
            .get("servicenow_password")
            .map(String::as_str),
        Some("db_admin")
    );
}
