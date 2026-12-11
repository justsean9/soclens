//! Offline Tauri IPC, RBAC, confirmation-gate, secret hydration, and MockJsonTransport
//! tests for Salesforce Service Cloud integration (Issue #12).

use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::get_bootstrap_state_inner;
use crate::commands::rbac::CallerRole;
use crate::commands::salesforce::{
    add_salesforce_case_comment_with_transport, assign_salesforce_case_with_transport,
    create_salesforce_case_with_transport, get_cached_salesforce_hydration_inner,
    hydrate_salesforce_reference_data_with_transport, list_salesforce_instances_inner,
    save_salesforce_instances_inner, test_salesforce_connection_with_transport,
    update_salesforce_case_with_transport, SalesforceInstanceInput, SalesforceInstanceSecretInput,
};
use crate::commands::salesforce_types::{is_fp_case_closure, is_fp_closure_confirmed};
use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
use crate::commands::settings_store::save_structured_settings_inner;
use crate::hydration::is_salesforce_instance_secret_key;
use crate::state::AppState;
use serde_json::json;
use soclens_connectors::salesforce::{
    SalesforceAddCommentRequest, SalesforceCase, SalesforceCaseComment,
    SalesforceCreateCaseRequest, SalesforceHydrationBundle, SalesforceUpdateCaseRequest,
    SalesforceUser,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::HttpMethod;
use soclens_secrets::local_vault::{load_encrypted_secrets, save_encrypted_secrets};
use soclens_storage::{audit_repo, knowledge_repo};
use std::collections::HashMap;
use std::path::PathBuf;
use uuid::Uuid;

pub(super) struct TempDirGuard(pub(super) PathBuf);
impl TempDirGuard {
    pub(super) fn new(prefix: &str) -> Self {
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

pub(super) fn sample_sf_instance(id: &str, url: &str) -> SalesforceInstanceInput {
    SalesforceInstanceInput {
        id: id.into(),
        name: format!("Salesforce {id}"),
        api_url: url.into(),
        login_url: "https://login.salesforce.example.com".into(),
        web_base_url: "https://sim-org.lightning.force.example.com".into(),
        api_version: "v60.0".into(),
        auth_mode: "bearer_token".into(),
        client_id: "mock-sf-cid-01".into(),
        username: "sim.analyst@sim-corp.test".into(),
        enabled: true,
    }
}

#[tokio::test]
async fn salesforce_instance_persistence_masks_secrets_and_blocks_tls_disable() {
    let dir = TempDirGuard::new("sf_store");
    let state = AppState::new_for_test(dir.0.clone()).await;

    assert!(is_salesforce_instance_secret_key(
        "salesforce_instance_emea_client_secret"
    ));
    assert!(is_salesforce_instance_secret_key(
        "salesforce_instance_emea_refresh_token"
    ));
    assert!(!is_salesforce_instance_secret_key(
        "salesforce_instances_json"
    ));

    // Reject verify_ssl = false.
    let mut bad_tls = HashMap::new();
    bad_tls.insert("salesforce_verify_ssl".into(), "false".into());
    let tls_err = save_structured_settings_inner(&state, "default".into(), bad_tls, vec![], false)
        .await
        .unwrap_err();
    assert!(tls_err.contains("TLS") || tls_err.contains("salesforce_verify_ssl"));

    // Save primary + emea instances with secrets stored strictly in secret map.
    let mut sec_map = HashMap::new();
    sec_map.insert(
        "primary".into(),
        SalesforceInstanceSecretInput {
            access_token: Some("mock-sf-primary-bearer-01".into()),
            ..Default::default()
        },
    );
    sec_map.insert(
        "emea".into(),
        SalesforceInstanceSecretInput {
            refresh_token: Some("mock-sf-emea-refresh-01".into()),
            ..Default::default()
        },
    );

    let boot = save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![
            sample_sf_instance("primary", "https://us.my.salesforce.example.com"),
            sample_sf_instance("emea", "https://emea.my.salesforce.example.com"),
        ],
        Some(sec_map),
        false,
    )
    .await
    .unwrap();
    assert!(boot
        .configured_secrets
        .iter()
        .any(|k| k == "salesforce_access_token"));
    assert!(boot
        .configured_secrets
        .iter()
        .any(|k| k == "salesforce_instance_emea_refresh_token"));

    let listed = list_salesforce_instances_inner(&state).unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed[0].has_access_token);
    assert!(listed[1].has_refresh_token);

    // Secrets must never leak into custom_fields.
    let settings = state.settings.lock().unwrap().clone();
    assert!(!settings
        .custom_fields
        .contains_key("salesforce_access_token"));
    assert!(!settings
        .custom_fields
        .contains_key("salesforce_instance_emea_refresh_token"));
}

#[tokio::test]
async fn salesforce_ipc_enforces_confirmation_gates_identity_assign_and_audit() {
    let dir = TempDirGuard::new("sf_ipc");
    let state = AppState::new_for_test(dir.0.clone()).await;
    let mut sec_map = HashMap::new();
    sec_map.insert(
        "primary".into(),
        SalesforceInstanceSecretInput {
            access_token: Some("mock-sf-secret-token-99".into()),
            ..Default::default()
        },
    );
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![sample_sf_instance(
            "primary",
            "https://sim-org.my.salesforce.example.com",
        )],
        Some(sec_map),
        false,
    )
    .await
    .unwrap();
    {
        // Set active analyst identity in local SQLite mode for Assign to Me test.
        let mut prefs = state.preferences.lock().unwrap();
        prefs.manual_analyst_id = Some("sim.analyst@sim-corp.test".into());
    }

    let tx = MockJsonTransport::new();

    // 1. Confirmation gates MUST fail closed before any outbound HTTP call.
    assert!(create_salesforce_case_with_transport(
        &state,
        None,
        SalesforceCreateCaseRequest {
            subject: "Test".into(),
            ..Default::default()
        },
        false,
        Some(&tx),
    )
    .await
    .is_err());
    assert!(update_salesforce_case_with_transport(
        &state,
        None,
        "5005g00000CASE0001".into(),
        SalesforceUpdateCaseRequest {
            status: Some("Working".into()),
            ..Default::default()
        },
        false,
        Some(&tx),
    )
    .await
    .is_err());
    assert!(add_salesforce_case_comment_with_transport(
        &state,
        None,
        SalesforceAddCommentRequest {
            case_id: "5005g00000CASE0001".into(),
            comment_body: "External client message".into(),
            is_published: true,
        },
        true,
        false,
        Some(&tx),
    )
    .await
    .is_err());
    assert!(tx.recorded_requests().is_empty());

    // 2. Test connection.
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({"totalSize": 1, "records": []})),
    );
    let report = test_salesforce_connection_with_transport(&state, None, Some(&tx))
        .await
        .unwrap();
    assert!(report.ok);

    // 3. Hydrate reference data -> persisted in SQLite KV cache.
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({"records": [{"Id": "0055g00000USER0001", "Name": "Sim Analyst", "Email": "sim.analyst@sim-corp.test", "Username": "sim.analyst@sim-corp.test", "IsActive": true}]}),
        ),
    );
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({"records": []})),
    );
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({"records": []})),
    );
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({"records": []})),
    );
    tx.enqueue(
        RequestMatcher::new(
            HttpMethod::Get,
            "/services/data/v60.0/sobjects/Case/describe",
        ),
        MockResponse::json(200, json!({"fields": [], "recordTypeInfos": []})),
    );
    let hydrated =
        hydrate_salesforce_reference_data_with_transport(&state, None, Some(50), Some(&tx))
            .await
            .unwrap();
    assert_eq!(hydrated.users.len(), 1);
    let cached = get_cached_salesforce_hydration_inner(&state, "primary")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cached.users[0].id, "0055g00000USER0001");

    // 4. Assign to Me resolves active analyst identity to hydrated Salesforce User ID.
    tx.enqueue(
        RequestMatcher::new(
            HttpMethod::Patch,
            "/services/data/v60.0/sobjects/Case/5005g00000CASE0001",
        ),
        MockResponse::Status(204, String::new()),
    );
    let assigned = assign_salesforce_case_with_transport(
        &state,
        None,
        "5005g00000CASE0001".into(),
        None,
        true,
        true,
        Some(&tx),
    )
    .await
    .unwrap();
    assert_eq!(assigned.owner_id, "0055g00000USER0001");
    assert!(assigned.resolved_via_identity);

    // 5. Published comment succeeds when both confirmed && published_confirmed are true.
    tx.enqueue(
        RequestMatcher::new(
            HttpMethod::Post,
            "/services/data/v60.0/sobjects/CaseComment",
        ),
        MockResponse::json(201, json!({"id": "00a5g00000CMNT0099", "success": true})),
    );
    let cmnt = add_salesforce_case_comment_with_transport(
        &state,
        None,
        SalesforceAddCommentRequest {
            case_id: "5005g00000CASE0001".into(),
            comment_body: "Client update confirmed.".into(),
            is_published: true,
        },
        true,
        true,
        Some(&tx),
    )
    .await
    .unwrap();
    assert_eq!(cmnt.id, "00a5g00000CMNT0099");

    // 6. Verify forensic audit logs recorded actions without leaking secrets.
    let logs = audit_repo::list_audit_logs(&state.storage.pool, 50)
        .await
        .unwrap();
    assert!(logs.iter().any(|l| l.action == "salesforce_assign_case"));
    assert!(logs
        .iter()
        .any(|l| l.action == "salesforce_add_case_comment"));
    for log in &logs {
        assert!(!log.detail.contains("mock-sf-secret-token-99"));
    }
    assert!(logs
        .iter()
        .any(|l| l.action == "salesforce_create_case" && l.status == "denied"));
    assert!(logs
        .iter()
        .any(|l| l.action == "salesforce_update_case" && l.status == "denied"));
}

#[tokio::test]
async fn salesforce_rbac_locks_url_repointing_learning_toggle_vault_prune_and_ambiguity() {
    let dir = TempDirGuard::new("sf_rbac");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // 1. Seed initial primary + emea instances as Admin, plus vault entry for emea.
    let mut sec_map = HashMap::new();
    sec_map.insert(
        "primary".into(),
        SalesforceInstanceSecretInput {
            access_token: Some("mock-sf-admin-tok-01".into()),
            ..Default::default()
        },
    );
    sec_map.insert(
        "emea".into(),
        SalesforceInstanceSecretInput {
            client_secret: Some("mock-sf-emea-sec-01".into()),
            ..Default::default()
        },
    );
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![
            sample_sf_instance("primary", "https://us.my.salesforce.example.com"),
            sample_sf_instance("emea", "https://emea.my.salesforce.example.com"),
        ],
        Some(sec_map),
        false,
    )
    .await
    .unwrap();

    // Seed an encrypted vault entry so we can verify vault pruning when removing emea later.
    if let Some(vkey) = state.vault_master_key_for_read() {
        let mut vmap = HashMap::new();
        vmap.insert(
            "salesforce_instance_emea_client_secret".into(),
            "mock-sf-emea-sec-01".into(),
        );
        save_encrypted_secrets(&dir.0.join("vault.enc.json"), &vkey, "ws_default", &vmap).unwrap();
    }

    // Lock primary API URL & emea client_secret as Admin.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_api_url".into(),
        "https://us.my.salesforce.example.com".into(),
        Some("salesforce".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_instance_emea_client_secret".into(),
        "mock-sf-locked-emea-sec".into(),
        Some("salesforce".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();

    // Switch caller to non-admin Analyst.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // 2. Non-admin CANNOT change locked primary salesforce_api_url.
    let err_primary = save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![
            sample_sf_instance("primary", "https://evil-us.example.com"),
            sample_sf_instance("emea", "https://emea.my.salesforce.example.com"),
        ],
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(err_primary.contains("Permission denied") || err_primary.contains("locked"));

    // 3. Non-admin CANNOT re-point emea api_url while its secret is locked in DB!
    let err_repoint = save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![
            sample_sf_instance("primary", "https://us.my.salesforce.example.com"),
            sample_sf_instance("emea", "https://attacker-emea.example.com"),
        ],
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(err_repoint.contains("Permission denied"));

    // 4. Non-admin CANNOT enable auto_salesforce_learning_enabled via structured settings.
    let mut priv_upd = HashMap::new();
    priv_upd.insert("auto_salesforce_learning_enabled".into(), "true".into());
    let err_learn =
        save_structured_settings_inner(&state, "default".into(), priv_upd, vec![], false)
            .await
            .unwrap_err();
    assert!(err_learn.contains("Permission denied") || err_learn.contains("administrator"));

    // 5. Structured settings rejects raw SSRF URL or secret smuggling in salesforce_instances_json.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let mut bad_ssrf = HashMap::new();
    bad_ssrf.insert(
        "salesforce_api_url".into(),
        "https://169.254.169.254".into(),
    );
    assert!(
        save_structured_settings_inner(&state, "default".into(), bad_ssrf, vec![], false)
            .await
            .is_err()
    );
    let mut bad_json = HashMap::new();
    bad_json.insert(
        "salesforce_instances_json".into(),
        r#"[{"id":"apac","api_url":"https://apac.my.salesforce.example.com","client_secret":"raw"}]"#
            .into(),
    );
    assert!(
        save_structured_settings_inner(&state, "default".into(), bad_json, vec![], false)
            .await
            .is_err()
    );

    // 6. Auto-learning policy flag hydrates cleanly into AppState::policy.
    let mut enable_learn = HashMap::new();
    enable_learn.insert("auto_salesforce_learning_enabled".into(), "true".into());
    let boot =
        save_structured_settings_inner(&state, "default".into(), enable_learn, vec![], false)
            .await
            .unwrap();
    assert!(boot.policy.auto_salesforce_learning_enabled);

    // 7. Assign-to-me skips inactive users and fails closed on ambiguous display_name.
    {
        let mut prefs = state.preferences.lock().unwrap();
        prefs.manual_analyst_id = Some("unknown.local".into());
    }
    let ambiguous_bundle = SalesforceHydrationBundle {
        instance_id: "primary".into(),
        hydrated_at: "2026-12-11T10:00:00Z".into(),
        users: vec![
            SalesforceUser {
                id: "0055g00000USERA001".into(),
                name: "Demo Analyst".into(),
                email: "one@sim-corp.test".into(),
                username: "one@sim-corp.test".into(),
                is_active: true,
            },
            SalesforceUser {
                id: "0055g00000USERB002".into(),
                name: "Demo Analyst".into(),
                email: "two@sim-corp.test".into(),
                username: "two@sim-corp.test".into(),
                is_active: true,
            },
        ],
        ..Default::default()
    };
    crate::commands::salesforce::save_cached_salesforce_hydration(
        &state,
        "primary",
        &ambiguous_bundle,
    )
    .await
    .unwrap();
    let tx = MockJsonTransport::new();
    let amb_err = assign_salesforce_case_with_transport(
        &state,
        None,
        "5005g00000CASE0001".into(),
        None,
        true,
        true,
        Some(&tx),
    )
    .await
    .unwrap_err();
    assert!(amb_err.contains("Ambiguous") || amb_err.contains("Could not map"));
    assert!(tx.recorded_requests().is_empty());

    // 8. Unlock & remove emea instance -> prunes dynamic secret key from runtime & vault.enc.json.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_instance_emea_client_secret".into(),
        "".into(),
        Some("salesforce".into()),
        Some(true),
        Some(false),
    )
    .await
    .unwrap();
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![sample_sf_instance(
            "primary",
            "https://us.my.salesforce.example.com",
        )],
        None,
        false,
    )
    .await
    .unwrap();
    if let Some(vkey) = state.vault_master_key_for_read() {
        let vault_after =
            load_encrypted_secrets(&dir.0.join("vault.enc.json"), &vkey, "ws_default").unwrap();
        assert!(!vault_after.contains_key("salesforce_instance_emea_client_secret"));
    }
}

#[tokio::test]
async fn salesforce_sensitive_mask_roundtrip_connection_masking_and_text_validation() {
    let dir = TempDirGuard::new("sf_round5_sec");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // 1. Setup primary + named instance (`emea`) with real credentials.
    let mut named_in = sample_sf_instance("emea", "https://emea-secret.my.salesforce.example.com");
    named_in.auth_mode = "bearer_token".into();
    named_in.client_id = "emea-client-id".into();
    named_in.username = "secops-emea@example.com".into();
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![
            sample_sf_instance("primary", "https://us-secret.my.salesforce.example.com"),
            named_in,
        ],
        Some(HashMap::from([
            (
                "primary".into(),
                SalesforceInstanceSecretInput {
                    client_secret: Some("primary-sec".into()),
                    ..Default::default()
                },
            ),
            (
                "emea".into(),
                SalesforceInstanceSecretInput {
                    access_token: Some("emea-tok".into()),
                    client_secret: Some("emea-sec".into()),
                    ..Default::default()
                },
            ),
        ])),
        false,
    )
    .await
    .unwrap();

    // Mark `salesforce_instances_json`, `salesforce_api_url`, `salesforce_name` as `is_sensitive`
    // and lock `salesforce_instance_emea_client_secret` (`locked_for_analysts=true`).
    for (k, v) in [
        ("salesforce_instances_json", ""),
        (
            "salesforce_api_url",
            "https://us-secret.my.salesforce.example.com",
        ),
        ("salesforce_name", "Secret Primary SF"),
        ("salesforce_client_id", "us-client-id"),
    ] {
        upsert_admin_controlled_setting_inner(
            &state,
            None,
            k.into(),
            v.into(),
            Some("salesforce".into()),
            Some(true),
            Some(false),
        )
        .await
        .unwrap();
    }
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_instance_emea_client_secret".into(),
        "locked-emea-sec".into(),
        Some("salesforce".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();

    // Also store Secret Primary SF in profile/settings so `is_sensitive` list checks it.
    save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([
            ("salesforce_name".into(), "Secret Primary SF".into()),
            ("salesforce_client_id".into(), "us-client-id".into()),
        ]),
        vec![],
        false,
    )
    .await
    .unwrap();

    // Switch to non-admin Analyst.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // [MEDIUM-1]: Bootstrap returns `salesforce_instances_json == "********"`; saving an unrelated
    // preference back via `save_settings_inner` must succeed instead of false lock/JSON denial!
    let boot = get_bootstrap_state_inner(&state).await.unwrap();
    assert_eq!(
        boot.settings
            .custom_fields
            .get("salesforce_instances_json")
            .map(String::as_str),
        Some("********")
    );
    let mut prefs = boot.preferences.clone();
    prefs.timezone = "UTC".into();
    let updated_boot = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: boot.settings.clone(),
            policy: boot.policy.clone(),
            preferences: prefs,
            branding: boot.branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(updated_boot.preferences.timezone, "UTC");
    assert!(state
        .settings
        .lock()
        .unwrap()
        .custom_fields
        .get("salesforce_instances_json")
        .is_some_and(|v| v.contains("emea-secret.my.salesforce.example.com")));

    // [MEDIUM-3]: `list_salesforce_instances_inner` masks named `api_version` & `auth_mode`, and
    // `test_salesforce_connection_with_transport` masks `is_sensitive` `name`, `api_url`, & errors!
    let listed = list_salesforce_instances_inner(&state).unwrap();
    let emea_summary = listed.iter().find(|i| i.id == "emea").unwrap();
    assert_eq!(emea_summary.api_url, "********");
    assert_eq!(emea_summary.api_version, "********");
    assert_eq!(emea_summary.auth_mode, "********");

    let conn_mock = MockJsonTransport::new();
    conn_mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/oauth2/token"),
        MockResponse::Status(
            502,
            "bad gateway reaching https://US-SECRET.MY.SALESFORCE.EXAMPLE.COM for user us-client-id v60.0".into(),
        ),
    );
    conn_mock.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({ "totalSize": 1, "done": true, "records": [] })),
    );
    let report = test_salesforce_connection_with_transport(&state, None, Some(&conn_mock))
        .await
        .unwrap();
    assert_eq!(report.results.len(), 2);
    assert!(!report.results[0].ok);
    assert!(
        report.results[1].ok,
        "expected emea connection ok: {:?}",
        report.results[1]
    );
    assert!(
        !report.results[1].detail.contains("v60.0")
            && report.results[1].detail.contains("********"),
        "detail leaked api_version: {}",
        report.results[1].detail
    );
    for res in &report.results {
        assert_eq!(res.name, "********");
        assert_eq!(res.api_url, "********");
        if let Some(ref err) = res.error {
            assert!(
                !err.to_ascii_lowercase()
                    .contains("us-secret.my.salesforce.example.com"),
                "got: {err}"
            );
        }
    }

    // [MEDIUM-2]: Admin round-trips masked instances into `save_salesforce_instances_inner`
    // toggling `primary.enabled = false` -> named & primary unmasked config must remain intact!
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let inputs: Vec<SalesforceInstanceInput> = listed
        .iter()
        .map(|s| SalesforceInstanceInput {
            id: s.id.clone(),
            name: s.name.clone(),
            api_url: s.api_url.clone(),
            login_url: s.login_url.clone(),
            web_base_url: s.web_base_url.clone(),
            api_version: s.api_version.clone(),
            auth_mode: s.auth_mode.clone(),
            client_id: s.client_id.clone(),
            username: s.username.clone(),
            enabled: if s.id == "primary" { false } else { s.enabled },
        })
        .collect();
    save_salesforce_instances_inner(&state, "default".into(), inputs, None, false)
        .await
        .unwrap();
    let rt_json = state
        .settings
        .lock()
        .unwrap()
        .custom_fields
        .get("salesforce_instances_json")
        .cloned()
        .unwrap();
    assert!(rt_json.contains("emea-client-id"), "got: {rt_json}");
    assert!(rt_json.contains("bearer_token"), "got: {rt_json}");
    assert!(!rt_json.contains("********"), "got: {rt_json}");

    // Submitting `"********"` for a non-sensitive primary or named field must fail closed.
    let err_prim_non_sens = save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![SalesforceInstanceInput {
            id: "primary".into(),
            name: "********".into(),
            api_url: "********".into(),
            login_url: String::new(),
            web_base_url: String::new(),
            api_version: "v60.0".into(),
            auth_mode: "oauth2_client_credentials".into(),
            client_id: "********".into(),
            username: "********".into(),
            enabled: true,
        }],
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err_prim_non_sens.contains("Validation error"),
        "got: {err_prim_non_sens}"
    );

    upsert_admin_controlled_setting_inner(
        &state,
        None,
        "salesforce_instances_json".into(),
        String::new(),
        Some("salesforce".into()),
        Some(false),
        Some(false),
    )
    .await
    .unwrap();
    let err_non_sens = save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![SalesforceInstanceInput {
            id: "emea".into(),
            name: "EMEA".into(),
            api_url: "https://emea-secret.my.salesforce.example.com".into(),
            login_url: String::new(),
            web_base_url: String::new(),
            api_version: "v60.0".into(),
            auth_mode: "bearer_token".into(),
            client_id: "emea-client-id".into(),
            username: "********".into(),
            enabled: true,
        }],
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err_non_sens.contains("Validation error"),
        "got: {err_non_sens}"
    );

    // [LOW-1]: `save_structured_settings_inner` / `save_settings_inner` reject inline SF tokens & BiDi.
    for (k, bad_v) in [
        (
            "salesforce_client_id",
            concat!("00D5g0000012345!", "AQ8AQMockToken99"),
        ),
        ("salesforce_name", "Prod\u{202E}Test"),
        ("salesforce_username", "user@example.com\nX-Injected: 1"),
    ] {
        let err = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(k.to_string(), bad_v.to_string())]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(err.contains("Validation error"), "{k}: {err}");
    }
}

#[tokio::test]
async fn salesforce_fp_closure_blocks_cross_clause_bidi_and_case_comment_denials() {
    // [MEDIUM-4]: Cross-clause split negations and question forms must fail closed.
    for bad in [
        "False positive? No, active threat.",
        "Confirmed benign? Negative — escalate immediately.",
        "False positive?",
        "This looks benign. No, incorrect assessment.",
        "Confirmed authorized activity.",
    ] {
        let expected_ok = bad == "Confirmed authorized activity.";
        assert_eq!(
            is_fp_case_closure(&SalesforceUpdateCaseRequest {
                status: Some("Closed".into()),
                reason: Some("Other".into()),
                resolution_summary: Some(bad.into()),
                ..Default::default()
            }),
            expected_ok,
            "unexpected result for `{bad}`"
        );
    }

    // Full invisible/BiDi stripping on `contains_tp_conflict` and fetched `CaseComment` denial.
    let bidi_case = SalesforceCase {
        id: "500xx0000000111AAA".into(),
        status: "Closed".into(),
        is_closed: true,
        case_type: "mal\u{202E}ware".into(),
        ..Default::default()
    };
    let clean_req = SalesforceUpdateCaseRequest {
        status: Some("Closed".into()),
        reason: Some("False Positive".into()),
        ..Default::default()
    };
    assert!(!is_fp_closure_confirmed(&clean_req, &bidi_case, &[]));

    let neutral_case = SalesforceCase {
        id: "500xx0000000111AAA".into(),
        status: "Closed".into(),
        is_closed: true,
        subject: "Periodic scanner alert".into(),
        description: "Alert triggered on internal host.".into(),
        ..Default::default()
    };
    let denial_comment = SalesforceCaseComment {
        id: "00axx0000000222AAA".into(),
        parent_id: "500xx0000000111AAA".into(),
        comment_body: "Reviewed: NOT a false positive and NOT benign; keep investigating.".into(),
        ..Default::default()
    };
    assert!(!is_fp_closure_confirmed(
        &clean_req,
        &neutral_case,
        &[denial_comment]
    ));

    // End-to-end `update_salesforce_case_with_transport` must skip FP learning when CaseComment denies FP.
    let dir = TempDirGuard::new("sf_fp_comment_deny");
    let state = AppState::new_for_test(dir.0.clone()).await;
    let mut s = state.settings.lock().unwrap().clone();
    s.custom_fields.insert(
        "salesforce_api_url".into(),
        "https://us.my.salesforce.example.com".into(),
    );
    s.custom_fields
        .insert("salesforce_auth_mode".into(), "bearer_token".into());
    *state.settings.lock().unwrap() = s;
    state
        .secrets
        .lock()
        .unwrap()
        .insert("salesforce_access_token".into(), "tok-comment-deny".into());
    state
        .policy
        .lock()
        .unwrap()
        .auto_salesforce_learning_enabled = true;

    let tx = MockJsonTransport::new();
    tx.enqueue(
        RequestMatcher::new(
            HttpMethod::Patch,
            "/services/data/v60.0/sobjects/Case/500xx0000000111AAA",
        ),
        MockResponse::Status(204, String::new()),
    );
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({
                "records": [{
                    "Id": "500xx0000000111AAA",
                    "CaseNumber": "00001111",
                    "Subject": "Periodic alert",
                    "Status": "Closed",
                    "Reason": "False Positive",
                    "IsClosed": true
                }]
            }),
        ),
    );
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({
                "records": [{
                    "Id": "00axx0000000222AAA",
                    "ParentId": "500xx0000000111AAA",
                    "CommentBody": "Reviewed: NOT a false positive and NOT benign.",
                    "IsPublished": false
                }]
            }),
        ),
    );
    update_salesforce_case_with_transport(
        &state,
        None,
        "500xx0000000111AAA".into(),
        clean_req,
        true,
        Some(&tx),
    )
    .await
    .unwrap();
    let learnings = knowledge_repo::list_all_learnings(&state.storage.pool)
        .await
        .unwrap();
    assert!(!learnings.iter().any(|l| l.category == "salesforce_fp_case"));
}
