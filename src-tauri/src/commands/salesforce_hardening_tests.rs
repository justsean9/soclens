//! Hardening regression tests covering `splunk_ca_bundle` cross-alias locks,
//! declarative cross-clause FP denials, zero-oracle locked Salesforce checks,
//! and non-sensitive `"********"` placeholder rejections.

use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::get_bootstrap_state_inner;
use crate::commands::rbac::CallerRole;
use crate::commands::salesforce::{
    add_salesforce_case_comment_with_transport, assign_salesforce_case_with_transport,
    create_salesforce_case_with_transport, get_salesforce_case_with_transport,
    get_salesforce_hydrated_reference_data_inner, hydrate_salesforce_reference_data_with_transport,
    save_salesforce_instances_inner, search_salesforce_cases_with_transport,
    update_salesforce_case_with_transport, SalesforceInstanceSecretInput,
};
use crate::commands::salesforce_tests::{sample_sf_instance, TempDirGuard};
use crate::commands::salesforce_types::{is_fp_case_closure, is_fp_closure_confirmed};
use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
use crate::commands::settings_store::{
    import_settings_from_path_inner, save_structured_settings_inner, switch_or_create_profile_inner,
};
use crate::state::AppState;
use serde_json::json;
use soclens_connectors::salesforce::{
    SalesforceAddCommentRequest, SalesforceCase, SalesforceCaseComment, SalesforceCaseFilter,
    SalesforceCreateCaseRequest, SalesforceUpdateCaseRequest,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::HttpMethod;
use soclens_storage::knowledge_repo;
use std::collections::HashMap;

fn payload_from_state(state: &AppState) -> SaveSettingsPayload {
    SaveSettingsPayload {
        settings: state.settings.lock().unwrap().clone(),
        policy: state.policy.lock().unwrap().clone(),
        preferences: state.preferences.lock().unwrap().clone(),
        branding: state.branding.lock().unwrap().clone(),
        secrets: None,
        vault_passphrase: None,
    }
}

#[tokio::test]
async fn splunk_ca_bundle_policy_locks_all_ca_aliases_and_masks_bootstrap() {
    let dir = TempDirGuard::new("splunk_ca_alias_lock");
    let state = AppState::new_for_test(dir.0.clone()).await;

    upsert_admin_controlled_setting_inner(
        &state,
        None,
        "splunk_ca_bundle".into(),
        "/etc/ssl/corp-splunk-ca.pem".into(),
        Some("network".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();

    state.settings_store.lock().unwrap().profiles.insert(
        "rogue_prof".into(),
        HashMap::from([("salesforce_ca_bundle".into(), "/tmp/rogue.pem".into())]),
    );
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // Bootstrap masks `splunk_ca_bundle` and rehydrates effective value to runtime.
    let boot = get_bootstrap_state_inner(&state).await.unwrap();
    assert_eq!(boot.settings.splunk_ca_bundle, "********");
    assert_eq!(
        state.settings.lock().unwrap().splunk_ca_bundle,
        "/etc/ssl/corp-splunk-ca.pem"
    );

    // Non-admin cannot override via `save_settings_inner` (struct field or any CA custom_fields alias).
    let mut p_struct = payload_from_state(&state);
    p_struct.settings.splunk_ca_bundle = "/tmp/evil.pem".into();
    assert!(save_settings_inner(&state, p_struct)
        .await
        .unwrap_err()
        .contains("locked"));

    for alias in [
        "ca_bundle",
        "splunk_ca_bundle",
        "salesforce_ca_bundle",
        "grafana_ca_bundle",
    ] {
        let mut p_alias = payload_from_state(&state);
        p_alias.settings.splunk_ca_bundle = "********".into();
        p_alias
            .settings
            .custom_fields
            .insert(alias.into(), "/tmp/rogue.pem".into());
        assert!(
            save_settings_inner(&state, p_alias)
                .await
                .unwrap_err()
                .contains("locked"),
            "alias {alias} must be blocked in save_settings_inner"
        );
        assert!(
            save_structured_settings_inner(
                &state,
                "default".into(),
                HashMap::from([(alias.to_string(), "/tmp/rogue.pem".into())]),
                vec![],
                false,
            )
            .await
            .unwrap_err()
            .contains("locked"),
            "alias {alias} must be blocked in save_structured_settings_inner"
        );
    }

    let sw_err = switch_or_create_profile_inner(&state, "rogue_prof".into(), false)
        .await
        .unwrap_err();
    assert!(
        sw_err.contains("Permission denied")
            && (sw_err.contains("locked") || sw_err.contains("administrator role")),
        "got: {sw_err}"
    );
    let imp_path = dir.0.join("imp_ca.json");
    std::fs::write(
        &imp_path,
        r#"{"schema_version":2,"active_profile":"imp","profiles":{"imp":{"ca_bundle":"/tmp/imp.pem"}}}"#,
    )
    .unwrap();
    let imp_err = import_settings_from_path_inner(&state, imp_path.to_string_lossy().into(), false)
        .await
        .unwrap_err();
    assert!(
        imp_err.contains("Permission denied")
            && (imp_err.contains("locked") || imp_err.contains("administrator role")),
        "got: {imp_err}"
    );

    // Reverse lock: locking `ca_bundle` blocks `splunk_ca_bundle` custom_fields smuggling too.
    let dir2 = TempDirGuard::new("ca_locks_splunk_cf");
    let state2 = AppState::new_for_test(dir2.0.clone()).await;
    upsert_admin_controlled_setting_inner(
        &state2,
        None,
        "ca_bundle".into(),
        "/etc/ssl/root.pem".into(),
        Some("network".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    state2.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    let mut p_rev = payload_from_state(&state2);
    p_rev.settings.splunk_ca_bundle = "********".into();
    p_rev
        .settings
        .custom_fields
        .insert("splunk_ca_bundle".into(), "/tmp/rogue.pem".into());
    assert!(save_settings_inner(&state2, p_rev)
        .await
        .unwrap_err()
        .contains("locked"));
}

#[tokio::test]
async fn salesforce_zero_oracle_locked_checks_non_sensitive_mask_rejections_and_fp_denials() {
    // 1. Declarative cross-clause FP denials (`[MEDIUM-1]`) must abort FP learning cleanly.
    for denied_note in [
        "Benign activity. Denied by SOC lead.",
        "False positive. Incorrect assessment.",
        "Authorized event. Rejected upon review.",
    ] {
        assert!(!is_fp_case_closure(&SalesforceUpdateCaseRequest {
            status: Some("Closed".into()),
            reason: Some("False Positive".into()),
            resolution_summary: Some(denied_note.into()),
            ..Default::default()
        }));
    }

    let req_fp = SalesforceUpdateCaseRequest {
        status: Some("Closed".into()),
        reason: Some("False Positive".into()),
        ..Default::default()
    };
    let clean_case = SalesforceCase {
        id: "500xx0000000333AAA".into(),
        status: "Closed".into(),
        is_closed: true,
        subject: "Periodic sweep".into(),
        ..Default::default()
    };
    let comment = SalesforceCaseComment {
        id: "00axx0000000333AAA".into(),
        parent_id: "500xx0000000333AAA".into(),
        comment_body: "False positive. Incorrect assessment.".into(),
        ..Default::default()
    };
    assert!(!is_fp_closure_confirmed(&req_fp, &clean_case, &[comment]));

    let dir = TempDirGuard::new("sf_round6_sec");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // 2. Non-sensitive `"********"` placeholders fail closed (`[MEDIUM-3]`).
    for non_sens_key in [
        "salesforce_api_url",
        "salesforce_ca_bundle",
        "salesforce_verify_ssl",
        "salesforce_sync_interval_mins",
        "auto_salesforce_learning_enabled",
    ] {
        assert!(
            save_structured_settings_inner(
                &state,
                "default".into(),
                HashMap::from([(non_sens_key.to_string(), "********".into())]),
                vec![],
                false,
            )
            .await
            .unwrap_err()
            .contains("Validation error"),
            "save_structured_settings must reject `{non_sens_key}` = ********"
        );
        let mut p = payload_from_state(&state);
        p.settings
            .custom_fields
            .insert(non_sens_key.into(), "********".into());
        let err_save = save_settings_inner(&state, p).await.unwrap_err();
        assert!(
            err_save.contains("Validation error") || err_save.contains("Disabling TLS"),
            "save_settings must reject `{non_sens_key}` = ********, got: {err_save}"
        );
    }
    let mut p_ca = payload_from_state(&state);
    p_ca.settings.splunk_ca_bundle = "********".into();
    assert!(save_settings_inner(&state, p_ca)
        .await
        .unwrap_err()
        .contains("Validation error"));

    // 3. Exact-match oracle prevention (`[MEDIUM-2]`): sensitive URL + locked credential returns
    // identical Permission denied error for BOTH wrong guess and exact URL guess across entrypoints.
    let secret_url = "https://hidden-corp-sf.my.salesforce.example.com";
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![sample_sf_instance("primary", secret_url)],
        Some(HashMap::from([(
            "primary".into(),
            SalesforceInstanceSecretInput {
                client_secret: Some("locked-sf-csec".into()),
                ..Default::default()
            },
        )])),
        false,
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_client_secret".into(),
        "locked-sf-csec".into(),
        Some("salesforce".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_api_url".into(),
        String::new(),
        Some("salesforce".into()),
        Some(true),
        Some(false),
    )
    .await
    .unwrap();

    // End-to-end check that declarative FP comment denial skips learning too.
    let mut s_tok = state.settings.lock().unwrap().clone();
    s_tok
        .custom_fields
        .insert("salesforce_auth_mode".into(), "bearer_token".into());
    *state.settings.lock().unwrap() = s_tok;
    state
        .secrets
        .lock()
        .unwrap()
        .insert("salesforce_access_token".into(), "tok-decl-deny".into());
    state
        .policy
        .lock()
        .unwrap()
        .auto_salesforce_learning_enabled = true;
    let tx = MockJsonTransport::new();
    tx.enqueue(
        RequestMatcher::new(
            HttpMethod::Patch,
            "/services/data/v60.0/sobjects/Case/500xx0000000333AAA",
        ),
        MockResponse::Status(204, String::new()),
    );
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({"records": [{"Id": "500xx0000000333AAA", "CaseNumber": "00003333", "Subject": "Periodic sweep", "Status": "Closed", "Reason": "False Positive", "IsClosed": true}]}),
        ),
    );
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({"records": [{"Id": "00axx0000000333AAA", "ParentId": "500xx0000000333AAA", "CommentBody": "False positive. Incorrect assessment."}]}),
        ),
    );
    update_salesforce_case_with_transport(
        &state,
        None,
        "500xx0000000333AAA".into(),
        req_fp,
        true,
        Some(&tx),
    )
    .await
    .unwrap();
    assert!(knowledge_repo::list_all_learnings(&state.storage.pool)
        .await
        .unwrap()
        .is_empty());

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    for candidate_url in ["https://wrong-guess.example.com", secret_url] {
        let e1 = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([("salesforce_api_url".into(), candidate_url.into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(e1.contains("Permission denied"), "got: {e1}");

        let mut p = payload_from_state(&state);
        p.settings
            .custom_fields
            .insert("salesforce_api_url".into(), candidate_url.into());
        let e2 = save_settings_inner(&state, p).await.unwrap_err();
        assert!(e2.contains("Permission denied"), "got: {e2}");

        let mut inst = sample_sf_instance("primary", candidate_url);
        inst.auth_mode = "bearer_token".into();
        let e3 = save_salesforce_instances_inner(&state, "default".into(), vec![inst], None, false)
            .await
            .unwrap_err();
        assert!(e3.contains("Permission denied"), "got: {e3}");
    }
}

#[tokio::test]
async fn salesforce_named_json_and_defaulted_fields_zero_oracle() {
    let dir = TempDirGuard::new("sf_zero_oracle_edge");
    let state = AppState::new_for_test(dir.0.clone()).await;

    let secret_emea_url = "https://secret-emea.my.salesforce.example.com";
    let mut primary = sample_sf_instance("primary", "https://us.my.salesforce.example.com");
    primary.api_version = "v61.0".into();
    primary.auth_mode = "bearer_token".into();
    let emea = sample_sf_instance("emea", secret_emea_url);
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![primary, emea],
        Some(HashMap::from([
            (
                "primary".into(),
                SalesforceInstanceSecretInput {
                    access_token: Some("tok-prim-lock".into()),
                    client_secret: Some("sec-prim-lock".into()),
                    ..Default::default()
                },
            ),
            (
                "emea".into(),
                SalesforceInstanceSecretInput {
                    client_secret: Some("sec-emea-lock".into()),
                    ..Default::default()
                },
            ),
        ])),
        false,
    )
    .await
    .unwrap();

    for k in [
        "salesforce_client_secret",
        "salesforce_instance_emea_client_secret",
    ] {
        upsert_admin_controlled_setting_inner(
            &state,
            Some("default".into()),
            k.into(),
            "locked-csec".into(),
            Some("salesforce".into()),
            Some(true),
            Some(true),
        )
        .await
        .unwrap();
    }
    // Mark metadata sensitive (NOT locked, and `salesforce_instances_json` left un-marked).
    for (k, v) in [
        ("salesforce_api_url", ""),
        ("salesforce_api_version", "v61.0"),
        ("salesforce_auth_mode", "bearer_token"),
        ("salesforce_enabled", "true"),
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

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // 1. Bootstrap round-trip preserving `"********"` allows unrelated timezone update.
    let boot = get_bootstrap_state_inner(&state).await.unwrap();
    let mut p_ok = payload_from_state(&state);
    p_ok.settings = boot.settings.clone();
    p_ok.preferences.timezone = "UTC".into();
    save_settings_inner(&state, p_ok).await.unwrap();
    save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("soclens_timezone".into(), "UTC".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();

    // 2. [MEDIUM-1]: Guesses inside `salesforce_instances_json` against `emea` must BOTH fail identically.
    for guess in [
        "https://wrong-emea.my.salesforce.example.com",
        secret_emea_url,
    ] {
        let json_guess = json!([{
            "id": "emea",
            "name": "Salesforce emea",
            "api_url": guess,
            "api_version": "v60.0",
            "auth_mode": "oauth2_client_credentials",
            "enabled": true
        }])
        .to_string();
        let err = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([("salesforce_instances_json".into(), json_guess)]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(err.contains("Permission denied"), "got: {err}");
    }

    // 3. [MEDIUM-2]: Empty/defaulted/exact values on `api_version` & `auth_mode` fail identically.
    for (ver, mode) in [
        ("", "********"),
        ("v60.0", "********"),
        ("v61.0", "********"),
        ("********", ""),
        ("********", "oauth2_client_credentials"),
        ("********", "bearer_token"),
    ] {
        let mut p_inst = sample_sf_instance("primary", "********");
        p_inst.name = "Primary Salesforce".into();
        p_inst.api_version = ver.into();
        p_inst.auth_mode = mode.into();
        let err =
            save_salesforce_instances_inner(&state, "default".into(), vec![p_inst], None, false)
                .await
                .unwrap_err();
        assert!(
            err.contains("Permission denied"),
            "({ver}, {mode}) got: {err}"
        );
    }

    // Omitting or sending "" / "v60.0" / "v61.0" for `salesforce_api_version` in `save_settings_inner`.
    for ver_opt in [None, Some(""), Some("v60.0"), Some("v61.0")] {
        let mut p_set = payload_from_state(&state);
        p_set.settings = boot.settings.clone();
        match ver_opt {
            None => {
                p_set
                    .settings
                    .custom_fields
                    .remove("salesforce_api_version");
            }
            Some(v) => {
                p_set
                    .settings
                    .custom_fields
                    .insert("salesforce_api_version".into(), v.into());
            }
        }
        let err = save_settings_inner(&state, p_set).await.unwrap_err();
        assert!(
            err.contains("Permission denied"),
            "ver={ver_opt:?} got: {err}"
        );
    }

    // 4. [LOW-1]: Locking credential + marking `salesforce_name` sensitive blocks non-admin
    // overrides and eliminates name oracle across `save_structured_settings_inner`, `save_settings_inner`,
    // `switch_or_create_profile_inner`, and `import_settings_from_path_inner`, plus non-sensitive renames.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    upsert_admin_controlled_setting_inner(
        &state,
        None,
        "salesforce_name".into(),
        "Classified Gov Org".into(),
        Some("salesforce".into()),
        Some(true),
        Some(false),
    )
    .await
    .unwrap();
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    for guess_name in ["Tampered", "Classified Gov Org"] {
        assert!(save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([("salesforce_name".into(), guess_name.into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));

        let mut p_nm = payload_from_state(&state);
        p_nm.settings = get_bootstrap_state_inner(&state).await.unwrap().settings;
        p_nm.settings
            .custom_fields
            .insert("salesforce_name".into(), guess_name.into());
        assert!(save_settings_inner(&state, p_nm)
            .await
            .unwrap_err()
            .contains("Permission denied"));
    }

    state.settings_store.lock().unwrap().profiles.insert(
        "probe_name".into(),
        HashMap::from([("salesforce_name".into(), "Classified Gov Org".into())]),
    );
    assert!(
        switch_or_create_profile_inner(&state, "probe_name".into(), false)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );
    let imp_name_path = dir.0.join("imp_name_probe.json");
    std::fs::write(
        &imp_name_path,
        r#"{"schema_version":2,"active_profile":"imp_nm","profiles":{"imp_nm":{"salesforce_name":"Classified Gov Org"}}}"#,
    )
    .unwrap();
    assert!(
        import_settings_from_path_inner(&state, imp_name_path.to_string_lossy().into(), false)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );

    // Renaming a locked named instance across profile switch even when `salesforce_name` is NOT sensitive fails.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    upsert_admin_controlled_setting_inner(
        &state,
        None,
        "salesforce_name".into(),
        String::new(),
        Some("salesforce".into()),
        Some(false),
        Some(false),
    )
    .await
    .unwrap();
    state.settings_store.lock().unwrap().profiles.insert(
        "rename_emea".into(),
        HashMap::from([(
            "salesforce_instances_json".into(),
            json!([{"id":"emea","name":"Renamed EMEA","api_url":secret_emea_url}]).to_string(),
        )]),
    );
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    assert!(
        switch_or_create_profile_inner(&state, "rename_emea".into(), false)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );

    // 5. [MEDIUM-1] (cross-profile): Non-default active profile `corp_prod` with profile-scoped
    // locked secret & sensitive URL must deny BOTH wrong and exact URL guesses targeting `probe`.
    let dir2 = TempDirGuard::new("sf_cross_prof_oracle");
    let st2 = AppState::new_for_test(dir2.0.clone()).await;
    let corp_secret_url = "https://hidden-corp.my.salesforce.example.com";
    save_salesforce_instances_inner(
        &st2,
        "corp_prod".into(),
        vec![sample_sf_instance("primary", corp_secret_url)],
        Some(HashMap::from([(
            "primary".into(),
            SalesforceInstanceSecretInput {
                client_secret: Some("corp-locked-sec".into()),
                ..Default::default()
            },
        )])),
        false,
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &st2,
        Some("corp_prod".into()),
        "salesforce_client_secret".into(),
        "corp-locked-sec".into(),
        Some("salesforce".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &st2,
        Some("corp_prod".into()),
        "salesforce_api_url".into(),
        corp_secret_url.into(),
        Some("salesforce".into()),
        Some(true),
        Some(false),
    )
    .await
    .unwrap();

    st2.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    for guess_url in [
        "https://wrong-probe.my.salesforce.example.com",
        corp_secret_url,
    ] {
        let mut p_probe = sample_sf_instance("primary", guess_url);
        p_probe.auth_mode = "oauth2_client_credentials".into();
        let err = save_salesforce_instances_inner(&st2, "probe".into(), vec![p_probe], None, false)
            .await
            .unwrap_err();
        assert!(err.contains("Permission denied"), "got: {err}");
    }
}

#[tokio::test]
async fn salesforce_sensitive_operational_scrubbing_web_url_strip_and_mask_rejections() {
    let dir = TempDirGuard::new("sf_ops_scrub");
    let state = AppState::new_for_test(dir.0.clone()).await;

    let mut prim = sample_sf_instance("primary", "https://hidden-api.my.salesforce.example.com");
    prim.login_url = "https://hidden-login.my.salesforce.example.com".into();
    prim.web_base_url = "https://hidden-ui.lightning.force.example.com".into();
    prim.auth_mode = "oauth2_client_credentials".into();
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![prim],
        Some(HashMap::from([(
            "primary".into(),
            SalesforceInstanceSecretInput {
                client_secret: Some("csec-ops-scrub".into()),
                ..Default::default()
            },
        )])),
        false,
    )
    .await
    .unwrap();

    // [LOW-1]: Reject non-sensitive `"********"` in `salesforce_instances_json` subfields and dedicated struct/pref fields.
    let bad_json = r#"[{"id":"ops","name":"********","api_url":"https://ops.my.salesforce.example.com","client_id":"********","username":"********"}]"#;
    assert!(save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("salesforce_instances_json".into(), bad_json.into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err()
    .contains("Validation error"));

    let mut p_s1 = payload_from_state(&state);
    p_s1.settings.s1_base_url = "********".into();
    assert!(save_settings_inner(&state, p_s1)
        .await
        .unwrap_err()
        .contains("Validation error"));

    let mut p_tz = payload_from_state(&state);
    p_tz.preferences.timezone = "********".into();
    assert!(save_settings_inner(&state, p_tz)
        .await
        .unwrap_err()
        .contains("Validation error"));

    // Mark URLs sensitive; switch to Analyst and verify operational outputs & errors never leak URLs/warnings.
    for k in [
        "salesforce_api_url",
        "salesforce_login_url",
        "salesforce_web_base_url",
    ] {
        upsert_admin_controlled_setting_inner(
            &state,
            None,
            k.into(),
            String::new(),
            Some("salesforce".into()),
            Some(true),
            Some(false),
        )
        .await
        .unwrap();
    }
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // Hydration: 403 warning containing hidden URL is scrubbed before caching and reading.
    let tx_hyd = MockJsonTransport::new();
    tx_hyd.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/oauth2/token"),
        MockResponse::json(
            200,
            json!({
                "access_token": "tok-ops-scrub",
                "instance_url": "https://hidden-api.my.salesforce.example.com",
                "expires_in": 3600
            }),
        ),
    );
    tx_hyd.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::Status(
            403,
            "INSUFFICIENT_ACCESS at https://hidden-api.my.salesforce.example.com/sobjects/User"
                .into(),
        ),
    );
    for _ in 0..4 {
        tx_hyd.enqueue(
            RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
            MockResponse::json(200, json!({"records": []})),
        );
    }
    tx_hyd.enqueue(
        RequestMatcher::new(
            HttpMethod::Get,
            "/services/data/v60.0/sobjects/Case/describe",
        ),
        MockResponse::json(200, json!({"fields": []})),
    );
    let hyd =
        hydrate_salesforce_reference_data_with_transport(&state, None, Some(10), Some(&tx_hyd))
            .await
            .unwrap();
    assert_eq!(hyd.warnings.len(), 1);
    assert!(!hyd.warnings[0].contains("hidden-api.my.salesforce.example.com"));
    let cached = get_salesforce_hydrated_reference_data_inner(&state, None)
        .await
        .unwrap()
        .unwrap();
    assert!(!cached.warnings[0].contains("hidden-api.my.salesforce.example.com"));

    let tok_resp = MockResponse::json(
        200,
        json!({
            "access_token": "tok-ops-scrub",
            "instance_url": "https://hidden-api.my.salesforce.example.com",
            "expires_in": 3600
        }),
    );

    // search_cases / get_case / create_case strip `web_url` when web_base_url or api_url is sensitive.
    let tx_ok = MockJsonTransport::new();
    tx_ok.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/oauth2/token"),
        tok_resp.clone(),
    );
    tx_ok.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({"records": [{"Id": "500xx0000000444AAA", "CaseNumber": "00004444", "Subject": "Test"}]}),
        ),
    );
    let found = search_salesforce_cases_with_transport(
        &state,
        None,
        SalesforceCaseFilter::default(),
        Some(&tx_ok),
    )
    .await
    .unwrap();
    assert_eq!(found[0].web_url, None);

    tx_ok.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/oauth2/token"),
        tok_resp.clone(),
    );
    tx_ok.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({"records": [{"Id": "500xx0000000444AAA", "CaseNumber": "00004444", "Subject": "Test"}]}),
        ),
    );
    tx_ok.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({"records": []})),
    );
    let detail =
        get_salesforce_case_with_transport(&state, None, "500xx0000000444AAA".into(), Some(&tx_ok))
            .await
            .unwrap();
    assert_eq!(detail.case.web_url, None);

    tx_ok.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/oauth2/token"),
        tok_resp,
    );
    tx_ok.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/data/v60.0/sobjects/Case"),
        MockResponse::json(201, json!({"id": "500xx0000000444AAA", "success": true})),
    );
    let created = create_salesforce_case_with_transport(
        &state,
        None,
        SalesforceCreateCaseRequest {
            subject: "Alert".into(),
            description: "Desc".into(),
            ..Default::default()
        },
        true,
        Some(&tx_ok),
    )
    .await
    .unwrap();
    assert_eq!(created.web_url, None);

    // Error paths scrub sensitive login/api URLs across search/get/create/update/assign/comment/hydrate.
    let err_body = MockResponse::Status(
        502,
        "error sending request for url (https://hidden-api.my.salesforce.example.com/services/data/v60.0) via https://hidden-login.my.salesforce.example.com".into(),
    );
    for _ in 0..7 {
        tx_ok.enqueue(RequestMatcher::default(), err_body.clone());
    }
    let errs = vec![
        hydrate_salesforce_reference_data_with_transport(&state, None, None, Some(&tx_ok))
            .await
            .unwrap_err(),
        search_salesforce_cases_with_transport(&state, None, Default::default(), Some(&tx_ok))
            .await
            .unwrap_err(),
        get_salesforce_case_with_transport(&state, None, "500xx0000000444AAA".into(), Some(&tx_ok))
            .await
            .unwrap_err(),
        create_salesforce_case_with_transport(
            &state,
            None,
            SalesforceCreateCaseRequest {
                subject: "Subj".into(),
                ..Default::default()
            },
            true,
            Some(&tx_ok),
        )
        .await
        .unwrap_err(),
        update_salesforce_case_with_transport(
            &state,
            None,
            "500xx0000000444AAA".into(),
            SalesforceUpdateCaseRequest {
                status: Some("Closed".into()),
                ..Default::default()
            },
            true,
            Some(&tx_ok),
        )
        .await
        .unwrap_err(),
        assign_salesforce_case_with_transport(
            &state,
            None,
            "500xx0000000444AAA".into(),
            Some("005xx0000000001AAA".into()),
            false,
            true,
            Some(&tx_ok),
        )
        .await
        .unwrap_err(),
        add_salesforce_case_comment_with_transport(
            &state,
            None,
            SalesforceAddCommentRequest {
                case_id: "500xx0000000444AAA".into(),
                comment_body: "Note".into(),
                is_published: false,
            },
            true,
            false,
            Some(&tx_ok),
        )
        .await
        .unwrap_err(),
    ];
    for e in errs {
        assert!(
            !e.contains("hidden-api.my.salesforce.example.com"),
            "leaked api_url: {e}"
        );
        assert!(
            !e.contains("hidden-login.my.salesforce.example.com"),
            "leaked login_url: {e}"
        );
    }
}
