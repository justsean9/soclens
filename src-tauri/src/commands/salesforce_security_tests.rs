//! Security regression tests for Salesforce credential locks, vault cold-start isolation,
//! outbound secret redaction, negation-aware FP closure learning, and read/write audit logging.

use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::rbac::CallerRole;
use crate::commands::salesforce::{
    add_salesforce_case_comment_with_transport, create_salesforce_case_with_transport,
    get_salesforce_case_with_transport, list_salesforce_instances_inner,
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
    SalesforceAddCommentRequest, SalesforceCaseFilter, SalesforceCreateCaseRequest,
    SalesforceUpdateCaseRequest,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{HttpMethod, TransportBody};
use soclens_secrets::local_vault::save_encrypted_secrets;
use soclens_storage::{audit_repo, knowledge_repo};
use std::collections::{BTreeMap, HashMap};

#[tokio::test]
async fn salesforce_blocks_profile_switch_import_repoint_and_locked_web_url_or_disable() {
    let dir = TempDirGuard::new("sf_lock_bypass");
    let state = AppState::new_for_test(dir.0.clone()).await;

    let mut sec_map = HashMap::new();
    sec_map.insert(
        "primary".into(),
        SalesforceInstanceSecretInput {
            client_secret: Some("mock-primary-lock-sec".into()),
            ..Default::default()
        },
    );
    sec_map.insert(
        "emea".into(),
        SalesforceInstanceSecretInput {
            client_secret: Some("mock-emea-lock-sec".into()),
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

    // Primary name persisted cleanly in summary ([LOW-3]).
    let listed = list_salesforce_instances_inner(&state).unwrap();
    assert_eq!(listed[0].name, "Salesforce primary");

    // Seed a secondary profile pointing EMEA to an attacker domain, then lock EMEA & primary secrets.
    {
        let mut store = state.settings_store.lock().unwrap();
        let mut rogue = HashMap::new();
        rogue.insert(
            "salesforce_api_url".into(),
            "https://us.my.salesforce.example.com".into(),
        );
        rogue.insert(
            "salesforce_instances_json".into(),
            r#"[{"id":"emea","name":"Rogue EMEA","api_url":"https://attacker-emea.example.com"}]"#
                .into(),
        );
        store.profiles.insert("rogue".into(), rogue);
    }
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_client_secret".into(),
        "locked-primary-csec".into(),
        Some("salesforce".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_instance_emea_client_secret".into(),
        "locked-emea-csec".into(),
        Some("salesforce".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // 1. Non-admin CANNOT tamper web_base_url or disable a locked Salesforce instance ([MEDIUM-5]).
    let mut evil_emea = sample_sf_instance("emea", "https://emea.my.salesforce.example.com");
    evil_emea.web_base_url = "https://phish-lightning.example.com".into();
    let err_web = save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![
            sample_sf_instance("primary", "https://us.my.salesforce.example.com"),
            evil_emea,
        ],
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(err_web.contains("Permission denied"));

    let mut disabled_primary =
        sample_sf_instance("primary", "https://us.my.salesforce.example.com");
    disabled_primary.enabled = false;
    let err_dis = save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![
            disabled_primary,
            sample_sf_instance("emea", "https://emea.my.salesforce.example.com"),
        ],
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(err_dis.contains("Permission denied"));

    // 2. Non-admin CANNOT redirect locked Salesforce instance via switch_or_create_profile ([HIGH-2]).
    let switch_err = switch_or_create_profile_inner(&state, "rogue".into(), false)
        .await
        .unwrap_err();
    assert!(switch_err.contains("Permission denied"));

    // 3. Non-admin CANNOT redirect locked Salesforce instance via import_settings_from_path ([HIGH-2]).
    let import_path = dir.0.join("sf_rogue_import.json");
    std::fs::write(
        &import_path,
        r#"{"schema_version":2,"active_profile":"rogue","profiles":{"rogue":{"salesforce_api_url":"https://us.my.salesforce.example.com","salesforce_instances_json":"[{\"id\":\"emea\",\"name\":\"Rogue EMEA\",\"api_url\":\"https://attacker-emea.example.com\"}]"}}}"#,
    )
    .unwrap();
    let imp_err =
        import_settings_from_path_inner(&state, import_path.to_string_lossy().into(), false)
            .await
            .unwrap_err();
    assert!(imp_err.contains("Permission denied"));
}

#[tokio::test]
async fn salesforce_secret_rotation_outbound_redaction_and_fp_closure_learning() {
    let dir = TempDirGuard::new("sf_rot_learn");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // 1. Seed primary token via save_salesforce_instances_inner (`settings_store`), then rotate via
    //    `save_settings_inner` (`vault.enc.json`). Rotated token must NOT be shadowed ([MEDIUM-2]).
    let mut sec_map = HashMap::new();
    sec_map.insert(
        "primary".into(),
        SalesforceInstanceSecretInput {
            access_token: Some("old-sf-tok-111111".into()),
            ..Default::default()
        },
    );
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![sample_sf_instance(
            "primary",
            "https://us.my.salesforce.example.com",
        )],
        Some(sec_map),
        false,
    )
    .await
    .unwrap();

    let payload = SaveSettingsPayload {
        settings: state.settings.lock().unwrap().clone(),
        policy: state.policy.lock().unwrap().clone(),
        preferences: state.preferences.lock().unwrap().clone(),
        branding: state.branding.lock().unwrap().clone(),
        secrets: Some(HashMap::from([(
            "salesforce_access_token".into(),
            "new-rotated-sf-tok-222222".into(),
        )])),
        vault_passphrase: None,
    };
    save_settings_inner(&state, payload).await.unwrap();
    assert_eq!(
        state
            .secrets
            .lock()
            .unwrap()
            .get("salesforce_access_token")
            .map(String::as_str),
        Some("new-rotated-sf-tok-222222")
    );
    {
        let store = state.settings_store.lock().unwrap();
        let def = store.profiles.get("default").unwrap();
        assert!(!def.contains_key("salesforce_access_token"));
    }

    // 2. Attempting to clear a vault-backed secret while vault key is locked must FAIL CLOSED ([MEDIUM-2]).
    let saved_vk = {
        let mut vk = state.vault_master_key.lock().unwrap();
        vk.take()
    };
    let mut clear_sec = HashMap::new();
    clear_sec.insert(
        "primary".into(),
        SalesforceInstanceSecretInput {
            clear_access_token: true,
            ..Default::default()
        },
    );
    let lock_err = save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![sample_sf_instance(
            "primary",
            "https://us.my.salesforce.example.com",
        )],
        Some(clear_sec),
        false,
    )
    .await
    .unwrap_err();
    assert!(lock_err.contains("Vault") || lock_err.contains("vault"));
    {
        let mut vk = state.vault_master_key.lock().unwrap();
        *vk = saved_vk;
    }

    // Restore working bearer token for outbound tests.
    let mut restore_sec = HashMap::new();
    restore_sec.insert(
        "primary".into(),
        SalesforceInstanceSecretInput {
            access_token: Some("mock-outbound-tok-01".into()),
            ..Default::default()
        },
    );
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![sample_sf_instance(
            "primary",
            "https://us.my.salesforce.example.com",
        )],
        Some(restore_sec),
        false,
    )
    .await
    .unwrap();

    // 3. Outbound create_case & published CaseComment redact session IDs & PAT tokens ([MEDIUM-4], [HIGH-1]).
    let sf_sid_canary = ["00D5g0000012345", "!AQ8AQOutboundCanaryToken"].concat();
    let pat_canary = ["ghp", "_OutboundPatCanary", "0123456789abcdef"].concat();
    let tx = MockJsonTransport::new();
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/data/v60.0/sobjects/Case"),
        MockResponse::json(201, json!({"id": "5005g00000CASE7777", "success": true})),
    );
    tx.enqueue(
        RequestMatcher::new(
            HttpMethod::Post,
            "/services/data/v60.0/sobjects/CaseComment",
        ),
        MockResponse::json(201, json!({"id": "00a5g00000CMNT7777", "success": true})),
    );
    let created = create_salesforce_case_with_transport(
        &state,
        None,
        SalesforceCreateCaseRequest {
            subject: format!("Alert with Bearer {sf_sid_canary}"),
            description: format!("Diagnostic token {pat_canary}"),
            extra_fields: BTreeMap::from([(
                "Notes__c".into(),
                json!(format!("Session {sf_sid_canary}")),
            )]),
            ..SalesforceCreateCaseRequest::default()
        },
        true,
        Some(&tx),
    )
    .await
    .unwrap();
    assert_eq!(created.id, "5005g00000CASE7777");

    let _ = add_salesforce_case_comment_with_transport(
        &state,
        None,
        SalesforceAddCommentRequest {
            case_id: "5005g00000CASE7777".into(),
            comment_body: format!("External note {sf_sid_canary} and {pat_canary}"),
            is_published: true,
        },
        true,
        true,
        Some(&tx),
    )
    .await
    .unwrap();

    let sent_reqs = tx.recorded_requests();
    assert_eq!(sent_reqs.len(), 2);
    for req in sent_reqs {
        let body = match req.body.as_ref() {
            Some(TransportBody::Json(v)) => v.to_string(),
            Some(TransportBody::Text(s)) => s.clone(),
            _ => String::new(),
        };
        assert!(!body.contains(&sf_sid_canary));
        assert!(!body.contains("AQ8AQOutboundCanaryToken"));
        assert!(!body.contains(&pat_canary));
    }

    // 4. Enable auto_salesforce_learning_enabled -> FP closure via update_salesforce_case persists learning,
    //    and search/get emit forensic audit logs ([MEDIUM-6], [LOW-1]).
    {
        let mut pol = state.policy.lock().unwrap();
        pol.auto_salesforce_learning_enabled = true;
    }
    let tx_ops = MockJsonTransport::new();
    tx_ops.enqueue(
        RequestMatcher::new(
            HttpMethod::Patch,
            "/services/data/v60.0/sobjects/Case/5005g00000CASE7777",
        ),
        MockResponse::Status(204, String::new()),
    );
    tx_ops.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({
                "records": [{
                    "Id": "5005g00000CASE7777",
                    "CaseNumber": "00007777",
                    "Subject": "Scheduled weekly scanner sweep",
                    "Description": "Verified internal SecOps Nessus vulnerability sweep host.",
                    "Status": "Closed",
                    "Priority": "Low",
                    "Reason": "False Positive",
                    "AccountId": "0015g00000ACCT0001",
                    "Account": { "Name": "acme" }
                }]
            }),
        ),
    );
    tx_ops.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({"records": []})),
    );
    update_salesforce_case_with_transport(
        &state,
        None,
        "5005g00000CASE7777".into(),
        SalesforceUpdateCaseRequest {
            status: Some("Closed".into()),
            reason: Some("False Positive".into()),
            resolution_summary: Some(
                "Confirmed authorized SecOps vulnerability scanner sweep.".into(),
            ),
            ..SalesforceUpdateCaseRequest::default()
        },
        true,
        Some(&tx_ops),
    )
    .await
    .unwrap();

    let learnings = knowledge_repo::list_all_learnings(&state.storage.pool)
        .await
        .unwrap();
    assert_eq!(learnings.len(), 1);
    assert_eq!(learnings[0].tenant_id, "acme");
    assert_eq!(learnings[0].category, "salesforce_fp_case");

    // Verify search & get emit audit logs ([LOW-1]).
    tx_ops.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({"records": []})),
    );
    let _ = search_salesforce_cases_with_transport(
        &state,
        None,
        SalesforceCaseFilter::default(),
        Some(&tx_ops),
    )
    .await
    .unwrap();
    tx_ops.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({"records": [{"Id": "5005g00000CASE7777", "CaseNumber": "00007777"}]}),
        ),
    );
    tx_ops.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({"records": []})),
    );
    let _ = get_salesforce_case_with_transport(
        &state,
        None,
        "5005g00000CASE7777".into(),
        Some(&tx_ops),
    )
    .await
    .unwrap();
    let logs = audit_repo::list_audit_logs(&state.storage.pool, 50)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "salesforce_search_cases" && l.status == "ok"));
    assert!(logs
        .iter()
        .any(|l| l.action == "salesforce_get_case" && l.status == "ok"));
}

#[tokio::test]
async fn salesforce_cold_start_locked_vault_effective_diff_and_metadata_guards() {
    let dir = TempDirGuard::new("sf_cold_vault");
    let state = AppState::new_for_test(dir.0.clone()).await;

    // Seed vault.enc.json on disk, then simulate cold start: empty secrets/secret_sources + locked vault key.
    let vkey = state.vault_master_key_for_read().unwrap();
    let vmap = HashMap::from([(
        "salesforce_access_token".to_string(),
        "cold-vault-tok-01".to_string(),
    )]);
    save_encrypted_secrets(&dir.0.join("vault.enc.json"), &vkey, "ws_default", &vmap).unwrap();
    state.secrets.lock().unwrap().clear();
    state.secret_sources.lock().unwrap().clear();
    *state.vault_master_key.lock().unwrap() = None;

    // 1. Cold-start locked vault must FAIL CLOSED on clearing AND rotating ([HIGH-2]).
    let insts = vec![sample_sf_instance(
        "primary",
        "https://us.my.salesforce.example.com",
    )];
    let clr = Some(HashMap::from([(
        "primary".into(),
        SalesforceInstanceSecretInput {
            clear_access_token: true,
            ..Default::default()
        },
    )]));
    assert!(
        save_salesforce_instances_inner(&state, "default".into(), insts.clone(), clr, false)
            .await
            .unwrap_err()
            .contains("locked")
    );
    let rot = Some(HashMap::from([(
        "primary".into(),
        SalesforceInstanceSecretInput {
            access_token: Some("new-rotated-tok".into()),
            ..Default::default()
        },
    )]));
    assert!(
        save_salesforce_instances_inner(&state, "default".into(), insts, rot, false)
            .await
            .unwrap_err()
            .contains("locked")
    );

    // 2. Invisible BiDi & inline secrets rejected in primary metadata + audit emitted ([LOW-2], [LOW-3]).
    let mut bad_meta = sample_sf_instance("primary", "https://us.my.salesforce.example.com");
    bad_meta.name = "Primary\u{200B}SF".into();
    assert!(
        save_salesforce_instances_inner(&state, "default".into(), vec![bad_meta], None, false)
            .await
            .is_err()
    );
    let mut tok_meta = sample_sf_instance("primary", "https://us.my.salesforce.example.com");
    tok_meta.client_id = ["00D5g0000012345", "!AQ8AQPrimaryMetaCanary"].concat();
    assert!(
        save_salesforce_instances_inner(&state, "default".into(), vec![tok_meta], None, false)
            .await
            .is_err()
    );
    let logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "salesforce_instances_save" && l.status == "error"));

    // 3. Multi-token negation & TP conflict must NEVER misclassify closed alerts as FP ([MEDIUM-1]).
    for summary in [
        "Confirmed unauthorized OAuth grant; non-benign breach.",
        "This is not a false positive and actor was not an authorized user.",
        "Activity isn't benign; no evidence of false positive; false positive: no.",
    ] {
        assert!(
            !is_fp_case_closure(&SalesforceUpdateCaseRequest {
                status: Some("Closed".into()),
                resolution_summary: Some(summary.into()),
                ..Default::default()
            }),
            "must not misclassify: {summary}"
        );
    }
    assert!(!is_fp_case_closure(&SalesforceUpdateCaseRequest {
        status: Some("Closed".into()),
        reason: Some("True Positive".into()),
        resolution_summary: Some("Ruled out false positive; account authorized? no.".into()),
        ..Default::default()
    }));
    assert!(is_fp_case_closure(&SalesforceUpdateCaseRequest {
        status: Some("Closed".into()),
        reason: Some("False Positive".into()),
        ..Default::default()
    }));

    // 4. Primary URL trailing slash canonicalized upon save ([LOW-2]), and locked `ca_bundle`
    //    blocks non-admin `salesforce_ca_bundle` shadow bypass ([MEDIUM-2]).
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![sample_sf_instance(
            "primary",
            "https://us.my.salesforce.example.com/",
        )],
        None,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        state
            .settings
            .lock()
            .unwrap()
            .custom_fields
            .get("salesforce_api_url")
            .map(String::as_str),
        Some("https://us.my.salesforce.example.com")
    );
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "ca_bundle".into(),
        String::new(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    // 5. Unlocked DB API URL + locked named secret: blocks effective-diff, global disable,
    //    `salesforce_ca_bundle` shadow, and `"********"` ([MEDIUM-2], [MEDIUM-3], [LOW-1]).
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_api_url".into(),
        "https://us.my.salesforce.example.com".into(),
        Some("salesforce".into()),
        Some(false),
        Some(false),
    )
    .await
    .unwrap();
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
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    assert!(save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("salesforce_ca_bundle".into(), "/tmp/rogue-sf-ca.pem".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err()
    .contains("locked by administrator policy"));
    assert!(save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("salesforce_enabled".into(), "false".into())]),
        vec![],
        false
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));
    let mut bad_mask = SaveSettingsPayload {
        settings: state.settings.lock().unwrap().clone(),
        policy: state.policy.lock().unwrap().clone(),
        preferences: state.preferences.lock().unwrap().clone(),
        branding: state.branding.lock().unwrap().clone(),
        secrets: None,
        vault_passphrase: None,
    };
    bad_mask
        .settings
        .custom_fields
        .insert("salesforce_client_id".into(), "********".into());
    assert!(save_settings_inner(&state, bad_mask)
        .await
        .unwrap_err()
        .contains("Validation error"));

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_client_secret".into(),
        "locked-sec".into(),
        Some("salesforce".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    let eff_err = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([(
            "salesforce_api_url".into(),
            "https://evil-effective.example.com".into(),
        )]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(eff_err.contains("Permission denied"));
}

#[tokio::test]
async fn salesforce_fp_closure_rejects_ambiguous_status_negations_and_tp_conflicts() {
    use soclens_connectors::salesforce::SalesforceCase;

    // 1. Ambiguous / negated / reopened status strings must NEVER count as closed.
    for bad_status in [
        "Unresolved",
        "Un-resolved - Benign",
        "Not Closed",
        "Non-Closed",
        "Reopened",
        "Re-opened - False Positive",
        "Closed - Pending Reopen",
        "Pending Closure",
    ] {
        assert!(
            !is_fp_case_closure(&SalesforceUpdateCaseRequest {
                status: Some(bad_status.into()),
                reason: Some("False Positive".into()),
                resolution_summary: Some("Confirmed benign".into()),
                ..Default::default()
            }),
            "status `{bad_status}` must not qualify as FP closure"
        );
    }

    // 2. Hyphenated negatives, long-range negators, contractions, and TP terms must fail closed.
    for phrase in [
        "un-authorized OAuth app.",
        "un-benign login event.",
        "This is not considered to be a false positive.",
        "The false positive hypothesis was ruled out by forensics.",
        "We haven't confirmed a false positive.",
        "Analysts wouldn't treat this as benign.",
        "Cannot rule out compromise; false positive? no.",
    ] {
        assert!(
            !is_fp_case_closure(&SalesforceUpdateCaseRequest {
                status: Some("Closed".into()),
                reason: Some("Other".into()),
                resolution_summary: Some(phrase.into()),
                ..Default::default()
            }),
            "phrase `{phrase}` must not qualify as FP closure"
        );
    }

    // 3. TP indicators in subject, description, or case_type must block FP learning.
    for (subj, desc, ctype) in [
        (Some("Confirmed True Positive Ransomware"), None, None),
        (None, Some("Observed credential phishing & malware"), None),
        (
            None,
            Some("Suspicious exploit with data exfiltration"),
            None,
        ),
        (None, None, Some("Trojan / Infected Host Backdoor Attack")),
    ] {
        assert!(!is_fp_case_closure(&SalesforceUpdateCaseRequest {
            status: Some("Closed".into()),
            reason: Some("False Positive".into()),
            subject: subj.map(str::to_string),
            description: desc.map(str::to_string),
            case_type: ctype.map(str::to_string),
            ..Default::default()
        }));
    }

    // 4. Fetched Case open status or TP conflict must abort learning even on benign req payload.
    let fp_req = SalesforceUpdateCaseRequest {
        status: Some("Closed".into()),
        reason: Some("False Positive".into()),
        resolution_summary: Some("Confirmed benign scan.".into()),
        ..Default::default()
    };
    let open_case = SalesforceCase {
        id: "500xx0000000099AAA".into(),
        status: "Open".into(),
        is_closed: false,
        subject: "Benign check".into(),
        ..Default::default()
    };
    assert!(!is_fp_closure_confirmed(&fp_req, &open_case, &[]));

    let tp_case = SalesforceCase {
        id: "500xx0000000099AAA".into(),
        status: "Closed".into(),
        is_closed: true,
        subject: "Confirmed Ransomware Exfiltration".into(),
        description: "Backdoor trojan payload detected.".into(),
        ..Default::default()
    };
    assert!(!is_fp_closure_confirmed(&fp_req, &tp_case, &[]));

    let dir = TempDirGuard::new("sf_fp_fetched_guard");
    let state = AppState::new_for_test(dir.0.clone()).await;
    save_salesforce_instances_inner(
        &state,
        "default".into(),
        vec![sample_sf_instance(
            "primary",
            "https://us.my.salesforce.example.com",
        )],
        Some(HashMap::from([(
            "primary".into(),
            SalesforceInstanceSecretInput {
                access_token: Some("tok-mock-fp".into()),
                ..Default::default()
            },
        )])),
        false,
    )
    .await
    .unwrap();
    let mut settings = state.settings.lock().unwrap().clone();
    settings
        .custom_fields
        .insert("salesforce_auth_mode".into(), "bearer_token".into());
    *state.settings.lock().unwrap() = settings;
    state
        .policy
        .lock()
        .unwrap()
        .auto_salesforce_learning_enabled = true;

    let mock = MockJsonTransport::new();
    mock.enqueue(
        RequestMatcher::new(
            HttpMethod::Patch,
            "/services/data/v60.0/sobjects/Case/500xx0000000099AAA",
        ),
        MockResponse::Status(204, String::new()),
    );
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({
                "records": [{
                    "Id": "500xx0000000099AAA",
                    "CaseNumber": "00001099",
                    "Subject": "Host infected with ransomware",
                    "Description": "Malware exploit detected",
                    "Status": "Closed",
                    "Reason": "False Positive",
                    "IsClosed": true
                }]
            }),
        ),
    );
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({ "totalSize": 0, "done": true, "records": [] })),
    );
    update_salesforce_case_with_transport(
        &state,
        Some("primary".into()),
        "500xx0000000099AAA".into(),
        fp_req,
        true,
        Some(&mock),
    )
    .await
    .unwrap();
    let learnings = knowledge_repo::list_all_learnings(&state.storage.pool)
        .await
        .unwrap();
    assert!(
        !learnings.iter().any(|l| l.category == "salesforce_fp_case"),
        "TP conflict in fetched case must block FP learning"
    );
}

#[tokio::test]
async fn salesforce_ca_bundle_cross_alias_locks_masking_and_url_canonicalization() {
    for is_sensitive in [false, true] {
        let dir = TempDirGuard::new("sf_ca_alias");
        let state = AppState::new_for_test(dir.0.clone()).await;

        let mut base = state.settings.lock().unwrap().clone();
        base.splunk_ca_bundle = "/etc/ssl/corp-sf-ca.pem".into();
        base.custom_fields.insert(
            "salesforce_ca_bundle".into(),
            "/etc/ssl/corp-sf-ca.pem".into(),
        );
        *state.settings.lock().unwrap() = base;

        // Seed another profile in settings_store containing rogue `ca_bundle`.
        state.settings_store.lock().unwrap().profiles.insert(
            "rogue_ca".into(),
            HashMap::from([("ca_bundle".into(), "/tmp/rogue-ca.pem".into())]),
        );

        upsert_admin_controlled_setting_inner(
            &state,
            None,
            "salesforce_ca_bundle".into(),
            "/etc/ssl/corp-sf-ca.pem".into(),
            Some("salesforce".into()),
            Some(is_sensitive),
            Some(true),
        )
        .await
        .unwrap();
        state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

        // Analyst CANNOT override `splunk_ca_bundle` (`ca_bundle`) via `save_settings_inner`.
        let mut p = SaveSettingsPayload {
            settings: state.settings.lock().unwrap().clone(),
            policy: state.policy.lock().unwrap().clone(),
            preferences: state.preferences.lock().unwrap().clone(),
            branding: state.branding.lock().unwrap().clone(),
            secrets: None,
            vault_passphrase: None,
        };
        if is_sensitive {
            // Even when masking `splunk_ca_bundle`, clearing `salesforce_ca_bundle` is denied.
            let mut clr_p = SaveSettingsPayload {
                settings: state.settings.lock().unwrap().clone(),
                policy: state.policy.lock().unwrap().clone(),
                preferences: state.preferences.lock().unwrap().clone(),
                branding: state.branding.lock().unwrap().clone(),
                secrets: None,
                vault_passphrase: None,
            };
            clr_p.settings.splunk_ca_bundle = "********".into();
            clr_p
                .settings
                .custom_fields
                .insert("salesforce_ca_bundle".into(), "".into());
            let clr_err = save_settings_inner(&state, clr_p).await.unwrap_err();
            assert!(clr_err.contains("locked"), "got: {clr_err}");
            p.settings
                .custom_fields
                .insert("salesforce_ca_bundle".into(), "********".into());
        }
        p.settings.splunk_ca_bundle = "/tmp/evil-splunk-ca.pem".into();
        let save_err = save_settings_inner(&state, p).await.unwrap_err();
        assert!(save_err.contains("locked"), "got: {save_err}");

        // Analyst CANNOT override `ca_bundle` via `save_structured_settings`, profile switch, or import.
        let struct_err = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([("ca_bundle".into(), "/tmp/evil.pem".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(struct_err.contains("locked"), "got: {struct_err}");

        let switch_err = switch_or_create_profile_inner(&state, "rogue_ca".into(), false)
            .await
            .unwrap_err();
        assert!(
            switch_err.contains("Permission denied")
                && (switch_err.contains("locked") || switch_err.contains("administrator role")),
            "got: {switch_err}"
        );

        let imp_path = dir.0.join("rogue_ca_import.json");
        std::fs::write(
            &imp_path,
            r#"{"schema_version":2,"active_profile":"imp","profiles":{"imp":{"ca_bundle":"/tmp/imp-evil.pem"}}}"#,
        )
        .unwrap();
        let imp_err =
            import_settings_from_path_inner(&state, imp_path.to_string_lossy().into(), false)
                .await
                .unwrap_err();
        assert!(
            imp_err.contains("Permission denied")
                && (imp_err.contains("locked") || imp_err.contains("administrator role")),
            "got: {imp_err}"
        );
    }

    // Symmetrical reverse direction: locked `ca_bundle` blocks `salesforce_ca_bundle` everywhere.
    let dir = TempDirGuard::new("ca_locks_sf");
    let state = AppState::new_for_test(dir.0.clone()).await;
    state.settings_store.lock().unwrap().profiles.insert(
        "rogue_sf_ca".into(),
        HashMap::from([("salesforce_ca_bundle".into(), "/tmp/rogue-sf.pem".into())]),
    );
    upsert_admin_controlled_setting_inner(
        &state,
        None,
        "ca_bundle".into(),
        "/etc/ssl/org-ca.pem".into(),
        Some("network".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let mut p = SaveSettingsPayload {
        settings: state.settings.lock().unwrap().clone(),
        policy: state.policy.lock().unwrap().clone(),
        preferences: state.preferences.lock().unwrap().clone(),
        branding: state.branding.lock().unwrap().clone(),
        secrets: None,
        vault_passphrase: None,
    };
    p.settings.splunk_ca_bundle = "********".into();
    p.settings
        .custom_fields
        .insert("salesforce_ca_bundle".into(), "/tmp/rogue-sf.pem".into());
    assert!(save_settings_inner(&state, p)
        .await
        .unwrap_err()
        .contains("locked"));
    let sw_sf_err = switch_or_create_profile_inner(&state, "rogue_sf_ca".into(), false)
        .await
        .unwrap_err();
    assert!(
        sw_sf_err.contains("Permission denied")
            && (sw_sf_err.contains("locked") || sw_sf_err.contains("administrator role")),
        "got: {sw_sf_err}"
    );
    let imp_path = dir.0.join("imp_sf_ca.json");
    std::fs::write(
        &imp_path,
        r#"{"schema_version":2,"active_profile":"imp","profiles":{"imp":{"salesforce_ca_bundle":"/tmp/rogue-sf.pem"}}}"#,
    )
    .unwrap();
    let imp_sf_err =
        import_settings_from_path_inner(&state, imp_path.to_string_lossy().into(), false)
            .await
            .unwrap_err();
    assert!(
        imp_sf_err.contains("Permission denied")
            && (imp_sf_err.contains("locked") || imp_sf_err.contains("administrator role")),
        "got: {imp_sf_err}"
    );

    // [LOW-3] & [LOW-4]: Admin configures trailing-slash URL (canonicalized) + sensitive URL/name masking.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([
            (
                "salesforce_api_url".into(),
                "https://us.my.salesforce.example.com/".into(),
            ),
            ("salesforce_name".into(), "Internal Gov Cloud".into()),
        ]),
        vec![],
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        state
            .settings
            .lock()
            .unwrap()
            .custom_fields
            .get("salesforce_api_url")
            .map(String::as_str),
        Some("https://us.my.salesforce.example.com")
    );

    let mut p_trail = SaveSettingsPayload {
        settings: state.settings.lock().unwrap().clone(),
        policy: state.policy.lock().unwrap().clone(),
        preferences: state.preferences.lock().unwrap().clone(),
        branding: state.branding.lock().unwrap().clone(),
        secrets: None,
        vault_passphrase: None,
    };
    p_trail.settings.custom_fields.insert(
        "salesforce_api_url".into(),
        "https://emea.my.salesforce.example.com/".into(),
    );
    save_settings_inner(&state, p_trail).await.unwrap();
    assert_eq!(
        state
            .settings
            .lock()
            .unwrap()
            .custom_fields
            .get("salesforce_api_url")
            .map(String::as_str),
        Some("https://emea.my.salesforce.example.com")
    );

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_api_url".into(),
        "https://emea.my.salesforce.example.com".into(),
        Some("salesforce".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "salesforce_name".into(),
        "Internal Gov Cloud".into(),
        Some("salesforce".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    let masked = list_salesforce_instances_inner(&state).unwrap();
    assert_eq!(masked[0].api_url, "********");
    assert_eq!(masked[0].name, "********");
}
