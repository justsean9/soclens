//! Mocked Tauri IPC tests for standalone ServiceNow ticketing commands:
//! registration, search, get (journals, attachments, graceful 403 fallback), create,
//! update (comments + effective-table SIR/Change confirmation gates), fail-closed Assign-to-Me,
//! and local hydration cache + manual refresh + cache invalidation.

use crate::commands::rbac::resolve_verified_identity;
use crate::commands::servicenow::{
    servicenow_assign_to_me_with_transport, servicenow_create_record_with_transport,
    servicenow_get_record_with_transport, servicenow_refresh_hydration_cache_with_transport,
    servicenow_search_records_with_transport, servicenow_update_record_with_transport,
    ServiceNowCreateInput, ServiceNowUpdateInput,
};
use crate::commands::top25_contract_tests::TempDirGuard;
use crate::commands::trio_actions_snow_hydrate::hydrate_servicenow_options_with_transport;
use crate::state::AppState;
use serde_json::json;
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::{HttpMethod::*, TransportResponse};
use soclens_storage::audit_repo;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const CASE_ID: &str = "11223344556677889900aabbccddeeff";
const USER_ID: &str = "aabbccddeeff00112233445566778899";

async fn snow_test_state() -> (TempDirGuard, AppState) {
    let dir = TempDirGuard::new("snow_cmd_tests");
    let state = AppState::new_for_test(dir.0.clone()).await;
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.custom_fields.insert(
                "servicenow_instance_url".into(),
                "https://api.service-now.example.com".into(),
            );
            s.custom_fields.insert(
                "servicenow_web_portal_url".into(),
                "https://portal.service-now.example.com".into(),
            );
            s.custom_fields
                .insert("servicenow_auth_mode".into(), "basic".into());
            s.custom_fields
                .insert("servicenow_username".into(), "soc_bot".into());
            s.custom_fields
                .insert("servicenow_enabled".into(), "true".into());
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            snap.secrets.insert(
                "servicenow_password".into(),
                zeroize::Zeroizing::new("mock-snow-pass-01".into()),
            );
        })
        .unwrap();
    (dir, state)
}

#[test]
fn lib_rs_registers_all_standalone_servicenow_commands() {
    let lib_src = include_str!("../lib.rs");
    for cmd in [
        "commands::servicenow::servicenow_search_records",
        "commands::servicenow::servicenow_get_record",
        "commands::servicenow::servicenow_create_record",
        "commands::servicenow::servicenow_update_record",
        "commands::servicenow::servicenow_assign_to_me",
        "commands::servicenow::servicenow_refresh_hydration_cache",
    ] {
        assert!(lib_src.contains(cmd), "lib.rs missing command '{cmd}'");
    }
}

#[tokio::test]
async fn search_get_attachments_and_create_respect_portal_and_gates() {
    let (_dir, state) = snow_test_state().await;
    let attach_status = Arc::new(AtomicUsize::new(200));
    let attach_status_c = attach_status.clone();
    let mock = MockJsonTransport::new();
    mock.set_handler(move |req| {
        let u = req.url.as_str();
        if req.method == Get && u.ends_with("/api/now/table/sn_customerservice_case") {
            return Ok(TransportResponse::new(
                200,
                json!({
                    "result": [{
                        "sys_id": {"value": CASE_ID},
                        "number": {"display_value": "CS0012345"},
                        "short_description": {"display_value": "Phishing investigation"}
                    }]
                })
                .to_string(),
            ));
        }
        if req.method == Get && u.ends_with(&format!("/sn_customerservice_case/{CASE_ID}")) {
            return Ok(TransportResponse::new(
                200,
                json!({
                    "result": {
                        "sys_id": {"value": CASE_ID},
                        "number": {"display_value": "CS0012345"},
                        "short_description": {"display_value": "Phishing investigation"}
                    }
                })
                .to_string(),
            ));
        }
        if req.method == Get && u.ends_with("/api/now/table/sys_journal_field") {
            return Ok(TransportResponse::new(
                200,
                json!({"result": [{"sys_id": "j1", "element": "work_notes", "value": "Investigating"}]}).to_string(),
            ));
        }
        if req.method == Get && u.ends_with("/api/now/table/sys_attachment") {
            let st = attach_status_c.load(Ordering::SeqCst);
            if st != 200 {
                return Ok(TransportResponse::new(st as u16, "acl restricted"));
            }
            return Ok(TransportResponse::new(
                200,
                json!({"result": [{"sys_id": "a1", "file_name": "ioc_list.csv", "content_type": "text/csv", "size_bytes": "512"}]}).to_string(),
            ));
        }
        if req.method == Post
            && (u.ends_with("/api/now/table/sn_customerservice_case")
                || u.ends_with("/api/now/table/change_request"))
        {
            return Ok(TransportResponse::new(
                200,
                json!({"result": {"sys_id": CASE_ID, "number": "CS0012346"}}).to_string(),
            ));
        }
        Ok(TransportResponse::new(404, "not found"))
    });

    let search = servicenow_search_records_with_transport(
        &state,
        Some("sn_customerservice_case".into()),
        Some("Phishing".into()),
        Some(10),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(search.ok && search.records.len() == 1);
    assert!(search.records[0]
        .url
        .starts_with("https://portal.service-now.example.com"));

    let detail = servicenow_get_record_with_transport(
        &state,
        Some("sn_customerservice_case".into()),
        CASE_ID.into(),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(detail.ok);
    assert_eq!(detail.journal_entries.len(), 1);
    assert_eq!(detail.attachments.len(), 1);
    assert_eq!(detail.attachments[0].file_name, "ioc_list.csv");

    // 403 on sys_attachment degrades gracefully to empty attachments list,
    // while 500 surfaces an error (ok=false) and 302 Redirect fails closed (Err).
    attach_status.store(403, Ordering::SeqCst);
    let detail_acl = servicenow_get_record_with_transport(
        &state,
        Some("sn_customerservice_case".into()),
        CASE_ID.into(),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(detail_acl.ok);
    assert!(detail_acl.attachments.is_empty());

    attach_status.store(500, Ordering::SeqCst);
    let detail_500 = servicenow_get_record_with_transport(
        &state,
        Some("sn_customerservice_case".into()),
        CASE_ID.into(),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(!detail_500.ok);

    attach_status.store(302, Ordering::SeqCst);
    let detail_302 = servicenow_get_record_with_transport(
        &state,
        Some("sn_customerservice_case".into()),
        CASE_ID.into(),
        Some(&mock),
    )
    .await
    .unwrap_err();
    assert!(detail_302.contains("Redirect"));

    attach_status.store(200, Ordering::SeqCst);

    // SIR, change_request, omitted table when default is SIR, and comments fail closed without confirmation
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("servicenow_table".into(), "sn_si_incident".into());
        })
        .unwrap();
    for input in [
        ServiceNowCreateInput {
            table: Some("sn_si_incident".into()),
            short_description: "SIR test".into(),
            ..ServiceNowCreateInput::default()
        },
        ServiceNowCreateInput {
            table: None,
            short_description: "Defaulted SIR test".into(),
            ..ServiceNowCreateInput::default()
        },
        ServiceNowCreateInput {
            table: Some("change_request".into()),
            short_description: "CHG test".into(),
            ..ServiceNowCreateInput::default()
        },
        ServiceNowCreateInput {
            table: Some("sn_customerservice_case".into()),
            short_description: "Customer comment test".into(),
            comments: Some("Visible note".into()),
            confirmed_customer_visible: Some(false),
            ..ServiceNowCreateInput::default()
        },
        ServiceNowCreateInput {
            table: Some("sn_customerservice_case".into()),
            short_description: "Disallowed extra field".into(),
            extra_fields: Some([("state".into(), "7".into())].into_iter().collect()),
            ..ServiceNowCreateInput::default()
        },
    ] {
        assert!(
            servicenow_create_record_with_transport(&state, input, Some(&mock))
                .await
                .is_err()
        );
    }
    let create_logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(create_logs
        .iter()
        .any(|l| l.action == "servicenow_create_record" && l.status == "denied"));

    let created = servicenow_create_record_with_transport(
        &state,
        ServiceNowCreateInput {
            table: Some("sn_customerservice_case".into()),
            short_description: "Client case".into(),
            description: "Standalone case creation".into(),
            ..ServiceNowCreateInput::default()
        },
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(created.ok && created.number == "CS0012346");
    assert!(created
        .url
        .starts_with("https://portal.service-now.example.com"));

    let chg_created = servicenow_create_record_with_transport(
        &state,
        ServiceNowCreateInput {
            table: Some("change_request".into()),
            short_description: "Block egress IP".into(),
            change_type: Some("emergency".into()),
            confirmed_snow: Some(true),
            ..ServiceNowCreateInput::default()
        },
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(chg_created.ok && chg_created.table == "change_request");

    // Create with table: None when configured default is change_request also enforces confirmed_snow
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("servicenow_table".into(), "change_request".into());
        })
        .unwrap();
    assert!(servicenow_create_record_with_transport(
        &state,
        ServiceNowCreateInput {
            table: None,
            short_description: "Defaulted CHG denied".into(),
            ..ServiceNowCreateInput::default()
        },
        Some(&mock),
    )
    .await
    .is_err());
    let defaulted_chg = servicenow_create_record_with_transport(
        &state,
        ServiceNowCreateInput {
            table: None,
            short_description: "Defaulted CHG ok".into(),
            confirmed_snow: Some(true),
            ..ServiceNowCreateInput::default()
        },
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(defaulted_chg.ok && defaulted_chg.table == "change_request");
}

#[tokio::test]
async fn update_record_enforces_effective_table_and_comments_gates() {
    let (_dir, state) = snow_test_state().await;
    let mock = MockJsonTransport::new();
    mock.set_handler(move |req| {
        if req.method == Patch {
            return Ok(TransportResponse::new(
                200,
                json!({
                    "result": {
                        "sys_id": CASE_ID,
                        "number": "SIR0042000",
                        "state": {"value": "3", "display_value": "Closed"}
                    }
                })
                .to_string(),
            ));
        }
        Ok(TransportResponse::new(404, "not found"))
    });

    // Reject path-traversal sys_id
    assert!(servicenow_update_record_with_transport(
        &state,
        ServiceNowUpdateInput {
            table: Some("incident".into()),
            sys_id: "../evil".into(),
            work_notes: Some("bad".into()),
            ..ServiceNowUpdateInput::default()
        },
        Some(&mock),
    )
    .await
    .is_err());

    // Customer-visible comments fail closed without confirmed_customer_visible=true
    assert!(servicenow_update_record_with_transport(
        &state,
        ServiceNowUpdateInput {
            table: Some("incident".into()),
            sys_id: CASE_ID.into(),
            comments: Some("Customer facing update".into()),
            confirmed_customer_visible: Some(false),
            ..ServiceNowUpdateInput::default()
        },
        Some(&mock),
    )
    .await
    .is_err());

    // SIR / Change mutations (both state AND non-state fields) fail closed EVEN when input.table is None
    for default_tbl in ["sn_si_incident", "change_request"] {
        state
            .update_snapshot(|snap| {
                snap.settings
                    .custom_fields
                    .insert("servicenow_table".into(), default_tbl.into());
            })
            .unwrap();
        for inp in [
            ServiceNowUpdateInput {
                table: None,
                sys_id: CASE_ID.into(),
                state: Some("closed".into()),
                confirmed_snow: Some(false),
                ..ServiceNowUpdateInput::default()
            },
            ServiceNowUpdateInput {
                table: None,
                sys_id: CASE_ID.into(),
                close_notes: Some("Unconfirmed field mutation".into()),
                confirmed_snow: None,
                ..ServiceNowUpdateInput::default()
            },
        ] {
            assert!(
                servicenow_update_record_with_transport(&state, inp, Some(&mock))
                    .await
                    .is_err()
            );
        }
    }

    // Confirmed update succeeds and emits audit log
    let allowed = servicenow_update_record_with_transport(
        &state,
        ServiceNowUpdateInput {
            table: None,
            sys_id: CASE_ID.into(),
            state: Some("closed".into()),
            comments: Some("Customer notice".into()),
            confirmed_customer_visible: Some(true),
            confirmed_snow: Some(true),
            ..ServiceNowUpdateInput::default()
        },
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(allowed.ok);
    let logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "servicenow_update_record" && l.status == "ok"));
    assert!(logs
        .iter()
        .any(|l| l.action == "servicenow_update_record" && l.status == "denied"));
}

#[tokio::test]
async fn assign_to_me_fails_closed_on_substring_spoof_inactive_or_ambiguous_matches() {
    let (_dir, state) = snow_test_state().await;
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("alice.analyst@example.com".into());
        })
        .unwrap();
    let actor = resolve_verified_identity(&state).unwrap().analyst_id;
    assert_eq!(actor, "alice.analyst@example.com");
    let actor_for_mock = actor.clone();
    let scenario = Arc::new(AtomicUsize::new(0));
    let scenario_c = scenario.clone();
    let patch_calls = Arc::new(AtomicUsize::new(0));
    let patch_calls_c = patch_calls.clone();

    let mock = MockJsonTransport::new();
    mock.set_handler(move |req| {
        let u = req.url.as_str();
        if req.method == Get && u.ends_with("/api/now/table/sys_user") {
            let expected_q = format!(
                "active=true^user_name={actor_for_mock}^ORemail={actor_for_mock}"
            );
            assert!(req
                .query
                .iter()
                .any(|(k, v)| k == "sysparm_query" && v == &expected_q));
            assert!(req
                .query
                .iter()
                .any(|(k, v)| k == "sysparm_limit" && v == "2"));
            let mode = scenario_c.load(Ordering::SeqCst);
            let rows = match mode {
                0 => json!([{"sys_id": USER_ID, "user_name": format!("{actor_for_mock}_other"), "name": "Other User", "email": "other@example.com", "active": "true"}]),
                1 => json!([{"sys_id": USER_ID, "user_name": actor_for_mock, "name": "Inactive Me", "email": actor_for_mock, "active": "false"}]),
                2 => json!([
                    {"sys_id": USER_ID, "user_name": actor_for_mock, "name": "Dup 1", "active": "true"},
                    {"sys_id": CASE_ID, "user_name": actor_for_mock, "name": "Dup 2", "active": "true"}
                ]),
                // Display-name spoofing: `name` equals actor, `user_name` and `email` do NOT
                3 => json!([{"sys_id": USER_ID, "user_name": "spoofed_acct", "name": actor_for_mock, "email": "spoof@example.com", "active": "true"}]),
                _ => json!([{"sys_id": USER_ID, "user_name": "aanalyst", "name": "Alice Analyst", "email": actor_for_mock, "active": "true"}]),
            };
            return Ok(TransportResponse::new(200, json!({"result": rows}).to_string()));
        }
        if req.method == Patch && u.ends_with(&format!("/incident/{CASE_ID}")) {
            patch_calls_c.fetch_add(1, Ordering::SeqCst);
            return Ok(TransportResponse::new(
                200,
                json!({
                    "result": {
                        "sys_id": CASE_ID,
                        "number": "INC0042000",
                        "state": {"value": "2", "display_value": "In Progress"},
                        "assigned_to": {"value": USER_ID, "display_value": "Alice Analyst"}
                    }
                })
                .to_string(),
            ));
        }
        Ok(TransportResponse::new(404, "not found"))
    });

    for mode in [0usize, 1, 2, 3] {
        scenario.store(mode, Ordering::SeqCst);
        let res = servicenow_assign_to_me_with_transport(
            &state,
            Some("incident".into()),
            CASE_ID.into(),
            Some(&mock),
        )
        .await
        .unwrap();
        assert!(!res.ok, "scenario {mode} must fail closed");
    }
    assert_eq!(patch_calls.load(Ordering::SeqCst), 0);

    scenario.store(4, Ordering::SeqCst);
    let ok_res = servicenow_assign_to_me_with_transport(
        &state,
        Some("incident".into()),
        CASE_ID.into(),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(ok_res.ok);
    assert_eq!(patch_calls.load(Ordering::SeqCst), 1);
    assert_eq!(ok_res.record.unwrap().assigned_to, "Alice Analyst");

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "servicenow_assign_to_me" && l.status == "not_found"));
    assert!(logs
        .iter()
        .any(|l| l.action == "servicenow_assign_to_me" && l.status == "ambiguous"));
    assert!(logs
        .iter()
        .any(|l| l.action == "servicenow_assign_to_me" && l.status == "ok"));
}

#[tokio::test]
async fn hydration_cache_hits_locally_and_invalidates_on_refresh_and_state_clear() {
    let (_dir, state) = snow_test_state().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();
    let mock = MockJsonTransport::new();
    mock.set_handler(move |req| {
        hits_c.fetch_add(1, Ordering::SeqCst);
        if req.url.ends_with("/api/now/table/sys_user_group") {
            return Ok(TransportResponse::new(
                200,
                json!({"result": [{"sys_id": "g1", "name": "SOC Tier 1"}]}).to_string(),
            ));
        }
        Ok(TransportResponse::new(
            200,
            json!({"result": []}).to_string(),
        ))
    });

    let first = hydrate_servicenow_options_with_transport(
        &state,
        Some("incident".into()),
        None,
        None,
        Some(50),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(first.ok && first.groups.len() == 1);
    let after_first = hits.load(Ordering::SeqCst);
    assert!(after_first > 0);

    // Second call hits TTL cache with 0 HTTP requests
    let second = hydrate_servicenow_options_with_transport(
        &state,
        Some("incident".into()),
        None,
        None,
        Some(50),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(second.ok && second.groups.len() == 1);
    assert_eq!(hits.load(Ordering::SeqCst), after_first);

    // Manual refresh invalidates cache and refetches
    let refreshed = servicenow_refresh_hydration_cache_with_transport(
        &state,
        Some("incident".into()),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(refreshed.ok);
    let after_refresh = hits.load(Ordering::SeqCst);
    assert!(after_refresh > after_first);

    // clear_pam_secrets, remove_pam_secret_key, & apply_pam_secrets invalidate cache too
    state.clear_pam_secrets();
    let _ = hydrate_servicenow_options_with_transport(
        &state,
        Some("incident".into()),
        None,
        None,
        Some(50),
        Some(&mock),
    )
    .await
    .unwrap();
    let after_clear = hits.load(Ordering::SeqCst);
    assert!(after_clear > after_refresh);

    state.remove_pam_secret_key("servicenow_password");
    let _ = hydrate_servicenow_options_with_transport(
        &state,
        Some("incident".into()),
        None,
        None,
        Some(50),
        Some(&mock),
    )
    .await
    .unwrap();
    let after_remove = hits.load(Ordering::SeqCst);
    assert!(after_remove > after_clear);

    state
        .apply_pam_secrets_in_memory_scoped(
            std::collections::HashMap::from([(
                "servicenow_password".into(),
                "pam-rotated-pass-02".into(),
            )]),
            true,
        )
        .unwrap();
    let _ = hydrate_servicenow_options_with_transport(
        &state,
        Some("incident".into()),
        None,
        None,
        Some(50),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(hits.load(Ordering::SeqCst) > after_remove);

    // Invalid table on refresh fails closed and emits denied audit log
    assert!(servicenow_refresh_hydration_cache_with_transport(
        &state,
        Some("sys_user".into()),
        Some(&mock),
    )
    .await
    .is_err());
    let logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "servicenow_refresh_hydration" && l.status == "denied"));
}

#[tokio::test]
async fn all_six_servicenow_commands_fail_closed_on_invalid_or_reserved_identity() {
    let (_dir, state) = snow_test_state().await;
    let mock = MockJsonTransport::new();
    let mut seen_audit_ids = std::collections::HashSet::new();

    for mode in ["reserved_system", "shared_empty"] {
        if mode == "reserved_system" {
            state
                .update_snapshot(|snap| {
                    snap.preferences.manual_analyst_id = Some("system".into());
                })
                .unwrap();
        } else {
            state
                .update_snapshot(|snap| {
                    snap.preferences.manual_analyst_id = None;
                })
                .unwrap();
            let mut rbac = state.rbac.lock().unwrap();
            rbac.shared_db_mode = true;
            rbac.db_session_user = None;
            rbac.os_identity.analyst_id.clear();
        }

        assert!(servicenow_search_records_with_transport(
            &state,
            Some("incident".into()),
            Some("test".into()),
            Some(5),
            Some(&mock),
        )
        .await
        .is_err());
        assert!(servicenow_get_record_with_transport(
            &state,
            Some("incident".into()),
            CASE_ID.into(),
            Some(&mock),
        )
        .await
        .is_err());
        assert!(servicenow_create_record_with_transport(
            &state,
            ServiceNowCreateInput {
                table: Some("incident".into()),
                short_description: "blocked".into(),
                ..ServiceNowCreateInput::default()
            },
            Some(&mock),
        )
        .await
        .is_err());
        assert!(servicenow_update_record_with_transport(
            &state,
            ServiceNowUpdateInput {
                sys_id: CASE_ID.into(),
                table: Some("incident".into()),
                work_notes: Some("blocked".into()),
                ..ServiceNowUpdateInput::default()
            },
            Some(&mock),
        )
        .await
        .is_err());
        assert!(servicenow_assign_to_me_with_transport(
            &state,
            Some("incident".into()),
            CASE_ID.into(),
            Some(&mock),
        )
        .await
        .is_err());
        assert!(servicenow_refresh_hydration_cache_with_transport(
            &state,
            Some("incident".into()),
            Some(&mock),
        )
        .await
        .is_err());

        let logs = audit_repo::list_audit_logs(&state.storage.pool, 50)
            .await
            .unwrap();
        let new_logs: Vec<_> = logs
            .iter()
            .filter(|l| seen_audit_ids.insert(l.id.clone()))
            .collect();
        for action in [
            "servicenow_search_records",
            "servicenow_get_record",
            "servicenow_create_record",
            "servicenow_update_record",
            "servicenow_assign_to_me",
            "servicenow_refresh_hydration",
        ] {
            assert!(
                new_logs
                    .iter()
                    .any(|l| l.action == action && l.status == "denied"),
                "mode={mode}: expected denied audit log for {action}"
            );
        }
    }

    assert!(
        mock.recorded_requests().is_empty(),
        "unverified/reserved identity must never issue ServiceNow HTTP requests"
    );
}
