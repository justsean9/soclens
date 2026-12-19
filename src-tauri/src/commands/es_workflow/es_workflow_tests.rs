use super::*;
use crate::commands::closeout_alert_inner;
use crate::commands::queue_v2::{execute_provider_action_inner, list_alert_providers_inner};
use crate::commands::test_support::TestWorkspace;
use chrono::Utc;
use serde_json::{json, Value};
use soclens_connectors::provider::builtin_provider_descriptors;
use soclens_connectors::splunk::parse_reviewstatuses_payload;
use soclens_core::{AlertQueueItem, AlertSource};
use soclens_secrets::StaticOsAuthenticator;
use soclens_storage::{audit_repo, queue_repo};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn sample_es88_reviewstatuses_payload(extra_entries: &[Value]) -> Value {
    let mut entries = vec![
        json!({"name": "0", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Unassigned", "description": "Initial unassigned queue", "end": "0", "rank": "0"}}),
        json!({"name": "1", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "New", "description": "Fresh finding awaiting triage", "default": "1", "end": "0", "rank": "1"}}),
        json!({"name": "2", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "In-progress", "description": "Active analyst investigation", "end": "0", "rank": "2"}}),
        json!({"name": "3", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Pending", "disabled": "1", "hidden": "1", "end": "0", "rank": "3"}}),
        json!({"name": "4", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Resolved", "disabled": "1", "hidden": "1", "end": "1", "rank": "4"}}),
        json!({"name": "5", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Closed", "description": "Standard closeout", "end": "1", "rank": "5"}}),
        json!({"name": "6", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Escalated to Client - sus", "description": "Escalated suspicious activity", "end": "1", "rank": "6"}}),
        json!({"name": "7", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Escalated to client - mal", "description": "Escalated confirmed malicious", "end": "1", "rank": "7"}}),
        json!({"name": "disposition:0", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "Unassigned", "hidden": "1", "rank": "0"}}),
        json!({"name": "disposition:1", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "True Positive - Suspicious Activity", "description": "Confirmed threat", "rank": "1"}}),
        json!({"name": "disposition:3", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "False Positive - Incorrect Analytic Logic", "description": "Tuning required", "rank": "3"}}),
        json!({"name": "disposition:6", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "Undetermined", "description": "Default triage disposition", "default": "1", "rank": "6"}}),
        json!({"name": "disposition:7", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "Confirmed Malicious - Escalated", "description": "Custom escalated TP", "rank": "7"}}),
        json!({
            "name": "transitioner:ess_analyst",
            "acl": {"app": "SA-ThreatIntelligence"},
            "content": {
                "transition_reviewstatus-0_to_1": "enabled",
                "transition_reviewstatus-1_to_2": "enabled",
                "transition_reviewstatus-1_to_5": "disabled",
                "transition_reviewstatus-1_to_6": "disabled",
                "transition_reviewstatus-1_to_7": "disabled",
                "transition_reviewstatus-2_to_1": "disabled",
                "transition_reviewstatus-2_to_5": "enabled",
                "transition_reviewstatus-2_to_6": "enabled",
                "transition_reviewstatus-2_to_7": "enabled",
                "transition_reviewstatus-5_to_2": "enabled",
                "transition_reviewstatus-6_to_2": "enabled",
                "transition_reviewstatus-7_to_2": "enabled"
            }
        }),
    ];
    entries.extend_from_slice(extra_entries);
    json!({ "entry": entries })
}

fn sample_es88_schema() -> EsClosingSchema {
    let mut schema = parse_reviewstatuses_payload(
        &sample_es88_reviewstatuses_payload(&[]),
        "SA-ThreatIntelligence",
    );
    schema.comment_policy.require_disposition = true;
    schema.caller_roles = vec!["ess_analyst".into()];
    schema
}

async fn mount_es_metadata(
    server: &MockServer,
    reviewstatuses: Value,
    require_disp: bool,
    roles: &[&str],
    delay: Option<Duration>,
) {
    let mut rs_tpl = ResponseTemplate::new(200).set_body_json(reviewstatuses);
    if let Some(d) = delay {
        rs_tpl = rs_tpl.set_delay(d);
    }
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses",
        ))
        .respond_with(rs_tpl)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/alerts/log_review/disposition",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [{"name": "disposition", "content": {"is_required": if require_disp { "1" } else { "0" }}}]
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/SA-ThreatIntelligence/alerts/log_review/comment",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [{"name": "comment", "content": {"is_required": "0", "minimum_length": "20"}}]
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/services/authentication/current-context"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [{"content": {"username": "analyst_svc", "roles": roles}}]
        })))
        .mount(server)
        .await;
}

fn sample_alert(id: &str, status: &str, disposition: &str) -> AlertQueueItem {
    AlertQueueItem {
        id: id.into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: format!("{id}@@notable@@time1797643932"),
        title: "Tokenized Detection Example".into(),
        severity: "high".into(),
        status: status.into(),
        disposition: disposition.into(),
        tenant_id: "tenant_alpha".into(),
        occurred_at: Utc::now(),
        updated_at: Utc::now(),
        unread: true,
        ..AlertQueueItem::default()
    }
}

fn configure_splunk_state(state: &AppState, base_url: &str) {
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("analyst.test".into());
            snap.settings.splunk_base_url = base_url.to_string();
            snap.settings
                .custom_fields
                .insert("splunk_es_user".into(), "soc_analyst".into());
            snap.secrets.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("test-splunk-token".into()),
            );
            snap.secret_sources
                .insert("splunk_token".into(), "vault".into());
        })
        .unwrap();
}

async fn mount_current_context(server: &MockServer, username: &str, roles: &[&str]) {
    Mock::given(method("GET"))
        .and(path("/services/authentication/current-context"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [{"content": {"username": username, "roles": roles}}]
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn t01_locked_workspace_rejected_by_refresh_es_workflow_metadata() {
    let ws = TestWorkspace::new("es_wf_locked");
    let state = AppState::new_locked_for_test(
        ws.path().to_path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
    )
    .await;
    let err = refresh_es_workflow_metadata_inner(&state, None)
        .await
        .expect_err("locked workspace must be rejected");
    assert!(
        err.to_ascii_lowercase().contains("locked")
            || err.to_ascii_lowercase().contains("permission denied"),
        "unexpected locked error: {err}"
    );
}

#[tokio::test]
async fn t02_epoch_mismatch_across_await_drops_stale_cache_write() {
    let ws = TestWorkspace::new("es_wf_epoch");
    let state = Arc::new(ws.state().await);
    let server = MockServer::start().await;
    mount_es_metadata(
        &server,
        sample_es88_reviewstatuses_payload(&[]),
        true,
        &["ess_analyst"],
        Some(Duration::from_millis(160)),
    )
    .await;
    configure_splunk_state(&state, &server.uri());

    let state_bumper = Arc::clone(&state);
    let bumper = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        state_bumper.auth_epoch.fetch_add(1, Ordering::SeqCst);
    });

    let err = refresh_es_workflow_metadata_inner(&state, None)
        .await
        .expect_err("epoch bump across await must reject stale refresh");
    bumper.await.unwrap();

    assert!(
        err.to_ascii_lowercase().contains("locked")
            || err.to_ascii_lowercase().contains("epoch")
            || err.to_ascii_lowercase().contains("permission denied"),
        "unexpected epoch error: {err}"
    );
    assert!(
        state.get_cached_es_schema(&server.uri(), "").is_none(),
        "stale ES schema must NOT be written into cache after epoch mismatch"
    );
}

#[tokio::test]
async fn t03_multi_instance_es_schema_cache_isolation() {
    let ws = TestWorkspace::new("es_wf_multi_inst");
    let state = ws.state().await;
    let server_a = MockServer::start().await;
    let server_b = MockServer::start().await;

    let payload_a = sample_es88_reviewstatuses_payload(&[json!({
        "name": "8",
        "acl": {"app": "SA-ThreatIntelligence"},
        "content": {"status_type": "notable", "label": "Alpha End Status", "end": "1", "rank": "8"}
    })]);
    let payload_b = sample_es88_reviewstatuses_payload(&[json!({
        "name": "9",
        "acl": {"app": "SA-ThreatIntelligence"},
        "content": {"status_type": "notable", "label": "Beta End Status", "end": "1", "rank": "9"}
    })]);

    mount_es_metadata(&server_a, payload_a, true, &["ess_analyst"], None).await;
    mount_es_metadata(&server_b, payload_b, true, &["ess_analyst"], None).await;

    let instances_json = json!([
        {
            "id": "eu-west",
            "name": "EU West ES",
            "enabled": true,
            "settings": { "splunk_host": server_b.uri() }
        }
    ])
    .to_string();

    state
        .update_snapshot(|snap| {
            snap.settings.splunk_base_url = server_a.uri();
            snap.settings
                .custom_fields
                .insert("splunk_instances_json".into(), instances_json);
            snap.secrets.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("tok-alpha".into()),
            );
            snap.secrets.insert(
                soclens_core::multi_instance::integration_instance_secret_key(
                    "splunk",
                    "eu-west",
                    "splunk_token",
                ),
                zeroize::Zeroizing::new("tok-beta".into()),
            );
        })
        .unwrap();

    let refreshed = refresh_es_workflow_metadata_inner(&state, None)
        .await
        .expect("refresh both instances");
    let es = refreshed
        .iter()
        .find(|p| p.id == "splunk_es")
        .expect("splunk_es descriptor");
    assert!(es.statuses.iter().any(|s| s.value == "8"));

    let key_a = es_schema_cache_key("default", &server_a.uri());
    let key_b = es_schema_cache_key("eu-west", &server_b.uri());
    assert_ne!(key_a, key_b);

    let cached_a = state
        .get_cached_es_schema(&key_a, "")
        .expect("instance A cached");
    let cached_b = state
        .get_cached_es_schema(&key_b, "")
        .expect("instance B cached");

    assert!(cached_a.find_status("8").is_some());
    assert!(cached_a.find_status("9").is_none());
    assert!(cached_b.find_status("9").is_some());
    assert!(cached_b.find_status("8").is_none());
}

#[test]
fn t04_apply_es_schema_hides_disabled_populates_workflow_and_adds_reopen_and_start_actions() {
    let mut desc = builtin_provider_descriptors()
        .into_iter()
        .find(|p| p.id == "splunk_es")
        .expect("builtin splunk_es");
    let schema = sample_es88_schema();

    apply_es_schema_to_provider_descriptor(&mut desc, &schema);

    // Disabled/hidden statuses (Pending=3, Resolved=4) MUST be excluded.
    assert!(
        !desc
            .statuses
            .iter()
            .any(|s| matches!(s.value.as_str(), "pending" | "resolved" | "3" | "4")),
        "disabled statuses leaked: {:?}",
        desc.statuses
    );

    // Metadata populated on statuses & dispositions.
    let new_opt = desc.statuses.iter().find(|s| s.value == "new").unwrap();
    assert!(new_opt.is_default);
    assert_eq!(new_opt.description, "Fresh finding awaiting triage");

    let custom6 = desc.statuses.iter().find(|s| s.value == "6").unwrap();
    assert!(custom6.is_closed && custom6.is_custom);
    assert_eq!(custom6.label, "Escalated to Client - sus");

    let disp_def = desc
        .dispositions
        .iter()
        .find(|d| d.value == "undetermined")
        .unwrap();
    assert!(disp_def.is_default);
    assert_eq!(disp_def.description, "Default triage disposition");

    // Workflow flags & transitions.
    assert!(desc.workflow_enforced);
    assert!(desc.require_disposition_on_close);
    assert_eq!(desc.default_disposition, "undetermined");
    assert_eq!(
        desc.allowed_transitions.get("new"),
        Some(&vec!["in_progress".to_string()])
    );
    assert_eq!(
        desc.allowed_transitions.get("in_progress"),
        Some(&vec![
            "closed".to_string(),
            "6".to_string(),
            "7".to_string()
        ])
    );
    assert_eq!(
        desc.allowed_transitions.get("6"),
        Some(&vec!["in_progress".to_string()])
    );

    // Quick-start In-progress + Reopen (In-progress) actions present with empty default_disposition.
    let start_act = desc
        .actions
        .iter()
        .find(|a| a.id == "mark_in_progress")
        .expect("mark_in_progress action");
    assert_eq!(start_act.default_status, "in_progress");
    assert!(
        start_act.default_disposition.is_empty(),
        "quick start must not default disposition to undetermined"
    );

    let reopen_act = desc
        .actions
        .iter()
        .find(|a| a.id == "reopen_in_progress")
        .expect("reopen_in_progress action");
    assert_eq!(reopen_act.label, "Reopen (In-progress)");
    assert_eq!(reopen_act.default_status, "in_progress");
    assert!(reopen_act.default_disposition.is_empty());
}

#[tokio::test]
async fn t05_preflight_blocks_invalid_transitions_and_dispositions_with_redacted_audit_and_zero_db_mutation(
) {
    let ws = TestWorkspace::new("es_wf_preflight");
    let state = ws.state().await;
    let server = MockServer::start().await;
    configure_splunk_state(&state, &server.uri());
    state.set_cached_es_schema(&server.uri(), "", sample_es88_schema());
    mount_current_context(&server, "soc_analyst", &["ess_analyst"]).await;

    // Fail the test if ANY HTTP update request escapes pre-flight!
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let new_alert = sample_alert("es_new_1", "new", "undetermined");
    let prog_alert = sample_alert("es_prog_1", "in_progress", "undetermined");
    queue_repo::upsert_queue_item(&state.pool(), &new_alert)
        .await
        .unwrap();
    queue_repo::upsert_queue_item(&state.pool(), &prog_alert)
        .await
        .unwrap();

    let secret = ["sk-proj-", "preflightsecret1234567890abcd"].concat();

    // Blocked transitions from New via execute_provider_action_inner AND closeout_alert_inner:
    for (target_status, disp) in [
        ("closed", "true_positive"),
        ("6", "disposition:7"),
        ("pending", ""),
        ("resolved", "true_positive"),
    ] {
        assert!(
            execute_provider_action_inner(
                &state,
                new_alert.id.clone(),
                "close_true_positive".into(),
                target_status.into(),
                disp.into(),
                format!("Attempted shortcut with {secret}"),
                Some(false),
                None,
            )
            .await
            .is_err(),
            "expected pre-flight block on New -> {target_status} via execute_provider_action"
        );
        assert!(
            closeout_alert_inner(
                &state,
                new_alert.id.clone(),
                target_status.into(),
                disp.into(),
                format!("Direct closeout shortcut with {secret}"),
            )
            .await
            .is_err(),
            "expected pre-flight block on New -> {target_status} via closeout_alert"
        );
    }

    // Blocked End Status closeouts with empty / default / unknown disposition from In-progress:
    for bad_disp in ["", "undetermined", "disposition:6", "disposition:999"] {
        assert!(
            execute_provider_action_inner(
                &state,
                prog_alert.id.clone(),
                "close_es_status_6".into(),
                "6".into(),
                bad_disp.into(),
                format!("Missing disp {secret}"),
                Some(false),
                None,
            )
            .await
            .is_err(),
            "expected End Status rejection for disposition='{bad_disp}'"
        );
        assert!(
            closeout_alert_inner(
                &state,
                prog_alert.id.clone(),
                "6".into(),
                bad_disp.into(),
                format!("Direct closeout missing disp {secret}"),
            )
            .await
            .is_err(),
            "expected direct closeout End Status rejection for disposition='{bad_disp}'"
        );
    }

    // Local DB rows MUST be 100% untouched.
    let db_new = queue_repo::get_queue_item(&state.pool(), &new_alert.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(db_new.status, "new");
    assert_eq!(db_new.disposition, "undetermined");
    assert!(db_new.closed_at.is_none());

    let db_prog = queue_repo::get_queue_item(&state.pool(), &prog_alert.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(db_prog.status, "in_progress");
    assert_eq!(db_prog.disposition, "undetermined");
    assert!(db_prog.closed_at.is_none());

    // Forensic audit logs written and fully redacted.
    let audits = audit_repo::list_audit_logs(&state.pool(), 50)
        .await
        .unwrap();
    let blocked_audits: Vec<_> = audits
        .iter()
        .filter(|a| a.action == "es_workflow_transition_blocked")
        .collect();
    assert!(
        blocked_audits.len() >= 8,
        "expected >= 8 blocked audit logs, got {}",
        blocked_audits.len()
    );
    for a in blocked_audits {
        assert_eq!(a.status, "denied");
        assert!(!a.detail.contains(&secret));
    }
}

#[tokio::test]
async fn t06_upstream_4xx_and_es88_200_failure_abort_without_mutating_local_db() {
    let ws = TestWorkspace::new("es_wf_4xx_abort");
    let state = ws.state().await;
    let server = MockServer::start().await;
    configure_splunk_state(&state, &server.uri());
    state.set_cached_es_schema(&server.uri(), "", sample_es88_schema());
    mount_current_context(&server, "soc_analyst", &["ess_analyst"]).await;

    let alert = sample_alert("es_4xx_1", "in_progress", "undetermined");
    queue_repo::upsert_queue_item(&state.pool(), &alert)
        .await
        .unwrap();

    let secret = ["sk-proj-", "upstreamreject9876543210abcd"].concat();

    // Case 1: HTTP 400 Bad Request from bulk_update -> MUST abort local DB mutation.
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": format!("Invalid workflow state token {secret}")
        })))
        .mount(&server)
        .await;

    let err = execute_provider_action_inner(
        &state,
        alert.id.clone(),
        "close_true_positive".into(),
        "closed".into(),
        "true_positive".into(),
        "Closing alert".into(),
        Some(false),
        None,
    )
    .await
    .expect_err("4xx must abort local DB mutation");
    assert!(!err.contains(&secret));

    let unchanged = queue_repo::get_queue_item(&state.pool(), &alert.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.status, "in_progress");
    assert!(unchanged.closed_at.is_none());
    assert!(unchanged.notes.is_empty());

    // Case 2: ES 8.8.0 HTTP 200 {"message":"Failure","results":[{"error":"..."}]} via closeout_alert_inner!
    server.reset().await;
    mount_current_context(&server, "soc_analyst", &["ess_analyst"]).await;
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": "Failure",
            "results": [{"id": alert.external_id, "error": format!("Policy rejected {secret}")}]
        })))
        .mount(&server)
        .await;

    let err2 = closeout_alert_inner(
        &state,
        alert.id.clone(),
        "6".into(),
        "disposition:7".into(),
        "Direct close attempt".into(),
    )
    .await
    .expect_err("ES 8.8.0 HTTP 200 Failure must abort local DB mutation");
    assert!(!err2.contains(&secret));

    let unchanged2 = queue_repo::get_queue_item(&state.pool(), &alert.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unchanged2.status, "in_progress");
    assert!(unchanged2.closed_at.is_none());

    let audits = audit_repo::list_audit_logs(&state.pool(), 20)
        .await
        .unwrap();
    let rej_audits: Vec<_> = audits
        .iter()
        .filter(|a| a.action == "es_workflow_upstream_rejected")
        .collect();
    assert!(rej_audits.len() >= 2);
    for a in rej_audits {
        assert!(!a.detail.contains(&secret));
    }
}

#[tokio::test]
async fn t07_transient_5xx_and_unconfigured_preserve_local_save_fallback() {
    let ws = TestWorkspace::new("es_wf_5xx_fallback");
    let state = ws.state().await;
    let server = MockServer::start().await;
    configure_splunk_state(&state, &server.uri());
    state.set_cached_es_schema(&server.uri(), "", sample_es88_schema());
    mount_current_context(&server, "soc_analyst", &["ess_analyst"]).await;

    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        ))
        .respond_with(ResponseTemplate::new(503).set_body_string("upstream busy"))
        .mount(&server)
        .await;

    let a1 = sample_alert("es_5xx_1", "in_progress", "undetermined");
    queue_repo::upsert_queue_item(&state.pool(), &a1)
        .await
        .unwrap();

    let res = execute_provider_action_inner(
        &state,
        a1.id.clone(),
        "close_es_status_6".into(),
        "6".into(),
        "disposition:7".into(),
        "Escalated during maintenance window".into(),
        Some(false),
        None,
    )
    .await
    .expect("503 transient failure must fall back to local save");
    assert!(!res.upstream_synced);
    assert_eq!(res.alert.status, "6");
    assert_eq!(res.alert.status_label, "Escalated to Client - sus");
    assert_eq!(res.alert.disposition, "disposition:7");
    assert!(res.alert.closed_at.is_some());

    // Unconfigured Splunk ES also preserves local save cleanly.
    state
        .update_snapshot(|snap| {
            snap.settings.splunk_base_url.clear();
        })
        .unwrap();
    let a2 = sample_alert("es_unconf_1", "new", "undetermined");
    queue_repo::upsert_queue_item(&state.pool(), &a2)
        .await
        .unwrap();
    let res2 = execute_provider_action_inner(
        &state,
        a2.id.clone(),
        "close_true_positive".into(),
        "closed".into(),
        "true_positive".into(),
        "Offline lab close".into(),
        Some(false),
        None,
    )
    .await
    .expect("unconfigured Splunk ES must save locally");
    assert!(!res2.upstream_synced);
    assert_eq!(res2.alert.status, "closed");
    assert!(res2.alert.closed_at.is_some());
}

#[tokio::test]
async fn t08_on_demand_refresh_surfaces_newly_added_custom_end_status_and_disposition_without_restart(
) {
    let ws = TestWorkspace::new("es_wf_refresh");
    let state = ws.state().await;
    let server = MockServer::start().await;
    configure_splunk_state(&state, &server.uri());

    // Initial schema (v1): no status "11" and no "disposition:12".
    mount_es_metadata(
        &server,
        sample_es88_reviewstatuses_payload(&[]),
        true,
        &["ess_analyst"],
        None,
    )
    .await;

    let initial = list_alert_providers_inner(&state).await.unwrap();
    let es_v1 = initial.iter().find(|p| p.id == "splunk_es").unwrap();
    assert!(!es_v1.statuses.iter().any(|s| s.value == "11"));
    assert!(!es_v1
        .dispositions
        .iter()
        .any(|d| d.value == "disposition:12"));

    // Admin adds custom End Status "11" + transition 2->11 & 11->2 + custom "disposition:12" on live ES.
    server.reset().await;
    let v2_extras = vec![
        json!({"name": "11", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Closed - Client Approved", "description": "New dynamic End Status", "end": "1", "rank": "11"}}),
        json!({"name": "disposition:12", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "Authorized Change Window", "description": "Planned maintenance", "rank": "12"}}),
        json!({
            "name": "transitioner:ess_analyst",
            "acl": {"app": "SA-ThreatIntelligence"},
            "content": {
                "transition_reviewstatus-2_to_11": "enabled",
                "transition_reviewstatus-11_to_2": "enabled"
            }
        }),
    ];
    mount_es_metadata(
        &server,
        sample_es88_reviewstatuses_payload(&v2_extras),
        true,
        &["ess_analyst"],
        None,
    )
    .await;

    // On-demand refresh bypasses TTL cache and surfaces new status + disposition immediately.
    let refreshed = refresh_es_workflow_metadata_inner(&state, None)
        .await
        .expect("on-demand refresh succeeds");
    let es_v2 = refreshed.iter().find(|p| p.id == "splunk_es").unwrap();
    let st11 = es_v2
        .statuses
        .iter()
        .find(|s| s.value == "11")
        .expect("newly added custom End Status 11 surfaced");
    assert!(st11.is_closed && st11.is_custom);
    assert_eq!(st11.label, "Closed - Client Approved");
    assert!(es_v2
        .dispositions
        .iter()
        .any(|d| d.value == "disposition:12" && d.label == "Authorized Change Window"));
    assert!(es_v2
        .allowed_transitions
        .get("in_progress")
        .is_some_and(|targets| targets.iter().any(|t| t == "11")));

    // Subsequent list_alert_providers_inner sees the refreshed cache without hitting Splunk again.
    let cached_again = list_alert_providers_inner(&state).await.unwrap();
    let es_cached = cached_again.iter().find(|p| p.id == "splunk_es").unwrap();
    assert!(es_cached.statuses.iter().any(|s| s.value == "11"));
}

#[tokio::test]
async fn t09_cold_schema_fetch_errors_fail_closed_with_zero_posts_zero_db_mutation_and_redacted_audit(
) {
    use wiremock::matchers::path_regex;

    let secret = ["sk-proj-", "coldschemareject9876543210abcd"].concat();

    for (label, status_code, location_hdr) in [
        ("http_302_redirect", 302u16, Some("https://evil.example/es")),
        ("http_403_forbidden", 403u16, None),
        ("http_500_server_error", 500u16, None),
    ] {
        let ws = TestWorkspace::new(&format!("es_wf_cold_{label}"));
        let state = ws.state().await;
        let server = MockServer::start().await;
        configure_splunk_state(&state, &server.uri());
        mount_current_context(&server, "soc_analyst", &["ess_analyst"]).await;

        let mut tpl = ResponseTemplate::new(status_code)
            .set_body_string(format!("error detail with {secret}"));
        if let Some(loc) = location_hdr {
            tpl = tpl.insert_header("Location", loc);
        }
        Mock::given(method("GET"))
            .and(path_regex(r"/configs/conf-reviewstatuses$"))
            .respond_with(tpl)
            .mount(&server)
            .await;

        // Fail closed: ZERO writeback POSTs may escape when ES schema cannot be fetched.
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let a1 = sample_alert("es_cold_exec", "new", "undetermined");
        let a2 = sample_alert("es_cold_close", "in_progress", "undetermined");
        queue_repo::upsert_queue_item(&state.pool(), &a1)
            .await
            .unwrap();
        queue_repo::upsert_queue_item(&state.pool(), &a2)
            .await
            .unwrap();

        let err1 = execute_provider_action_inner(
            &state,
            a1.id.clone(),
            "close_true_positive".into(),
            "closed".into(),
            "true_positive".into(),
            format!("Attempted close {secret}"),
            Some(false),
            None,
        )
        .await
        .expect_err(&format!(
            "{label}: execute_provider_action_inner must fail closed on cold schema error"
        ));
        assert!(!err1.contains(&secret), "{label}: secret leaked in err1");

        let err2 = closeout_alert_inner(
            &state,
            a2.id.clone(),
            "closed".into(),
            "true_positive".into(),
            format!("Direct close {secret}"),
        )
        .await
        .expect_err(&format!(
            "{label}: closeout_alert_inner must fail closed on cold schema error"
        ));
        assert!(!err2.contains(&secret), "{label}: secret leaked in err2");

        // DB rows must remain completely unchanged.
        let db_a1 = queue_repo::get_queue_item(&state.pool(), &a1.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(db_a1.status, "new", "{label}: a1 status mutated");
        assert!(db_a1.closed_at.is_none(), "{label}: a1 closed_at mutated");
        assert!(db_a1.notes.is_empty(), "{label}: a1 notes mutated");

        let db_a2 = queue_repo::get_queue_item(&state.pool(), &a2.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(db_a2.status, "in_progress", "{label}: a2 status mutated");
        assert!(db_a2.closed_at.is_none(), "{label}: a2 closed_at mutated");
        assert!(db_a2.notes.is_empty(), "{label}: a2 notes mutated");

        // Redacted forensic audit logs must be recorded for both blocked attempts.
        let audits = audit_repo::list_audit_logs(&state.pool(), 20)
            .await
            .unwrap();
        let blocked: Vec<_> = audits
            .iter()
            .filter(|a| a.action == "es_workflow_transition_blocked" && a.status == "denied")
            .collect();
        assert!(
            blocked.len() >= 2,
            "{label}: expected >= 2 redacted blocked audits, got {}",
            blocked.len()
        );
        for a in blocked {
            assert!(
                !a.detail.contains(&secret),
                "{label}: secret leaked in audit"
            );
        }
        assert!(
            state.get_cached_es_schema(&server.uri(), "").is_none(),
            "{label}: schema cache must remain empty"
        );
    }
}

#[tokio::test]
async fn t10_cold_schema_fetch_epoch_mismatch_fails_closed_with_zero_posts_and_zero_db_mutation() {
    for mode in ["execute_provider_action", "closeout_alert"] {
        let ws = TestWorkspace::new(&format!("es_wf_cold_epoch_{mode}"));
        let state = Arc::new(ws.state().await);
        let server = MockServer::start().await;
        configure_splunk_state(&state, &server.uri());
        state
            .update_snapshot(|snap| {
                snap.settings
                    .custom_fields
                    .insert("splunk_es_user".into(), "analyst_svc".into());
            })
            .unwrap();
        mount_es_metadata(
            &server,
            sample_es88_reviewstatuses_payload(&[]),
            true,
            &["ess_analyst"],
            Some(Duration::from_millis(180)),
        )
        .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let alert = sample_alert(&format!("es_epoch_{mode}"), "in_progress", "undetermined");
        queue_repo::upsert_queue_item(&state.pool(), &alert)
            .await
            .unwrap();

        let state_bumper = Arc::clone(&state);
        let bumper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            state_bumper.auth_epoch.fetch_add(1, Ordering::SeqCst);
        });

        let err = if mode == "execute_provider_action" {
            execute_provider_action_inner(
                &state,
                alert.id.clone(),
                "close_true_positive".into(),
                "closed".into(),
                "true_positive".into(),
                "Closing during epoch bump".into(),
                Some(false),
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
                "Direct close during epoch bump".into(),
            )
            .await
        }
        .expect_err(&format!(
            "{mode}: auth_epoch bump mid-schema-fetch must fail closed"
        ));
        bumper.await.unwrap();

        let low = err.to_ascii_lowercase();
        assert!(
            low.contains("locked") || low.contains("epoch") || low.contains("permission denied"),
            "{mode}: unexpected epoch error: {err}"
        );
        assert!(
            state.get_cached_es_schema(&server.uri(), "").is_none(),
            "{mode}: stale schema must not be cached on epoch mismatch"
        );

        let db_alert = queue_repo::get_queue_item(&state.pool(), &alert.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(db_alert.status, "in_progress", "{mode}: status mutated");
        assert!(db_alert.closed_at.is_none(), "{mode}: closed_at mutated");
        assert!(db_alert.notes.is_empty(), "{mode}: notes mutated");

        let audits = audit_repo::list_audit_logs(&state.pool(), 20)
            .await
            .unwrap();
        assert!(
            audits.is_empty(),
            "{mode}: zero audit entries expected after mid-fetch epoch bump, got: {:?}",
            audits.iter().map(|a| &a.action).collect::<Vec<_>>()
        );
    }
}

#[tokio::test]
async fn t11_list_alert_providers_rejects_epoch_bump_mid_schema_fetch() {
    let ws = TestWorkspace::new("es_wf_list_providers_epoch");
    let state = Arc::new(ws.state().await);
    let server = MockServer::start().await;
    configure_splunk_state(&state, &server.uri());
    mount_es_metadata(
        &server,
        sample_es88_reviewstatuses_payload(&[]),
        true,
        &["ess_analyst"],
        Some(Duration::from_millis(180)),
    )
    .await;

    let state_bumper = Arc::clone(&state);
    let bumper = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        state_bumper.auth_epoch.fetch_add(1, Ordering::SeqCst);
    });

    let err = list_alert_providers_inner(&state)
        .await
        .expect_err("list_alert_providers_inner must fail closed on epoch bump mid-fetch");
    bumper.await.unwrap();

    let low = err.to_ascii_lowercase();
    assert!(
        low.contains("locked") || low.contains("epoch") || low.contains("permission denied"),
        "unexpected epoch error: {err}"
    );
    assert!(
        state.get_cached_es_schema(&server.uri(), "").is_none(),
        "stale ES schema must NOT be cached after epoch bump"
    );
}
