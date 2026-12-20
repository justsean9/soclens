use crate::auth_state::AuthPhase;
use crate::commands::connectors::{
    sync_connectors_detailed_inner, test_connector_health_mode_inner,
};
use crate::commands::rbac::CallerRole;
use crate::commands::splunk_catalog::{
    list_splunk_telemetry_catalog_inner, list_tenant_knowledge_summaries_inner,
    sync_splunk_telemetry_catalog_inner,
};
use crate::commands::studios_entities::{
    get_entity_neighborhood_inner, list_knowledge_edges_inner, list_knowledge_entities_inner,
};
use crate::commands::test_support::{set_role, TestWorkspace};
use crate::commands::ui_prefs::{get_ui_prefs_inner, save_workspace_ui_state_inner};
use chrono::{Duration, Utc};
use soclens_core::splunk_catalog::SplunkCatalogRecord;
use soclens_storage::{audit_repo, queue_repo, splunk_catalog};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn synthetic_splunk_token() -> String {
    ["sp_", "tok_", "unit_", "5566778899"].concat()
}

fn synthetic_rf_token() -> String {
    ["rf_", "tok_", "queue_", "decoupled_44"].concat()
}

#[tokio::test]
async fn splunk_catalog_commands_fail_closed_when_locked_or_global_tenant() {
    let ws = TestWorkspace::new("spl_cat_locked");
    let state = ws.state().await;
    state.auth.lock().unwrap().phase = AuthPhase::Locked;

    assert!(
        list_splunk_telemetry_catalog_inner(&state, "acme".into(), None, None)
            .await
            .is_err()
    );
    assert!(
        sync_splunk_telemetry_catalog_inner(&state, "acme".into(), None)
            .await
            .is_err()
    );
    assert!(
        list_tenant_knowledge_summaries_inner(&state, None, None, None, None)
            .await
            .is_err()
    );

    state.auth.lock().unwrap().phase = AuthPhase::Unlocked;
    set_role(&state, CallerRole::Analyst);
    for bad in ["", "   ", "global", "GLOBAL", "Global"] {
        assert!(
            list_splunk_telemetry_catalog_inner(&state, bad.into(), None, None)
                .await
                .is_err(),
            "list_splunk_telemetry_catalog must reject tenant `{bad}`"
        );
        assert!(
            sync_splunk_telemetry_catalog_inner(&state, bad.into(), None)
                .await
                .is_err(),
            "sync_splunk_telemetry_catalog must reject tenant `{bad}`"
        );
    }
}

#[tokio::test]
async fn splunk_catalog_sync_uses_readonly_tstats_isolates_tenants_and_audits() {
    let server = MockServer::start().await;
    let tok = synthetic_splunk_token();
    let now = Utc::now();
    let fresh_epoch = (now - Duration::hours(1)).timestamp().to_string();
    let stale_epoch = (now - Duration::hours(48)).timestamp().to_string();

    Mock::given(method("POST"))
        .and(path("/services/search/jobs/oneshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [
                {
                    "index": "wineventlog",
                    "sourcetype": "WinEventLog:Security",
                    "count": "1200",
                    "dc(host)": "14",
                    "min(_time)": stale_epoch,
                    "max(_time)": fresh_epoch,
                    "tenant": "acme"
                },
                {
                    "index": "old_proxy",
                    "sourcetype": "bluecoat:proxysg",
                    "count": "5",
                    "dc(host)": "1",
                    "min(_time)": stale_epoch,
                    "max(_time)": stale_epoch,
                    "tenant": "acme"
                },
                {
                    "index": "other_idx",
                    "sourcetype": "syslog",
                    "count": "99",
                    "dc(host)": "2",
                    "min(_time)": fresh_epoch,
                    "max(_time)": fresh_epoch,
                    "tenant": "other-corp"
                },
                {
                    "index": "bad|delete",
                    "sourcetype": "evil",
                    "count": "1",
                    "dc(host)": "1"
                }
            ]
        })))
        .mount(&server)
        .await;

    let ws = TestWorkspace::new("spl_cat_sync");
    let state = ws.state().await;
    set_role(&state, CallerRole::Analyst);
    state
        .update_snapshot(|snap| {
            snap.settings.splunk_base_url = server.uri();
            snap.settings
                .custom_fields
                .insert("splunk_enabled".into(), "true".into());
            snap.secrets
                .insert("splunk_token".into(), zeroize::Zeroizing::new(tok.clone()));
        })
        .unwrap();

    // Seed a separate tenant row to prove cross-tenant isolation on read.
    splunk_catalog::upsert_splunk_catalog(
        &state.pool(),
        "fabrikam",
        &[SplunkCatalogRecord {
            tenant_id: "fabrikam".into(),
            instance_id: String::new(),
            index_name: "fab_idx".into(),
            sourcetype: "cisco:asa".into(),
            source: String::new(),
            event_count: 50,
            host_count: 3,
            first_seen_at: Some(now - Duration::hours(2)),
            last_seen_at: Some(now - Duration::hours(1)),
            cim_data_models: vec![],
            updated_at: now,
        }],
    )
    .await
    .unwrap();

    let synced = sync_splunk_telemetry_catalog_inner(&state, "acme".into(), None)
        .await
        .expect("sync ok");
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 1);
    let body = String::from_utf8_lossy(&reqs[0].body);
    assert!(
        body.contains("tstats"),
        "expected read-only tstats SPL: {body}"
    );
    assert!(!body.contains(&tok), "token must not appear in form body");

    assert_eq!(synced.tenant_id, "acme");
    assert_eq!(synced.total_indexes, 2);
    assert_eq!(synced.silent_sources, 1);
    assert!(!serde_json::to_string(&synced)
        .unwrap()
        .contains("other_idx"));
    assert!(!serde_json::to_string(&synced).unwrap().contains("fab_idx"));
    assert!(!serde_json::to_string(&synced)
        .unwrap()
        .contains("bad|delete"));

    let silent = list_splunk_telemetry_catalog_inner(&state, "acme".into(), None, Some(true))
        .await
        .unwrap();
    assert_eq!(silent.total_indexes, 1);
    assert_eq!(silent.indexes[0].index, "old_proxy");

    let summaries =
        list_tenant_knowledge_summaries_inner(&state, None, Some(true), Some(25), Some(0))
            .await
            .unwrap();
    assert!(summaries
        .iter()
        .any(|s| s.tenant_id == "acme" && s.silent_sources == 1));
    assert!(!summaries.iter().any(|s| s.tenant_id == "fabrikam"));

    let logs = audit_repo::list_audit_logs(&state.pool(), 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "sync_splunk_telemetry_catalog"));
    assert!(logs
        .iter()
        .any(|l| l.action == "list_tenant_knowledge_summaries"));
    assert!(logs.iter().all(|l| !l.detail.contains(&tok)));
}

#[tokio::test]
async fn rf_alerts_are_decoupled_from_queue_sync_while_health_card_remains() {
    let server = MockServer::start().await;
    let tok = synthetic_rf_token();

    Mock::given(method("GET"))
        .and(path("/alert/v3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [{"id": "rf_1", "title": "Should never enter queue"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/playbook-alert/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [{"playbook_alert_id": "pb_1"}]
        })))
        .mount(&server)
        .await;

    let ws = TestWorkspace::new("rf_decoupled");
    let state = ws.state().await;
    state
        .update_snapshot(|snap| {
            snap.settings.rf_base_url = server.uri();
            snap.settings
                .custom_fields
                .insert("recorded_future_enabled".into(), "true".into());
            snap.secrets
                .insert("rf_api_token".into(), zeroize::Zeroizing::new(tok.clone()));
        })
        .unwrap();

    let report = sync_connectors_detailed_inner(&state).await.unwrap();
    assert!(
        !report
            .sources
            .iter()
            .any(|s| s.source.starts_with("recorded_future")),
        "RF must not sync into main queue: {:?}",
        report.sources
    );
    let reqs = server.received_requests().await.unwrap();
    assert!(
        reqs.is_empty(),
        "Queue sync must not call RF alert endpoints: {reqs:?}"
    );
    let items = queue_repo::list_queue_items(&state.pool(), "ws_default")
        .await
        .unwrap();
    assert!(
        items
            .iter()
            .all(|i| i.source != soclens_core::AlertSource::RecordedFuture),
        "RF alerts must never enter main queue: {items:?}"
    );

    let cards = test_connector_health_mode_inner(&state, false)
        .await
        .unwrap();
    assert!(cards
        .iter()
        .any(|c| c["id"] == "recorded_future" && c["configured"] == true));
}

#[tokio::test]
async fn entity_commands_reject_empty_and_global_tenants_fail_closed() {
    let ws = TestWorkspace::new("entity_no_global");
    let state = ws.state().await;
    for bad in ["", "   ", "global", "GLOBAL"] {
        assert!(
            list_knowledge_entities_inner(&state, Some(bad.into()), None, None, None)
                .await
                .is_err()
        );
        assert!(list_knowledge_edges_inner(&state, Some(bad.into()), None)
            .await
            .is_err());
        assert!(
            get_entity_neighborhood_inner(&state, "ent_1".into(), Some(bad.into()))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn ui_prefs_clamps_swarm_split_validates_keybindings_and_drops_obsolete_keys() {
    let ws = TestWorkspace::new("ui_prefs_v2");
    let state = ws.state().await;

    let saved = save_workspace_ui_state_inner(
        &state,
        serde_json::json!({
            "chat": { "tenantId": "prior-tenant", "draft": "keep" },
            "queue": { "slaConfig": { "mins": 15 }, "sort": "newest" },
            "tools": { "activeTab": "osint" },
            "swarm": { "chatSplitPct": 99 },
            "keybindings": { "openPalette": "Mod+K" }
        }),
    )
    .await
    .expect("save ok");
    let ws_state = &saved["workspace_ui_state"];
    assert_eq!(ws_state["swarm"]["chatSplitPct"], 56.0);
    assert!(ws_state["chat"].get("tenantId").is_none());
    assert_eq!(ws_state["chat"]["draft"], "keep");
    assert!(ws_state["queue"].get("slaConfig").is_none());
    assert_eq!(ws_state["queue"]["sort"], "newest");
    assert!(ws_state
        .get("tools")
        .and_then(|t| t.get("activeTab"))
        .is_none());

    let clamped_low = save_workspace_ui_state_inner(
        &state,
        serde_json::json!({ "swarm": { "chatSplitPct": 10 } }),
    )
    .await
    .unwrap();
    assert_eq!(
        clamped_low["workspace_ui_state"]["swarm"]["chatSplitPct"],
        28.0
    );

    // Reject unbounded keybinding string & control chars & non-numeric split.
    assert!(save_workspace_ui_state_inner(
        &state,
        serde_json::json!({ "keybindings": { "a": "x".repeat(128) } }),
    )
    .await
    .is_err());
    assert!(save_workspace_ui_state_inner(
        &state,
        serde_json::json!({ "keybindings": { "a": "Mod+K\n" } }),
    )
    .await
    .is_err());
    assert!(save_workspace_ui_state_inner(
        &state,
        serde_json::json!({ "swarm": { "chatSplitPct": "wide" } }),
    )
    .await
    .is_err());

    // Validate oversized URL payload hits too_large (already tested in threat_tests); also test
    // that > 64 KiB serialized workspace_ui_state is rejected fail-closed.
    assert!(save_workspace_ui_state_inner(
        &state,
        serde_json::json!({ "chat": { "draft": "x".repeat(70_000) } }),
    )
    .await
    .is_err());

    // Preexisting obsolete keys stored directly in KV must also be stripped on read.
    audit_repo::set_kv_setting(
        &state.pool(),
        "ui_prefs",
        &serde_json::json!({
            "workspace_ui_state": {
                "chat": { "tenantId": "drop-me" },
                "queue": { "slaConfig": {} },
                "tools": { "activeTab": "sigma" },
                "swarm": { "chatSplitPct": 70 }
            }
        })
        .to_string(),
    )
    .await
    .unwrap();
    let loaded = get_ui_prefs_inner(&state).await.unwrap();
    let lws = &loaded["workspace_ui_state"];
    assert!(lws["chat"].get("tenantId").is_none());
    assert!(lws["queue"].get("slaConfig").is_none());
    assert!(lws.get("tools").and_then(|t| t.get("activeTab")).is_none());
    assert_eq!(lws["swarm"]["chatSplitPct"], 56.0);
}

#[tokio::test]
async fn bootstrap_state_reports_tool_count_and_redactor_active() {
    let ws = TestWorkspace::new("bootstrap_meta");
    let state = ws.state().await;
    let bs = crate::commands::chat_core::get_bootstrap_state_inner(&state)
        .await
        .expect("bootstrap ok");
    assert_eq!(
        bs.read_only_tool_count,
        soclens_core::tools::list_readonly_tools().len()
    );
    assert!(bs.redactor_active);
    assert!(bs.active_workspace.postgres_url.is_none());
}

#[tokio::test]
async fn splunk_catalog_sync_fails_closed_on_untagged_and_unconfigured_tenant_rows() {
    let server = MockServer::start().await;
    let tok = synthetic_splunk_token();
    let now = Utc::now();
    let fresh_epoch = (now - Duration::hours(1)).timestamp().to_string();

    // Realistic `tstats ... by index sourcetype` rows with NO "tenant" field,
    // plus a row carrying an unconfigured "org_id" belonging to another tenant.
    Mock::given(method("POST"))
        .and(path("/services/search/jobs/oneshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [
                {
                    "index": "shared_untagged",
                    "sourcetype": "syslog",
                    "count": "42",
                    "dc(host)": "3",
                    "min(_time)": fresh_epoch,
                    "max(_time)": fresh_epoch
                },
                {
                    "index": "beta_secret_idx",
                    "sourcetype": "pan:traffic",
                    "count": "17",
                    "dc(host)": "2",
                    "min(_time)": fresh_epoch,
                    "max(_time)": fresh_epoch,
                    "org_id": "tenant-beta"
                }
            ]
        })))
        .mount(&server)
        .await;

    let ws = TestWorkspace::new("spl_cat_fail_closed");
    let state = ws.state().await;
    set_role(&state, CallerRole::Analyst);
    state
        .update_snapshot(|snap| {
            snap.settings.splunk_base_url = server.uri();
            snap.settings
                .custom_fields
                .insert("splunk_enabled".into(), "true".into());
            snap.policy.env_tenant_fields = vec!["tenant".into()];
            snap.secrets
                .insert("splunk_token".into(), zeroize::Zeroizing::new(tok.clone()));
        })
        .unwrap();

    let synced = sync_splunk_telemetry_catalog_inner(&state, "tenant-alpha".into(), None)
        .await
        .expect("sync returns empty catalog when no rows match tenant");
    assert_eq!(
        synced.total_indexes, 0,
        "untagged and unconfigured-org rows must never be persisted for tenant-alpha: {synced:?}"
    );
    let listed = list_splunk_telemetry_catalog_inner(&state, "tenant-alpha".into(), None, None)
        .await
        .unwrap();
    assert_eq!(listed.total_indexes, 0);
    let serialized = serde_json::to_string(&listed).unwrap();
    assert!(!serialized.contains("shared_untagged"));
    assert!(!serialized.contains("beta_secret_idx"));

    // When neither tenant indexes nor configured tenant_fields exist, refuse cluster-wide tstats.
    let ws_empty = TestWorkspace::new("spl_cat_no_scope");
    let state_empty = ws_empty.state().await;
    set_role(&state_empty, CallerRole::Analyst);
    state_empty
        .update_snapshot(|snap| {
            snap.settings.splunk_base_url = server.uri();
            snap.settings
                .custom_fields
                .insert("splunk_enabled".into(), "true".into());
            snap.policy.env_tenant_fields = Vec::new();
            snap.secrets
                .insert("splunk_token".into(), zeroize::Zeroizing::new(tok.clone()));
        })
        .unwrap();
    let reqs_before = server.received_requests().await.unwrap().len();
    assert!(
        sync_splunk_telemetry_catalog_inner(&state_empty, "tenant-alpha".into(), None)
            .await
            .is_err(),
        "sync must refuse unfiltered cluster-wide tstats when no seed_indexes or tenant_fields exist"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        reqs_before,
        "must not issue an unfiltered cluster-wide tstats request"
    );
}

#[tokio::test]
async fn splunk_catalog_sync_scopes_tstats_and_accepts_explicit_configured_tenant_field() {
    let server = MockServer::start().await;
    let tok = synthetic_splunk_token();
    let now = Utc::now();
    let fresh_epoch = (now - Duration::hours(1)).timestamp().to_string();

    Mock::given(method("POST"))
        .and(path("/services/search/jobs/oneshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [
                {
                    "index": "alpha_idx",
                    "sourcetype": "WinEventLog:Security",
                    "count": "250",
                    "dc(host)": "5",
                    "min(_time)": fresh_epoch,
                    "max(_time)": fresh_epoch,
                    "org_id": " tenant-alpha "
                },
                {
                    "index": "alpha_idx",
                    "sourcetype": "syslog",
                    "count": "10",
                    "dc(host)": "1",
                    "min(_time)": fresh_epoch,
                    "max(_time)": fresh_epoch
                },
                {
                    "index": "alpha_conflict",
                    "sourcetype": "syslog",
                    "count": "10",
                    "dc(host)": "1",
                    "min(_time)": fresh_epoch,
                    "max(_time)": fresh_epoch,
                    "org_id": "tenant-alpha",
                    "tenant": "tenant-beta"
                },
                {
                    "index": "alpha_array_conflict",
                    "sourcetype": "syslog",
                    "count": "10",
                    "dc(host)": "1",
                    "min(_time)": fresh_epoch,
                    "max(_time)": fresh_epoch,
                    "org_id": "tenant-alpha",
                    "tenant": ["tenant-alpha", "tenant-beta"]
                },
                {
                    "index": "alpha_num_conflict",
                    "sourcetype": "syslog",
                    "count": "10",
                    "dc(host)": "1",
                    "min(_time)": fresh_epoch,
                    "max(_time)": fresh_epoch,
                    "org_id": "tenant-alpha",
                    "tenant": 999
                }
            ]
        })))
        .mount(&server)
        .await;

    let ws = TestWorkspace::new("spl_cat_scoped_pos");
    let state = ws.state().await;
    set_role(&state, CallerRole::Analyst);
    state
        .update_snapshot(|snap| {
            snap.settings.splunk_base_url = server.uri();
            snap.settings
                .custom_fields
                .insert("splunk_enabled".into(), "true".into());
            snap.settings
                .custom_fields
                .insert("splunk_es_tenant_field".into(), "org_id".into());
            snap.policy.env_tenant_fields = vec!["tenant".into()];
            snap.secrets
                .insert("splunk_token".into(), zeroize::Zeroizing::new(tok.clone()));
        })
        .unwrap();

    // Seed an explicit tenant-owned index allowlist.
    splunk_catalog::upsert_splunk_catalog(
        &state.pool(),
        "tenant-alpha",
        &[SplunkCatalogRecord {
            tenant_id: "tenant-alpha".into(),
            instance_id: String::new(),
            index_name: "alpha_idx".into(),
            sourcetype: "WinEventLog:Security".into(),
            source: String::new(),
            event_count: 1,
            host_count: 1,
            first_seen_at: Some(now - Duration::hours(2)),
            last_seen_at: Some(now - Duration::hours(2)),
            cim_data_models: vec![],
            updated_at: now - Duration::hours(2),
        }],
    )
    .await
    .unwrap();

    let synced = sync_splunk_telemetry_catalog_inner(&state, "tenant-alpha".into(), None)
        .await
        .expect("scoped sync ok");
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 1);
    let body = String::from_utf8_lossy(&reqs[0].body);
    let decoded = url::form_urlencoded::parse(body.as_bytes())
        .find(|(k, _)| k == "search")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    assert!(
        decoded.contains("index=\"alpha_idx\""),
        "expected index scope in tstats SPL: {decoded}"
    );
    assert!(
        decoded.contains("org_id=\"tenant-alpha\""),
        "expected tenant filter in tstats SPL: {decoded}"
    );
    assert_eq!(synced.total_indexes, 1);
    assert_eq!(synced.total_sourcetypes, 1);
    assert_eq!(synced.indexes[0].event_count, 250);
    assert!(!serde_json::to_string(&synced)
        .unwrap()
        .contains("alpha_conflict"));
    assert!(!serde_json::to_string(&synced)
        .unwrap()
        .contains("alpha_array_conflict"));
    assert!(!serde_json::to_string(&synced)
        .unwrap()
        .contains("alpha_num_conflict"));
}
