//! Tests for Task 5: dynamic Splunk ES workflow provider metadata and dual-backend
//! queue closeout / upsert state protection (SQLite runtime + PostgreSQL SQL parity).

use chrono::Utc;
use soclens_core::{
    AlertQueueItem, AlertSource, ProviderDescriptor, ProviderDispositionOption, ProviderOption,
};
use soclens_storage::{queue_repo, DbPool, StorageEngine};
use std::collections::BTreeMap;
use tempfile::TempDir;

fn make_es_alert(id: &str, status: &str, status_label: &str) -> AlertQueueItem {
    let now = Utc::now();
    AlertQueueItem {
        id: id.into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: format!("ext-{id}"),
        title: "Suspicious Process Execution on host-01.example".into(),
        severity: "high".into(),
        status: status.into(),
        status_label: status_label.into(),
        disposition: "undetermined".into(),
        disposition_label: "Undetermined".into(),
        assignee: "analyst.alice".into(),
        tenant_id: "org_fi".into(),
        entities: vec!["198.51.100.42".into()],
        summary: "Test Splunk ES notable".into(),
        occurred_at: now,
        updated_at: now,
        ..AlertQueueItem::default()
    }
}

async fn fetch_raw_closed_columns(
    engine: &StorageEngine,
    alert_id: &str,
) -> (Option<String>, Option<String>) {
    match &engine.pool {
        DbPool::Sqlite(sq) => sqlx::query_as::<_, (Option<String>, Option<String>)>(
            "SELECT closed_at, closed_by FROM queue_items WHERE id = ?1",
        )
        .bind(alert_id)
        .fetch_one(sq)
        .await
        .expect("query raw closed columns"),
        DbPool::Postgres(_) => unreachable!("SQLite test helper"),
    }
}

fn normalize_sql_for_parity(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '?' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit() {
            out.push('$');
            i += 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out.replace("EXCLUDED.", "excluded.")
        .replace("$30 = 1", "$30")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[tokio::test]
async fn custom_end_status_codes_set_closed_at_and_closed_by_when_is_closing_true() {
    let dir = TempDir::new().expect("tempdir");
    let engine = StorageEngine::connect_sqlite(&dir.path().join("custom_end.db"))
        .await
        .expect("connect sqlite");

    for (code, label) in [
        ("6", "Closed - Escalated"),
        ("7", "Closed - Automated"),
        ("11", "Closed - Duplicate"),
    ] {
        let id = format!("es_end_{code}");
        let item = make_es_alert(&id, "in_progress", "In-progress");
        queue_repo::upsert_queue_item(&engine.pool, &item)
            .await
            .expect("upsert alert");

        let updated = queue_repo::update_alert_closeout_with_labels(
            &engine.pool,
            &id,
            code,
            label,
            "disposition:1",
            "True Positive - Suspicious Activity",
            "analyst.alice",
            "Verified and escalated per runbook.",
            Some("analyst.alice"),
            Some(true),
        )
        .await
        .expect("closeout update")
        .expect("alert exists");

        assert_eq!(updated.status, code);
        assert_eq!(updated.status_label, label);
        assert_eq!(updated.disposition, "disposition:1");
        assert!(
            updated.closed_at.is_some(),
            "custom End Status `{code}` must set closed_at when is_closing = Some(true)"
        );
        assert_eq!(
            updated.closed_by.as_deref(),
            Some("analyst.alice"),
            "custom End Status `{code}` must set closed_by when is_closing = Some(true)"
        );
        assert!(!updated.unread);
    }

    // Fallback to assignee when closed_by is None and is_closing = Some(true)
    let fallback_id = "es_end_fallback_actor";
    let item = make_es_alert(fallback_id, "in_progress", "In-progress");
    queue_repo::upsert_queue_item(&engine.pool, &item)
        .await
        .expect("upsert fallback alert");
    let updated = queue_repo::update_alert_closeout_with_labels(
        &engine.pool,
        fallback_id,
        "11",
        "Closed - Duplicate",
        "disposition:3",
        "False Positive",
        "analyst.bob",
        "Closed with fallback actor",
        None,
        Some(true),
    )
    .await
    .expect("closeout with fallback actor")
    .expect("alert exists");
    assert!(updated.closed_at.is_some());
    assert_eq!(updated.closed_by.as_deref(), Some("analyst.bob"));
}

#[tokio::test]
async fn reopening_to_in_progress_with_is_closing_false_clears_closed_fields_to_null() {
    let dir = TempDir::new().expect("tempdir");
    let engine = StorageEngine::connect_sqlite(&dir.path().join("reopen.db"))
        .await
        .expect("connect sqlite");

    let item = make_es_alert("es_reopen_1", "in_progress", "In-progress");
    queue_repo::upsert_queue_item(&engine.pool, &item)
        .await
        .expect("upsert");

    let closed = queue_repo::update_alert_closeout_with_labels(
        &engine.pool,
        "es_reopen_1",
        "6",
        "Closed - Escalated",
        "disposition:1",
        "True Positive",
        "analyst.alice",
        "Initial closeout note",
        Some("analyst.alice"),
        Some(true),
    )
    .await
    .expect("close")
    .expect("exists");
    assert!(closed.closed_at.is_some());
    assert_eq!(closed.closed_by.as_deref(), Some("analyst.alice"));

    // Reopen with is_closing = Some(false) — even if closed_by is passed, NULL must be written.
    let reopened = queue_repo::update_alert_closeout_with_labels(
        &engine.pool,
        "es_reopen_1",
        "in_progress",
        "In-progress",
        "disposition:1",
        "True Positive",
        "analyst.alice",
        "",
        Some("analyst.alice"),
        Some(false),
    )
    .await
    .expect("reopen")
    .expect("exists");

    assert_eq!(reopened.status, "in_progress");
    assert_eq!(reopened.status_label, "In-progress");
    assert!(reopened.closed_at.is_none());
    assert!(reopened.closed_by.is_none());
    assert_eq!(reopened.closeout_note, "Initial closeout note");

    let (raw_closed_at, raw_closed_by) = fetch_raw_closed_columns(&engine, "es_reopen_1").await;
    assert!(raw_closed_at.is_none(), "closed_at must be SQL NULL");
    assert!(raw_closed_by.is_none(), "closed_by must be SQL NULL");

    // Explicit is_closing = Some(false) must also override fallback-closed status codes (e.g. "4").
    let closed_again = queue_repo::update_alert_closeout_with_labels(
        &engine.pool,
        "es_reopen_1",
        "closed",
        "Closed",
        "disposition:1",
        "True Positive",
        "analyst.alice",
        "",
        Some("analyst.alice"),
        Some(true),
    )
    .await
    .expect("re-close")
    .expect("exists");
    assert!(closed_again.closed_at.is_some());

    let overridden = queue_repo::update_alert_closeout_with_labels(
        &engine.pool,
        "es_reopen_1",
        "4",
        "Custom Non-End Four",
        "disposition:1",
        "True Positive",
        "analyst.alice",
        "",
        Some("analyst.alice"),
        Some(false),
    )
    .await
    .expect("override closing false")
    .expect("exists");
    assert!(overridden.closed_at.is_none());
    assert!(overridden.closed_by.is_none());
}

#[tokio::test]
async fn hardcoded_status_nine_is_not_treated_as_closed_without_explicit_is_closing() {
    let dir = TempDir::new().expect("tempdir");
    let engine = StorageEngine::connect_sqlite(&dir.path().join("no_hardcoded_nine.db"))
        .await
        .expect("connect sqlite");

    let item = make_es_alert("es_nine_none", "in_progress", "In-progress");
    queue_repo::upsert_queue_item(&engine.pool, &item)
        .await
        .expect("upsert");

    // With is_closing = None (even with Some(actor)), status "9" must NOT be treated as closed.
    let updated_none = queue_repo::update_alert_closeout_with_labels(
        &engine.pool,
        "es_nine_none",
        "9",
        "Custom Open Status 9",
        "undetermined",
        "Undetermined",
        "analyst.alice",
        "Triage in custom open state 9",
        Some("analyst.alice"),
        None,
    )
    .await
    .expect("update with status 9 and is_closing None")
    .expect("exists");
    assert_eq!(updated_none.status, "9");
    assert!(
        updated_none.closed_at.is_none(),
        "hardcoded '9' must NOT set closed_at when is_closing is None"
    );
    assert!(
        updated_none.closed_by.is_none(),
        "hardcoded '9' must NOT set closed_by when is_closing is None"
    );

    // Via legacy helper update_alert_closeout_with_note (delegates with is_closing = None).
    let updated_note = queue_repo::update_alert_closeout_with_note(
        &engine.pool,
        "es_nine_none",
        "9",
        "undetermined",
        "analyst.alice",
        "Note on non-end status 9",
        Some("analyst.alice"),
    )
    .await
    .expect("update_alert_closeout_with_note status 9")
    .expect("exists");
    assert!(updated_note.closed_at.is_none());
    assert!(updated_note.closed_by.is_none());

    // Close first with explicit is_closing = Some(true), then verify is_closing = Some(false) clears it.
    let closed_nine = queue_repo::update_alert_closeout_with_labels(
        &engine.pool,
        "es_nine_none",
        "9",
        "Custom End Status 9",
        "disposition:1",
        "True Positive",
        "analyst.alice",
        "",
        Some("analyst.alice"),
        Some(true),
    )
    .await
    .expect("close status 9 explicitly")
    .expect("exists");
    assert!(closed_nine.closed_at.is_some());
    assert_eq!(closed_nine.closed_by.as_deref(), Some("analyst.alice"));

    let open_nine = queue_repo::update_alert_closeout_with_labels(
        &engine.pool,
        "es_nine_none",
        "9",
        "Custom Non-End Status 9",
        "undetermined",
        "Undetermined",
        "analyst.alice",
        "",
        Some("analyst.alice"),
        Some(false),
    )
    .await
    .expect("clear status 9 with is_closing Some(false)")
    .expect("exists");
    assert!(open_nine.closed_at.is_none());
    assert!(open_nine.closed_by.is_none());
}

#[tokio::test]
async fn upsert_protects_locally_closed_custom_statuses_from_new_and_accepts_upstream_reopen() {
    let dir = TempDir::new().expect("tempdir");
    let engine = StorageEngine::connect_sqlite(&dir.path().join("upsert_protection.db"))
        .await
        .expect("connect sqlite");

    for (code, label, reopen_status, reopen_label) in [
        ("6", "Closed - Escalated", "in_progress", "In-progress"),
        ("7", "Closed - Automated", "In-progress", "In-progress"),
        ("11", "Closed - Duplicate", "2", "In-progress"),
    ] {
        let id = format!("es_upsert_{code}");
        let initial = make_es_alert(&id, "new", "New");
        queue_repo::upsert_queue_item(&engine.pool, &initial)
            .await
            .expect("initial upsert");

        let closed = queue_repo::update_alert_closeout_with_labels(
            &engine.pool,
            &id,
            code,
            label,
            "disposition:1",
            "True Positive",
            "analyst.alice",
            "Closed locally",
            Some("analyst.alice"),
            Some(true),
        )
        .await
        .expect("local closeout")
        .expect("exists");
        assert!(closed.closed_at.is_some());

        // Stale upstream polls attempting regression to initial open states MUST be blocked.
        for stale_status in [
            "new",
            "1",
            "open",
            "active",
            "acknowledged",
            "unassigned",
            "0",
        ] {
            let mut stale_poll = make_es_alert(&id, stale_status, "New");
            stale_poll.title = format!("Updated Title After Stale Poll ({stale_status})");
            stale_poll.closed_at = None;
            stale_poll.closed_by = None;
            queue_repo::upsert_queue_item(&engine.pool, &stale_poll)
                .await
                .expect("stale upsert");

            let after_stale = queue_repo::get_queue_item(&engine.pool, &id)
                .await
                .expect("get after stale")
                .expect("exists");
            assert_eq!(
                after_stale.status, code,
                "locally closed custom status `{code}` must not regress to `{stale_status}`"
            );
            assert_eq!(after_stale.status_label, label);
            assert!(after_stale.closed_at.is_some());
            assert_eq!(after_stale.closed_by.as_deref(), Some("analyst.alice"));
            assert_eq!(after_stale.disposition, "disposition:1");
            assert_eq!(after_stale.title, stale_poll.title);
        }

        // Re-polling the SAME closed status without closed_at/closed_by must preserve closed metadata.
        let mut closed_repoll = make_es_alert(&id, code, "");
        closed_repoll.closed_at = None;
        closed_repoll.closed_by = None;
        queue_repo::upsert_queue_item(&engine.pool, &closed_repoll)
            .await
            .expect("closed repoll");
        let after_closed_repoll = queue_repo::get_queue_item(&engine.pool, &id)
            .await
            .expect("get after closed repoll")
            .expect("exists");
        assert_eq!(after_closed_repoll.status, code);
        assert_eq!(after_closed_repoll.status_label, label);
        assert!(after_closed_repoll.closed_at.is_some());
        assert_eq!(
            after_closed_repoll.closed_by.as_deref(),
            Some("analyst.alice")
        );

        // Upstream reopen to in_progress / In-progress / "2" MUST be accepted and clear closed_at/closed_by.
        let mut upstream_reopen = make_es_alert(&id, reopen_status, reopen_label);
        upstream_reopen.closed_at = None;
        upstream_reopen.closed_by = None;
        queue_repo::upsert_queue_item(&engine.pool, &upstream_reopen)
            .await
            .expect("upstream reopen upsert");

        let after_reopen = queue_repo::get_queue_item(&engine.pool, &id)
            .await
            .expect("get after upstream reopen")
            .expect("exists");
        assert_eq!(after_reopen.status, reopen_status);
        assert_eq!(after_reopen.status_label, reopen_label);
        assert!(
            after_reopen.closed_at.is_none(),
            "upstream reopen to `{reopen_status}` must clear closed_at"
        );
        assert!(
            after_reopen.closed_by.is_none(),
            "upstream reopen to `{reopen_status}` must clear closed_by"
        );
        let (raw_closed_at, raw_closed_by) = fetch_raw_closed_columns(&engine, &id).await;
        assert!(raw_closed_at.is_none());
        assert!(raw_closed_by.is_none());
    }

    // Reopening upstream with an empty status_label must clear any stale closed status_label.
    let stale_lbl_id = "es_reopen_empty_label";
    let item = make_es_alert(stale_lbl_id, "in_progress", "In-progress");
    queue_repo::upsert_queue_item(&engine.pool, &item)
        .await
        .expect("insert stale label item");
    queue_repo::update_alert_closeout_with_labels(
        &engine.pool,
        stale_lbl_id,
        "6",
        "Closed - Escalated",
        "disposition:1",
        "True Positive",
        "analyst.alice",
        "Closed locally",
        Some("analyst.alice"),
        Some(true),
    )
    .await
    .expect("close stale label item");
    let mut reopen_empty_lbl = make_es_alert(stale_lbl_id, "in_progress", "");
    reopen_empty_lbl.closed_at = None;
    reopen_empty_lbl.closed_by = None;
    queue_repo::upsert_queue_item(&engine.pool, &reopen_empty_lbl)
        .await
        .expect("reopen with empty label");
    let after_empty_lbl = queue_repo::get_queue_item(&engine.pool, stale_lbl_id)
        .await
        .expect("get after empty label reopen")
        .expect("exists");
    assert_eq!(after_empty_lbl.status, "in_progress");
    assert_eq!(after_empty_lbl.status_label, "");
    assert!(after_empty_lbl.closed_at.is_none());
    assert!(after_empty_lbl.closed_by.is_none());

    // An open item with status "9" (closed_at = NULL) is NOT protected and updates freely to "new".
    let open_nine = make_es_alert("es_open_nine_upsert", "9", "Custom Open 9");
    queue_repo::upsert_queue_item(&engine.pool, &open_nine)
        .await
        .expect("insert open 9");
    let reset_to_new = make_es_alert("es_open_nine_upsert", "new", "New");
    queue_repo::upsert_queue_item(&engine.pool, &reset_to_new)
        .await
        .expect("upsert new over open 9");
    let after_open = queue_repo::get_queue_item(&engine.pool, "es_open_nine_upsert")
        .await
        .expect("get open 9")
        .expect("exists");
    assert_eq!(after_open.status, "new");
    assert!(after_open.closed_at.is_none());
}

#[test]
fn postgres_and_sqlite_sql_query_parity_for_upsert_and_closeout() {
    let norm_sqlite_upsert = normalize_sql_for_parity(queue_repo::SQLITE_UPSERT_QUEUE_ITEM_SQL);
    let norm_pg_upsert = normalize_sql_for_parity(queue_repo::POSTGRES_UPSERT_QUEUE_ITEM_SQL);
    assert_eq!(
        norm_sqlite_upsert, norm_pg_upsert,
        "SQLite and PostgreSQL upsert_queue_item SQL must stay in exact semantic parity"
    );

    for (label, sql) in [
        ("sqlite_upsert", queue_repo::SQLITE_UPSERT_QUEUE_ITEM_SQL),
        (
            "postgres_upsert",
            queue_repo::POSTGRES_UPSERT_QUEUE_ITEM_SQL,
        ),
    ] {
        assert!(
            sql.contains("queue_items.closed_at IS NOT NULL"),
            "{label} must guard closed items via closed_at IS NOT NULL"
        );
        assert!(
            !sql.contains("IN ('closed', 'resolved', 'dismissed')"),
            "{label} must NOT restrict close protection to hardcoded status names"
        );
        assert!(
            sql.contains("'in_progress'")
                && sql.contains("'in-progress'")
                && sql.contains("THEN NULL"),
            "{label} must clear closed_at/closed_by to NULL on upstream reopen"
        );
    }

    let norm_sqlite_close = normalize_sql_for_parity(queue_repo::SQLITE_UPDATE_ALERT_CLOSEOUT_SQL);
    let norm_pg_close = normalize_sql_for_parity(queue_repo::POSTGRES_UPDATE_ALERT_CLOSEOUT_SQL);
    assert_eq!(
        norm_sqlite_close, norm_pg_close,
        "SQLite and PostgreSQL closeout UPDATE SQL must stay in exact semantic parity"
    );
}

#[test]
fn provider_workflow_metadata_serde_defaults_and_round_trip() {
    let legacy_json = serde_json::json!({
        "id": "splunk_es",
        "display_name": "Splunk ES",
        "short_badge": "SPLUNK",
        "category": "siem",
        "ui_card_type": "siem_notable",
        "statuses": [
            { "value": "new", "label": "New" },
            { "value": "closed", "label": "Closed", "is_closed": true }
        ],
        "dispositions": [
            { "value": "undetermined", "label": "Undetermined", "tone": "neutral" }
        ]
    });

    let legacy: ProviderDescriptor =
        serde_json::from_value(legacy_json).expect("legacy ProviderDescriptor must deserialize");
    assert!(!legacy.statuses[0].is_default);
    assert_eq!(legacy.statuses[0].description, "");
    assert!(!legacy.dispositions[0].is_default);
    assert_eq!(legacy.dispositions[0].description, "");
    assert!(legacy.allowed_transitions.is_empty());
    assert!(!legacy.require_disposition_on_close);
    assert_eq!(legacy.default_disposition, "");
    assert!(!legacy.workflow_enforced);

    let mut allowed_transitions = BTreeMap::new();
    allowed_transitions.insert("new".to_string(), vec!["in_progress".to_string()]);
    allowed_transitions.insert(
        "in_progress".to_string(),
        vec!["closed".to_string(), "6".to_string(), "7".to_string()],
    );
    allowed_transitions.insert("6".to_string(), vec!["in_progress".to_string()]);

    let full = ProviderDescriptor {
        id: "splunk_es".into(),
        display_name: "Splunk ES".into(),
        short_badge: "SPLUNK".into(),
        category: "siem".into(),
        ui_card_type: "siem_notable".into(),
        accent_color: "emerald".into(),
        builtin: true,
        configured: true,
        supports_polling: true,
        supports_writeback: true,
        statuses: vec![
            ProviderOption {
                value: "new".into(),
                label: "New".into(),
                is_closed: false,
                is_custom: false,
                is_default: true,
                description: "Newly triggered finding".into(),
            },
            ProviderOption {
                value: "6".into(),
                label: "Closed - Escalated".into(),
                is_closed: true,
                is_custom: true,
                is_default: false,
                description: "Escalated to incident response".into(),
            },
        ],
        dispositions: vec![
            ProviderDispositionOption {
                value: "true_positive".into(),
                label: "True Positive".into(),
                tone: "danger".into(),
                is_default: false,
                description: "Confirmed malicious activity".into(),
            },
            ProviderDispositionOption {
                value: "undetermined".into(),
                label: "Undetermined".into(),
                tone: "neutral".into(),
                is_default: true,
                description: "Default unset disposition".into(),
            },
        ],
        actions: vec![],
        allowed_transitions,
        require_disposition_on_close: true,
        default_disposition: "undetermined".into(),
        workflow_enforced: true,
    };

    let encoded = serde_json::to_value(&full).expect("serialize full ProviderDescriptor");
    assert_eq!(encoded["workflow_enforced"], true);
    assert_eq!(encoded["require_disposition_on_close"], true);
    assert_eq!(encoded["default_disposition"], "undetermined");
    assert_eq!(encoded["statuses"][0]["is_default"], true);
    assert_eq!(
        encoded["statuses"][0]["description"],
        "Newly triggered finding"
    );
    assert_eq!(encoded["dispositions"][1]["is_default"], true);
    assert_eq!(
        encoded["allowed_transitions"]["in_progress"],
        serde_json::json!(["closed", "6", "7"])
    );

    let decoded: ProviderDescriptor =
        serde_json::from_value(encoded).expect("round-trip deserialize ProviderDescriptor");
    assert_eq!(decoded, full);
}
