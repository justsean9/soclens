use super::*;
use crate::embeddings_repo::{f32_slice_to_bytes, upsert_embedding_vector, EmbeddingVectorRecord};
use crate::perf::migrations_perf;
use crate::{migrations, DbPool, StorageError};
use chrono::{DateTime, Duration, Utc};
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::SqlitePool;
use std::collections::HashSet;

async fn open_migrated_sqlite() -> (SqlitePool, DbPool) {
    let sq = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("open memory sqlite");
    let pool = DbPool::Sqlite(sq.clone());
    migrations::run_migrations(&pool).await.unwrap();
    migrations_perf::run_migrations(&pool).await.unwrap();
    (sq, pool)
}

#[allow(clippy::too_many_arguments)]
async fn insert_queue_raw(
    sq: &SqlitePool,
    id: &str,
    workspace_id: &str,
    tenant_id: &str,
    status: &str,
    title: &str,
    summary: &str,
    entities_json: &str,
    raw_json: &str,
    evidence_json: &str,
    occurred_at: &str,
) {
    sqlx::query(
        "INSERT INTO queue_items (id, workspace_id, source, external_id, title, severity, status, disposition, assignee, tenant_id, entities_json, summary, raw_json, occurred_at, updated_at, unread, evidence_json)
         VALUES (?1, ?2, 'splunk', ?1, ?5, 'high', ?4, 'undetermined', '', ?3, ?7, ?6, ?8, ?10, ?10, 1, ?9)",
    )
    .bind(id)
    .bind(workspace_id)
    .bind(tenant_id)
    .bind(status)
    .bind(title)
    .bind(summary)
    .bind(entities_json)
    .bind(raw_json)
    .bind(evidence_json)
    .bind(occurred_at)
    .execute(sq)
    .await
    .expect("insert queue item");
}

#[allow(clippy::too_many_arguments)]
async fn insert_learning_raw(
    sq: &SqlitePool,
    id: &str,
    tenant_id: &str,
    status: &str,
    title: &str,
    lesson: &str,
    pinned: i64,
    created_at: &str,
) {
    sqlx::query(
        "INSERT INTO soc_learnings (id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at, pinned)
         VALUES (?1, ?2, 'tenant', ?2, 'triage', ?4, ?5, ?3, 'chat', '[\"alpha\"]', ?7, ?6)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(status)
    .bind(title)
    .bind(lesson)
    .bind(pinned)
    .bind(created_at)
    .execute(sq)
    .await
    .expect("insert learning");
}

#[allow(clippy::too_many_arguments)]
async fn insert_entity_raw(
    sq: &SqlitePool,
    entity_id: &str,
    entity_type: &str,
    canonical_name: &str,
    display_name: &str,
    tenant_id: &str,
    aliases_json: &str,
    sighting_count: i64,
    ts: &str,
) {
    sqlx::query(
        "INSERT INTO soc_entities (entity_id, entity_type, canonical_name, display_name, tenant_id, aliases_json, attributes_json, source, confidence, sighting_count, risk_level, first_seen_at, last_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, '{}', 'alert', 0.9, ?7, 'suspicious', ?8, ?8)",
    )
    .bind(entity_id)
    .bind(entity_type)
    .bind(canonical_name)
    .bind(display_name)
    .bind(tenant_id)
    .bind(aliases_json)
    .bind(sighting_count)
    .bind(ts)
    .execute(sq)
    .await
    .expect("insert entity");
}

async fn insert_edge_raw(
    sq: &SqlitePool,
    edge_id: &str,
    src_id: &str,
    dst_id: &str,
    tenant_id: &str,
    observation_count: i64,
    ts: &str,
) {
    sqlx::query(
        "INSERT INTO soc_entity_edges (edge_id, src_entity_id, rel_type, dst_entity_id, tenant_id, source, evidence_summary, confidence, observation_count, first_seen_at, last_seen_at)
         VALUES (?1, ?2, 'logged_on', ?3, ?4, 'alert', 'observed', 0.85, ?5, ?6, ?6)",
    )
    .bind(edge_id)
    .bind(src_id)
    .bind(dst_id)
    .bind(tenant_id)
    .bind(observation_count)
    .bind(ts)
    .execute(sq)
    .await
    .expect("insert edge");
}

async fn insert_static_context_raw(
    sq: &SqlitePool,
    id: &str,
    tenant_id: &str,
    kind: &str,
    lookup_key: &str,
    title: &str,
    ts: &str,
) {
    sqlx::query(
        "INSERT INTO soc_static_context (id, tenant_id, kind, lookup_key, title, body, priority, category_tags_json, bunit, owner, expected_ips_json, expected_processes_json, aliases_json, predicates_json, source, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'baseline doc', 'high', '[]', 'secops', 'owner', '[]', '[]', '[]', '[]', 'manual_ui', ?6, ?6)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(kind)
    .bind(lookup_key)
    .bind(title)
    .bind(ts)
    .execute(sq)
    .await
    .expect("insert static context");
}

#[allow(clippy::too_many_arguments)]
async fn insert_chat_raw(
    sq: &SqlitePool,
    id: &str,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
    tenant_id: &str,
    role: &str,
    content: &str,
    created_at: &str,
) {
    sqlx::query(
        "INSERT INTO chat_messages (id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'analyst', ?7, '[]', '[]', '[]', ?8)",
    )
    .bind(id)
    .bind(scope_type)
    .bind(scope_id)
    .bind(sub_id)
    .bind(tenant_id)
    .bind(role)
    .bind(content)
    .bind(created_at)
    .execute(sq)
    .await
    .expect("insert chat message");
}

#[tokio::test]
async fn queue_bounded_summary_projection_and_keyset_pagination_across_1050_alerts() {
    assert!(!QUEUE_SUMMARY_SELECT_COLS.is_empty());
    assert!(!QUEUE_SUMMARY_SELECT_COLS.contains("raw_json"));
    assert!(!QUEUE_SUMMARY_SELECT_COLS.contains("evidence_json"));
    assert!(QUEUE_FULL_SELECT_COLS.contains("raw_json"));
    assert!(QUEUE_FULL_SELECT_COLS.contains("evidence_json"));

    let (sq, pool) = open_migrated_sqlite().await;
    let base: DateTime<Utc> = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let heavy_raw = serde_json::json!({ "blob": "x".repeat(512) }).to_string();
    let evidence = serde_json::json!({
        "summary_fields": [],
        "raw_event_count": 1
    })
    .to_string();

    let mut tx = sq.begin().await.unwrap();
    let mut expected_tenant_a_ids = Vec::new();
    for i in 0..1050usize {
        // Introduce intentional timestamp ties every 5 rows to prove (occurred_at, id) keyset order.
        let ts = (base + Duration::seconds((i / 5) as i64)).to_rfc3339();
        let id = format!("q_{i:04}");
        let (tenant, status) = match i % 5 {
            0 => ("Tenant-A", "New"),
            1 => ("  tenant-a  ", "closed"),
            2 => ("tenant-b", "New"),
            3 => ("global", "New"),
            _ => ("   ", "New"),
        };
        if i % 5 == 0 || i % 5 == 1 {
            expected_tenant_a_ids.push((ts.clone(), id.clone()));
        }
        sqlx::query(
            "INSERT INTO queue_items (id, workspace_id, source, external_id, title, severity, status, disposition, assignee, tenant_id, entities_json, summary, raw_json, occurred_at, updated_at, unread, evidence_json)
             VALUES (?1, 'ws_main', 'splunk', ?1, 'Alert Title', 'high', ?2, 'undetermined', '', ?3, '[]', 'summary', ?4, ?5, ?5, 1, ?6)",
        )
        .bind(&id)
        .bind(status)
        .bind(tenant)
        .bind(&heavy_raw)
        .bind(&ts)
        .bind(&evidence)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    expected_tenant_a_ids.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    assert_eq!(expected_tenant_a_ids.len(), 420);

    // Keyset-paginate through all 420 tenant-a alerts (including case/whitespace variants).
    let mut collected = Vec::new();
    let mut before_ts: Option<String> = None;
    let mut before_id: Option<String> = None;
    loop {
        let opts = QueueListOptions {
            limit: Some(100),
            before_occurred_at: before_ts.clone(),
            before_id: before_id.clone(),
            tenant_id: Some("  TENANT-A ".into()),
            status: None,
            summary_only: true,
        };
        let BoundedQueueItems::Summary(page) = list_queue_items_bounded(&pool, "ws_main", &opts)
            .await
            .unwrap()
        else {
            panic!("expected Summary projection");
        };
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 100);
        for item in &page {
            assert_eq!(item.tenant_id.trim().to_ascii_lowercase(), "tenant-a");
            collected.push((item.occurred_at.to_rfc3339(), item.id.clone()));
        }
        let last = page.last().unwrap();
        before_ts = Some(last.occurred_at.to_rfc3339());
        before_id = Some(last.id.clone());
    }
    assert_eq!(collected, expected_tenant_a_ids);

    // Global scope sees ONLY global and empty/whitespace rows (420 of 1050).
    let BoundedQueueItems::Summary(global_rows) = list_queue_items_bounded(
        &pool,
        "ws_main",
        &QueueListOptions {
            limit: Some(5000), // clamped to <= 1000
            tenant_id: Some("  GLOBAL ".into()),
            summary_only: true,
            ..Default::default()
        },
    )
    .await
    .unwrap() else {
        panic!("expected Summary projection");
    };
    assert_eq!(global_rows.len(), 420);
    for row in &global_rows {
        let t = row.tenant_id.trim().to_ascii_lowercase();
        assert!(t.is_empty() || t == "global", "leaked tenant: {t}");
    }

    // Status filter is case/whitespace normalized; summary_only=false loads full raw_json.
    let BoundedQueueItems::Full(full_rows) = list_queue_items_bounded(
        &pool,
        "ws_main",
        &QueueListOptions {
            limit: Some(10),
            tenant_id: Some("tenant-a".into()),
            status: Some("  NEW ".into()),
            summary_only: false,
            ..Default::default()
        },
    )
    .await
    .unwrap() else {
        panic!("expected Full projection");
    };
    assert_eq!(full_rows.len(), 10);
    for item in &full_rows {
        assert_eq!(item.status.trim().to_ascii_lowercase(), "new");
        assert_eq!(item.raw_json["blob"].as_str().unwrap().len(), 512);
    }

    // Default limit (200) and high limit clamp (1000).
    let BoundedQueueItems::Summary(default_page) = list_queue_items_bounded(
        &pool,
        "ws_main",
        &QueueListOptions {
            summary_only: true,
            ..Default::default()
        },
    )
    .await
    .unwrap() else {
        panic!("expected Summary");
    };
    assert_eq!(default_page.len(), 200);

    let BoundedQueueItems::Summary(clamped_page) = list_queue_items_bounded(
        &pool,
        "ws_main",
        &QueueListOptions {
            limit: Some(5000),
            summary_only: true,
            ..Default::default()
        },
    )
    .await
    .unwrap() else {
        panic!("expected Summary");
    };
    assert_eq!(clamped_page.len(), 1000);

    // before_id without before_occurred_at fails closed with Validation.
    let err = list_queue_items_bounded(
        &pool,
        "ws_main",
        &QueueListOptions {
            before_id: Some("q_0500".into()),
            summary_only: true,
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(err, Err(StorageError::Validation(_))));

    // Runtime proof: summary_only=true succeeds even when table lacks raw_json & evidence_json.
    let slim_sq = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE queue_items (
            id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, source TEXT NOT NULL,
            external_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
            status TEXT NOT NULL, disposition TEXT NOT NULL DEFAULT 'undetermined',
            assignee TEXT NOT NULL DEFAULT '', tenant_id TEXT NOT NULL DEFAULT 'global',
            entities_json TEXT NOT NULL DEFAULT '[]', summary TEXT NOT NULL DEFAULT '',
            occurred_at TEXT NOT NULL, updated_at TEXT NOT NULL, unread INTEGER NOT NULL DEFAULT 1,
            source_label TEXT NOT NULL DEFAULT '', source_category TEXT NOT NULL DEFAULT '',
            ai_triage_json TEXT NOT NULL DEFAULT '', closeout_note TEXT NOT NULL DEFAULT '',
            closed_at TEXT, closed_by TEXT, fingerprint TEXT NOT NULL DEFAULT '',
            status_label TEXT NOT NULL DEFAULT '', disposition_label TEXT NOT NULL DEFAULT '',
            notes_json TEXT NOT NULL DEFAULT '[]', instance_id TEXT NOT NULL DEFAULT '',
            instance_name TEXT NOT NULL DEFAULT ''
        )",
    )
    .execute(&slim_sq)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO queue_items (id, workspace_id, source, external_id, title, severity, status, tenant_id, occurred_at, updated_at)
         VALUES ('slim_1', 'ws_main', 'splunk', 'EXT-1', 'Slim Alert', 'high', 'new', 'tenant-a', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
    )
    .execute(&slim_sq)
    .await
    .unwrap();
    let slim_pool = DbPool::Sqlite(slim_sq);
    let BoundedQueueItems::Summary(slim_rows) = list_queue_items_bounded(
        &slim_pool,
        "ws_main",
        &QueueListOptions {
            summary_only: true,
            tenant_id: Some("tenant-a".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap() else {
        panic!("expected Summary");
    };
    assert_eq!(slim_rows.len(), 1);
    assert_eq!(slim_rows[0].id, "slim_1");
}

#[tokio::test]
async fn learnings_entities_edges_static_context_push_sql_filters_and_isolate_tenants() {
    let (sq, pool) = open_migrated_sqlite().await;
    let ts = "2026-12-01T12:00:00Z";

    // Learnings
    insert_learning_raw(
        &sq,
        "l_global",
        "global",
        "approved",
        "Kerberoast baseline",
        "global lesson",
        1,
        ts,
    )
    .await;
    insert_learning_raw(
        &sq,
        "l_empty",
        "  ",
        "approved",
        "Empty tenant kerberoast",
        "shared lesson",
        0,
        ts,
    )
    .await;
    insert_learning_raw(
        &sq,
        "l_ta",
        "Tenant-A",
        "approved",
        "Kerberoast host exception",
        "svc-a expected",
        0,
        ts,
    )
    .await;
    insert_learning_raw(
        &sq,
        "l_ta_ws",
        "  tenant-a  ",
        "approved",
        "100% literal kerberoast_tag",
        "wildcard test",
        0,
        ts,
    )
    .await;
    insert_learning_raw(
        &sq,
        "l_ta_pend",
        "tenant-a",
        "pending",
        "Kerberoast pending",
        "must hide",
        0,
        ts,
    )
    .await;
    insert_learning_raw(
        &sq,
        "l_tb",
        "tenant-b",
        "approved",
        "Kerberoast secret B",
        "must not leak",
        1,
        ts,
    )
    .await;

    let global_l = query_relevant_learnings_sql(&pool, "  GLOBAL ", None, 50)
        .await
        .unwrap();
    let global_ids: HashSet<_> = global_l.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(global_ids, HashSet::from(["l_global", "l_empty"]));

    let ta_l = query_relevant_learnings_sql(&pool, "  TeNaNt-A ", Some("kerberoast"), 3)
        .await
        .unwrap();
    assert_eq!(ta_l.len(), 3);
    assert!(ta_l.iter().all(|e| e.id != "l_tb" && e.id != "l_ta_pend"));
    assert_eq!(ta_l[0].id, "l_global"); // pinned first

    // LIKE wildcard characters are escaped (must only match literal "100% literal").
    let wild_l = query_relevant_learnings_sql(&pool, "tenant-a", Some("100%"), 50)
        .await
        .unwrap();
    assert_eq!(
        wild_l.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
        vec!["l_ta_ws"]
    );

    // SQL injection in tenant_id cannot bypass to tenant-b or tenant-a.
    let sqli_l = query_relevant_learnings_sql(&pool, "tenant-a' OR '1'='1", None, 50)
        .await
        .unwrap();
    let sqli_ids: HashSet<_> = sqli_l.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(sqli_ids, HashSet::from(["l_global", "l_empty"]));
    assert!(query_relevant_learnings_sql(&pool, "tenant-a", None, 0)
        .await
        .unwrap()
        .is_empty());

    // Entities
    insert_entity_raw(
        &sq,
        "e_g",
        "host",
        "shared-dc",
        "Shared DC",
        "global",
        "[]",
        10,
        ts,
    )
    .await;
    insert_entity_raw(
        &sq,
        "e_empty",
        "host",
        "shared-proxy",
        "Shared Proxy",
        "",
        "[]",
        8,
        ts,
    )
    .await;
    insert_entity_raw(
        &sq,
        "e_ta_host",
        "host",
        "app-01.example",
        "App 01",
        "  TeNaNt-A ",
        "[\"alias-alpha\"]",
        20,
        ts,
    )
    .await;
    insert_entity_raw(
        &sq,
        "e_ta_user",
        "user",
        "alice",
        "Alice",
        "tenant-a",
        "[]",
        15,
        ts,
    )
    .await;
    insert_entity_raw(
        &sq,
        "e_tb_host",
        "host",
        "app-01-secret.example",
        "App 01 Secret",
        "tenant-b",
        "[\"alias-alpha\"]",
        99,
        ts,
    )
    .await;

    let g_ents = list_entities_sql(&pool, "global", Some("host"), None, 50)
        .await
        .unwrap();
    assert_eq!(
        g_ents
            .iter()
            .map(|e| e.entity_id.as_str())
            .collect::<HashSet<_>>(),
        HashSet::from(["e_g", "e_empty"])
    );

    let ta_ents = list_entities_sql(&pool, "tenant-a", Some("HOST"), Some("alias-alpha"), 50)
        .await
        .unwrap();
    assert_eq!(
        ta_ents
            .iter()
            .map(|e| e.entity_id.as_str())
            .collect::<Vec<_>>(),
        vec!["e_ta_host"]
    );
    let ta_all = list_entities_sql(&pool, "tenant-a", Some("__all__"), None, 2)
        .await
        .unwrap();
    assert_eq!(ta_all.len(), 2);
    assert!(ta_all.iter().all(|e| e.entity_id != "e_tb_host"));

    // Edges
    insert_edge_raw(&sq, "ed_g", "e_g", "e_empty", "global", 5, ts).await;
    insert_edge_raw(
        &sq,
        "ed_ta",
        "e_ta_user",
        "e_ta_host",
        "  Tenant-A ",
        12,
        ts,
    )
    .await;
    insert_edge_raw(&sq, "ed_tb", "e_ta_user", "e_tb_host", "tenant-b", 50, ts).await;

    let g_edges = list_edges_sql(&pool, "  GLOBAL ", None, 50).await.unwrap();
    assert_eq!(
        g_edges
            .iter()
            .map(|e| e.edge_id.as_str())
            .collect::<Vec<_>>(),
        vec!["ed_g"]
    );
    let ta_edges = list_edges_sql(&pool, "tenant-a", Some("e_ta_user"), 50)
        .await
        .unwrap();
    assert_eq!(
        ta_edges
            .iter()
            .map(|e| e.edge_id.as_str())
            .collect::<Vec<_>>(),
        vec!["ed_ta"]
    );

    // Static context
    insert_static_context_raw(&sq, "sc_g", "global", "allowlist", "g_key", "Global", ts).await;
    insert_static_context_raw(&sq, "sc_empty", " ", "allowlist", "e_key", "Empty", ts).await;
    insert_static_context_raw(
        &sq,
        "sc_ta",
        "  TENANT-A ",
        "asset_identity",
        "a_key",
        "Asset A",
        ts,
    )
    .await;
    insert_static_context_raw(
        &sq,
        "sc_tb",
        "tenant-b",
        "asset_identity",
        "b_key",
        "Asset B",
        ts,
    )
    .await;

    let g_sc = list_static_context_sql(&pool, "global", None, 50)
        .await
        .unwrap();
    assert_eq!(
        g_sc.iter().map(|s| s.id.as_str()).collect::<HashSet<_>>(),
        HashSet::from(["sc_g", "sc_empty"])
    );
    let ta_sc = list_static_context_sql(&pool, "tenant-a", Some("ASSET_IDENTITY"), 50)
        .await
        .unwrap();
    assert_eq!(
        ta_sc.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
        vec!["sc_ta"]
    );
}

#[tokio::test]
async fn query_alerts_for_entity_fast_uses_alert_entities_and_fts5_and_blocks_injection() {
    let pg_g = QUERY_ALERTS_FOR_ENTITY_PG_GLOBAL_SQL.to_lowercase();
    let pg_t = QUERY_ALERTS_FOR_ENTITY_PG_TENANT_SQL.to_lowercase();
    for sql in [&pg_g, &pg_t] {
        assert!(
            sql.contains("alert_entities"),
            "missing alert_entities: {sql}"
        );
        assert!(sql.contains("entity_lower"), "missing entity_lower: {sql}");
        assert!(
            sql.contains("to_tsvector('simple'"),
            "missing GIN tsvector: {sql}"
        );
        assert!(
            sql.contains("plainto_tsquery('simple'"),
            "missing plainto_tsquery: {sql}"
        );
        assert!(
            sql.contains("lower(trim("),
            "missing normalized tenant check: {sql}"
        );
        assert!(!sql.contains("raw_json"), "PG summary leaked raw_json");
        assert!(
            !sql.contains("evidence_json"),
            "PG summary leaked evidence_json"
        );
    }

    let (sq, pool) = open_migrated_sqlite().await;
    let ts = "2026-12-01T00:00:00Z";
    insert_queue_raw(
        &sq,
        "a_ta_ent",
        "ws_main",
        "  Tenant-A ",
        "new",
        "Suspicious Login",
        "normal summary",
        r#"["WIN-WKS-042.contoso.example"]"#,
        "{}",
        "",
        ts,
    )
    .await;
    sqlx::query(
        "INSERT INTO alert_entities (alert_id, tenant_id, entity_value, entity_lower)
         VALUES ('a_ta_ent', 'tenant-a', 'WIN-WKS-042.contoso.example', 'win-wks-042.contoso.example')",
    )
    .execute(&sq)
    .await
    .unwrap();

    insert_queue_raw(
        &sq,
        "a_ta_fts",
        "ws_main",
        "tenant-a",
        "new",
        "Alpha staging on needlehost",
        "alpha beacon detected",
        "[]",
        "{}",
        "",
        ts,
    )
    .await;
    insert_queue_raw(
        &sq,
        "a_global",
        "ws_main",
        "global",
        "new",
        "Global alert mentioning needlehost",
        "shared rule",
        "[]",
        "{}",
        "",
        ts,
    )
    .await;
    insert_queue_raw(
        &sq,
        "a_tb_secret",
        "ws_main",
        "tenant-b",
        "new",
        "Beta secret on needlehost WIN-WKS-042.contoso.example",
        "beta confidential",
        r#"["WIN-WKS-042.contoso.example"]"#,
        "{}",
        "",
        ts,
    )
    .await;
    // Poisoned alert_entities row claiming tenant-b's alert belongs to tenant-a must NOT leak.
    sqlx::query(
        "INSERT INTO alert_entities (alert_id, tenant_id, entity_value, entity_lower)
         VALUES ('a_tb_secret', 'tenant-a', 'WIN-WKS-042.contoso.example', 'win-wks-042.contoso.example')",
    )
    .execute(&sq)
    .await
    .unwrap();

    let ent_hits =
        query_alerts_for_entity_fast(&pool, "  TENANT-A ", "WIN-WKS-042.CONTOSO.EXAMPLE", 20)
            .await
            .unwrap();
    assert_eq!(
        ent_hits.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
        vec!["a_ta_ent"]
    );

    let fts_hits = query_alerts_for_entity_fast(&pool, "tenant-a", "needlehost", 20)
        .await
        .unwrap();
    assert_eq!(
        fts_hits
            .iter()
            .map(|a| a.id.as_str())
            .collect::<HashSet<_>>(),
        HashSet::from(["a_ta_fts", "a_global"])
    );

    let global_hits = query_alerts_for_entity_fast(&pool, "  GLOBAL ", "needlehost", 20)
        .await
        .unwrap();
    assert_eq!(
        global_hits
            .iter()
            .map(|a| a.id.as_str())
            .collect::<Vec<_>>(),
        vec!["a_global"]
    );

    // FTS5 operator and SQL injection payloads must return zero rows and keep table intact.
    for injected in [
        "OR",
        "alpha OR beta",
        "alpha NOT beta",
        "NEAR/2",
        "title:alpha",
        "needle*",
        "\"unmatched OR beta",
        "'; DROP TABLE queue_items; --",
    ] {
        let res = query_alerts_for_entity_fast(&pool, "tenant-a", injected, 20)
            .await
            .unwrap();
        assert!(
            res.is_empty(),
            "injection payload {injected:?} returned rows: {:?}",
            res.iter().map(|r| &r.id).collect::<Vec<_>>()
        );
    }
    let total_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM queue_items")
        .fetch_one(&sq)
        .await
        .unwrap();
    assert_eq!(total_rows, 4);

    // Invalid/empty/oversized/NUL needles fail closed with StorageError::Validation.
    let oversized = "a".repeat(257);
    for bad in [
        "",
        "   ",
        "***",
        "\u{200b}\u{202e}",
        "a b c d e f g h i",
        "host\0name",
        oversized.as_str(),
    ] {
        assert!(
            matches!(
                query_alerts_for_entity_fast(&pool, "tenant-a", bad, 20).await,
                Err(StorageError::Validation(_))
            ),
            "expected Validation error for {bad:?}"
        );
    }
}

#[tokio::test]
async fn chat_probes_and_keyset_paging_across_1050_messages() {
    let (sq, pool) = open_migrated_sqlite().await;
    assert!(!has_any_chat_message(&pool, "channel", "ch_1", "")
        .await
        .unwrap());
    assert_eq!(
        get_first_user_message_content(&pool, "channel", "ch_1", "")
            .await
            .unwrap(),
        None
    );

    let base: DateTime<Utc> = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mut tx = sq.begin().await.unwrap();
    let mut expected_ids = Vec::new();
    for i in 0..1050usize {
        let id = format!("m_{i:04}");
        let ts = (base + Duration::seconds((i / 3) as i64)).to_rfc3339();
        let role = if i < 2 || i % 2 != 0 {
            "assistant"
        } else {
            "user"
        };
        let content = format!("msg-{i:04}");
        expected_ids.push(id.clone());
        sqlx::query(
            "INSERT INTO chat_messages (id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, created_at)
             VALUES (?1, 'channel', 'ch_1', '', 'tenant-a', ?2, 'analyst', ?3, '[]', '[]', '[]', ?4)",
        )
        .bind(&id)
        .bind(role)
        .bind(&content)
        .bind(&ts)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    // Unrelated scope with assistant-only message.
    insert_chat_raw(
        &sq,
        "other_1",
        "channel",
        "ch_assistant_only",
        "",
        "tenant-a",
        "assistant",
        "hello",
        &base.to_rfc3339(),
    )
    .await;

    assert!(has_any_chat_message(&pool, "channel", "ch_1", "")
        .await
        .unwrap());
    assert!(
        has_any_chat_message(&pool, "channel", "ch_assistant_only", "")
            .await
            .unwrap()
    );
    assert!(!has_any_chat_message(&pool, "channel", "ch_1", "sub_x")
        .await
        .unwrap());

    assert_eq!(
        get_first_user_message_content(&pool, "channel", "ch_1", "")
            .await
            .unwrap()
            .as_deref(),
        Some("msg-0002")
    );
    assert_eq!(
        get_first_user_message_content(&pool, "channel", "ch_assistant_only", "")
            .await
            .unwrap(),
        None
    );

    // Page backwards from newest through all 1,050 messages.
    let mut pages_reversed = Vec::new();
    let mut before_ts: Option<String> = None;
    let mut before_id: Option<String> = None;
    let mut page_count = 0usize;
    loop {
        let page = list_chat_messages_paged(
            &pool,
            "channel",
            "ch_1",
            "",
            before_ts.as_deref(),
            before_id.as_deref(),
            100,
        )
        .await
        .unwrap();
        page_count += 1;
        assert!(!page.messages.is_empty());
        // Verify each page is returned oldest-to-newest.
        for pair in page.messages.windows(2) {
            assert!(
                (pair[0].created_at, pair[0].id.as_str())
                    < (pair[1].created_at, pair[1].id.as_str())
            );
        }
        before_ts = page.oldest_created_at.clone();
        before_id = page.oldest_id.clone();
        let has_more = page.has_more;
        pages_reversed.push(page.messages);
        if !has_more {
            break;
        }
    }
    assert_eq!(page_count, 11);
    pages_reversed.reverse();
    let reconstructed: Vec<String> = pages_reversed.into_iter().flatten().map(|m| m.id).collect();
    assert_eq!(reconstructed, expected_ids);

    // limit=0 short-circuits cleanly; before_id without before_created_at fails closed.
    let zero_page = list_chat_messages_paged(&pool, "channel", "ch_1", "", None, None, 0)
        .await
        .unwrap();
    assert!(zero_page.messages.is_empty());
    assert!(!zero_page.has_more);
    assert!(zero_page.oldest_created_at.is_none());
    assert!(zero_page.oldest_id.is_none());

    assert!(matches!(
        list_chat_messages_paged(&pool, "channel", "ch_1", "", None, Some("m_0010"), 10).await,
        Err(StorageError::Validation(_))
    ));
}

#[tokio::test]
async fn get_embedding_vectors_batch_scopes_chunks_and_short_circuits_empty() {
    let pg_sql = GET_EMBEDDING_VECTORS_BATCH_PG_SQL.to_lowercase();
    assert!(pg_sql.contains("= any($4)"), "missing ANY($4): {pg_sql}");
    assert!(pg_sql.contains("tenant_id = $1"));
    assert!(pg_sql.contains("entity_kind = $2"));
    assert!(pg_sql.contains("model_id = $3"));

    // Empty entity_ids returns immediately even before tables exist.
    let empty_sq = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let empty_pool = DbPool::Sqlite(empty_sq);
    assert!(
        get_embedding_vectors_batch(&empty_pool, "tenant-a", "learning", "m1", &[])
            .await
            .unwrap()
            .is_empty()
    );

    let (_sq, pool) = open_migrated_sqlite().await;
    let now = Utc::now();
    let mut ids = Vec::with_capacity(652);
    for i in 0..650usize {
        let id = format!("emb_{i:04}");
        ids.push(id.clone());
        let vec = vec![i as f32, (i as f32) * 0.5, -1.25];
        upsert_embedding_vector(
            &pool,
            &EmbeddingVectorRecord {
                entity_kind: "learning".into(),
                entity_id: id,
                tenant_id: "tenant-a".into(),
                model_id: "model-v1".into(),
                content_hash: format!("h_{i}"),
                vector_bytes: f32_slice_to_bytes(&vec),
                updated_at: now,
            },
        )
        .await
        .unwrap();
    }
    // Duplicate ID in request must not break chunking or counts.
    ids.push("emb_0000".into());
    ids.push("emb_wrong_scope".into());

    // Distractors in wrong tenant, wrong entity_kind, and wrong model_id.
    for (tid, kind, model) in [
        ("tenant-b", "learning", "model-v1"),
        ("global", "learning", "model-v1"),
        ("tenant-a", "entity", "model-v1"),
        ("tenant-a", "learning", "model-v2"),
    ] {
        upsert_embedding_vector(
            &pool,
            &EmbeddingVectorRecord {
                entity_kind: kind.into(),
                entity_id: "emb_wrong_scope".into(),
                tenant_id: tid.into(),
                model_id: model.into(),
                content_hash: "h_bad".into(),
                vector_bytes: f32_slice_to_bytes(&[9.0, 9.0, 9.0]),
                updated_at: now,
            },
        )
        .await
        .unwrap();
    }

    let fetched = get_embedding_vectors_batch(&pool, "tenant-a", "learning", "model-v1", &ids)
        .await
        .unwrap();
    assert_eq!(fetched.len(), 650);
    assert!(!fetched.contains_key("emb_wrong_scope"));
    assert_eq!(fetched["emb_0000"], vec![0.0, 0.0, -1.25]);
    assert_eq!(fetched["emb_0649"], vec![649.0, 324.5, -1.25]);
}
