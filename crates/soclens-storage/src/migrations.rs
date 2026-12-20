use crate::{DbPool, StorageEngine, StorageError};
use chrono::Utc;
use soclens_core::{AlertQueueItem, AlertSource};

pub const CURRENT_SCHEMA_VERSION: i32 = 8;

const SCHEMA_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS workspaces (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        slug TEXT NOT NULL,
        backend TEXT NOT NULL,
        postgres_url TEXT,
        description TEXT NOT NULL,
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS channels (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        slug TEXT NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        is_shared INTEGER NOT NULL DEFAULT 1,
        owner TEXT NOT NULL,
        topic TEXT NOT NULL DEFAULT '',
        persona_id TEXT,
        unread_count INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS chat_messages (
        id TEXT PRIMARY KEY,
        scope_type TEXT NOT NULL,
        scope_id TEXT NOT NULL,
        sub_id TEXT NOT NULL,
        role TEXT NOT NULL,
        author TEXT NOT NULL,
        content TEXT NOT NULL,
        thinking_steps_json TEXT NOT NULL DEFAULT '[]',
        tool_calls_json TEXT NOT NULL DEFAULT '[]',
        matched_findings_json TEXT NOT NULL DEFAULT '[]',
        sigma_card_json TEXT,
        learning_proposal_json TEXT,
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS queue_items (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        source TEXT NOT NULL,
        external_id TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        status TEXT NOT NULL,
        disposition TEXT NOT NULL DEFAULT 'undetermined',
        assignee TEXT NOT NULL DEFAULT '',
        tenant_id TEXT NOT NULL DEFAULT 'global',
        entities_json TEXT NOT NULL DEFAULT '[]',
        summary TEXT NOT NULL DEFAULT '',
        raw_json TEXT NOT NULL DEFAULT '{}',
        occurred_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        unread INTEGER NOT NULL DEFAULT 1,
        source_label TEXT NOT NULL DEFAULT '',
        source_category TEXT NOT NULL DEFAULT '',
        ai_triage_json TEXT NOT NULL DEFAULT '',
        evidence_json TEXT NOT NULL DEFAULT '',
        closeout_note TEXT NOT NULL DEFAULT '',
        closed_at TEXT,
        closed_by TEXT,
        fingerprint TEXT NOT NULL DEFAULT '',
        status_label TEXT NOT NULL DEFAULT '',
        disposition_label TEXT NOT NULL DEFAULT '',
        notes_json TEXT NOT NULL DEFAULT '[]',
        instance_id TEXT NOT NULL DEFAULT '',
        instance_name TEXT NOT NULL DEFAULT ''
    )",
    "CREATE TABLE IF NOT EXISTS alert_triage_threads (
        id TEXT PRIMARY KEY,
        alert_id TEXT NOT NULL,
        title TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS chat_live_states (
        scope_type TEXT NOT NULL,
        scope_id TEXT NOT NULL,
        sub_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        status TEXT NOT NULL,
        analyst TEXT NOT NULL,
        question TEXT NOT NULL DEFAULT '',
        thinking_json TEXT NOT NULL DEFAULT '[]',
        content TEXT NOT NULL DEFAULT '',
        tool_events_json TEXT NOT NULL DEFAULT '[]',
        run_id TEXT,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (scope_type, scope_id, sub_id, analyst, kind)
    )",
    "CREATE TABLE IF NOT EXISTS soc_learnings (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        tenant_field TEXT NOT NULL DEFAULT '',
        tenant_scope TEXT NOT NULL DEFAULT 'global',
        category TEXT NOT NULL,
        title TEXT NOT NULL,
        lesson TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        source TEXT NOT NULL DEFAULT 'chat',
        tags_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS discovered_tenants (
        tenant_id TEXT PRIMARY KEY,
        tenant_field TEXT NOT NULL,
        source TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS personas (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        handle TEXT NOT NULL,
        role_title TEXT NOT NULL,
        system_prompt TEXT NOT NULL,
        avatar_badge TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS forensic_audit_logs (
        id TEXT PRIMARY KEY,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        status TEXT NOT NULL,
        detail TEXT NOT NULL,
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS app_kv_settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS channel_shares (
        channel_id TEXT NOT NULL,
        analyst_id TEXT NOT NULL,
        granted_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (channel_id, analyst_id)
    )",
    "CREATE TABLE IF NOT EXISTS chat_groups (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        name TEXT NOT NULL,
        color TEXT NOT NULL DEFAULT '',
        owner TEXT NOT NULL,
        is_shared INTEGER NOT NULL DEFAULT 1,
        sort_order INTEGER NOT NULL DEFAULT 0,
        is_collapsed INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS chat_tool_configs (
        scope_type TEXT NOT NULL,
        scope_id TEXT NOT NULL,
        sub_id TEXT NOT NULL,
        config_json TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (scope_type, scope_id, sub_id)
    )",
    "CREATE TABLE IF NOT EXISTS containment_blocks (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL DEFAULT 'default',
        tenant_id TEXT NOT NULL DEFAULT 'global',
        action_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        target TEXT NOT NULL,
        external_rule_id TEXT NOT NULL DEFAULT '',
        actor TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        ticket_number TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        expires_at TEXT,
        status TEXT NOT NULL DEFAULT 'active'
    )",
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_status ON containment_blocks (status)",
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_provider_target ON containment_blocks (provider, target)",
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_rule_id ON containment_blocks (provider, external_rule_id)",
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_expires ON containment_blocks (expires_at)",
    "CREATE TABLE IF NOT EXISTS soc_entities (
        entity_id TEXT PRIMARY KEY,
        entity_type TEXT NOT NULL,
        canonical_name TEXT NOT NULL,
        display_name TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        aliases_json TEXT NOT NULL DEFAULT '[]',
        attributes_json TEXT NOT NULL DEFAULT '{}',
        source TEXT NOT NULL DEFAULT 'alert',
        confidence REAL NOT NULL DEFAULT 0.85,
        sighting_count BIGINT NOT NULL DEFAULT 1,
        risk_level TEXT NOT NULL DEFAULT 'neutral',
        priority TEXT NOT NULL DEFAULT 'unknown',
        category_tags_json TEXT NOT NULL DEFAULT '[]',
        bunit TEXT NOT NULL DEFAULT '',
        owner TEXT NOT NULL DEFAULT '',
        mapping_status TEXT NOT NULL DEFAULT 'unmapped',
        source_platforms_json TEXT NOT NULL DEFAULT '[]',
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_soc_entities_tenant ON soc_entities (tenant_id)",
    "CREATE INDEX IF NOT EXISTS idx_soc_entities_type_name ON soc_entities (entity_type, canonical_name)",
    "CREATE TABLE IF NOT EXISTS soc_entity_edges (
        edge_id TEXT PRIMARY KEY,
        src_entity_id TEXT NOT NULL,
        rel_type TEXT NOT NULL,
        dst_entity_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        source TEXT NOT NULL DEFAULT 'alert',
        evidence_summary TEXT NOT NULL DEFAULT '',
        confidence REAL NOT NULL DEFAULT 0.85,
        observation_count BIGINT NOT NULL DEFAULT 1,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_soc_entity_edges_tenant ON soc_entity_edges (tenant_id)",
    "CREATE INDEX IF NOT EXISTS idx_soc_entity_edges_src ON soc_entity_edges (src_entity_id)",
    "CREATE INDEX IF NOT EXISTS idx_soc_entity_edges_dst ON soc_entity_edges (dst_entity_id)",
    "CREATE TABLE IF NOT EXISTS soc_static_context (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        kind TEXT NOT NULL,
        lookup_key TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        priority TEXT NOT NULL DEFAULT 'unknown',
        category_tags_json TEXT NOT NULL DEFAULT '[]',
        bunit TEXT NOT NULL DEFAULT '',
        owner TEXT NOT NULL DEFAULT '',
        expected_ips_json TEXT NOT NULL DEFAULT '[]',
        expected_processes_json TEXT NOT NULL DEFAULT '[]',
        aliases_json TEXT NOT NULL DEFAULT '[]',
        predicates_json TEXT NOT NULL DEFAULT '[]',
        source TEXT NOT NULL DEFAULT 'manual_ui',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_soc_static_context_tenant_kind ON soc_static_context (tenant_id, kind)",
    "CREATE INDEX IF NOT EXISTS idx_soc_static_context_tenant_key ON soc_static_context (tenant_id, lookup_key)",
    "CREATE TABLE IF NOT EXISTS soc_entity_suggestions (
        suggestion_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        entity_id TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        entity_name TEXT NOT NULL,
        kind TEXT NOT NULL,
        severity TEXT NOT NULL DEFAULT 'low',
        title TEXT NOT NULL,
        reason TEXT NOT NULL,
        observed_value TEXT NOT NULL DEFAULT '',
        expected_value TEXT NOT NULL DEFAULT '',
        recommended_static_kind TEXT NOT NULL DEFAULT 'asset_identity',
        recommended_action TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'open',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_soc_entity_suggestions_tenant_status ON soc_entity_suggestions (tenant_id, status)",
    "CREATE TABLE IF NOT EXISTS provider_field_mappings (
        id TEXT PRIMARY KEY,
        provider_id TEXT NOT NULL,
        field_path TEXT NOT NULL,
        field_path_lc TEXT NOT NULL,
        display_label TEXT NOT NULL,
        target_section TEXT NOT NULL,
        semantic_type TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        locked_for_analysts INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL DEFAULT '',
        updated_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_provider_field_mappings_key ON provider_field_mappings (provider_id, field_path_lc)",
    "CREATE TABLE IF NOT EXISTS swarm_missions (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        scope_type TEXT NOT NULL,
        scope_id TEXT NOT NULL,
        sub_id TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL,
        objective TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        coordinator_model TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT
    )",
    "CREATE TABLE IF NOT EXISTS swarm_workers (
        id TEXT PRIMARY KEY,
        mission_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        role TEXT NOT NULL,
        name TEXT NOT NULL,
        model_id TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'queued',
        task_summary TEXT NOT NULL DEFAULT '',
        output_summary TEXT NOT NULL DEFAULT '',
        evidence_json TEXT NOT NULL DEFAULT '[]',
        started_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT
    )",
    "CREATE TABLE IF NOT EXISTS swarm_board_events (
        id TEXT PRIMARY KEY,
        mission_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        author TEXT NOT NULL,
        role TEXT,
        event_kind TEXT NOT NULL,
        content TEXT NOT NULL,
        evidence_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS swarm_schedules (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        cron_expr TEXT NOT NULL DEFAULT '',
        timezone TEXT NOT NULL DEFAULT 'UTC',
        ttl_secs BIGINT,
        enabled BIGINT NOT NULL DEFAULT 1,
        approved_by TEXT,
        workspace_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        prompt TEXT NOT NULL,
        last_run_at TEXT,
        next_run_at TEXT,
        created_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS swarm_escalations (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT 'global',
        scope_type TEXT NOT NULL,
        scope_id TEXT NOT NULL,
        requested_by TEXT NOT NULL,
        reason TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS saved_commands (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        prompt_template TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'hunt',
        scope TEXT NOT NULL DEFAULT 'personal',
        owner TEXT NOT NULL,
        default_persona_id TEXT,
        default_lookback TEXT,
        is_builtin INTEGER NOT NULL DEFAULT 0,
        use_count BIGINT NOT NULL DEFAULT 0,
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_saved_commands_ws_scope_owner ON saved_commands (workspace_id, scope, owner)",
];

const SQLITE_ALTER_COLUMNS: &[&str] = &[
    "ALTER TABLE chat_live_states ADD COLUMN run_id TEXT",
    "ALTER TABLE channels ADD COLUMN share_scope TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE channels ADD COLUMN group_id TEXT",
    "ALTER TABLE channels ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE channels ADD COLUMN is_pinned INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE channels ADD COLUMN auto_named INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE channels ADD COLUMN title_locked INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE alert_triage_threads ADD COLUMN auto_named INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE alert_triage_threads ADD COLUMN title_locked INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE chat_messages ADD COLUMN learning_proposal_json TEXT",
    "ALTER TABLE queue_items ADD COLUMN source_label TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN source_category TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN ai_triage_json TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN evidence_json TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN closeout_note TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN closed_at TEXT",
    "ALTER TABLE queue_items ADD COLUMN closed_by TEXT",
    "ALTER TABLE queue_items ADD COLUMN fingerprint TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN status_label TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN disposition_label TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN notes_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE queue_items ADD COLUMN instance_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN instance_name TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE containment_blocks ADD COLUMN workspace_id TEXT NOT NULL DEFAULT 'default'",
    "ALTER TABLE containment_blocks ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'global'",
    "ALTER TABLE soc_learnings ADD COLUMN fingerprint TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE soc_learnings ADD COLUMN confidence REAL NOT NULL DEFAULT 0.75",
    "ALTER TABLE soc_learnings ADD COLUMN seen_count INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE soc_learnings ADD COLUMN use_count INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE soc_learnings ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE soc_learnings ADD COLUMN expires_at TEXT",
    "ALTER TABLE soc_learnings ADD COLUMN updated_at TEXT",
    "ALTER TABLE soc_learnings ADD COLUMN linked_entities_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE soc_learnings ADD COLUMN predicates_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE soc_entities ADD COLUMN priority TEXT NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE soc_entities ADD COLUMN category_tags_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE soc_entities ADD COLUMN bunit TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE soc_entities ADD COLUMN owner TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE soc_entities ADD COLUMN mapping_status TEXT NOT NULL DEFAULT 'unmapped'",
    "ALTER TABLE soc_entities ADD COLUMN source_platforms_json TEXT NOT NULL DEFAULT '[]'",
];

const POSTGRES_ALTER_COLUMNS: &[&str] = &[
    "ALTER TABLE chat_live_states ADD COLUMN IF NOT EXISTS run_id TEXT",
    "ALTER TABLE channels ADD COLUMN IF NOT EXISTS share_scope TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE channels ADD COLUMN IF NOT EXISTS group_id TEXT",
    "ALTER TABLE channels ADD COLUMN IF NOT EXISTS sort_order INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE channels ADD COLUMN IF NOT EXISTS is_pinned INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE channels ADD COLUMN IF NOT EXISTS auto_named INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE channels ADD COLUMN IF NOT EXISTS title_locked INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE alert_triage_threads ADD COLUMN IF NOT EXISTS auto_named INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE alert_triage_threads ADD COLUMN IF NOT EXISTS title_locked INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE chat_messages ADD COLUMN IF NOT EXISTS learning_proposal_json TEXT",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS source_label TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS source_category TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS ai_triage_json TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS evidence_json TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS closeout_note TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS closed_at TEXT",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS closed_by TEXT",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS fingerprint TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS status_label TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS disposition_label TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS notes_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS instance_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS instance_name TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE containment_blocks ADD COLUMN IF NOT EXISTS workspace_id TEXT NOT NULL DEFAULT 'default'",
    "ALTER TABLE containment_blocks ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'global'",
    "ALTER TABLE soc_learnings ADD COLUMN IF NOT EXISTS fingerprint TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE soc_learnings ADD COLUMN IF NOT EXISTS confidence DOUBLE PRECISION NOT NULL DEFAULT 0.75",
    "ALTER TABLE soc_learnings ADD COLUMN IF NOT EXISTS seen_count BIGINT NOT NULL DEFAULT 1",
    "ALTER TABLE soc_learnings ADD COLUMN IF NOT EXISTS use_count BIGINT NOT NULL DEFAULT 0",
    "ALTER TABLE soc_learnings ADD COLUMN IF NOT EXISTS pinned BOOLEAN NOT NULL DEFAULT FALSE",
    "ALTER TABLE soc_learnings ADD COLUMN IF NOT EXISTS expires_at TEXT",
    "ALTER TABLE soc_learnings ADD COLUMN IF NOT EXISTS updated_at TEXT",
    "ALTER TABLE soc_learnings ADD COLUMN IF NOT EXISTS linked_entities_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE soc_learnings ADD COLUMN IF NOT EXISTS predicates_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE soc_entities ADD COLUMN IF NOT EXISTS priority TEXT NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE soc_entities ADD COLUMN IF NOT EXISTS category_tags_json TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE soc_entities ADD COLUMN IF NOT EXISTS bunit TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE soc_entities ADD COLUMN IF NOT EXISTS owner TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE soc_entities ADD COLUMN IF NOT EXISTS mapping_status TEXT NOT NULL DEFAULT 'unmapped'",
    "ALTER TABLE soc_entities ADD COLUMN IF NOT EXISTS source_platforms_json TEXT NOT NULL DEFAULT '[]'",
];

const POST_ALTER_INDEX_STATEMENTS: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_scope_status ON containment_blocks (workspace_id, tenant_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_scope_provider_target ON containment_blocks (workspace_id, tenant_id, provider, target)",
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_scope_rule_id ON containment_blocks (workspace_id, tenant_id, provider, external_rule_id)",
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_scope_expires ON containment_blocks (workspace_id, tenant_id, status, expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_chat_messages_scope_created ON chat_messages (scope_type, scope_id, sub_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_queue_items_ws_occurred ON queue_items (workspace_id, occurred_at)",
    "CREATE INDEX IF NOT EXISTS idx_queue_items_ws_tenant_status ON queue_items (workspace_id, tenant_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_queue_items_ws_fingerprint ON queue_items (workspace_id, fingerprint)",
    "CREATE INDEX IF NOT EXISTS idx_channels_workspace ON channels (workspace_id)",
    "CREATE INDEX IF NOT EXISTS idx_alert_triage_threads_alert ON alert_triage_threads (alert_id)",
    "CREATE INDEX IF NOT EXISTS idx_soc_learnings_tenant_status_fp ON soc_learnings (tenant_id, status, fingerprint)",
    "CREATE INDEX IF NOT EXISTS idx_forensic_audit_logs_created ON forensic_audit_logs (created_at)",
    "CREATE INDEX IF NOT EXISTS idx_swarm_missions_ws_tenant_status ON swarm_missions (workspace_id, tenant_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_swarm_workers_mission_tenant ON swarm_workers (mission_id, tenant_id)",
    "CREATE INDEX IF NOT EXISTS idx_swarm_board_events_mission_created ON swarm_board_events (mission_id, tenant_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_swarm_schedules_ws_tenant_enabled ON swarm_schedules (workspace_id, tenant_id, enabled)",
    "CREATE INDEX IF NOT EXISTS idx_swarm_escalations_ws_tenant_status ON swarm_escalations (workspace_id, tenant_id, status)",
];

const BACKFILL_STATEMENTS: &[&str] = &[
    "UPDATE channels SET share_scope = CASE WHEN is_shared = 1 THEN 'team' ELSE 'private' END WHERE share_scope IS NULL OR share_scope = ''",
    "UPDATE channels SET title_locked = 1 WHERE owner = 'system' AND auto_named = 0 AND title_locked = 0",
    "DELETE FROM channels WHERE LOWER(TRIM(owner)) = 'system' AND id IN ('ch_general_hunt','ch_incident_resp','ch_detection_eng','dm_triage_lead','dm_sigma_arch','dm_threat_hunter','dm_osint_analyst') AND NOT EXISTS (SELECT 1 FROM chat_messages m WHERE m.scope_type = 'channel' AND m.scope_id = channels.id)",
];

const SCHEMA_MIGRATIONS_DDL: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
)";

async fn schema_migrations_exists(pool: &DbPool) -> Result<bool, StorageError> {
    let exists: bool = match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations')",
            )
            .fetch_one(sq)
            .await?
        }
        DbPool::Postgres(pg) => {
            sqlx::query_scalar("SELECT to_regclass('schema_migrations') IS NOT NULL")
                .fetch_one(pg)
                .await?
        }
    };
    Ok(exists)
}

async fn admin_settings_table_exists(pool: &DbPool) -> Result<bool, StorageError> {
    let exists: bool = match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'admin_controlled_settings')",
            )
            .fetch_one(sq)
            .await?
        }
        DbPool::Postgres(pg) => {
            sqlx::query_scalar(
                "SELECT to_regclass('public.admin_controlled_settings') IS NOT NULL",
            )
            .fetch_one(pg)
            .await?
        }
    };
    Ok(exists)
}

pub(crate) fn map_ddl_error(err: StorageError) -> StorageError {
    if let StorageError::Sqlx(sqlx::Error::Database(ref db_err)) = err {
        let code_denied = db_err.code().as_deref() == Some("42501");
        let msg = db_err.message().to_ascii_lowercase();
        if code_denied
            || msg.contains("permission denied")
            || msg.contains("insufficient privilege")
            || msg.contains("must be owner")
        {
            return StorageError::Forbidden(format!(
                "Database schema is behind v{CURRENT_SCHEMA_VERSION} and requires DDL privileges. Ask an Administrator database user to connect once and run schema setup: {}",
                db_err.message()
            ));
        }
    }
    err
}

async fn has_migration(pool: &DbPool, version: i32) -> Result<bool, StorageError> {
    let found: bool = match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)")
                .bind(version)
                .fetch_one(sq)
                .await?
        }
        DbPool::Postgres(pg) => {
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = $1)")
                .bind(version)
                .fetch_one(pg)
                .await?
        }
    };
    Ok(found)
}

async fn record_migration(pool: &DbPool, version: i32, name: &str) -> Result<(), StorageError> {
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3) ON CONFLICT(version) DO NOTHING",
            )
            .bind(version)
            .bind(name)
            .bind(&now)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES ($1, $2, $3) ON CONFLICT(version) DO NOTHING",
            )
            .bind(version)
            .bind(name)
            .bind(&now)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

async fn is_schema_current(pool: &DbPool) -> Result<bool, StorageError> {
    if !schema_migrations_exists(pool).await? {
        return Ok(false);
    }
    let count: i64 = match pool {
        DbPool::Sqlite(sq) => sqlx::query_scalar(
            "SELECT COUNT(DISTINCT version) FROM schema_migrations WHERE version BETWEEN 1 AND ?1",
        )
        .bind(CURRENT_SCHEMA_VERSION)
        .fetch_one(sq)
        .await?,
        DbPool::Postgres(pg) => sqlx::query_scalar(
            "SELECT COUNT(DISTINCT version) FROM schema_migrations WHERE version BETWEEN 1 AND $1",
        )
        .bind(CURRENT_SCHEMA_VERSION)
        .fetch_one(pg)
        .await?,
    };
    Ok(count == i64::from(CURRENT_SCHEMA_VERSION))
}

pub async fn run_migrations(pool: &DbPool) -> Result<(), StorageError> {
    // Probe first without executing any DDL so least-privilege analyst roles
    // connect cleanly when the schema is already at CURRENT_SCHEMA_VERSION.
    if is_schema_current(pool).await?
        && crate::migrations_swarm_v2::is_applied(pool).await?
        && crate::perf::migrations_perf::is_applied(pool).await?
    {
        return Ok(());
    }

    run_migrations_ddl(pool).await.map_err(map_ddl_error)
}

async fn ensure_v7_prereq_tables(pool: &DbPool) -> Result<(), StorageError> {
    for &stmt in SCHEMA_STATEMENTS {
        if [
            "CREATE TABLE IF NOT EXISTS chat_messages ",
            "CREATE TABLE IF NOT EXISTS queue_items ",
            "CREATE TABLE IF NOT EXISTS chat_live_states ",
            "CREATE TABLE IF NOT EXISTS soc_learnings ",
            "CREATE TABLE IF NOT EXISTS soc_entities ",
            "CREATE TABLE IF NOT EXISTS soc_static_context ",
            "CREATE TABLE IF NOT EXISTS soc_entity_suggestions ",
        ]
        .iter()
        .any(|p| stmt.starts_with(p))
        {
            crate::exec_sql(pool, stmt).await?;
        }
    }
    match pool {
        DbPool::Sqlite(sq) => {
            for stmt in SQLITE_ALTER_COLUMNS
                .iter()
                .copied()
                .filter(|s| s.contains("ALTER TABLE soc_learnings "))
                .chain(std::iter::once(
                    "ALTER TABLE chat_messages ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'global'",
                ))
            {
                if let Err(err) = sqlx::query(stmt).execute(sq).await {
                    if !err.to_string().to_lowercase().contains("duplicate column") {
                        return Err(StorageError::Sqlx(err));
                    }
                }
            }
        }
        DbPool::Postgres(pg) => {
            for stmt in POSTGRES_ALTER_COLUMNS
                .iter()
                .copied()
                .filter(|s| s.contains("ALTER TABLE soc_learnings "))
                .chain(std::iter::once(
                    "ALTER TABLE chat_messages ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'global'",
                ))
            {
                sqlx::query(stmt).execute(pg).await?;
            }
        }
    }
    Ok(())
}

async fn run_migrations_ddl(pool: &DbPool) -> Result<(), StorageError> {
    crate::exec_sql(pool, SCHEMA_MIGRATIONS_DDL).await?;

    if !has_migration(pool, 1).await? {
        for &stmt in SCHEMA_STATEMENTS {
            crate::exec_sql(pool, stmt).await?;
        }
        match pool {
            DbPool::Sqlite(sq) => {
                for &stmt in SQLITE_ALTER_COLUMNS {
                    if let Err(err) = sqlx::query(stmt).execute(sq).await {
                        let msg = err.to_string().to_lowercase();
                        if !msg.contains("duplicate column") {
                            return Err(StorageError::Sqlx(err));
                        }
                    }
                }
            }
            DbPool::Postgres(pg) => {
                for &stmt in POSTGRES_ALTER_COLUMNS {
                    sqlx::query(stmt).execute(pg).await?;
                }
            }
        }
        for &stmt in BACKFILL_STATEMENTS {
            crate::exec_sql(pool, stmt).await?;
        }
        for &stmt in POST_ALTER_INDEX_STATEMENTS {
            crate::exec_sql(pool, stmt).await?;
        }
        record_migration(pool, 1, "initial_schema_and_backfills").await?;
    }

    // Idempotent Swarm & local embedding tables (safe on both fresh and pre-v4.0 DBs).
    for &stmt in SCHEMA_STATEMENTS {
        if stmt.contains("swarm_") {
            crate::exec_sql(pool, stmt).await?;
        }
    }
    if let DbPool::Postgres(pg) = pool {
        for stmt in [
            "ALTER TABLE swarm_schedules ALTER COLUMN ttl_secs TYPE BIGINT",
            "ALTER TABLE swarm_schedules ALTER COLUMN enabled TYPE BIGINT",
        ] {
            sqlx::query(stmt).execute(pg).await?;
        }
    }
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS embedding_vectors (
                    entity_kind TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'global',
                    model_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    vector_bytes BLOB NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (entity_kind, entity_id, tenant_id, model_id)
                )",
            )
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS embedding_vectors (
                    entity_kind TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'global',
                    model_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    vector_bytes BYTEA NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (entity_kind, entity_id, tenant_id, model_id)
                )",
            )
            .execute(pg)
            .await?;
        }
    }
    crate::exec_sql(
        pool,
        "CREATE INDEX IF NOT EXISTS idx_embedding_vectors_tenant_kind ON embedding_vectors (tenant_id, entity_kind, model_id)",
    )
    .await?;

    if !has_migration(pool, 2).await? {
        crate::exec_sql(pool, "DROP TABLE IF EXISTS osint_cache").await?;
        if let DbPool::Postgres(pg) = pool {
            for stmt in [
                "ALTER TABLE soc_entities ALTER COLUMN sighting_count TYPE BIGINT",
                "ALTER TABLE soc_entity_edges ALTER COLUMN observation_count TYPE BIGINT",
            ] {
                sqlx::query(stmt).execute(pg).await?;
            }
        }
        record_migration(pool, 2, "drop_osint_cache_and_align_64bit_counters").await?;
    }

    if !has_migration(pool, 3).await? {
        match pool {
            DbPool::Sqlite(sq) => {
                sqlx::query(
                    "CREATE TABLE IF NOT EXISTS role_elevation_policies (
                        role_name TEXT PRIMARY KEY,
                        password_hash TEXT NOT NULL,
                        enabled INTEGER NOT NULL DEFAULT 1,
                        session_ttl_minutes INTEGER NOT NULL DEFAULT 60,
                        updated_by TEXT NOT NULL DEFAULT '',
                        updated_at TEXT NOT NULL
                    )",
                )
                .execute(sq)
                .await?;
            }
            DbPool::Postgres(pg) => {
                sqlx::query(
                    "CREATE TABLE IF NOT EXISTS role_elevation_policies (
                        role_name TEXT PRIMARY KEY,
                        password_hash TEXT NOT NULL,
                        enabled BOOLEAN NOT NULL DEFAULT TRUE,
                        session_ttl_minutes INTEGER NOT NULL DEFAULT 60,
                        updated_by TEXT NOT NULL DEFAULT '',
                        updated_at TEXT NOT NULL
                    )",
                )
                .execute(pg)
                .await?;
            }
        }
        record_migration(pool, 3, "role_elevation_policies").await?;
    }

    if !has_migration(pool, 4).await? {
        crate::exec_sql(
            pool,
            "CREATE TABLE IF NOT EXISTS saved_commands (
                id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                prompt_template TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'hunt',
                scope TEXT NOT NULL DEFAULT 'personal',
                owner TEXT NOT NULL,
                default_persona_id TEXT,
                default_lookback TEXT,
                is_builtin INTEGER NOT NULL DEFAULT 0,
                use_count BIGINT NOT NULL DEFAULT 0,
                sort_order INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )",
        )
        .await?;
        crate::exec_sql(
            pool,
            "CREATE INDEX IF NOT EXISTS idx_saved_commands_ws_scope_owner ON saved_commands (workspace_id, scope, owner)",
        )
        .await?;
        record_migration(pool, 4, "saved_commands").await?;
    }

    if !has_migration(pool, 5).await? {
        match pool {
            DbPool::Sqlite(sq) => {
                for stmt in [
                    "ALTER TABLE queue_items ADD COLUMN instance_id TEXT NOT NULL DEFAULT ''",
                    "ALTER TABLE queue_items ADD COLUMN instance_name TEXT NOT NULL DEFAULT ''",
                ] {
                    if let Err(err) = sqlx::query(stmt).execute(sq).await {
                        let msg = err.to_string().to_lowercase();
                        if !msg.contains("duplicate column") {
                            return Err(StorageError::Sqlx(err));
                        }
                    }
                }
            }
            DbPool::Postgres(pg) => {
                for stmt in [
                    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS instance_id TEXT NOT NULL DEFAULT ''",
                    "ALTER TABLE queue_items ADD COLUMN IF NOT EXISTS instance_name TEXT NOT NULL DEFAULT ''",
                ] {
                    sqlx::query(stmt).execute(pg).await?;
                }
            }
        }
        record_migration(pool, 5, "queue_items_instance_provenance").await?;
    }

    if !has_migration(pool, 6).await? {
        crate::exec_sql(pool, SCHEMA_STATEMENTS[2]).await?;
        match pool {
            DbPool::Sqlite(sq) => {
                if let Err(err) = sqlx::query(
                    "ALTER TABLE chat_messages ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'global'",
                )
                .execute(sq)
                .await
                {
                    if !err.to_string().to_lowercase().contains("duplicate column") {
                        return Err(StorageError::Sqlx(err));
                    }
                }
            }
            DbPool::Postgres(pg) => {
                sqlx::query(
                    "ALTER TABLE chat_messages ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'global'",
                )
                .execute(pg)
                .await?;
            }
        }
        crate::exec_sql(
            pool,
            "CREATE INDEX IF NOT EXISTS idx_chat_messages_scope_tenant_created ON chat_messages (scope_type, scope_id, sub_id, tenant_id, created_at)",
        )
        .await?;
        crate::exec_sql(
            pool,
            "CREATE TABLE IF NOT EXISTS chat_context_checkpoints (
                scope_type TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                sub_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'global',
                ledger_json TEXT NOT NULL,
                last_compacted_message_id TEXT NOT NULL,
                compacted_through_at TEXT NOT NULL,
                compacted_message_count BIGINT NOT NULL DEFAULT 0,
                estimated_tokens BIGINT NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (scope_type, scope_id, sub_id, tenant_id)
            )",
        )
        .await?;
        record_migration(pool, 6, "chat_tenant_isolation_and_context_checkpoints").await?;
    }

    crate::migrations_swarm_v2::run_migrations(pool).await?;
    if !crate::perf::migrations_perf::is_applied(pool).await? {
        ensure_v7_prereq_tables(pool).await?;
        crate::perf::migrations_perf::run_migrations(pool).await?;
    }
    if !crate::splunk_catalog::is_applied(pool).await? {
        ensure_v7_prereq_tables(pool).await?;
        crate::splunk_catalog::run_migrations(pool).await?;
    }

    Ok(())
}

pub async fn seed_defaults_if_empty(
    engine: &StorageEngine,
    seed_demo_alerts: bool,
) -> Result<(), StorageError> {
    if !admin_settings_table_exists(&engine.pool).await? {
        crate::admin_settings_repo::ensure_admin_settings_table(&engine.pool)
            .await
            .map_err(map_ddl_error)?;
    }
    crate::channels_repo::seed_default_personas_if_empty(&engine.pool).await?;
    crate::saved_commands_repo::seed_default_saved_commands_if_empty(&engine.pool, "ws_default")
        .await?;
    let existing = crate::channels_repo::list_workspaces(&engine.pool).await?;
    if !existing.is_empty() {
        return Ok(());
    }
    let now = Utc::now().to_rfc3339();
    let ws_id = "ws_default".to_string();
    match &engine.pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO workspaces (id, name, slug, backend, postgres_url, description, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .bind(&ws_id)
            .bind("Default SOC")
            .bind("default")
            .bind("sqlite")
            .bind(Option::<String>::None)
            .bind("Local-first SOCLens workspace")
            .bind(&now)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO workspaces (id, name, slug, backend, postgres_url, description, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (id) DO NOTHING",
            )
            .bind(&ws_id)
            .bind("Default SOC")
            .bind("default")
            .bind("postgres")
            .bind(Option::<String>::None)
            .bind("Shared PostgreSQL SOC workspace")
            .bind(&now)
            .execute(pg)
            .await?;
        }
    }

    if !seed_demo_alerts {
        return Ok(());
    }

    let demo_alerts = vec![
        AlertQueueItem {
            id: "alert_demo_1".into(),
            workspace_id: ws_id.clone(),
            source: AlertSource::Demo,
            external_id: "ES-NOTABLE-4821".into(),
            title: "Encoded PowerShell Staging from Office Child Process".into(),
            severity: "high".into(),
            status: "new".into(),
            disposition: "undetermined".into(),
            assignee: String::new(),
            tenant_id: "contoso-prod".into(),
            entities: vec!["win-wks-042.contoso.com".into(), "203.0.113.42".into(), "hxxps://cdn.bad.example/payload.ps1".into()],
            summary: "winword.exe spawned powershell.exe -EncodedCommand targeting external staging endpoint.".into(),
            raw_json: serde_json::json!({
                "host": "win-wks-042.contoso.com",
                "user": "CORP\\jdoe",
                "parent_process": "winword.exe",
                "process": "powershell.exe",
                "dest_ip": "203.0.113.42",
                "tenant": "contoso-prod"
            }),
            occurred_at: Utc::now(),
            updated_at: Utc::now(),
            unread: true,
            source_label: "Demo".into(),
            source_category: "demo".into(),
            ..AlertQueueItem::default()
        },
        AlertQueueItem {
            id: "alert_demo_2".into(),
            workspace_id: ws_id.clone(),
            source: AlertSource::Demo,
            external_id: "S1-THREAT-9014".into(),
            title: "Suspicious LSASS Memory Access via Comsvcs MiniDump".into(),
            severity: "critical".into(),
            status: "in_progress".into(),
            disposition: "undetermined".into(),
            assignee: String::new(),
            tenant_id: "fabrikam-eu".into(),
            entities: vec!["dc-eu-01.fabrikam.com".into(), "44d88612fea8a8f36de82e1278abb02f".into()],
            summary: "rundll32.exe attempted MiniDump on lsass.exe on domain controller.".into(),
            raw_json: serde_json::json!({
                "endpoint": "dc-eu-01.fabrikam.com",
                "cmdline": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 612 dump.bin full",
                "tenant": "fabrikam-eu"
            }),
            occurred_at: Utc::now(),
            updated_at: Utc::now(),
            unread: true,
            source_label: "Demo".into(),
            source_category: "demo".into(),
            ..AlertQueueItem::default()
        },
    ];
    if crate::queue_repo::list_queue_items(&engine.pool, &ws_id)
        .await?
        .is_empty()
    {
        for alert in demo_alerts {
            crate::queue_repo::upsert_queue_item(&engine.pool, &alert).await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    #[tokio::test]
    async fn has_migration_and_run_migrations_are_idempotent() {
        let sq = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let pool = DbPool::Sqlite(sq);

        crate::exec_sql(&pool, SCHEMA_MIGRATIONS_DDL).await.unwrap();
        assert!(!has_migration(&pool, 1).await.unwrap());
        assert!(!has_migration(&pool, 2).await.unwrap());

        run_migrations(&pool).await.unwrap();
        assert!(has_migration(&pool, 1).await.unwrap());
        assert!(has_migration(&pool, 2).await.unwrap());
        assert!(has_migration(&pool, 3).await.unwrap());
        assert!(has_migration(&pool, 7).await.unwrap());
        assert!(has_migration(&pool, 8).await.unwrap());
        assert!(!has_migration(&pool, 999).await.unwrap());

        // Second run must be a no-op and succeed.
        run_migrations(&pool).await.unwrap();
        assert!(has_migration(&pool, 1).await.unwrap());
        assert!(has_migration(&pool, 2).await.unwrap());
        assert!(has_migration(&pool, 3).await.unwrap());
        assert!(has_migration(&pool, 7).await.unwrap());
        assert!(has_migration(&pool, 8).await.unwrap());

        // Recording an already-recorded migration must be idempotent.
        record_migration(&pool, 1, "initial_schema_and_backfills")
            .await
            .unwrap();
    }
}
