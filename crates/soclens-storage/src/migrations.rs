use crate::{DbPool, StorageEngine, StorageError};
use chrono::Utc;
use soclens_core::{AlertQueueItem, AlertSource};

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
        notes_json TEXT NOT NULL DEFAULT '[]'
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
    "CREATE TABLE IF NOT EXISTS osint_cache (
        cache_key TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        expires_at TEXT NOT NULL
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
    "ALTER TABLE containment_blocks ADD COLUMN workspace_id TEXT NOT NULL DEFAULT 'default'",
    "ALTER TABLE containment_blocks ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'global'",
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
    "ALTER TABLE containment_blocks ADD COLUMN IF NOT EXISTS workspace_id TEXT NOT NULL DEFAULT 'default'",
    "ALTER TABLE containment_blocks ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'global'",
];

const POST_ALTER_INDEX_STATEMENTS: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_scope_status ON containment_blocks (workspace_id, tenant_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_scope_provider_target ON containment_blocks (workspace_id, tenant_id, provider, target)",
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_scope_rule_id ON containment_blocks (workspace_id, tenant_id, provider, external_rule_id)",
    "CREATE INDEX IF NOT EXISTS idx_containment_blocks_scope_expires ON containment_blocks (workspace_id, tenant_id, status, expires_at)",
];

const BACKFILL_STATEMENTS: &[&str] = &[
    "UPDATE channels SET share_scope = CASE WHEN is_shared = 1 THEN 'team' ELSE 'private' END WHERE share_scope IS NULL OR share_scope = ''",
    "UPDATE channels SET title_locked = 1 WHERE owner = 'system' AND auto_named = 0 AND title_locked = 0",
    "DELETE FROM channels WHERE LOWER(TRIM(owner)) = 'system' AND id IN ('ch_general_hunt','ch_incident_resp','ch_detection_eng','dm_triage_lead','dm_sigma_arch','dm_threat_hunter','dm_osint_analyst') AND NOT EXISTS (SELECT 1 FROM chat_messages m WHERE m.scope_type = 'channel' AND m.scope_id = channels.id)",
];

pub async fn run_migrations(pool: &DbPool) -> Result<(), StorageError> {
    for &stmt in SCHEMA_STATEMENTS {
        match pool {
            DbPool::Sqlite(sq) => {
                sqlx::query(stmt).execute(sq).await?;
            }
            DbPool::Postgres(pg) => {
                sqlx::query(stmt).execute(pg).await?;
            }
        }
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
            for &stmt in BACKFILL_STATEMENTS {
                sqlx::query(stmt).execute(sq).await?;
            }
            for &stmt in POST_ALTER_INDEX_STATEMENTS {
                sqlx::query(stmt).execute(sq).await?;
            }
        }
        DbPool::Postgres(pg) => {
            for &stmt in POSTGRES_ALTER_COLUMNS {
                sqlx::query(stmt).execute(pg).await?;
            }
            for &stmt in BACKFILL_STATEMENTS {
                sqlx::query(stmt).execute(pg).await?;
            }
            for &stmt in POST_ALTER_INDEX_STATEMENTS {
                sqlx::query(stmt).execute(pg).await?;
            }
        }
    }
    Ok(())
}

pub async fn seed_defaults_if_empty(engine: &StorageEngine) -> Result<(), StorageError> {
    crate::admin_settings_repo::ensure_admin_settings_table(&engine.pool).await?;
    crate::v3_migration::sync_v3_public_tables_into_v4(&engine.pool).await;
    crate::channels_repo::seed_default_personas_if_empty(&engine.pool).await?;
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
