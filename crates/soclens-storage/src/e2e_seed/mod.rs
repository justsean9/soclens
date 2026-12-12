//! Deterministic E2E seed runner and live-DB snapshot exporter for `soclens-postgres` and SQLite.

pub mod fixtures;

use crate::{
    admin_settings_repo, audit_repo, channels_repo, groups_repo, knowledge_repo, migrations,
    queue_repo, DbPool, StorageError,
};
use fixtures::{
    rbac_role_specs, seed_admin_settings, seed_ai_policy, seed_alert_threads, seed_audit_logs,
    seed_branding, seed_channels, seed_chat_groups, seed_chat_messages, seed_connector_settings,
    seed_discovered_tenants, seed_epoch, seed_queue_items, seed_soc_learnings, E2eRbacRoleSpec,
    E2E_ADMIN_ANALYST, E2E_SEED_EPOCH_RFC3339, E2E_WORKSPACE_ID,
};
use serde::{Deserialize, Serialize};
use soclens_core::identity::AnalystIdentity;
use soclens_core::{
    AIPolicyConfig, AdminControlledSettingItem, AlertTriageThread, AppPreferences, BootstrapState,
    ChatMessage, ConnectorSettings, ForensicAuditLog, Persona, SocLearningEntry, UiBranding,
};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct E2eSeedReport {
    pub epoch: String,
    pub workspace_id: String,
    pub backend: String,
    pub reset_applied: bool,
    pub personas: usize,
    pub chat_groups: usize,
    pub channels: usize,
    pub queue_items: usize,
    pub alert_threads: usize,
    pub chat_messages: usize,
    pub discovered_tenants: usize,
    pub soc_learnings: usize,
    pub forensic_audit_logs: usize,
    pub admin_controlled_settings: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eBootstrapSnapshot {
    pub epoch: String,
    pub bootstrap: BootstrapState,
    pub personas: Vec<Persona>,
    pub alert_threads: BTreeMap<String, Vec<AlertTriageThread>>,
    pub chat_messages: BTreeMap<String, Vec<ChatMessage>>,
    pub soc_learnings: Vec<SocLearningEntry>,
    pub forensic_audit_logs: Vec<ForensicAuditLog>,
    pub admin_controlled_settings: Vec<AdminControlledSettingItem>,
    pub rbac_roles: Vec<E2eRbacRoleSpec>,
}

async fn exec_sql(pool: &DbPool, sql: &'static str) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(sql).execute(sq).await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(sql).execute(pg).await?;
        }
    }
    Ok(())
}

async fn reset_all_tables(pool: &DbPool) -> Result<(), StorageError> {
    const DELETE_STATEMENTS: &[&str] = &[
        "DELETE FROM chat_live_states",
        "DELETE FROM chat_tool_configs",
        "DELETE FROM channel_shares",
        "DELETE FROM chat_messages",
        "DELETE FROM alert_triage_threads",
        "DELETE FROM queue_items",
        "DELETE FROM channels",
        "DELETE FROM chat_groups",
        "DELETE FROM soc_learnings",
        "DELETE FROM discovered_tenants",
        "DELETE FROM forensic_audit_logs",
        "DELETE FROM app_kv_settings",
        "DELETE FROM osint_cache",
        "DELETE FROM personas",
        "DELETE FROM workspaces",
    ];
    for stmt in DELETE_STATEMENTS {
        exec_sql(pool, stmt).await?;
    }
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("DELETE FROM admin_controlled_settings WHERE profile_name = ?1")
                .bind("default")
                .execute(sq)
                .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("DELETE FROM public.admin_controlled_settings WHERE profile_name = $1")
                .bind("default")
                .execute(pg)
                .await?;
        }
    }
    Ok(())
}

async fn upsert_kv_fixed(pool: &DbPool, key: &str, value_json: &str) -> Result<(), StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO app_kv_settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            )
            .bind(key)
            .bind(value_json)
            .bind(E2E_SEED_EPOCH_RFC3339)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO app_kv_settings (key, value_json, updated_at) VALUES ($1, $2, $3)
                 ON CONFLICT(key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = EXCLUDED.updated_at",
            )
            .bind(key)
            .bind(value_json)
            .bind(E2E_SEED_EPOCH_RFC3339)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

/// Run migrations and populate the deterministic synthetic E2E dataset.
///
/// When `reset` is `true`, clears existing SOCLens rows first so repeated runs produce
/// byte-identical database state and exported snapshots.
pub async fn seed_e2e_demo(pool: &DbPool, reset: bool) -> Result<E2eSeedReport, StorageError> {
    migrations::run_migrations(pool).await?;
    admin_settings_repo::ensure_admin_settings_table(pool).await?;
    if reset {
        reset_all_tables(pool).await?;
    }

    let backend = match pool {
        DbPool::Sqlite(_) => "sqlite",
        DbPool::Postgres(_) => "postgres",
    };

    // 1. Workspace
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO workspaces (id, name, slug, backend, postgres_url, description, created_at)
                 VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET name = excluded.name, backend = excluded.backend, description = excluded.description, created_at = excluded.created_at",
            )
            .bind(E2E_WORKSPACE_ID)
            .bind("SOCLens Demo SOC")
            .bind("default")
            .bind(backend)
            .bind("Deterministic E2E SOCLens workspace")
            .bind(E2E_SEED_EPOCH_RFC3339)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO workspaces (id, name, slug, backend, postgres_url, description, created_at)
                 VALUES ($1, $2, $3, $4, NULL, $5, $6)
                 ON CONFLICT(id) DO UPDATE SET name = EXCLUDED.name, backend = EXCLUDED.backend, description = EXCLUDED.description, created_at = EXCLUDED.created_at",
            )
            .bind(E2E_WORKSPACE_ID)
            .bind("SOCLens Demo SOC")
            .bind("default")
            .bind(backend)
            .bind("Deterministic E2E SOCLens PostgreSQL workspace")
            .bind(E2E_SEED_EPOCH_RFC3339)
            .execute(pg)
            .await?;
        }
    }

    // 2. Personas
    let personas = channels_repo::default_persona_seeds();
    for p in &personas {
        channels_repo::upsert_persona(pool, p).await?;
    }

    // 3. Chat Groups
    let groups = seed_chat_groups();
    for g in &groups {
        let created = g.created_at.to_rfc3339();
        let updated = g.updated_at.to_rfc3339();
        let is_shared = if g.is_shared { 1 } else { 0 };
        let is_collapsed = if g.is_collapsed { 1 } else { 0 };
        match pool {
            DbPool::Sqlite(sq) => {
                sqlx::query(
                    "INSERT INTO chat_groups (id, workspace_id, name, color, owner, is_shared, sort_order, is_collapsed, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                     ON CONFLICT(id) DO UPDATE SET name = excluded.name, color = excluded.color, sort_order = excluded.sort_order, updated_at = excluded.updated_at",
                )
                .bind(&g.id).bind(&g.workspace_id).bind(&g.name).bind(&g.color).bind(&g.owner)
                .bind(is_shared).bind(g.sort_order).bind(is_collapsed).bind(&created).bind(&updated)
                .execute(sq).await?;
            }
            DbPool::Postgres(pg) => {
                sqlx::query(
                    "INSERT INTO chat_groups (id, workspace_id, name, color, owner, is_shared, sort_order, is_collapsed, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                     ON CONFLICT(id) DO UPDATE SET name = EXCLUDED.name, color = EXCLUDED.color, sort_order = EXCLUDED.sort_order, updated_at = EXCLUDED.updated_at",
                )
                .bind(&g.id).bind(&g.workspace_id).bind(&g.name).bind(&g.color).bind(&g.owner)
                .bind(is_shared).bind(g.sort_order).bind(is_collapsed).bind(&created).bind(&updated)
                .execute(pg).await?;
            }
        }
    }

    // 4. Channels & RBAC Shares
    let channels = seed_channels();
    for ch in &channels {
        let kind = match ch.kind {
            soclens_core::ChannelKind::HuntChannel => "hunt_channel",
            soclens_core::ChannelKind::PersonaDm => "persona_dm",
            soclens_core::ChannelKind::IncidentChannel => "incident_channel",
        };
        let scope = match ch.share_scope {
            soclens_core::ShareScope::Private => "private",
            soclens_core::ShareScope::Team => "team",
            soclens_core::ShareScope::Users => "users",
        };
        let created = ch.created_at.to_rfc3339();
        let updated = ch.updated_at.to_rfc3339();
        let is_shared = if ch.is_shared { 1 } else { 0 };
        let is_pinned = if ch.is_pinned { 1 } else { 0 };
        let auto_named = if ch.auto_named { 1 } else { 0 };
        let title_locked = if ch.title_locked { 1 } else { 0 };
        match pool {
            DbPool::Sqlite(sq) => {
                sqlx::query(
                    "INSERT INTO channels (id, workspace_id, slug, name, kind, is_shared, share_scope, group_id, sort_order, is_pinned, auto_named, title_locked, owner, topic, persona_id, unread_count, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
                     ON CONFLICT(id) DO UPDATE SET name = excluded.name, topic = excluded.topic, share_scope = excluded.share_scope, updated_at = excluded.updated_at",
                )
                .bind(&ch.id).bind(&ch.workspace_id).bind(&ch.slug).bind(&ch.name).bind(kind)
                .bind(is_shared).bind(scope).bind(&ch.group_id).bind(ch.sort_order).bind(is_pinned)
                .bind(auto_named).bind(title_locked).bind(&ch.owner).bind(&ch.topic)
                .bind(&ch.persona_id).bind(ch.unread_count as i32).bind(&created).bind(&updated)
                .execute(sq).await?;
                for target in &ch.shared_with {
                    sqlx::query(
                        "INSERT INTO channel_shares (channel_id, analyst_id, granted_by, created_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(channel_id, analyst_id) DO NOTHING",
                    )
                    .bind(&ch.id).bind(target).bind(&ch.owner).bind(&created)
                    .execute(sq).await?;
                }
            }
            DbPool::Postgres(pg) => {
                sqlx::query(
                    "INSERT INTO channels (id, workspace_id, slug, name, kind, is_shared, share_scope, group_id, sort_order, is_pinned, auto_named, title_locked, owner, topic, persona_id, unread_count, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
                     ON CONFLICT(id) DO UPDATE SET name = EXCLUDED.name, topic = EXCLUDED.topic, share_scope = EXCLUDED.share_scope, updated_at = EXCLUDED.updated_at",
                )
                .bind(&ch.id).bind(&ch.workspace_id).bind(&ch.slug).bind(&ch.name).bind(kind)
                .bind(is_shared).bind(scope).bind(&ch.group_id).bind(ch.sort_order).bind(is_pinned)
                .bind(auto_named).bind(title_locked).bind(&ch.owner).bind(&ch.topic)
                .bind(&ch.persona_id).bind(ch.unread_count as i32).bind(&created).bind(&updated)
                .execute(pg).await?;
                for target in &ch.shared_with {
                    sqlx::query(
                        "INSERT INTO channel_shares (channel_id, analyst_id, granted_by, created_at) VALUES ($1, $2, $3, $4) ON CONFLICT(channel_id, analyst_id) DO NOTHING",
                    )
                    .bind(&ch.id).bind(target).bind(&ch.owner).bind(&created)
                    .execute(pg).await?;
                }
            }
        }
    }

    // 5. Queue Items
    let queue_items = seed_queue_items();
    for item in &queue_items {
        queue_repo::upsert_queue_item(pool, item).await?;
    }

    // 6. Alert Triage Threads
    let threads = seed_alert_threads();
    for th in &threads {
        let created = th.created_at.to_rfc3339();
        let auto_named = if th.auto_named { 1 } else { 0 };
        let title_locked = if th.title_locked { 1 } else { 0 };
        match pool {
            DbPool::Sqlite(sq) => {
                sqlx::query(
                    "INSERT INTO alert_triage_threads (id, alert_id, title, created_by, created_at, auto_named, title_locked)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(id) DO UPDATE SET title = excluded.title",
                )
                .bind(&th.id).bind(&th.alert_id).bind(&th.title).bind(&th.created_by)
                .bind(&created).bind(auto_named).bind(title_locked)
                .execute(sq).await?;
            }
            DbPool::Postgres(pg) => {
                sqlx::query(
                    "INSERT INTO alert_triage_threads (id, alert_id, title, created_by, created_at, auto_named, title_locked)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)
                     ON CONFLICT(id) DO UPDATE SET title = EXCLUDED.title",
                )
                .bind(&th.id).bind(&th.alert_id).bind(&th.title).bind(&th.created_by)
                .bind(&created).bind(auto_named).bind(title_locked)
                .execute(pg).await?;
            }
        }
    }

    // 7. Dual-Chat Messages
    let messages = seed_chat_messages();
    for msg in &messages {
        match pool {
            DbPool::Sqlite(sq) => {
                sqlx::query("DELETE FROM chat_messages WHERE id = ?1")
                    .bind(&msg.id)
                    .execute(sq)
                    .await?;
            }
            DbPool::Postgres(pg) => {
                sqlx::query("DELETE FROM chat_messages WHERE id = $1")
                    .bind(&msg.id)
                    .execute(pg)
                    .await?;
            }
        }
        channels_repo::append_chat_message(pool, msg).await?;
    }

    // 8. Discovered Tenants & SOC Knowledge
    let tenants = seed_discovered_tenants();
    for t in &tenants {
        let last_seen = t.last_seen_at.to_rfc3339();
        match pool {
            DbPool::Sqlite(sq) => {
                sqlx::query(
                    "INSERT INTO discovered_tenants (tenant_id, tenant_field, source, last_seen_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(tenant_id) DO UPDATE SET tenant_field = excluded.tenant_field, source = excluded.source, last_seen_at = excluded.last_seen_at",
                )
                .bind(&t.tenant_id).bind(&t.tenant_field).bind(&t.source).bind(&last_seen)
                .execute(sq).await?;
            }
            DbPool::Postgres(pg) => {
                sqlx::query(
                    "INSERT INTO discovered_tenants (tenant_id, tenant_field, source, last_seen_at)
                     VALUES ($1, $2, $3, $4)
                     ON CONFLICT(tenant_id) DO UPDATE SET tenant_field = EXCLUDED.tenant_field, source = EXCLUDED.source, last_seen_at = EXCLUDED.last_seen_at",
                )
                .bind(&t.tenant_id).bind(&t.tenant_field).bind(&t.source).bind(&last_seen)
                .execute(pg).await?;
            }
        }
    }
    let learnings = seed_soc_learnings();
    for entry in &learnings {
        knowledge_repo::upsert_learning(pool, entry).await?;
    }
    let _ = crate::entity_repo::rebuild_entity_map_from_storage(pool).await?;

    // 9. Forensic Audit Logs
    let audits = seed_audit_logs();
    for log in &audits {
        audit_repo::append_audit_log(pool, log).await?;
    }

    // 10. Admin Controlled Settings (strictly non-secret)
    let admin_rows = seed_admin_settings();
    let epoch_ts = seed_epoch().timestamp() as f64;
    for row in &admin_rows {
        match pool {
            DbPool::Sqlite(sq) => {
                sqlx::query(
                    "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
                     VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7)
                     ON CONFLICT(profile_name, setting_key) DO UPDATE SET category = excluded.category, value_text = excluded.value_text, locked_for_analysts = excluded.locked_for_analysts, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
                )
                .bind("default").bind(row.key).bind(row.category).bind(row.value_text)
                .bind(if row.locked_for_analysts { 1 } else { 0 })
                .bind(row.updated_by).bind(epoch_ts)
                .execute(sq).await?;
            }
            DbPool::Postgres(pg) => {
                sqlx::query(
                    "INSERT INTO public.admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
                     VALUES ($1, $2, $3, $4, FALSE, $5, $6, $7)
                     ON CONFLICT(profile_name, setting_key) DO UPDATE SET category = EXCLUDED.category, value_text = EXCLUDED.value_text, locked_for_analysts = EXCLUDED.locked_for_analysts, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at",
                )
                .bind("default").bind(row.key).bind(row.category).bind(row.value_text)
                .bind(row.locked_for_analysts)
                .bind(row.updated_by).bind(epoch_ts)
                .execute(pg).await?;
            }
        }
    }

    // 11. Deterministic KV Settings (ai_policy, ui_branding, connector_settings)
    upsert_kv_fixed(
        pool,
        "ai_policy",
        &serde_json::to_string(&seed_ai_policy())?,
    )
    .await?;
    upsert_kv_fixed(
        pool,
        "ui_branding",
        &serde_json::to_string(&seed_branding())?,
    )
    .await?;
    upsert_kv_fixed(
        pool,
        "connector_settings",
        &serde_json::to_string(&seed_connector_settings())?,
    )
    .await?;

    Ok(E2eSeedReport {
        epoch: E2E_SEED_EPOCH_RFC3339.into(),
        workspace_id: E2E_WORKSPACE_ID.into(),
        backend: backend.into(),
        reset_applied: reset,
        personas: personas.len(),
        chat_groups: groups.len(),
        channels: channels.len(),
        queue_items: queue_items.len(),
        alert_threads: threads.len(),
        chat_messages: messages.len(),
        discovered_tenants: tenants.len(),
        soc_learnings: learnings.len(),
        forensic_audit_logs: audits.len(),
        admin_controlled_settings: admin_rows.len(),
    })
}

/// Read back the seeded live database state into a deterministic, secret-free JSON snapshot
/// consumable by Playwright UI capture suites without adding any HTTP server to Rust crates.
pub async fn export_e2e_snapshot(
    pool: &DbPool,
    analyst_id: Option<&str>,
) -> Result<E2eBootstrapSnapshot, StorageError> {
    let actor = analyst_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(E2E_ADMIN_ANALYST);

    let mut workspaces = channels_repo::list_workspaces(pool).await?;
    for ws in &mut workspaces {
        ws.postgres_url = None;
    }
    let active_workspace = workspaces
        .first()
        .cloned()
        .ok_or_else(|| StorageError::NotFound("No workspace found in seeded DB".into()))?;

    let channels = channels_repo::list_channels(pool, &active_workspace.id, actor).await?;
    let chat_groups = groups_repo::list_chat_groups(pool, &active_workspace.id, actor).await?;
    let queue_items = queue_repo::list_queue_items(pool, &active_workspace.id).await?;
    let personas = channels_repo::list_personas(pool).await?;
    let soc_learnings = knowledge_repo::list_all_learnings(pool).await?;
    let discovered_tenants = knowledge_repo::list_discovered_tenants(pool).await?;
    let forensic_audit_logs = audit_repo::list_audit_logs(pool, 100).await?;
    let admin_rows =
        admin_settings_repo::list_admin_controlled_rows_with_key(pool, Some("default"), None)
            .await?;
    let admin_controlled_settings: Vec<AdminControlledSettingItem> =
        admin_rows.iter().map(|r| r.to_sanitized()).collect();

    let mut alert_threads: BTreeMap<String, Vec<AlertTriageThread>> = BTreeMap::new();
    let mut chat_messages: BTreeMap<String, Vec<ChatMessage>> = BTreeMap::new();

    for ch in &channels {
        let msgs = channels_repo::list_chat_messages(pool, "channel", &ch.id, "main").await?;
        if !msgs.is_empty() {
            chat_messages.insert(format!("channel:{}:main", ch.id), msgs);
        }
    }
    for item in &queue_items {
        let threads = queue_repo::list_triage_threads(pool, &item.id).await?;
        if !threads.is_empty() {
            for th in &threads {
                let msgs =
                    channels_repo::list_chat_messages(pool, "queue", &item.id, &th.id).await?;
                if !msgs.is_empty() {
                    chat_messages.insert(format!("queue:{}:{}", item.id, th.id), msgs);
                }
            }
            alert_threads.insert(item.id.clone(), threads);
        }
    }

    let policy: AIPolicyConfig = audit_repo::get_kv_setting(pool, "ai_policy")
        .await?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let branding: UiBranding = audit_repo::get_kv_setting(pool, "ui_branding")
        .await?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let mut settings: ConnectorSettings = audit_repo::get_kv_setting(pool, "connector_settings")
        .await?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    settings.custom_fields.remove("db_dsn");
    settings.custom_fields.remove("postgres_url");

    let is_admin = rbac_role_specs()
        .into_iter()
        .find(|r| r.analyst_id.eq_ignore_ascii_case(actor))
        .map(|r| r.is_admin)
        .unwrap_or(false);

    let enabled_integrations: Vec<String> =
        soclens_core::integrations::list_enabled_integration_ids(&settings, None)
            .into_iter()
            .map(str::to_string)
            .collect();

    let bootstrap = BootstrapState {
        workspaces,
        active_workspace,
        channels,
        chat_groups,
        queue_items,
        identity: AnalystIdentity {
            analyst_id: actor.to_string(),
            display_name: actor.to_string(),
            source: "pg_session".into(),
        },
        policy,
        preferences: AppPreferences {
            timezone: "UTC".into(),
            ..AppPreferences::default()
        },
        branding,
        settings,
        active_runs: Vec::new(),
        configured_secrets: Vec::new(),
        secret_sources: HashMap::new(),
        db_controlled_count: admin_controlled_settings.len(),
        discovered_tenants,
        enabled_integrations,
        is_admin,
        caller_role: if is_admin { "admin" } else { "analyst" }.into(),
    };

    Ok(E2eBootstrapSnapshot {
        epoch: E2E_SEED_EPOCH_RFC3339.into(),
        bootstrap,
        personas,
        alert_threads,
        chat_messages,
        soc_learnings,
        forensic_audit_logs,
        admin_controlled_settings,
        rbac_roles: rbac_role_specs(),
    })
}
