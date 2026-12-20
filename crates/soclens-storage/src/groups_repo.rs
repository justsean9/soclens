use crate::{channels_repo, DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::{Channel, ChatGroup, ChatToolConfig, ShareScope};
use sqlx::Row;
use std::collections::{HashMap, HashSet};

macro_rules! group_cols {
    () => {
        "id, workspace_id, name, color, owner, is_shared, sort_order, is_collapsed, created_at, updated_at"
    };
}

fn parse_dt(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn map_group_row<R: Row>(r: &R) -> Result<ChatGroup, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let is_shared_i: i32 = r.try_get("is_shared")?;
    let is_collapsed_i: i32 = r.try_get("is_collapsed")?;
    let created_s: String = r.try_get("created_at")?;
    let updated_s: String = r.try_get("updated_at")?;
    Ok(ChatGroup {
        id: r.try_get("id")?,
        workspace_id: r.try_get("workspace_id")?,
        name: r.try_get("name")?,
        color: r.try_get("color")?,
        owner: r.try_get("owner")?,
        is_shared: is_shared_i != 0,
        sort_order: r.try_get("sort_order")?,
        is_collapsed: is_collapsed_i != 0,
        created_at: parse_dt(&created_s),
        updated_at: parse_dt(&updated_s),
    })
}

pub async fn list_chat_groups(
    pool: &DbPool,
    workspace_id: &str,
    analyst_id: &str,
) -> Result<Vec<ChatGroup>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(concat!(
            "SELECT ",
            group_cols!(),
            " FROM chat_groups
             WHERE workspace_id = ?1 AND (is_shared = 1 OR LOWER(TRIM(owner)) = LOWER(TRIM(?2)))
             ORDER BY sort_order ASC, created_at ASC"
        ))
        .bind(workspace_id)
        .bind(analyst_id)
        .fetch_all(sq)
        .await?
        .iter()
        .map(map_group_row)
        .collect(),
        DbPool::Postgres(pg) => sqlx::query(concat!(
            "SELECT ",
            group_cols!(),
            " FROM chat_groups
             WHERE workspace_id = $1 AND (is_shared = 1 OR LOWER(TRIM(owner)) = LOWER(TRIM($2)))
             ORDER BY sort_order ASC, created_at ASC"
        ))
        .bind(workspace_id)
        .bind(analyst_id)
        .fetch_all(pg)
        .await?
        .iter()
        .map(map_group_row)
        .collect(),
    }
}

pub async fn get_chat_group(
    pool: &DbPool,
    group_id: &str,
) -> Result<Option<ChatGroup>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let row = sqlx::query(concat!(
                "SELECT ",
                group_cols!(),
                " FROM chat_groups WHERE id = ?1"
            ))
            .bind(group_id)
            .fetch_optional(sq)
            .await?;
            row.as_ref().map(map_group_row).transpose()
        }
        DbPool::Postgres(pg) => {
            let row = sqlx::query(concat!(
                "SELECT ",
                group_cols!(),
                " FROM chat_groups WHERE id = $1"
            ))
            .bind(group_id)
            .fetch_optional(pg)
            .await?;
            row.as_ref().map(map_group_row).transpose()
        }
    }
}

pub async fn create_or_update_chat_group(
    pool: &DbPool,
    group: &ChatGroup,
) -> Result<ChatGroup, StorageError> {
    let trimmed_name = group.name.trim();
    if trimmed_name.is_empty() {
        return Err(StorageError::Validation(
            "Group name cannot be empty.".into(),
        ));
    }
    if trimmed_name.chars().count() > 80 {
        return Err(StorageError::Validation(
            "Group name must be 80 characters or fewer.".into(),
        ));
    }
    let normalized = ChatGroup {
        id: group.id.clone(),
        workspace_id: group.workspace_id.clone(),
        name: trimmed_name.to_string(),
        color: group.color.trim().to_string(),
        owner: group.owner.clone(),
        is_shared: group.is_shared,
        sort_order: group.sort_order,
        is_collapsed: group.is_collapsed,
        created_at: group.created_at,
        updated_at: group.updated_at,
    };
    let shared_i = i32::from(normalized.is_shared);
    let collapsed_i = i32::from(normalized.is_collapsed);
    let created = normalized.created_at.to_rfc3339();
    let updated = normalized.updated_at.to_rfc3339();

    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO chat_groups (id, workspace_id, name, color, owner, is_shared, sort_order, is_collapsed, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(id) DO UPDATE SET name=excluded.name, color=excluded.color, is_shared=excluded.is_shared, sort_order=excluded.sort_order, is_collapsed=excluded.is_collapsed, updated_at=excluded.updated_at",
            )
            .bind(&normalized.id)
            .bind(&normalized.workspace_id)
            .bind(&normalized.name)
            .bind(&normalized.color)
            .bind(&normalized.owner)
            .bind(shared_i)
            .bind(normalized.sort_order)
            .bind(collapsed_i)
            .bind(&created)
            .bind(&updated)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO chat_groups (id, workspace_id, name, color, owner, is_shared, sort_order, is_collapsed, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                 ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name, color=EXCLUDED.color, is_shared=EXCLUDED.is_shared, sort_order=EXCLUDED.sort_order, is_collapsed=EXCLUDED.is_collapsed, updated_at=EXCLUDED.updated_at",
            )
            .bind(&normalized.id)
            .bind(&normalized.workspace_id)
            .bind(&normalized.name)
            .bind(&normalized.color)
            .bind(&normalized.owner)
            .bind(shared_i)
            .bind(normalized.sort_order)
            .bind(collapsed_i)
            .bind(&created)
            .bind(&updated)
            .execute(pg)
            .await?;
        }
    }
    Ok(normalized)
}

/// Delete a chat group with explicit caller admin status.
///
/// Requires group ownership or `is_admin == true`; `"system"`-owned groups
/// strictly require `is_admin == true` regardless of `actor_id`.
pub async fn delete_chat_group_as(
    pool: &DbPool,
    group_id: &str,
    actor_id: &str,
    is_admin: bool,
) -> Result<(), StorageError> {
    let group = get_chat_group(pool, group_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Chat group `{group_id}` not found.")))?;
    channels_repo::authorize_owned_resource(
        &group.owner,
        actor_id,
        is_admin,
        "chat group",
        "delete",
    )?;

    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            sqlx::query("UPDATE channels SET group_id = NULL, updated_at = ?1 WHERE group_id = ?2")
                .bind(&now)
                .bind(group_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM chat_groups WHERE id = ?1")
                .bind(group_id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            sqlx::query("UPDATE channels SET group_id = NULL, updated_at = $1 WHERE group_id = $2")
                .bind(&now)
                .bind(group_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM chat_groups WHERE id = $1")
                .bind(group_id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
    }
    Ok(())
}

/// Delete a chat group as a standard (non-admin) analyst.
/// Fails closed for `"system"`-owned or another owner's groups.
pub async fn delete_chat_group(
    pool: &DbPool,
    group_id: &str,
    actor_id: &str,
) -> Result<(), StorageError> {
    delete_chat_group_as(pool, group_id, actor_id, false).await
}

pub async fn assign_channel_group(
    pool: &DbPool,
    channel_id: &str,
    group_id: Option<String>,
    actor_id: &str,
) -> Result<Channel, StorageError> {
    let channel = channels_repo::get_channel(pool, channel_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Channel `{channel_id}` not found.")))?;
    if !channels_repo::can_access_channel(pool, channel_id, actor_id).await? {
        return Err(StorageError::Forbidden(
            "Permission denied for channel group assignment.".into(),
        ));
    }

    let normalized_group_id = group_id
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty());

    if let Some(ref gid) = normalized_group_id {
        let group = get_chat_group(pool, gid)
            .await?
            .ok_or_else(|| StorageError::NotFound(format!("Chat group `{gid}` not found.")))?;
        if !group.is_shared {
            let actor = actor_id.trim();
            let valid_private = group.owner.trim().eq_ignore_ascii_case(actor)
                && channel.owner.trim().eq_ignore_ascii_case(actor)
                && channel.share_scope == ShareScope::Private;
            if !valid_private {
                return Err(StorageError::Forbidden(
                    "Private groups may only contain private channels owned by you.".into(),
                ));
            }
        }
    }

    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE channels SET group_id = ?1, updated_at = ?2 WHERE id = ?3")
                .bind(&normalized_group_id)
                .bind(&now)
                .bind(channel_id)
                .execute(sq)
                .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE channels SET group_id = $1, updated_at = $2 WHERE id = $3")
                .bind(&normalized_group_id)
                .bind(&now)
                .bind(channel_id)
                .execute(pg)
                .await?;
        }
    }

    channels_repo::get_channel(pool, channel_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Channel `{channel_id}` not found.")))
}

pub async fn set_group_collapsed(
    pool: &DbPool,
    group_id: &str,
    collapsed: bool,
) -> Result<(), StorageError> {
    let val = i32::from(collapsed);
    let now = Utc::now().to_rfc3339();
    let affected = match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE chat_groups SET is_collapsed = ?1, updated_at = ?2 WHERE id = ?3")
                .bind(val)
                .bind(&now)
                .bind(group_id)
                .execute(sq)
                .await?
                .rows_affected()
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE chat_groups SET is_collapsed = $1, updated_at = $2 WHERE id = $3")
                .bind(val)
                .bind(&now)
                .bind(group_id)
                .execute(pg)
                .await?
                .rows_affected()
        }
    };
    if affected == 0 {
        return Err(StorageError::NotFound(format!(
            "Chat group `{group_id}` not found."
        )));
    }
    Ok(())
}

fn normalize_tool_list(tools: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for t in tools {
        let trimmed = t.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub async fn get_chat_tool_config(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
) -> Result<ChatToolConfig, StorageError> {
    let raw_opt: Option<String> = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT config_json FROM chat_tool_configs WHERE scope_type = ?1 AND scope_id = ?2 AND sub_id = ?3",
        )
        .bind(scope_type)
        .bind(scope_id)
        .bind(sub_id)
        .fetch_optional(sq)
        .await?
        .map(|r| r.try_get("config_json"))
        .transpose()?,
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT config_json FROM chat_tool_configs WHERE scope_type = $1 AND scope_id = $2 AND sub_id = $3",
        )
        .bind(scope_type)
        .bind(scope_id)
        .bind(sub_id)
        .fetch_optional(pg)
        .await?
        .map(|r| r.try_get("config_json"))
        .transpose()?,
    };
    match raw_opt {
        Some(raw) => Ok(serde_json::from_str::<ChatToolConfig>(&raw)?),
        None => Ok(ChatToolConfig::default()),
    }
}

pub async fn load_channel_tool_configs_map(
    pool: &DbPool,
) -> Result<HashMap<String, ChatToolConfig>, StorageError> {
    let sql = "SELECT scope_id, config_json FROM chat_tool_configs WHERE scope_type = 'channel'";
    let pairs: Vec<(String, String)> = match pool {
        DbPool::Sqlite(sq) => sqlx::query(sql)
            .fetch_all(sq)
            .await?
            .into_iter()
            .map(|r| Ok((r.try_get("scope_id")?, r.try_get("config_json")?)))
            .collect::<Result<Vec<_>, sqlx::Error>>()?,
        DbPool::Postgres(pg) => sqlx::query(sql)
            .fetch_all(pg)
            .await?
            .into_iter()
            .map(|r| Ok((r.try_get("scope_id")?, r.try_get("config_json")?)))
            .collect::<Result<Vec<_>, sqlx::Error>>()?,
    };
    let mut map = HashMap::new();
    for (sid, raw) in pairs {
        if let Ok(cfg) = serde_json::from_str::<ChatToolConfig>(&raw) {
            map.insert(sid, cfg);
        }
    }
    Ok(map)
}

pub async fn upsert_chat_tool_config(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
    config: &ChatToolConfig,
    analyst_id: &str,
) -> Result<ChatToolConfig, StorageError> {
    let mode = config.mode.trim().to_ascii_lowercase();
    if mode != "all" && mode != "custom" {
        return Err(StorageError::Validation(format!(
            "Invalid per-chat tool mode `{}`; expected `all` or `custom`.",
            config.mode
        )));
    }
    let normalized = ChatToolConfig {
        tools_enabled: config.tools_enabled,
        mode,
        enabled_tools: normalize_tool_list(&config.enabled_tools),
        disabled_tools: normalize_tool_list(&config.disabled_tools),
    };
    let json = serde_json::to_string(&normalized)?;
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO chat_tool_configs (scope_type, scope_id, sub_id, config_json, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(scope_type, scope_id, sub_id) DO UPDATE SET config_json=excluded.config_json, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
            )
            .bind(scope_type)
            .bind(scope_id)
            .bind(sub_id)
            .bind(&json)
            .bind(analyst_id)
            .bind(&now)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO chat_tool_configs (scope_type, scope_id, sub_id, config_json, updated_by, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT(scope_type, scope_id, sub_id) DO UPDATE SET config_json=EXCLUDED.config_json, updated_by=EXCLUDED.updated_by, updated_at=EXCLUDED.updated_at",
            )
            .bind(scope_type)
            .bind(scope_id)
            .bind(sub_id)
            .bind(&json)
            .bind(analyst_id)
            .bind(&now)
            .execute(pg)
            .await?;
        }
    }
    Ok(normalized)
}

pub async fn list_known_analysts(
    pool: &DbPool,
    current_analyst_id: &str,
) -> Result<Vec<String>, StorageError> {
    let sql = "SELECT DISTINCT val FROM (
        SELECT owner AS val FROM channels
        UNION
        SELECT analyst_id AS val FROM channel_shares
        UNION
        SELECT assignee AS val FROM queue_items
        UNION
        SELECT created_by AS val FROM alert_triage_threads
        UNION
        SELECT updated_by AS val FROM chat_tool_configs
        UNION
        SELECT actor AS val FROM forensic_audit_logs
    ) t WHERE val IS NOT NULL AND TRIM(val) <> ''";
    let mut raw_values: Vec<String> = match pool {
        DbPool::Sqlite(sq) => sqlx::query(sql)
            .fetch_all(sq)
            .await?
            .iter()
            .filter_map(|r| r.try_get::<String, _>("val").ok())
            .collect(),
        DbPool::Postgres(pg) => sqlx::query(sql)
            .fetch_all(pg)
            .await?
            .iter()
            .filter_map(|r| r.try_get::<String, _>("val").ok())
            .collect(),
    };

    // Include analysts with saved personal credentials (ignoring missing-table errors gracefully).
    let creds_sql = "SELECT DISTINCT analyst_id FROM user_credentials WHERE analyst_id IS NOT NULL AND TRIM(analyst_id) <> ''";
    let cred_rows: Vec<String> = match pool {
        DbPool::Sqlite(sq) => sqlx::query(creds_sql)
            .fetch_all(sq)
            .await
            .unwrap_or_default()
            .iter()
            .filter_map(|r| r.try_get::<String, _>("analyst_id").ok())
            .collect(),
        DbPool::Postgres(pg) => sqlx::query(creds_sql)
            .fetch_all(pg)
            .await
            .unwrap_or_default()
            .iter()
            .filter_map(|r| r.try_get::<String, _>("analyst_id").ok())
            .collect(),
    };
    raw_values.extend(cred_rows);

    // Include analysts from admin allowlist settings (soclens_admin_analysts, soclens_tier2_analysts).
    let allowlist_sql = "SELECT value_text FROM admin_controlled_settings WHERE LOWER(TRIM(setting_key)) IN ('soclens_admin_analysts', 'soclens_tier2_analysts')";
    let allowlist_rows: Vec<String> = match pool {
        DbPool::Sqlite(sq) => sqlx::query(allowlist_sql)
            .fetch_all(sq)
            .await
            .unwrap_or_default()
            .iter()
            .filter_map(|r| r.try_get::<String, _>("value_text").ok())
            .collect(),
        DbPool::Postgres(pg) => sqlx::query(allowlist_sql)
            .fetch_all(pg)
            .await
            .unwrap_or_default()
            .iter()
            .filter_map(|r| r.try_get::<String, _>("value_text").ok())
            .collect(),
    };
    for raw_list in allowlist_rows {
        for entry in raw_list.split([',', ';', '\n', '\r']) {
            let trimmed = entry.trim();
            if !trimmed.is_empty() {
                raw_values.push(trimmed.to_string());
            }
        }
    }

    // On Postgres, include login roles (ignoring permission errors gracefully).
    if let DbPool::Postgres(pg) = pool {
        let pg_roles_sql = "SELECT rolname::text AS val FROM pg_roles WHERE rolcanlogin = true AND rolname NOT LIKE 'pg_%' AND rolname <> 'postgres'";
        if let Ok(rows) = sqlx::query(pg_roles_sql).fetch_all(pg).await {
            for r in rows {
                if let Ok(val) = r.try_get::<String, _>("val") {
                    raw_values.push(val);
                }
            }
        }
    }

    if !current_analyst_id.trim().is_empty() {
        raw_values.push(current_analyst_id.trim().to_string());
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for val in raw_values {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower == "system"
            || lower == "soclens ai"
            || lower.starts_with("pg_")
            || !seen.insert(lower)
        {
            continue;
        }
        out.push(trimmed.to_string());
    }
    out.sort_by_key(|a| a.to_ascii_lowercase());
    Ok(out)
}
