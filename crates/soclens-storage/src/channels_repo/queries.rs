//! Channel persistence and visibility query operations.

use super::{channel_cols, map_channel_row, normalize_shared_users, share_scope_str};
use crate::groups_repo::{self, get_chat_tool_config};
use crate::{DbPool, StorageError};
use soclens_core::{Channel, ChannelKind, ShareScope};
use sqlx::Row;
use std::collections::HashMap;

pub async fn upsert_channel(pool: &DbPool, ch: &Channel) -> Result<(), StorageError> {
    let kind_str = match ch.kind {
        ChannelKind::HuntChannel => "hunt_channel",
        ChannelKind::PersonaDm => "persona_dm",
        ChannelKind::IncidentChannel => "incident_channel",
    };
    let shared_int = i32::from(ch.share_scope == ShareScope::Team);
    let scope_str = share_scope_str(&ch.share_scope);
    let unread_int = ch.unread_count as i32;
    let sort_order_i = ch.sort_order;
    let is_pinned_int = i32::from(ch.is_pinned);
    let auto_named_int = i32::from(ch.auto_named);
    let title_locked_int = i32::from(ch.title_locked);
    let created = ch.created_at.to_rfc3339();
    let updated = ch.updated_at.to_rfc3339();
    let recipients = if ch.share_scope == ShareScope::Users {
        normalize_shared_users(&ch.shared_with, &ch.owner)
    } else {
        Vec::new()
    };

    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            sqlx::query(
                "INSERT INTO channels (id, workspace_id, slug, name, kind, is_shared, share_scope, group_id, sort_order, is_pinned, auto_named, title_locked, owner, topic, persona_id, unread_count, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
                 ON CONFLICT(id) DO UPDATE SET slug=excluded.slug, name=excluded.name, topic=excluded.topic, is_shared=excluded.is_shared, share_scope=excluded.share_scope, group_id=excluded.group_id, sort_order=excluded.sort_order, is_pinned=excluded.is_pinned, auto_named=excluded.auto_named, title_locked=excluded.title_locked, unread_count=excluded.unread_count, updated_at=excluded.updated_at",
            )
            .bind(&ch.id).bind(&ch.workspace_id).bind(&ch.slug).bind(&ch.name).bind(kind_str)
            .bind(shared_int).bind(scope_str).bind(&ch.group_id).bind(sort_order_i)
            .bind(is_pinned_int).bind(auto_named_int).bind(title_locked_int).bind(&ch.owner).bind(&ch.topic)
            .bind(&ch.persona_id).bind(unread_int).bind(&created).bind(&updated)
            .execute(&mut *tx).await?;
            sqlx::query("DELETE FROM channel_shares WHERE channel_id = ?1")
                .bind(&ch.id)
                .execute(&mut *tx)
                .await?;
            for user in &recipients {
                sqlx::query("INSERT INTO channel_shares (channel_id, analyst_id, granted_by, created_at) VALUES (?1, ?2, ?3, ?4)")
                    .bind(&ch.id).bind(user).bind(&ch.owner).bind(&updated)
                    .execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            sqlx::query(
                "INSERT INTO channels (id, workspace_id, slug, name, kind, is_shared, share_scope, group_id, sort_order, is_pinned, auto_named, title_locked, owner, topic, persona_id, unread_count, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
                 ON CONFLICT(id) DO UPDATE SET slug=EXCLUDED.slug, name=EXCLUDED.name, topic=EXCLUDED.topic, is_shared=EXCLUDED.is_shared, share_scope=EXCLUDED.share_scope, group_id=EXCLUDED.group_id, sort_order=EXCLUDED.sort_order, is_pinned=EXCLUDED.is_pinned, auto_named=EXCLUDED.auto_named, title_locked=EXCLUDED.title_locked, unread_count=EXCLUDED.unread_count, updated_at=EXCLUDED.updated_at",
            )
            .bind(&ch.id).bind(&ch.workspace_id).bind(&ch.slug).bind(&ch.name).bind(kind_str)
            .bind(shared_int).bind(scope_str).bind(&ch.group_id).bind(sort_order_i)
            .bind(is_pinned_int).bind(auto_named_int).bind(title_locked_int).bind(&ch.owner).bind(&ch.topic)
            .bind(&ch.persona_id).bind(unread_int).bind(&created).bind(&updated)
            .execute(&mut *tx).await?;
            sqlx::query("DELETE FROM channel_shares WHERE channel_id = $1")
                .bind(&ch.id)
                .execute(&mut *tx)
                .await?;
            for user in &recipients {
                sqlx::query("INSERT INTO channel_shares (channel_id, analyst_id, granted_by, created_at) VALUES ($1, $2, $3, $4)")
                    .bind(&ch.id).bind(user).bind(&ch.owner).bind(&updated)
                    .execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
    }
    Ok(())
}

pub async fn get_channel(pool: &DbPool, channel_id: &str) -> Result<Option<Channel>, StorageError> {
    let mut ch = match pool {
        DbPool::Sqlite(sq) => {
            let row = sqlx::query(concat!(
                "SELECT ",
                channel_cols!(),
                " FROM channels WHERE id = ?1"
            ))
            .bind(channel_id)
            .fetch_optional(sq)
            .await?;
            row.as_ref().map(map_channel_row).transpose()?
        }
        DbPool::Postgres(pg) => {
            let row = sqlx::query(concat!(
                "SELECT ",
                channel_cols!(),
                " FROM channels WHERE id = $1"
            ))
            .bind(channel_id)
            .fetch_optional(pg)
            .await?;
            row.as_ref().map(map_channel_row).transpose()?
        }
    };
    if let Some(ref mut c) = ch {
        if c.share_scope == ShareScope::Users {
            c.shared_with = load_channel_shares_for_one(pool, &c.id).await?;
        }
        c.tool_config = get_chat_tool_config(pool, "channel", &c.id, "default").await?;
    }
    Ok(ch)
}

async fn load_channel_shares_for_one(
    pool: &DbPool,
    channel_id: &str,
) -> Result<Vec<String>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let rows = sqlx::query("SELECT analyst_id FROM channel_shares WHERE channel_id = ?1 ORDER BY created_at ASC, analyst_id ASC")
                .bind(channel_id).fetch_all(sq).await?;
            rows.iter()
                .map(|r| r.try_get("analyst_id").map_err(Into::into))
                .collect()
        }
        DbPool::Postgres(pg) => {
            let rows = sqlx::query("SELECT analyst_id FROM channel_shares WHERE channel_id = $1 ORDER BY created_at ASC, analyst_id ASC")
                .bind(channel_id).fetch_all(pg).await?;
            rows.iter()
                .map(|r| r.try_get("analyst_id").map_err(Into::into))
                .collect()
        }
    }
}

pub async fn can_access_channel(
    pool: &DbPool,
    channel_id: &str,
    analyst_id: &str,
) -> Result<bool, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => Ok(sqlx::query(
            "SELECT 1 FROM channels WHERE id = ?1 AND (
                share_scope = 'team'
                OR (is_shared = 1 AND share_scope NOT IN ('users', 'private'))
                OR LOWER(TRIM(owner)) = LOWER(TRIM(?2))
                OR (share_scope = 'users' AND EXISTS (
                    SELECT 1 FROM channel_shares cs WHERE cs.channel_id = channels.id AND LOWER(TRIM(cs.analyst_id)) = LOWER(TRIM(?2))
                ))
            ) LIMIT 1",
        )
        .bind(channel_id)
        .bind(analyst_id)
        .fetch_optional(sq)
        .await?
        .is_some()),
        DbPool::Postgres(pg) => Ok(sqlx::query(
            "SELECT 1 FROM channels WHERE id = $1 AND (
                share_scope = 'team'
                OR (is_shared = 1 AND share_scope NOT IN ('users', 'private'))
                OR LOWER(TRIM(owner)) = LOWER(TRIM($2))
                OR (share_scope = 'users' AND EXISTS (
                    SELECT 1 FROM channel_shares cs WHERE cs.channel_id = channels.id AND LOWER(TRIM(cs.analyst_id)) = LOWER(TRIM($2))
                ))
            ) LIMIT 1",
        )
        .bind(channel_id)
        .bind(analyst_id)
        .fetch_optional(pg)
        .await?
        .is_some()),
    }
}

pub async fn list_channels(
    pool: &DbPool,
    workspace_id: &str,
    analyst_id: &str,
) -> Result<Vec<Channel>, StorageError> {
    let mut channels: Vec<Channel> = match pool {
        DbPool::Sqlite(sq) => sqlx::query(concat!(
            "SELECT ",
            channel_cols!(),
            " FROM channels WHERE workspace_id = ?1 AND (
                share_scope = 'team'
                OR (is_shared = 1 AND share_scope NOT IN ('users', 'private'))
                OR LOWER(TRIM(owner)) = LOWER(TRIM(?2))
                OR (share_scope = 'users' AND EXISTS (
                    SELECT 1 FROM channel_shares cs WHERE cs.channel_id = channels.id AND LOWER(TRIM(cs.analyst_id)) = LOWER(TRIM(?2))
                ))
            ) ORDER BY is_pinned DESC, sort_order ASC, updated_at DESC, created_at ASC"
        ))
        .bind(workspace_id)
        .bind(analyst_id)
        .fetch_all(sq)
        .await?
        .iter()
        .map(map_channel_row)
        .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(pg) => sqlx::query(concat!(
            "SELECT ",
            channel_cols!(),
            " FROM channels WHERE workspace_id = $1 AND (
                share_scope = 'team'
                OR (is_shared = 1 AND share_scope NOT IN ('users', 'private'))
                OR LOWER(TRIM(owner)) = LOWER(TRIM($2))
                OR (share_scope = 'users' AND EXISTS (
                    SELECT 1 FROM channel_shares cs WHERE cs.channel_id = channels.id AND LOWER(TRIM(cs.analyst_id)) = LOWER(TRIM($2))
                ))
            ) ORDER BY is_pinned DESC, sort_order ASC, updated_at DESC, created_at ASC"
        ))
        .bind(workspace_id)
        .bind(analyst_id)
        .fetch_all(pg)
        .await?
        .iter()
        .map(map_channel_row)
        .collect::<Result<Vec<_>, _>>()?,
    };
    if channels.is_empty() {
        return Ok(channels);
    }

    let mut shares_map: HashMap<String, Vec<String>> = HashMap::new();
    let share_pairs: Vec<(String, String)> = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT cs.channel_id, cs.analyst_id FROM channel_shares cs
             INNER JOIN channels c ON c.id = cs.channel_id
             WHERE c.workspace_id = ?1 ORDER BY cs.created_at ASC, cs.analyst_id ASC",
        )
        .bind(workspace_id)
        .fetch_all(sq)
        .await?
        .into_iter()
        .map(|r| Ok((r.try_get("channel_id")?, r.try_get("analyst_id")?)))
        .collect::<Result<Vec<_>, sqlx::Error>>()?,
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT cs.channel_id, cs.analyst_id FROM channel_shares cs
             INNER JOIN channels c ON c.id = cs.channel_id
             WHERE c.workspace_id = $1 ORDER BY cs.created_at ASC, cs.analyst_id ASC",
        )
        .bind(workspace_id)
        .fetch_all(pg)
        .await?
        .into_iter()
        .map(|r| Ok((r.try_get("channel_id")?, r.try_get("analyst_id")?)))
        .collect::<Result<Vec<_>, sqlx::Error>>()?,
    };
    for (cid, uid) in share_pairs {
        shares_map.entry(cid).or_default().push(uid);
    }
    let mut tools_map = groups_repo::load_channel_tool_configs_map(pool).await?;
    for ch in &mut channels {
        if ch.share_scope == ShareScope::Users {
            ch.shared_with = shares_map.remove(&ch.id).unwrap_or_default();
        }
        if let Some(cfg) = tools_map.remove(&ch.id) {
            ch.tool_config = cfg;
        }
    }
    Ok(channels)
}
