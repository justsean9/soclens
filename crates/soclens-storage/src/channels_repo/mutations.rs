//! Channel lifecycle mutations (rename, delete, duplicate, clear, pin, unread).

use super::{
    authorize_channel_management, can_access_channel, get_channel, list_chat_messages,
    share_scope_str, slugify_channel_name,
};
use crate::{DbPool, StorageError};
use chrono::Utc;
use soclens_core::{Channel, ChannelKind, ChatToolConfig, ShareScope};
use uuid::Uuid;

/// Rename a channel with explicit caller admin status.
///
/// Requires channel ownership or `is_admin == true`; `"system"`-owned channels
/// strictly require `is_admin == true`.
pub async fn rename_channel_as(
    pool: &DbPool,
    channel_id: &str,
    actor_id: &str,
    is_admin: bool,
    name: &str,
) -> Result<Channel, StorageError> {
    let ch = get_channel(pool, channel_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Channel `{channel_id}` not found.")))?;
    authorize_channel_management(&ch, actor_id, is_admin, "rename")?;
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(StorageError::Validation(
            "Channel name cannot be empty.".into(),
        ));
    }
    let slug = slugify_channel_name(trimmed);
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE channels SET name = ?1, slug = ?2, auto_named = 0, title_locked = 1, updated_at = ?3 WHERE id = ?4")
                .bind(trimmed).bind(&slug).bind(&now).bind(channel_id).execute(sq).await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE channels SET name = $1, slug = $2, auto_named = 0, title_locked = 1, updated_at = $3 WHERE id = $4")
                .bind(trimmed).bind(&slug).bind(&now).bind(channel_id).execute(pg).await?;
        }
    }
    get_channel(pool, channel_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Channel `{channel_id}` not found.")))
}

/// Rename a channel as a standard (non-admin) analyst.
/// Fails closed for `"system"`-owned or another owner's channels.
pub async fn rename_channel(
    pool: &DbPool,
    channel_id: &str,
    actor_id: &str,
    name: &str,
) -> Result<Channel, StorageError> {
    rename_channel_as(pool, channel_id, actor_id, false, name).await
}

pub async fn auto_update_channel_name(
    pool: &DbPool,
    channel_id: &str,
    name: &str,
    slug: &str,
) -> Result<bool, StorageError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let now = Utc::now().to_rfc3339();
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "UPDATE channels SET name = ?1, slug = ?2, auto_named = 1, updated_at = ?3
             WHERE id = ?4 AND auto_named = 0 AND title_locked = 0 AND LOWER(TRIM(owner)) <> 'system'",
        )
        .bind(trimmed).bind(slug).bind(&now).bind(channel_id).execute(sq).await?.rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "UPDATE channels SET name = $1, slug = $2, auto_named = 1, updated_at = $3
             WHERE id = $4 AND auto_named = 0 AND title_locked = 0 AND LOWER(TRIM(owner)) <> 'system'",
        )
        .bind(trimmed).bind(slug).bind(&now).bind(channel_id).execute(pg).await?.rows_affected(),
    };
    Ok(affected > 0)
}

/// Delete a channel with explicit caller admin status.
///
/// `"system"`-owned channels strictly require `is_admin == true`.
pub async fn delete_channel_as(
    pool: &DbPool,
    channel_id: &str,
    actor_id: &str,
    is_admin: bool,
) -> Result<(), StorageError> {
    let ch = get_channel(pool, channel_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Channel `{channel_id}` not found.")))?;
    authorize_channel_management(&ch, actor_id, is_admin, "delete")?;
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            for sql in [
                "DELETE FROM chat_messages WHERE scope_type = 'channel' AND scope_id = ?1",
                "DELETE FROM chat_context_checkpoints WHERE scope_type = 'channel' AND scope_id = ?1",
                "DELETE FROM chat_live_states WHERE scope_type = 'channel' AND scope_id = ?1",
                "DELETE FROM chat_tool_configs WHERE scope_type = 'channel' AND scope_id = ?1",
                "DELETE FROM channel_shares WHERE channel_id = ?1",
                "DELETE FROM channels WHERE id = ?1",
            ] {
                sqlx::query(sql).bind(channel_id).execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            for sql in [
                "DELETE FROM chat_messages WHERE scope_type = 'channel' AND scope_id = $1",
                "DELETE FROM chat_context_checkpoints WHERE scope_type = 'channel' AND scope_id = $1",
                "DELETE FROM chat_live_states WHERE scope_type = 'channel' AND scope_id = $1",
                "DELETE FROM chat_tool_configs WHERE scope_type = 'channel' AND scope_id = $1",
                "DELETE FROM channel_shares WHERE channel_id = $1",
                "DELETE FROM channels WHERE id = $1",
            ] {
                sqlx::query(sql).bind(channel_id).execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
    }
    Ok(())
}

/// Delete a channel as a standard (non-admin) analyst.
/// Fails closed for `"system"`-owned channels.
pub async fn delete_channel(
    pool: &DbPool,
    channel_id: &str,
    actor_id: &str,
) -> Result<(), StorageError> {
    delete_channel_as(pool, channel_id, actor_id, false).await
}

/// Clear all messages in a channel with explicit caller admin status.
///
/// Requires channel ownership or `is_admin == true`; `"system"`-owned channels
/// strictly require `is_admin == true`.
pub async fn clear_channel_messages_as(
    pool: &DbPool,
    channel_id: &str,
    actor_id: &str,
    is_admin: bool,
) -> Result<(), StorageError> {
    let ch = get_channel(pool, channel_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Channel `{channel_id}` not found.")))?;
    authorize_channel_management(&ch, actor_id, is_admin, "clear messages in")?;
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            sqlx::query("DELETE FROM chat_messages WHERE scope_type = 'channel' AND scope_id = ?1")
                .bind(channel_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "DELETE FROM chat_context_checkpoints WHERE scope_type = 'channel' AND scope_id = ?1",
            )
            .bind(channel_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "DELETE FROM chat_live_states WHERE scope_type = 'channel' AND scope_id = ?1",
            )
            .bind(channel_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            sqlx::query("DELETE FROM chat_messages WHERE scope_type = 'channel' AND scope_id = $1")
                .bind(channel_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "DELETE FROM chat_context_checkpoints WHERE scope_type = 'channel' AND scope_id = $1",
            )
            .bind(channel_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "DELETE FROM chat_live_states WHERE scope_type = 'channel' AND scope_id = $1",
            )
            .bind(channel_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
    }
    Ok(())
}

/// Clear messages in a channel as a standard (non-admin) analyst.
/// Fails closed for `"system"`-owned or another owner's channels.
pub async fn clear_channel_messages(
    pool: &DbPool,
    channel_id: &str,
    actor_id: &str,
) -> Result<(), StorageError> {
    clear_channel_messages_as(pool, channel_id, actor_id, false).await
}

pub async fn duplicate_channel(
    pool: &DbPool,
    channel_id: &str,
    actor_id: &str,
) -> Result<Channel, StorageError> {
    let orig = get_channel(pool, channel_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Channel `{channel_id}` not found.")))?;
    if !can_access_channel(pool, channel_id, actor_id).await? {
        return Err(StorageError::Forbidden(
            "Permission denied for duplicating channel.".into(),
        ));
    }
    let now = Utc::now();
    let copy_name = format!("{} (Copy)", orig.name);
    let copy_channel = Channel {
        id: format!("ch_{}", Uuid::new_v4().simple()),
        workspace_id: orig.workspace_id,
        slug: slugify_channel_name(&copy_name),
        name: copy_name,
        kind: orig.kind,
        is_shared: false,
        share_scope: ShareScope::Private,
        shared_with: Vec::new(),
        group_id: None,
        sort_order: orig.sort_order,
        is_pinned: false,
        auto_named: orig.auto_named,
        title_locked: true,
        tool_config: orig.tool_config.clone(),
        owner: actor_id.to_string(),
        topic: orig.topic,
        persona_id: orig.persona_id,
        unread_count: 0,
        created_at: now,
        updated_at: now,
    };
    let messages = list_chat_messages(pool, "channel", channel_id, "default").await?;
    let now_s = now.to_rfc3339();
    let kind_s = match copy_channel.kind {
        ChannelKind::HuntChannel => "hunt_channel",
        ChannelKind::PersonaDm => "persona_dm",
        ChannelKind::IncidentChannel => "incident_channel",
    };
    let share_scope_s = share_scope_str(&copy_channel.share_scope);
    let has_custom_cfg = copy_channel.tool_config != ChatToolConfig::default();
    let cfg_json = if has_custom_cfg {
        Some(serde_json::to_string(&copy_channel.tool_config)?)
    } else {
        None
    };

    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            sqlx::query(
                "INSERT INTO channels (id, workspace_id, slug, name, kind, is_shared, share_scope, group_id, sort_order, is_pinned, auto_named, title_locked, owner, topic, persona_id, unread_count, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            )
            .bind(&copy_channel.id)
            .bind(&copy_channel.workspace_id)
            .bind(&copy_channel.slug)
            .bind(&copy_channel.name)
            .bind(kind_s)
            .bind(i32::from(copy_channel.is_shared))
            .bind(share_scope_s)
            .bind(&copy_channel.group_id)
            .bind(copy_channel.sort_order)
            .bind(i32::from(copy_channel.is_pinned))
            .bind(i32::from(copy_channel.auto_named))
            .bind(i32::from(copy_channel.title_locked))
            .bind(&copy_channel.owner)
            .bind(&copy_channel.topic)
            .bind(&copy_channel.persona_id)
            .bind(copy_channel.unread_count as i32)
            .bind(&now_s)
            .bind(&now_s)
            .execute(&mut *tx)
            .await?;
            if let Some(ref cfg) = cfg_json {
                sqlx::query(
                    "INSERT INTO chat_tool_configs (scope_type, scope_id, sub_id, config_json, updated_by, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(scope_type, scope_id, sub_id) DO UPDATE SET config_json=excluded.config_json, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                )
                .bind("channel")
                .bind(&copy_channel.id)
                .bind("default")
                .bind(cfg)
                .bind(actor_id)
                .bind(&now_s)
                .execute(&mut *tx)
                .await?;
            }
            for mut msg in messages {
                msg.id = format!("msg_{}", Uuid::new_v4().simple());
                msg.scope_id = copy_channel.id.clone();
                let thinking_json = serde_json::to_string(&msg.thinking_steps)?;
                let tools_json = serde_json::to_string(&msg.tool_calls)?;
                let findings_json = serde_json::to_string(&msg.matched_findings)?;
                let sigma_json = msg
                    .sigma_card
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?;
                let proposal_json = msg
                    .learning_proposal
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?;
                let msg_created = msg.created_at.to_rfc3339();
                sqlx::query(
                    "INSERT INTO chat_messages (id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, sigma_card_json, learning_proposal_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                )
                .bind(&msg.id)
                .bind(&msg.scope_type)
                .bind(&msg.scope_id)
                .bind(&msg.sub_id)
                .bind(soclens_core::normalize_chat_tenant_id(&msg.tenant_id))
                .bind(&msg.role)
                .bind(&msg.author)
                .bind(&msg.content)
                .bind(&thinking_json)
                .bind(&tools_json)
                .bind(&findings_json)
                .bind(&sigma_json)
                .bind(&proposal_json)
                .bind(&msg_created)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            sqlx::query(
                "INSERT INTO channels (id, workspace_id, slug, name, kind, is_shared, share_scope, group_id, sort_order, is_pinned, auto_named, title_locked, owner, topic, persona_id, unread_count, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)",
            )
            .bind(&copy_channel.id)
            .bind(&copy_channel.workspace_id)
            .bind(&copy_channel.slug)
            .bind(&copy_channel.name)
            .bind(kind_s)
            .bind(i32::from(copy_channel.is_shared))
            .bind(share_scope_s)
            .bind(&copy_channel.group_id)
            .bind(copy_channel.sort_order)
            .bind(i32::from(copy_channel.is_pinned))
            .bind(i32::from(copy_channel.auto_named))
            .bind(i32::from(copy_channel.title_locked))
            .bind(&copy_channel.owner)
            .bind(&copy_channel.topic)
            .bind(&copy_channel.persona_id)
            .bind(copy_channel.unread_count as i32)
            .bind(&now_s)
            .bind(&now_s)
            .execute(&mut *tx)
            .await?;
            if let Some(ref cfg) = cfg_json {
                sqlx::query(
                    "INSERT INTO chat_tool_configs (scope_type, scope_id, sub_id, config_json, updated_by, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT(scope_type, scope_id, sub_id) DO UPDATE SET config_json=EXCLUDED.config_json, updated_by=EXCLUDED.updated_by, updated_at=EXCLUDED.updated_at",
                )
                .bind("channel")
                .bind(&copy_channel.id)
                .bind("default")
                .bind(cfg)
                .bind(actor_id)
                .bind(&now_s)
                .execute(&mut *tx)
                .await?;
            }
            for mut msg in messages {
                msg.id = format!("msg_{}", Uuid::new_v4().simple());
                msg.scope_id = copy_channel.id.clone();
                let thinking_json = serde_json::to_string(&msg.thinking_steps)?;
                let tools_json = serde_json::to_string(&msg.tool_calls)?;
                let findings_json = serde_json::to_string(&msg.matched_findings)?;
                let sigma_json = msg
                    .sigma_card
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?;
                let proposal_json = msg
                    .learning_proposal
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?;
                let msg_created = msg.created_at.to_rfc3339();
                sqlx::query(
                    "INSERT INTO chat_messages (id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, sigma_card_json, learning_proposal_json, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
                )
                .bind(&msg.id)
                .bind(&msg.scope_type)
                .bind(&msg.scope_id)
                .bind(&msg.sub_id)
                .bind(soclens_core::normalize_chat_tenant_id(&msg.tenant_id))
                .bind(&msg.role)
                .bind(&msg.author)
                .bind(&msg.content)
                .bind(&thinking_json)
                .bind(&tools_json)
                .bind(&findings_json)
                .bind(&sigma_json)
                .bind(&proposal_json)
                .bind(&msg_created)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
    }
    Ok(copy_channel)
}

pub async fn set_channel_pinned(
    pool: &DbPool,
    channel_id: &str,
    actor_id: &str,
    pinned: bool,
) -> Result<Channel, StorageError> {
    if get_channel(pool, channel_id).await?.is_none() {
        return Err(StorageError::NotFound(format!(
            "Channel `{channel_id}` not found."
        )));
    }
    if !can_access_channel(pool, channel_id, actor_id).await? {
        return Err(StorageError::Forbidden(
            "Permission denied for pinning channel.".into(),
        ));
    }
    let pinned_i = i32::from(pinned);
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query("UPDATE channels SET is_pinned = ?1, updated_at = ?2 WHERE id = ?3")
                .bind(pinned_i)
                .bind(&now)
                .bind(channel_id)
                .execute(sq)
                .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query("UPDATE channels SET is_pinned = $1, updated_at = $2 WHERE id = $3")
                .bind(pinned_i)
                .bind(&now)
                .bind(channel_id)
                .execute(pg)
                .await?;
        }
    }
    get_channel(pool, channel_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Channel `{channel_id}` not found.")))
}

pub async fn increment_channel_unread(pool: &DbPool, channel_id: &str) -> Result<(), StorageError> {
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "UPDATE channels SET unread_count = unread_count + 1, updated_at = ?1 WHERE id = ?2",
            )
            .bind(&now)
            .bind(channel_id)
            .execute(sq)
            .await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "UPDATE channels SET unread_count = unread_count + 1, updated_at = $1 WHERE id = $2",
            )
            .bind(&now)
            .bind(channel_id)
            .execute(pg)
            .await?;
        }
    }
    Ok(())
}

pub async fn mark_channel_read(pool: &DbPool, channel_id: &str) -> Result<Channel, StorageError> {
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query("UPDATE channels SET unread_count = 0 WHERE id = ?1")
            .bind(channel_id)
            .execute(sq)
            .await?
            .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query("UPDATE channels SET unread_count = 0 WHERE id = $1")
            .bind(channel_id)
            .execute(pg)
            .await?
            .rows_affected(),
    };
    if affected == 0 {
        return Err(StorageError::NotFound(format!(
            "Channel `{channel_id}` not found."
        )));
    }
    get_channel(pool, channel_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Channel `{channel_id}` not found.")))
}
