//! Channel sharing and visibility policy mutations with fail-closed RBAC.

use super::{authorize_channel_management, get_channel, normalize_shared_users, share_scope_str};
use crate::{DbPool, StorageError};
use chrono::Utc;
use soclens_core::{Channel, ShareScope};

/// Update sharing policy on a channel with explicit caller admin status.
///
/// `"system"`-owned channels strictly require `is_admin == true`.
pub async fn update_channel_sharing_as(
    pool: &DbPool,
    channel_id: &str,
    actor_id: &str,
    is_admin: bool,
    share_scope: ShareScope,
    shared_with: Vec<String>,
) -> Result<Channel, StorageError> {
    let ch = get_channel(pool, channel_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Channel `{channel_id}` not found.")))?;
    authorize_channel_management(&ch, actor_id, is_admin, "modify sharing settings on")?;

    let recipients = if share_scope == ShareScope::Users {
        let normalized = normalize_shared_users(&shared_with, &ch.owner);
        if normalized.is_empty() {
            return Err(StorageError::Validation(
                "Select at least one recipient user when sharing with specific users.".into(),
            ));
        }
        normalized
    } else {
        Vec::new()
    };

    let is_shared_int = i32::from(share_scope == ShareScope::Team);
    let clear_private_group = share_scope != ShareScope::Private;
    let scope_str = share_scope_str(&share_scope);
    let now = Utc::now().to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = crate::perf::pool_config::begin_immediate_sqlite(sq).await?;
            if clear_private_group {
                sqlx::query(
                    "UPDATE channels
                     SET is_shared = ?1,
                         share_scope = ?2,
                         group_id = CASE
                             WHEN group_id IS NOT NULL AND EXISTS (
                                 SELECT 1 FROM chat_groups g WHERE g.id = channels.group_id AND g.is_shared = 0
                             ) THEN NULL
                             ELSE group_id
                         END,
                         updated_at = ?3
                     WHERE id = ?4",
                )
                .bind(is_shared_int)
                .bind(scope_str)
                .bind(&now)
                .bind(channel_id)
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query("UPDATE channels SET is_shared = ?1, share_scope = ?2, updated_at = ?3 WHERE id = ?4")
                    .bind(is_shared_int).bind(scope_str).bind(&now).bind(channel_id)
                    .execute(&mut *tx).await?;
            }
            sqlx::query("DELETE FROM channel_shares WHERE channel_id = ?1")
                .bind(channel_id)
                .execute(&mut *tx)
                .await?;
            for user in &recipients {
                sqlx::query("INSERT INTO channel_shares (channel_id, analyst_id, granted_by, created_at) VALUES (?1, ?2, ?3, ?4)")
                    .bind(channel_id).bind(user).bind(actor_id).bind(&now)
                    .execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            if clear_private_group {
                sqlx::query(
                    "UPDATE channels
                     SET is_shared = $1,
                         share_scope = $2,
                         group_id = CASE
                             WHEN group_id IS NOT NULL AND EXISTS (
                                 SELECT 1 FROM chat_groups g WHERE g.id = channels.group_id AND g.is_shared = 0
                             ) THEN NULL
                             ELSE group_id
                         END,
                         updated_at = $3
                     WHERE id = $4",
                )
                .bind(is_shared_int)
                .bind(scope_str)
                .bind(&now)
                .bind(channel_id)
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query("UPDATE channels SET is_shared = $1, share_scope = $2, updated_at = $3 WHERE id = $4")
                    .bind(is_shared_int).bind(scope_str).bind(&now).bind(channel_id)
                    .execute(&mut *tx).await?;
            }
            sqlx::query("DELETE FROM channel_shares WHERE channel_id = $1")
                .bind(channel_id)
                .execute(&mut *tx)
                .await?;
            for user in &recipients {
                sqlx::query("INSERT INTO channel_shares (channel_id, analyst_id, granted_by, created_at) VALUES ($1, $2, $3, $4)")
                    .bind(channel_id).bind(user).bind(actor_id).bind(&now)
                    .execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
    }
    get_channel(pool, channel_id)
        .await?
        .ok_or_else(|| StorageError::NotFound(format!("Channel `{channel_id}` not found.")))
}

/// Update sharing policy on a channel as a standard (non-admin) analyst.
/// Fails closed for `"system"`-owned channels.
pub async fn update_channel_sharing(
    pool: &DbPool,
    channel_id: &str,
    actor_id: &str,
    share_scope: ShareScope,
    shared_with: Vec<String>,
) -> Result<Channel, StorageError> {
    update_channel_sharing_as(pool, channel_id, actor_id, false, share_scope, shared_with).await
}

pub async fn set_channel_shared(
    pool: &DbPool,
    channel_id: &str,
    analyst_id: &str,
    is_shared: bool,
) -> Result<(), StorageError> {
    let scope = if is_shared {
        ShareScope::Team
    } else {
        ShareScope::Private
    };
    update_channel_sharing(pool, channel_id, analyst_id, scope, Vec::new()).await?;
    Ok(())
}
