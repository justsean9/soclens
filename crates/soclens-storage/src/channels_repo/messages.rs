//! Dual-chat message persistence for Hunt Channels and Queue Triage Threads.

use super::parse_dt;
use crate::{DbPool, StorageError};
use soclens_core::{normalize_chat_tenant_id, ChatMessage};
use sqlx::Row;

pub async fn append_chat_message(pool: &DbPool, msg: &ChatMessage) -> Result<(), StorageError> {
    let eff_tenant = normalize_chat_tenant_id(&msg.tenant_id);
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
    let created = msg.created_at.to_rfc3339();
    match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query(
                "INSERT INTO chat_messages (id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, sigma_card_json, learning_proposal_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )
            .bind(&msg.id).bind(&msg.scope_type).bind(&msg.scope_id).bind(&msg.sub_id)
            .bind(&eff_tenant).bind(&msg.role).bind(&msg.author).bind(&msg.content)
            .bind(&thinking_json).bind(&tools_json).bind(&findings_json)
            .bind(&sigma_json).bind(&proposal_json).bind(&created)
            .execute(sq).await?;
        }
        DbPool::Postgres(pg) => {
            sqlx::query(
                "INSERT INTO chat_messages (id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, sigma_card_json, learning_proposal_json, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
            )
            .bind(&msg.id).bind(&msg.scope_type).bind(&msg.scope_id).bind(&msg.sub_id)
            .bind(&eff_tenant).bind(&msg.role).bind(&msg.author).bind(&msg.content)
            .bind(&thinking_json).bind(&tools_json).bind(&findings_json)
            .bind(&sigma_json).bind(&proposal_json).bind(&created)
            .execute(pg).await?;
        }
    }
    Ok(())
}

fn map_message_row<R: Row>(r: &R) -> Result<ChatMessage, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let raw_tenant: String = r.try_get("tenant_id")?;
    let t_json: String = r.try_get("thinking_steps_json")?;
    let tc_json: String = r.try_get("tool_calls_json")?;
    let f_json: String = r.try_get("matched_findings_json")?;
    let s_json: Option<String> = r.try_get("sigma_card_json")?;
    let p_json: Option<String> = r.try_get("learning_proposal_json")?;
    let created_s: String = r.try_get("created_at")?;
    Ok(ChatMessage {
        id: r.try_get("id")?,
        scope_type: r.try_get("scope_type")?,
        scope_id: r.try_get("scope_id")?,
        sub_id: r.try_get("sub_id")?,
        tenant_id: normalize_chat_tenant_id(&raw_tenant),
        role: r.try_get("role")?,
        author: r.try_get("author")?,
        content: r.try_get("content")?,
        thinking_steps: serde_json::from_str(&t_json).unwrap_or_default(),
        tool_calls: serde_json::from_str(&tc_json).unwrap_or_default(),
        matched_findings: serde_json::from_str(&f_json).unwrap_or_default(),
        sigma_card: s_json.as_deref().and_then(|s| serde_json::from_str(s).ok()),
        learning_proposal: p_json.as_deref().and_then(|s| serde_json::from_str(s).ok()),
        created_at: parse_dt(&created_s),
    })
}

pub async fn list_chat_messages(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
) -> Result<Vec<ChatMessage>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            if let Some(fast) = crate::lookup_fast_engine(sq) {
                return crate::perf::rusqlite_hotpaths::list_chat_messages_fast(
                    &fast, scope_type, scope_id, sub_id, None, None, None,
                )
                .await
                .map(|page| page.messages);
            }
            let read_pool = crate::lookup_read_pool(sq);
            sqlx::query(
                "SELECT id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, sigma_card_json, learning_proposal_json, created_at
                 FROM chat_messages WHERE scope_type = ?1 AND scope_id = ?2 AND sub_id = ?3 ORDER BY created_at ASC, rowid ASC",
            )
            .bind(scope_type)
            .bind(scope_id)
            .bind(sub_id)
            .fetch_all(&read_pool)
            .await?
            .iter()
            .map(map_message_row)
            .collect()
        }
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, sigma_card_json, learning_proposal_json, created_at
             FROM chat_messages WHERE scope_type = $1 AND scope_id = $2 AND sub_id = $3
             ORDER BY created_at ASC, CASE WHEN role = 'user' THEN 0 ELSE 1 END ASC, id ASC",
        )
        .bind(scope_type)
        .bind(scope_id)
        .bind(sub_id)
        .fetch_all(pg)
        .await?
        .iter()
        .map(map_message_row)
        .collect(),
    }
}

/// O(1) existence probe for whether a chat scope has at least one persisted message.
pub async fn has_any_chat_message(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
) -> Result<bool, StorageError> {
    if let DbPool::Sqlite(sq) = pool {
        if let Some(fast) = crate::lookup_fast_engine(sq) {
            return crate::perf::rusqlite_hotpaths::has_any_chat_message_fast(
                &fast, scope_type, scope_id, sub_id,
            )
            .await;
        }
        let read_pool = DbPool::Sqlite(crate::lookup_read_pool(sq));
        return crate::perf::fast_queries::has_any_chat_message(
            &read_pool, scope_type, scope_id, sub_id,
        )
        .await;
    }
    crate::perf::fast_queries::has_any_chat_message(pool, scope_type, scope_id, sub_id).await
}

/// O(1) lookup of the earliest `role = 'user'` message content for a chat scope.
pub async fn get_first_user_message_content(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
) -> Result<Option<String>, StorageError> {
    if let DbPool::Sqlite(sq) = pool {
        if let Some(fast) = crate::lookup_fast_engine(sq) {
            return crate::perf::rusqlite_hotpaths::get_first_user_message_fast(
                &fast, scope_type, scope_id, sub_id,
            )
            .await;
        }
        let read_pool = DbPool::Sqlite(crate::lookup_read_pool(sq));
        return crate::perf::fast_queries::get_first_user_message_content(
            &read_pool, scope_type, scope_id, sub_id,
        )
        .await;
    }
    crate::perf::fast_queries::get_first_user_message_content(pool, scope_type, scope_id, sub_id)
        .await
}

/// List up to `limit` chat messages for a scope strictly filtered to `tenant_id`,
/// returned in chronological (`created_at ASC`) order.
pub async fn list_chat_messages_for_tenant(
    pool: &DbPool,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
    tenant_id: &str,
    limit: usize,
) -> Result<Vec<ChatMessage>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let eff_tenant = normalize_chat_tenant_id(tenant_id);
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut msgs: Vec<ChatMessage> = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "SELECT id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, sigma_card_json, learning_proposal_json, created_at
             FROM chat_messages
             WHERE scope_type = ?1 AND scope_id = ?2 AND sub_id = ?3 AND tenant_id = ?4
             ORDER BY created_at DESC, rowid DESC LIMIT ?5",
        )
        .bind(scope_type)
        .bind(scope_id)
        .bind(sub_id)
        .bind(&eff_tenant)
        .bind(limit_i64)
        .fetch_all(sq)
        .await?
        .iter()
        .map(map_message_row)
        .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT id, scope_type, scope_id, sub_id, tenant_id, role, author, content, thinking_steps_json, tool_calls_json, matched_findings_json, sigma_card_json, learning_proposal_json, created_at
             FROM chat_messages
             WHERE scope_type = $1 AND scope_id = $2 AND sub_id = $3 AND tenant_id = $4
             ORDER BY created_at DESC, CASE WHEN role = 'user' THEN 0 ELSE 1 END DESC, id DESC LIMIT $5",
        )
        .bind(scope_type)
        .bind(scope_id)
        .bind(sub_id)
        .bind(&eff_tenant)
        .bind(limit_i64)
        .fetch_all(pg)
        .await?
        .iter()
        .map(map_message_row)
        .collect::<Result<Vec<_>, _>>()?,
    };
    msgs.reverse();
    Ok(msgs)
}
