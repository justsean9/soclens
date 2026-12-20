//! Channel, message, workspace, and persona repositories.

pub mod compaction_repo;
mod messages;
mod mutations;
mod personas;
mod queries;
mod sharing;

use crate::{DbPool, StorageError};
use chrono::{DateTime, Utc};
use soclens_core::{
    Channel, ChannelKind, ChatToolConfig, DbBackendKind, ShareScope, WorkspaceProfile,
};
use sqlx::Row;
use std::collections::HashSet;

pub use crate::groups_repo::{get_chat_tool_config, list_known_analysts, upsert_chat_tool_config};
pub use compaction_repo::{
    delete_context_checkpoint, get_context_checkpoint, upsert_context_checkpoint,
};
pub use messages::{
    append_chat_message, get_first_user_message_content, has_any_chat_message, list_chat_messages,
    list_chat_messages_for_tenant,
};
pub use mutations::{
    auto_update_channel_name, clear_channel_messages, clear_channel_messages_as, delete_channel,
    delete_channel_as, duplicate_channel, increment_channel_unread, mark_channel_read,
    rename_channel, rename_channel_as, set_channel_pinned,
};
pub use personas::{
    default_persona_seeds, list_personas, seed_default_personas_if_empty, upsert_persona,
};
pub use queries::{can_access_channel, get_channel, list_channels, upsert_channel};
pub use sharing::{set_channel_shared, update_channel_sharing, update_channel_sharing_as};

macro_rules! channel_cols {
    () => {
        "id, workspace_id, slug, name, kind, is_shared, share_scope, group_id, sort_order, is_pinned, auto_named, title_locked, owner, topic, persona_id, unread_count, created_at, updated_at"
    };
}
pub(super) use channel_cols;

pub(super) fn parse_dt(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

pub(super) fn share_scope_str(scope: &ShareScope) -> &'static str {
    match scope {
        ShareScope::Team => "team",
        ShareScope::Users => "users",
        ShareScope::Private => "private",
    }
}

pub(super) fn parse_share_scope(raw: &str) -> ShareScope {
    match raw.trim().to_ascii_lowercase().as_str() {
        "team" => ShareScope::Team,
        "users" => ShareScope::Users,
        _ => ShareScope::Private,
    }
}

pub fn slugify_channel_name(name: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in name.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        "channel".to_string()
    } else {
        slug
    }
}

pub(super) fn normalize_shared_users(users: &[String], owner: &str) -> Vec<String> {
    let owner_key = owner.trim().to_ascii_lowercase();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for u in users {
        let trimmed = u.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if key == owner_key || !seen.insert(key) {
            continue;
        }
        out.push(trimmed.to_string());
    }
    out
}

/// Fail-closed authorization check for privileged owned-resource mutations
/// (channel/group deletion, sharing changes, rename, message clear).
///
/// `"system"`-owned resources strictly require `is_admin == true` regardless of
/// the supplied `actor_id` string (preventing username spoofing of `"system"`).
pub(crate) fn authorize_owned_resource(
    owner: &str,
    actor_id: &str,
    is_admin: bool,
    resource_kind: &str,
    action_label: &str,
) -> Result<(), StorageError> {
    let clean_owner = owner.trim();
    let actor = actor_id.trim();
    if clean_owner.eq_ignore_ascii_case("system") {
        if is_admin {
            return Ok(());
        }
        return Err(StorageError::Forbidden(format!(
            "Administrator role is required to {action_label} a system-owned {resource_kind}."
        )));
    }
    if !actor.is_empty() && clean_owner.eq_ignore_ascii_case(actor) {
        return Ok(());
    }
    if is_admin {
        return Ok(());
    }
    Err(StorageError::Forbidden(format!(
        "Only the {resource_kind} owner may {action_label} this {resource_kind}."
    )))
}

pub(super) fn authorize_channel_management(
    channel: &Channel,
    actor_id: &str,
    is_admin: bool,
    action_label: &str,
) -> Result<(), StorageError> {
    authorize_owned_resource(&channel.owner, actor_id, is_admin, "channel", action_label)
}

fn map_workspace_row<R: Row>(r: &R) -> Result<WorkspaceProfile, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let backend_str: String = r.try_get("backend")?;
    let created_raw: String = r.try_get("created_at")?;
    Ok(WorkspaceProfile {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        slug: r.try_get("slug")?,
        backend: if backend_str == "postgres" {
            DbBackendKind::Postgres
        } else {
            DbBackendKind::Sqlite
        },
        postgres_url: r.try_get("postgres_url")?,
        description: r.try_get("description")?,
        created_at: parse_dt(&created_raw),
    })
}

pub async fn list_workspaces(pool: &DbPool) -> Result<Vec<WorkspaceProfile>, StorageError> {
    let sql = "SELECT id, name, slug, backend, postgres_url, description, created_at FROM workspaces ORDER BY created_at ASC";
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(sql)
            .fetch_all(sq)
            .await?
            .iter()
            .map(map_workspace_row)
            .collect(),
        DbPool::Postgres(pg) => sqlx::query(sql)
            .fetch_all(pg)
            .await?
            .iter()
            .map(map_workspace_row)
            .collect(),
    }
}

pub(super) fn map_channel_row<R: Row>(r: &R) -> Result<Channel, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let kind_s: String = r.try_get("kind")?;
    let share_scope_s: String = r.try_get("share_scope")?;
    let share_scope = parse_share_scope(&share_scope_s);
    let unread_i: i32 = r.try_get("unread_count")?;
    let sort_order: i32 = r.try_get("sort_order")?;
    let is_pinned_i: i32 = r.try_get("is_pinned")?;
    let auto_named_i: i32 = r.try_get("auto_named")?;
    let title_locked_i: i32 = r.try_get("title_locked")?;
    let created_s: String = r.try_get("created_at")?;
    let updated_s: String = r.try_get("updated_at")?;
    Ok(Channel {
        id: r.try_get("id")?,
        workspace_id: r.try_get("workspace_id")?,
        slug: r.try_get("slug")?,
        name: r.try_get("name")?,
        kind: match kind_s.as_str() {
            "persona_dm" => ChannelKind::PersonaDm,
            "incident_channel" => ChannelKind::IncidentChannel,
            _ => ChannelKind::HuntChannel,
        },
        is_shared: share_scope == ShareScope::Team,
        share_scope,
        shared_with: Vec::new(),
        group_id: r.try_get("group_id")?,
        sort_order,
        is_pinned: is_pinned_i != 0,
        auto_named: auto_named_i != 0,
        title_locked: title_locked_i != 0,
        tool_config: ChatToolConfig::default(),
        owner: r.try_get("owner")?,
        topic: r.try_get("topic")?,
        persona_id: r.try_get("persona_id")?,
        unread_count: i64::from(unread_i),
        created_at: parse_dt(&created_s),
        updated_at: parse_dt(&updated_s),
    })
}
