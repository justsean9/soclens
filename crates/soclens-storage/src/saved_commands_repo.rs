//! Persistence repository for personal and team-shared Saved Commands
//! across both local SQLite and shared PostgreSQL backends.

use crate::{DbPool, StorageError};
use chrono::{DateTime, Utc};
pub use soclens_core::saved_commands::default_saved_command_seeds;
use soclens_core::saved_commands::{MAX_PERSONAL_SAVED_COMMANDS, MAX_SHARED_SAVED_COMMANDS};
use soclens_core::{SavedCommand, SavedCommandScope};
use sqlx::Row;

macro_rules! saved_command_cols {
    () => {
        "id, workspace_id, title, description, prompt_template, category, scope, owner, \
         default_persona_id, default_lookback, is_builtin, use_count, sort_order, \
         created_at, updated_at"
    };
}

macro_rules! bind_saved_command {
    ($q:expr, $cmd:expr, $builtin:expr, $created:expr, $updated:expr) => {
        $q.bind(&$cmd.id)
            .bind(&$cmd.workspace_id)
            .bind(&$cmd.title)
            .bind(&$cmd.description)
            .bind(&$cmd.prompt_template)
            .bind(&$cmd.category)
            .bind($cmd.scope.as_str())
            .bind(&$cmd.owner)
            .bind(&$cmd.default_persona_id)
            .bind(&$cmd.default_lookback)
            .bind($builtin)
            .bind($cmd.use_count)
            .bind($cmd.sort_order)
            .bind($created)
            .bind($updated)
    };
}

fn parse_dt(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn map_saved_command_row<R: Row>(r: &R) -> Result<SavedCommand, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let scope_raw: String = r.try_get("scope")?;
    let is_builtin_i: i32 = r.try_get("is_builtin")?;
    let created_s: String = r.try_get("created_at")?;
    let updated_s: String = r.try_get("updated_at")?;
    Ok(SavedCommand {
        id: r.try_get("id")?,
        workspace_id: r.try_get("workspace_id")?,
        title: r.try_get("title")?,
        description: r.try_get("description")?,
        prompt_template: r.try_get("prompt_template")?,
        category: r.try_get("category")?,
        scope: SavedCommandScope::parse(&scope_raw).unwrap_or(SavedCommandScope::Personal),
        owner: r.try_get("owner")?,
        default_persona_id: r.try_get("default_persona_id")?,
        default_lookback: r.try_get("default_lookback")?,
        is_builtin: is_builtin_i != 0,
        use_count: r.try_get("use_count")?,
        sort_order: r.try_get("sort_order")?,
        created_at: parse_dt(&created_s),
        updated_at: parse_dt(&updated_s),
    })
}

pub async fn list_saved_commands(
    pool: &DbPool,
    workspace_id: &str,
    analyst_id: &str,
) -> Result<Vec<SavedCommand>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => sqlx::query(concat!(
            "SELECT ", saved_command_cols!(),
            " FROM saved_commands WHERE workspace_id = ?1 \
              AND (scope = 'shared' OR (scope = 'personal' AND LOWER(TRIM(owner)) = LOWER(TRIM(?2)))) \
              ORDER BY sort_order ASC, use_count DESC, updated_at DESC"
        ))
        .bind(workspace_id)
        .bind(analyst_id)
        .fetch_all(sq)
        .await?
        .iter()
        .map(map_saved_command_row)
        .collect(),
        DbPool::Postgres(pg) => sqlx::query(concat!(
            "SELECT ", saved_command_cols!(),
            " FROM saved_commands WHERE workspace_id = $1 \
              AND (scope = 'shared' OR (scope = 'personal' AND LOWER(TRIM(owner)) = LOWER(TRIM($2)))) \
              ORDER BY sort_order ASC, use_count DESC, updated_at DESC"
        ))
        .bind(workspace_id)
        .bind(analyst_id)
        .fetch_all(pg)
        .await?
        .iter()
        .map(map_saved_command_row)
        .collect(),
    }
}

pub async fn get_saved_command(
    pool: &DbPool,
    command_id: &str,
) -> Result<Option<SavedCommand>, StorageError> {
    match pool {
        DbPool::Sqlite(sq) => {
            let row = sqlx::query(concat!(
                "SELECT ",
                saved_command_cols!(),
                " FROM saved_commands WHERE id = ?1"
            ))
            .bind(command_id)
            .fetch_optional(sq)
            .await?;
            row.as_ref().map(map_saved_command_row).transpose()
        }
        DbPool::Postgres(pg) => {
            let row = sqlx::query(concat!(
                "SELECT ",
                saved_command_cols!(),
                " FROM saved_commands WHERE id = $1"
            ))
            .bind(command_id)
            .fetch_optional(pg)
            .await?;
            row.as_ref().map(map_saved_command_row).transpose()
        }
    }
}

pub async fn count_saved_commands_in_scope(
    pool: &DbPool,
    workspace_id: &str,
    scope: SavedCommandScope,
    owner: &str,
) -> Result<i64, StorageError> {
    let count: i64 = match (pool, scope) {
        (DbPool::Sqlite(sq), SavedCommandScope::Personal) => sqlx::query_scalar(
            "SELECT COUNT(*) FROM saved_commands WHERE workspace_id = ?1 AND scope = 'personal' AND LOWER(TRIM(owner)) = LOWER(TRIM(?2))",
        )
        .bind(workspace_id).bind(owner).fetch_one(sq).await?,
        (DbPool::Sqlite(sq), SavedCommandScope::Shared) => sqlx::query_scalar(
            "SELECT COUNT(*) FROM saved_commands WHERE workspace_id = ?1 AND scope = 'shared'",
        )
        .bind(workspace_id).fetch_one(sq).await?,
        (DbPool::Postgres(pg), SavedCommandScope::Personal) => sqlx::query_scalar(
            "SELECT COUNT(*) FROM saved_commands WHERE workspace_id = $1 AND scope = 'personal' AND LOWER(TRIM(owner)) = LOWER(TRIM($2))",
        )
        .bind(workspace_id).bind(owner).fetch_one(pg).await?,
        (DbPool::Postgres(pg), SavedCommandScope::Shared) => sqlx::query_scalar(
            "SELECT COUNT(*) FROM saved_commands WHERE workspace_id = $1 AND scope = 'shared'",
        )
        .bind(workspace_id).fetch_one(pg).await?,
    };
    Ok(count)
}

async fn write_saved_command_row(
    pool: &DbPool,
    cmd: &SavedCommand,
    update_on_conflict: bool,
) -> Result<(), StorageError> {
    let (created, updated, builtin_i) = (
        cmd.created_at.to_rfc3339(),
        cmd.updated_at.to_rfc3339(),
        i32::from(cmd.is_builtin),
    );
    match pool {
        DbPool::Sqlite(sq) => {
            let sql = if update_on_conflict {
                concat!(
                    "INSERT INTO saved_commands (", saved_command_cols!(),
                    ") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15) \
                     ON CONFLICT(id) DO UPDATE SET title=excluded.title, description=excluded.description, \
                     prompt_template=excluded.prompt_template, category=excluded.category, scope=excluded.scope, \
                     owner=excluded.owner, default_persona_id=excluded.default_persona_id, \
                     default_lookback=excluded.default_lookback, sort_order=excluded.sort_order, updated_at=excluded.updated_at"
                )
            } else {
                concat!(
                    "INSERT INTO saved_commands (", saved_command_cols!(),
                    ") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15) ON CONFLICT(id) DO NOTHING"
                )
            };
            bind_saved_command!(sqlx::query(sql), cmd, builtin_i, &created, &updated)
                .execute(sq)
                .await?;
        }
        DbPool::Postgres(pg) => {
            let sql = if update_on_conflict {
                concat!(
                    "INSERT INTO saved_commands (", saved_command_cols!(),
                    ") VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) \
                     ON CONFLICT(id) DO UPDATE SET title=EXCLUDED.title, description=EXCLUDED.description, \
                     prompt_template=EXCLUDED.prompt_template, category=EXCLUDED.category, scope=EXCLUDED.scope, \
                     owner=EXCLUDED.owner, default_persona_id=EXCLUDED.default_persona_id, \
                     default_lookback=EXCLUDED.default_lookback, sort_order=EXCLUDED.sort_order, updated_at=EXCLUDED.updated_at"
                )
            } else {
                concat!(
                    "INSERT INTO saved_commands (", saved_command_cols!(),
                    ") VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ON CONFLICT(id) DO NOTHING"
                )
            };
            bind_saved_command!(sqlx::query(sql), cmd, builtin_i, &created, &updated)
                .execute(pg)
                .await?;
        }
    }
    Ok(())
}

pub async fn seed_default_saved_commands_if_empty(
    pool: &DbPool,
    workspace_id: &str,
) -> Result<usize, StorageError> {
    let existing_count: i64 = match pool {
        DbPool::Sqlite(sq) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM saved_commands WHERE workspace_id = ?1")
                .bind(workspace_id)
                .fetch_one(sq)
                .await?
        }
        DbPool::Postgres(pg) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM saved_commands WHERE workspace_id = $1")
                .bind(workspace_id)
                .fetch_one(pg)
                .await?
        }
    };
    if existing_count > 0 {
        return Ok(0);
    }
    let seeds = default_saved_command_seeds(workspace_id);
    for cmd in &seeds {
        write_saved_command_row(pool, cmd, false).await?;
    }
    Ok(seeds.len())
}

pub async fn upsert_saved_command(
    pool: &DbPool,
    cmd: &SavedCommand,
) -> Result<SavedCommand, StorageError> {
    let existing = get_saved_command(pool, &cmd.id).await?;
    let needs_slot = match &existing {
        None => true,
        Some(ex) => match cmd.scope {
            SavedCommandScope::Shared => {
                ex.scope != SavedCommandScope::Shared || ex.workspace_id != cmd.workspace_id
            }
            SavedCommandScope::Personal => {
                ex.scope != SavedCommandScope::Personal
                    || ex.workspace_id != cmd.workspace_id
                    || !ex.owner.trim().eq_ignore_ascii_case(cmd.owner.trim())
            }
        },
    };
    if needs_slot {
        let count =
            count_saved_commands_in_scope(pool, &cmd.workspace_id, cmd.scope, &cmd.owner).await?;
        let (cap, label) = match cmd.scope {
            SavedCommandScope::Personal => (MAX_PERSONAL_SAVED_COMMANDS, "personal"),
            SavedCommandScope::Shared => (MAX_SHARED_SAVED_COMMANDS, "shared"),
        };
        if count >= cap {
            return Err(StorageError::Validation(format!(
                "Cannot save more than {cap} {label} saved commands."
            )));
        }
    }
    write_saved_command_row(pool, cmd, true).await?;
    Ok(cmd.clone())
}

pub async fn delete_saved_command(pool: &DbPool, command_id: &str) -> Result<bool, StorageError> {
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query("DELETE FROM saved_commands WHERE id = ?1")
            .bind(command_id)
            .execute(sq)
            .await?
            .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query("DELETE FROM saved_commands WHERE id = $1")
            .bind(command_id)
            .execute(pg)
            .await?
            .rows_affected(),
    };
    Ok(affected > 0)
}

pub async fn increment_saved_command_use(
    pool: &DbPool,
    command_id: &str,
) -> Result<bool, StorageError> {
    let now = Utc::now().to_rfc3339();
    let affected = match pool {
        DbPool::Sqlite(sq) => sqlx::query(
            "UPDATE saved_commands SET use_count = use_count + 1, updated_at = ?1 WHERE id = ?2",
        )
        .bind(&now)
        .bind(command_id)
        .execute(sq)
        .await?
        .rows_affected(),
        DbPool::Postgres(pg) => sqlx::query(
            "UPDATE saved_commands SET use_count = use_count + 1, updated_at = $1 WHERE id = $2",
        )
        .bind(&now)
        .bind(command_id)
        .execute(pg)
        .await?
        .rows_affected(),
    };
    Ok(affected > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StorageEngine;
    use std::path::Path;

    fn sample_cmd(id: &str, scope: SavedCommandScope, owner: &str) -> SavedCommand {
        let now = Utc::now();
        SavedCommand {
            id: id.into(),
            workspace_id: "ws_default".into(),
            title: format!("Cmd {id}"),
            description: "Desc".into(),
            prompt_template: "Run hunt for {{host}}".into(),
            category: "hunt".into(),
            scope,
            owner: owner.into(),
            default_persona_id: None,
            default_lookback: Some("-24h".into()),
            is_builtin: false,
            use_count: 0,
            sort_order: 100,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn seeds_defaults_isolates_personal_commands_and_enforces_caps() {
        let engine = StorageEngine::connect_sqlite_with_options(Path::new(":memory:"), false)
            .await
            .expect("sqlite");
        assert_eq!(
            seed_default_saved_commands_if_empty(&engine.pool, "ws_default")
                .await
                .unwrap(),
            0
        );
        let initial = list_saved_commands(&engine.pool, "ws_default", "alice")
            .await
            .unwrap();
        assert_eq!(initial.len(), 6);
        assert!(initial.iter().all(|c| c.is_builtin && c.owner == "system"));

        upsert_saved_command(
            &engine.pool,
            &sample_cmd("cmd_alice_1", SavedCommandScope::Personal, "Alice"),
        )
        .await
        .unwrap();
        assert_eq!(
            list_saved_commands(&engine.pool, "ws_default", "alice")
                .await
                .unwrap()
                .len(),
            7
        );
        assert_eq!(
            list_saved_commands(&engine.pool, "ws_default", "bob")
                .await
                .unwrap()
                .len(),
            6
        );

        assert!(increment_saved_command_use(&engine.pool, "cmd_alice_1")
            .await
            .unwrap());
        assert_eq!(
            get_saved_command(&engine.pool, "cmd_alice_1")
                .await
                .unwrap()
                .unwrap()
                .use_count,
            1
        );
        assert!(delete_saved_command(&engine.pool, "cmd_alice_1")
            .await
            .unwrap());
        assert!(get_saved_command(&engine.pool, "cmd_alice_1")
            .await
            .unwrap()
            .is_none());

        for i in 0..MAX_PERSONAL_SAVED_COMMANDS {
            upsert_saved_command(
                &engine.pool,
                &sample_cmd(&format!("cmd_p_{i}"), SavedCommandScope::Personal, "alice"),
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            upsert_saved_command(
                &engine.pool,
                &sample_cmd("cmd_p_over", SavedCommandScope::Personal, "alice")
            )
            .await,
            Err(StorageError::Validation(_))
        ));
        let mut upd = sample_cmd("cmd_p_0", SavedCommandScope::Personal, "alice");
        upd.title = "Updated Title".into();
        upsert_saved_command(&engine.pool, &upd).await.unwrap();

        for i in 0..(MAX_SHARED_SAVED_COMMANDS - 6) {
            upsert_saved_command(
                &engine.pool,
                &sample_cmd(&format!("cmd_s_{i}"), SavedCommandScope::Shared, "admin"),
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            upsert_saved_command(
                &engine.pool,
                &sample_cmd("cmd_s_over", SavedCommandScope::Shared, "admin")
            )
            .await,
            Err(StorageError::Validation(_))
        ));
    }
}
