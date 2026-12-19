//! Dual-backend (SQLite & PostgreSQL) repository for Swarm v2 DAG tables,
//! offloaded artifacts, cursor-sequenced stream events, and atomic schedule leases.

use crate::swarm_repo::{
    exec_dual, fetch_all_mapped, fmt_dt, i64_to_usize, map_board_row, map_schedule_row, parse_dt,
    publish_pg_notify, redact_json_value, usize_to_i64,
};
use crate::{DbPool, StorageError};
use chrono::{DateTime, Duration, Utc};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    SwarmArtifactRecord, SwarmBoardEvent, SwarmHypothesis, SwarmRole, SwarmSchedule,
    SwarmSequencedEvent, SwarmStreamEvent, SwarmTaskNode, MAX_SWARM_ARTIFACT_BYTES,
};
use sqlx::Row;

const MAX_LIST_LIMIT: i64 = 5_000;
const MAX_LEASE_SECS: i64 = 86_400;
const MISSION_SCOPE_NOT_FOUND_ERR: &str =
    "Swarm mission not found in the requested workspace and tenant scope.";

async fn ensure_mission_scope_sqlite(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    mission_id: &str,
    workspace_id: &str,
    tenant_id: &str,
) -> Result<(), StorageError> {
    let owns: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM swarm_missions WHERE id = ?1 AND workspace_id = ?2 AND tenant_id = ?3 LIMIT 1",
    )
    .bind(mission_id)
    .bind(workspace_id)
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?;
    owns.map(|_| ())
        .ok_or_else(|| StorageError::NotFound(MISSION_SCOPE_NOT_FOUND_ERR.into()))
}

async fn ensure_mission_scope_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    mission_id: &str,
    workspace_id: &str,
    tenant_id: &str,
) -> Result<(), StorageError> {
    let owns: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM swarm_missions WHERE id = $1 AND workspace_id = $2 AND tenant_id = $3 LIMIT 1",
    )
    .bind(mission_id)
    .bind(workspace_id)
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?;
    owns.map(|_| ())
        .ok_or_else(|| StorageError::NotFound(MISSION_SCOPE_NOT_FOUND_ERR.into()))
}

fn require_non_empty(value: &str, field: &str) -> Result<(), StorageError> {
    if value.trim().is_empty() {
        return Err(StorageError::Validation(format!(
            "{field} must not be empty."
        )));
    }
    Ok(())
}

fn require_scope(workspace_id: &str, tenant_id: &str) -> Result<(), StorageError> {
    require_non_empty(workspace_id, "workspace_id")?;
    require_non_empty(tenant_id, "tenant_id")
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn prepare_artifact_payload(raw: &str) -> String {
    let first = redact_secrets(raw);
    if first.len() <= MAX_SWARM_ARTIFACT_BYTES {
        return first;
    }
    let sliced = truncate_utf8_bytes(&first, MAX_SWARM_ARTIFACT_BYTES);
    let second = redact_secrets(sliced);
    truncate_utf8_bytes(&second, MAX_SWARM_ARTIFACT_BYTES).to_string()
}

pub async fn upsert_hypothesis(
    pool: &DbPool,
    hypothesis: &SwarmHypothesis,
) -> Result<(), StorageError> {
    require_non_empty(&hypothesis.id, "id")?;
    require_non_empty(&hypothesis.mission_id, "mission_id")?;
    require_scope(&hypothesis.workspace_id, &hypothesis.tenant_id)?;

    let statement = redact_secrets(&hypothesis.statement);
    let verifier_note = redact_secrets(&hypothesis.verifier_note);
    let supporting: Vec<String> = hypothesis
        .supporting_evidence_ids
        .iter()
        .map(|s| redact_secrets(s))
        .collect();
    let refuting: Vec<String> = hypothesis
        .refuting_evidence_ids
        .iter()
        .map(|s| redact_secrets(s))
        .collect();
    let supporting_json = serde_json::to_string(&supporting)?;
    let refuting_json = serde_json::to_string(&refuting)?;
    let confidence = if hypothesis.confidence.is_finite() {
        hypothesis.confidence.clamp(0.0, 1.0)
    } else {
        0.5
    };
    let updated_at = fmt_dt(hypothesis.updated_at);

    let affected = match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = sq.begin_with("BEGIN IMMEDIATE").await?;
            ensure_mission_scope_sqlite(
                &mut tx,
                &hypothesis.mission_id,
                &hypothesis.workspace_id,
                &hypothesis.tenant_id,
            )
            .await?;
            let res = sqlx::query(
                "INSERT INTO swarm_hypotheses (id, mission_id, workspace_id, tenant_id, statement, kind, status, confidence, supporting_evidence_ids_json, refuting_evidence_ids_json, verifier_note, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(id) DO UPDATE SET
                   statement=excluded.statement, kind=excluded.kind, status=excluded.status,
                   confidence=excluded.confidence,
                   supporting_evidence_ids_json=excluded.supporting_evidence_ids_json,
                   refuting_evidence_ids_json=excluded.refuting_evidence_ids_json,
                   verifier_note=excluded.verifier_note, updated_at=excluded.updated_at
                 WHERE swarm_hypotheses.workspace_id = excluded.workspace_id
                   AND swarm_hypotheses.tenant_id = excluded.tenant_id
                   AND swarm_hypotheses.mission_id = excluded.mission_id",
            )
            .bind(&hypothesis.id)
            .bind(&hypothesis.mission_id)
            .bind(&hypothesis.workspace_id)
            .bind(&hypothesis.tenant_id)
            .bind(&statement)
            .bind(&hypothesis.kind)
            .bind(&hypothesis.status)
            .bind(confidence)
            .bind(&supporting_json)
            .bind(&refuting_json)
            .bind(&verifier_note)
            .bind(&updated_at)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            res.rows_affected()
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            ensure_mission_scope_pg(
                &mut tx,
                &hypothesis.mission_id,
                &hypothesis.workspace_id,
                &hypothesis.tenant_id,
            )
            .await?;
            let res = sqlx::query(
                "INSERT INTO swarm_hypotheses (id, mission_id, workspace_id, tenant_id, statement, kind, status, confidence, supporting_evidence_ids_json, refuting_evidence_ids_json, verifier_note, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                 ON CONFLICT(id) DO UPDATE SET
                   statement=EXCLUDED.statement, kind=EXCLUDED.kind, status=EXCLUDED.status,
                   confidence=EXCLUDED.confidence,
                   supporting_evidence_ids_json=EXCLUDED.supporting_evidence_ids_json,
                   refuting_evidence_ids_json=EXCLUDED.refuting_evidence_ids_json,
                   verifier_note=EXCLUDED.verifier_note, updated_at=EXCLUDED.updated_at
                 WHERE swarm_hypotheses.workspace_id = EXCLUDED.workspace_id
                   AND swarm_hypotheses.tenant_id = EXCLUDED.tenant_id
                   AND swarm_hypotheses.mission_id = EXCLUDED.mission_id",
            )
            .bind(&hypothesis.id)
            .bind(&hypothesis.mission_id)
            .bind(&hypothesis.workspace_id)
            .bind(&hypothesis.tenant_id)
            .bind(&statement)
            .bind(&hypothesis.kind)
            .bind(&hypothesis.status)
            .bind(confidence)
            .bind(&supporting_json)
            .bind(&refuting_json)
            .bind(&verifier_note)
            .bind(&updated_at)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            res.rows_affected()
        }
    };
    if affected == 0 {
        return Err(StorageError::Forbidden(
            "Hypothesis ID belongs to a different mission or tenant scope.".into(),
        ));
    }
    publish_pg_notify(
        pool,
        "swarm_hypothesis_updated",
        "swarm_mission",
        &hypothesis.mission_id,
        &hypothesis.id,
    )
    .await;
    Ok(())
}

fn map_hypothesis_row<R: Row>(r: &R) -> Result<SwarmHypothesis, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> f64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let sup_s: String = r.try_get("supporting_evidence_ids_json")?;
    let ref_s: String = r.try_get("refuting_evidence_ids_json")?;
    Ok(SwarmHypothesis {
        id: r.try_get("id")?,
        mission_id: r.try_get("mission_id")?,
        workspace_id: r.try_get("workspace_id")?,
        tenant_id: r.try_get("tenant_id")?,
        statement: r.try_get("statement")?,
        kind: r.try_get("kind")?,
        status: r.try_get("status")?,
        confidence: r.try_get("confidence")?,
        supporting_evidence_ids: serde_json::from_str(&sup_s).unwrap_or_default(),
        refuting_evidence_ids: serde_json::from_str(&ref_s).unwrap_or_default(),
        verifier_note: r.try_get("verifier_note")?,
        updated_at: parse_dt(&r.try_get::<String, _>("updated_at")?),
    })
}

pub async fn list_hypotheses(
    pool: &DbPool,
    mission_id: &str,
    workspace_id: &str,
    tenant_id: &str,
) -> Result<Vec<SwarmHypothesis>, StorageError> {
    fetch_all_mapped!(
        pool,
        "SELECT id, mission_id, workspace_id, tenant_id, statement, kind, status, confidence, supporting_evidence_ids_json, refuting_evidence_ids_json, verifier_note, updated_at FROM swarm_hypotheses WHERE mission_id = ?1 AND workspace_id = ?2 AND tenant_id = ?3 ORDER BY updated_at ASC, id ASC",
        "SELECT id, mission_id, workspace_id, tenant_id, statement, kind, status, confidence, supporting_evidence_ids_json, refuting_evidence_ids_json, verifier_note, updated_at FROM swarm_hypotheses WHERE mission_id = $1 AND workspace_id = $2 AND tenant_id = $3 ORDER BY updated_at ASC, id ASC",
        map_hypothesis_row,
        mission_id, workspace_id, tenant_id
    )
}

pub async fn upsert_task(pool: &DbPool, task: &SwarmTaskNode) -> Result<(), StorageError> {
    require_non_empty(&task.id, "id")?;
    require_non_empty(&task.mission_id, "mission_id")?;
    require_scope(&task.workspace_id, &task.tenant_id)?;

    let worker_name = redact_secrets(&task.worker_name);
    let title = redact_secrets(&task.title);
    let instruction = redact_secrets(&task.instruction);
    let result_summary = redact_secrets(&task.result_summary);
    let entities: Vec<String> = task
        .target_entities
        .iter()
        .map(|e| redact_secrets(e))
        .collect();
    let entities_json = serde_json::to_string(&entities)?;
    let depends_json = serde_json::to_string(&task.depends_on)?;
    let phase_index = usize_to_i64(task.phase_index);
    let retry_count = i64::from(task.retry_count);
    let role = task.role.as_str();
    let created_at = fmt_dt(task.created_at);
    let updated_at = fmt_dt(task.updated_at);

    let affected = match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = sq.begin_with("BEGIN IMMEDIATE").await?;
            ensure_mission_scope_sqlite(
                &mut tx,
                &task.mission_id,
                &task.workspace_id,
                &task.tenant_id,
            )
            .await?;
            let res = sqlx::query(
                "INSERT INTO swarm_tasks (id, mission_id, workspace_id, tenant_id, phase_index, role, worker_name, title, instruction, target_entities_json, depends_on_json, status, assigned_worker_id, result_summary, retry_count, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                 ON CONFLICT(id) DO UPDATE SET
                   phase_index=excluded.phase_index, role=excluded.role, worker_name=excluded.worker_name,
                   title=excluded.title, instruction=excluded.instruction,
                   target_entities_json=excluded.target_entities_json, depends_on_json=excluded.depends_on_json,
                   status=excluded.status, assigned_worker_id=excluded.assigned_worker_id,
                   result_summary=excluded.result_summary, retry_count=excluded.retry_count,
                   updated_at=excluded.updated_at
                 WHERE swarm_tasks.workspace_id = excluded.workspace_id
                   AND swarm_tasks.tenant_id = excluded.tenant_id
                   AND swarm_tasks.mission_id = excluded.mission_id",
            )
            .bind(&task.id)
            .bind(&task.mission_id)
            .bind(&task.workspace_id)
            .bind(&task.tenant_id)
            .bind(phase_index)
            .bind(role)
            .bind(&worker_name)
            .bind(&title)
            .bind(&instruction)
            .bind(&entities_json)
            .bind(&depends_json)
            .bind(&task.status)
            .bind(&task.assigned_worker_id)
            .bind(&result_summary)
            .bind(retry_count)
            .bind(&created_at)
            .bind(&updated_at)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            res.rows_affected()
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            ensure_mission_scope_pg(
                &mut tx,
                &task.mission_id,
                &task.workspace_id,
                &task.tenant_id,
            )
            .await?;
            let res = sqlx::query(
                "INSERT INTO swarm_tasks (id, mission_id, workspace_id, tenant_id, phase_index, role, worker_name, title, instruction, target_entities_json, depends_on_json, status, assigned_worker_id, result_summary, retry_count, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
                 ON CONFLICT(id) DO UPDATE SET
                   phase_index=EXCLUDED.phase_index, role=EXCLUDED.role, worker_name=EXCLUDED.worker_name,
                   title=EXCLUDED.title, instruction=EXCLUDED.instruction,
                   target_entities_json=EXCLUDED.target_entities_json, depends_on_json=EXCLUDED.depends_on_json,
                   status=EXCLUDED.status, assigned_worker_id=EXCLUDED.assigned_worker_id,
                   result_summary=EXCLUDED.result_summary, retry_count=EXCLUDED.retry_count,
                   updated_at=EXCLUDED.updated_at
                 WHERE swarm_tasks.workspace_id = EXCLUDED.workspace_id
                   AND swarm_tasks.tenant_id = EXCLUDED.tenant_id
                   AND swarm_tasks.mission_id = EXCLUDED.mission_id",
            )
            .bind(&task.id)
            .bind(&task.mission_id)
            .bind(&task.workspace_id)
            .bind(&task.tenant_id)
            .bind(phase_index)
            .bind(role)
            .bind(&worker_name)
            .bind(&title)
            .bind(&instruction)
            .bind(&entities_json)
            .bind(&depends_json)
            .bind(&task.status)
            .bind(&task.assigned_worker_id)
            .bind(&result_summary)
            .bind(retry_count)
            .bind(&created_at)
            .bind(&updated_at)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            res.rows_affected()
        }
    };
    if affected == 0 {
        return Err(StorageError::Forbidden(
            "Task ID belongs to a different mission or tenant scope.".into(),
        ));
    }
    publish_pg_notify(
        pool,
        "swarm_task_updated",
        "swarm_mission",
        &task.mission_id,
        &task.id,
    )
    .await;
    Ok(())
}

fn map_task_row<R: Row>(r: &R) -> Result<SwarmTaskNode, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let ent_s: String = r.try_get("target_entities_json")?;
    let dep_s: String = r.try_get("depends_on_json")?;
    let retry = u32::try_from(r.try_get::<i64, _>("retry_count")?.max(0)).unwrap_or(u32::MAX);
    Ok(SwarmTaskNode {
        id: r.try_get("id")?,
        mission_id: r.try_get("mission_id")?,
        workspace_id: r.try_get("workspace_id")?,
        tenant_id: r.try_get("tenant_id")?,
        phase_index: i64_to_usize(r.try_get("phase_index")?),
        role: SwarmRole::from_str_lossy(&r.try_get::<String, _>("role")?),
        worker_name: r.try_get("worker_name")?,
        title: r.try_get("title")?,
        instruction: r.try_get("instruction")?,
        target_entities: serde_json::from_str(&ent_s).unwrap_or_default(),
        depends_on: serde_json::from_str(&dep_s).unwrap_or_default(),
        status: r.try_get("status")?,
        assigned_worker_id: r.try_get("assigned_worker_id")?,
        result_summary: r.try_get("result_summary")?,
        retry_count: retry,
        created_at: parse_dt(&r.try_get::<String, _>("created_at")?),
        updated_at: parse_dt(&r.try_get::<String, _>("updated_at")?),
    })
}

pub async fn list_tasks(
    pool: &DbPool,
    mission_id: &str,
    workspace_id: &str,
    tenant_id: &str,
) -> Result<Vec<SwarmTaskNode>, StorageError> {
    fetch_all_mapped!(
        pool,
        "SELECT id, mission_id, workspace_id, tenant_id, phase_index, role, worker_name, title, instruction, target_entities_json, depends_on_json, status, assigned_worker_id, result_summary, retry_count, created_at, updated_at FROM swarm_tasks WHERE mission_id = ?1 AND workspace_id = ?2 AND tenant_id = ?3 ORDER BY phase_index ASC, created_at ASC, id ASC",
        "SELECT id, mission_id, workspace_id, tenant_id, phase_index, role, worker_name, title, instruction, target_entities_json, depends_on_json, status, assigned_worker_id, result_summary, retry_count, created_at, updated_at FROM swarm_tasks WHERE mission_id = $1 AND workspace_id = $2 AND tenant_id = $3 ORDER BY phase_index ASC, created_at ASC, id ASC",
        map_task_row,
        mission_id, workspace_id, tenant_id
    )
}

/// Persist an immutable artifact after verifying `(mission_id, workspace_id, tenant_id)` ownership,
/// redacting secrets, and UTF-8-safely truncating `redacted_payload` to `<= MAX_SWARM_ARTIFACT_BYTES`.
pub async fn insert_artifact(
    pool: &DbPool,
    artifact: &SwarmArtifactRecord,
) -> Result<SwarmArtifactRecord, StorageError> {
    require_non_empty(&artifact.id, "id")?;
    require_non_empty(&artifact.mission_id, "mission_id")?;
    require_scope(&artifact.workspace_id, &artifact.tenant_id)?;

    let summary = redact_secrets(&artifact.summary);
    let payload = prepare_artifact_payload(&artifact.redacted_payload);
    let byte_len = payload.len();
    let entities: Vec<String> = artifact
        .entities
        .iter()
        .map(|e| redact_secrets(e))
        .collect();
    let bisection_window = artifact.bisection_window.as_deref().map(redact_secrets);
    let entities_json = serde_json::to_string(&entities)?;
    let created_at = fmt_dt(artifact.created_at);
    let byte_len_i64 = usize_to_i64(byte_len);

    let affected = match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = sq.begin_with("BEGIN IMMEDIATE").await?;
            ensure_mission_scope_sqlite(
                &mut tx,
                &artifact.mission_id,
                &artifact.workspace_id,
                &artifact.tenant_id,
            )
            .await?;
            let res = sqlx::query(
                "INSERT INTO swarm_artifacts (id, mission_id, workspace_id, tenant_id, worker_id, tool_name, summary, redacted_payload, byte_len, entities_json, bisection_window, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(id) DO NOTHING",
            )
            .bind(&artifact.id)
            .bind(&artifact.mission_id)
            .bind(&artifact.workspace_id)
            .bind(&artifact.tenant_id)
            .bind(&artifact.worker_id)
            .bind(&artifact.tool_name)
            .bind(&summary)
            .bind(&payload)
            .bind(byte_len_i64)
            .bind(&entities_json)
            .bind(&bisection_window)
            .bind(&created_at)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            res.rows_affected()
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            ensure_mission_scope_pg(
                &mut tx,
                &artifact.mission_id,
                &artifact.workspace_id,
                &artifact.tenant_id,
            )
            .await?;
            let res = sqlx::query(
                "INSERT INTO swarm_artifacts (id, mission_id, workspace_id, tenant_id, worker_id, tool_name, summary, redacted_payload, byte_len, entities_json, bisection_window, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                 ON CONFLICT(id) DO NOTHING",
            )
            .bind(&artifact.id)
            .bind(&artifact.mission_id)
            .bind(&artifact.workspace_id)
            .bind(&artifact.tenant_id)
            .bind(&artifact.worker_id)
            .bind(&artifact.tool_name)
            .bind(&summary)
            .bind(&payload)
            .bind(byte_len_i64)
            .bind(&entities_json)
            .bind(&bisection_window)
            .bind(&created_at)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            res.rows_affected()
        }
    };
    if affected == 0 {
        return Err(StorageError::Forbidden(
            "Artifact ID already exists.".into(),
        ));
    }
    publish_pg_notify(
        pool,
        "swarm_artifact_created",
        "swarm_mission",
        &artifact.mission_id,
        &artifact.id,
    )
    .await;
    Ok(SwarmArtifactRecord {
        id: artifact.id.clone(),
        mission_id: artifact.mission_id.clone(),
        workspace_id: artifact.workspace_id.clone(),
        tenant_id: artifact.tenant_id.clone(),
        worker_id: artifact.worker_id.clone(),
        tool_name: artifact.tool_name.clone(),
        summary,
        redacted_payload: payload,
        byte_len,
        entities,
        bisection_window,
        created_at: artifact.created_at,
    })
}

fn map_artifact_row<R: Row>(r: &R) -> Result<SwarmArtifactRecord, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let ent_s: String = r.try_get("entities_json")?;
    Ok(SwarmArtifactRecord {
        id: r.try_get("id")?,
        mission_id: r.try_get("mission_id")?,
        workspace_id: r.try_get("workspace_id")?,
        tenant_id: r.try_get("tenant_id")?,
        worker_id: r.try_get("worker_id")?,
        tool_name: r.try_get("tool_name")?,
        summary: r.try_get("summary")?,
        redacted_payload: r.try_get("redacted_payload")?,
        byte_len: i64_to_usize(r.try_get("byte_len")?),
        entities: serde_json::from_str(&ent_s).unwrap_or_default(),
        bisection_window: r.try_get("bisection_window")?,
        created_at: parse_dt(&r.try_get::<String, _>("created_at")?),
    })
}

pub async fn get_artifact(
    pool: &DbPool,
    artifact_id: &str,
    workspace_id: &str,
    tenant_id: &str,
) -> Result<Option<SwarmArtifactRecord>, StorageError> {
    let mut rows = fetch_all_mapped!(
        pool,
        "SELECT id, mission_id, workspace_id, tenant_id, worker_id, tool_name, summary, redacted_payload, byte_len, entities_json, bisection_window, created_at FROM swarm_artifacts WHERE id = ?1 AND workspace_id = ?2 AND tenant_id = ?3 LIMIT 1",
        "SELECT id, mission_id, workspace_id, tenant_id, worker_id, tool_name, summary, redacted_payload, byte_len, entities_json, bisection_window, created_at FROM swarm_artifacts WHERE id = $1 AND workspace_id = $2 AND tenant_id = $3 LIMIT 1",
        map_artifact_row,
        artifact_id, workspace_id, tenant_id
    )?;
    Ok(rows.pop())
}

pub async fn list_artifacts(
    pool: &DbPool,
    mission_id: &str,
    workspace_id: &str,
    tenant_id: &str,
) -> Result<Vec<SwarmArtifactRecord>, StorageError> {
    fetch_all_mapped!(
        pool,
        "SELECT id, mission_id, workspace_id, tenant_id, worker_id, tool_name, summary, redacted_payload, byte_len, entities_json, bisection_window, created_at FROM swarm_artifacts WHERE mission_id = ?1 AND workspace_id = ?2 AND tenant_id = ?3 ORDER BY created_at ASC, id ASC",
        "SELECT id, mission_id, workspace_id, tenant_id, worker_id, tool_name, summary, redacted_payload, byte_len, entities_json, bisection_window, created_at FROM swarm_artifacts WHERE mission_id = $1 AND workspace_id = $2 AND tenant_id = $3 ORDER BY created_at ASC, id ASC",
        map_artifact_row,
        mission_id, workspace_id, tenant_id
    )
}

/// Atomically assign the next monotonic `seq_id` (starting at `1`), update
/// `swarm_missions.last_seq_id` for `(mission_id, workspace_id, tenant_id)`,
/// and insert the redacted `SwarmStreamEvent` into `swarm_stream_log`.
pub async fn append_sequenced_event(
    pool: &DbPool,
    mission_id: &str,
    workspace_id: &str,
    tenant_id: &str,
    event: &SwarmStreamEvent,
) -> Result<SwarmSequencedEvent, StorageError> {
    require_non_empty(mission_id, "mission_id")?;
    require_scope(workspace_id, tenant_id)?;

    let redacted_val = redact_json_value(&serde_json::to_value(event)?);
    let event_json = serde_json::to_string(&redacted_val)?;
    let redacted_event: SwarmStreamEvent = serde_json::from_value(redacted_val)?;
    let now = Utc::now();
    let now_s = fmt_dt(now);

    let seq_id: i64 = match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = sq.begin_with("BEGIN IMMEDIATE").await?;
            let next: Option<i64> = sqlx::query_scalar(
                "UPDATE swarm_missions
                 SET last_seq_id = MAX(last_seq_id, COALESCE((SELECT MAX(seq_id) FROM swarm_stream_log WHERE mission_id = ?2), 0)) + 1,
                     updated_at = ?1
                 WHERE id = ?2 AND workspace_id = ?3 AND tenant_id = ?4
                 RETURNING last_seq_id",
            )
            .bind(&now_s)
            .bind(mission_id)
            .bind(workspace_id)
            .bind(tenant_id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(seq) = next else {
                return Err(StorageError::NotFound(
                    "Swarm mission not found in the requested workspace and tenant scope.".into(),
                ));
            };
            sqlx::query(
                "INSERT INTO swarm_stream_log (mission_id, seq_id, workspace_id, tenant_id, event_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .bind(mission_id)
            .bind(seq)
            .bind(workspace_id)
            .bind(tenant_id)
            .bind(&event_json)
            .bind(&now_s)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            seq
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            let locked: Option<String> = sqlx::query_scalar(
                "SELECT id FROM swarm_missions WHERE id = $1 AND workspace_id = $2 AND tenant_id = $3 FOR UPDATE",
            )
            .bind(mission_id)
            .bind(workspace_id)
            .bind(tenant_id)
            .fetch_optional(&mut *tx)
            .await?;
            if locked.is_none() {
                return Err(StorageError::NotFound(
                    "Swarm mission not found in the requested workspace and tenant scope.".into(),
                ));
            }
            let seq: i64 = sqlx::query_scalar(
                "UPDATE swarm_missions
                 SET last_seq_id = GREATEST(last_seq_id, COALESCE((SELECT MAX(seq_id) FROM swarm_stream_log WHERE mission_id = $2), 0)) + 1,
                     updated_at = $1
                 WHERE id = $2 AND workspace_id = $3 AND tenant_id = $4
                 RETURNING last_seq_id",
            )
            .bind(&now_s)
            .bind(mission_id)
            .bind(workspace_id)
            .bind(tenant_id)
            .fetch_one(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO swarm_stream_log (mission_id, seq_id, workspace_id, tenant_id, event_json, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(mission_id)
            .bind(seq)
            .bind(workspace_id)
            .bind(tenant_id)
            .bind(&event_json)
            .bind(&now_s)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            seq
        }
    };
    publish_pg_notify(
        pool,
        "swarm_stream_event",
        "swarm_mission",
        mission_id,
        &seq_id.to_string(),
    )
    .await;
    Ok(SwarmSequencedEvent {
        mission_id: mission_id.to_string(),
        seq_id,
        event: redacted_event,
        created_at: now,
    })
}

fn map_seq_event_row<R: Row>(r: &R) -> Result<SwarmSequencedEvent, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let event_s: String = r.try_get("event_json")?;
    Ok(SwarmSequencedEvent {
        mission_id: r.try_get("mission_id")?,
        seq_id: r.try_get("seq_id")?,
        event: serde_json::from_str(&event_s)?,
        created_at: parse_dt(&r.try_get::<String, _>("created_at")?),
    })
}

pub async fn list_events_since(
    pool: &DbPool,
    mission_id: &str,
    workspace_id: &str,
    tenant_id: &str,
    after_seq_id: i64,
    limit: i64,
) -> Result<Vec<SwarmSequencedEvent>, StorageError> {
    if limit <= 0 {
        return Ok(Vec::new());
    }
    let bounded = limit.min(MAX_LIST_LIMIT);
    fetch_all_mapped!(
        pool,
        "SELECT mission_id, seq_id, event_json, created_at FROM swarm_stream_log WHERE mission_id = ?1 AND workspace_id = ?2 AND tenant_id = ?3 AND seq_id > ?4 ORDER BY seq_id ASC LIMIT ?5",
        "SELECT mission_id, seq_id, event_json, created_at FROM swarm_stream_log WHERE mission_id = $1 AND workspace_id = $2 AND tenant_id = $3 AND seq_id > $4 ORDER BY seq_id ASC LIMIT $5",
        map_seq_event_row,
        mission_id, workspace_id, tenant_id, after_seq_id, bounded
    )
}

pub async fn disable_expired_watch_schedules(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    now: DateTime<Utc>,
) -> Result<u64, StorageError> {
    let now_s = fmt_dt(now);
    let affected = exec_dual!(
        pool,
        "UPDATE swarm_schedules SET enabled = 0, leased_by = NULL, lease_until = NULL
         WHERE workspace_id = ?1 AND tenant_id = ?2 AND kind = 'watch' AND enabled = 1
           AND expires_at IS NOT NULL AND expires_at <> '' AND expires_at <= ?3",
        "UPDATE swarm_schedules SET enabled = 0, leased_by = NULL, lease_until = NULL
         WHERE workspace_id = $1 AND tenant_id = $2 AND kind = 'watch' AND enabled = 1
           AND expires_at IS NOT NULL AND expires_at <> '' AND expires_at <= $3",
        workspace_id,
        tenant_id,
        &now_s
    );
    Ok(affected)
}

/// Auto-disable expired `watch` schedules (`expires_at <= now`) and atomically claim a
/// single due schedule lease (`lease_until = now + lease_secs`) for `(workspace_id, tenant_id)`.
pub async fn claim_due_schedule_lease(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    lease_owner: &str,
    lease_secs: i64,
    now: DateTime<Utc>,
) -> Result<Option<SwarmSchedule>, StorageError> {
    claim_due_schedule_lease_for_actor(
        pool,
        workspace_id,
        tenant_id,
        lease_owner,
        lease_secs,
        None,
        now,
    )
    .await
}

/// Auto-disable expired `watch` schedules and atomically claim a single due schedule lease,
/// optionally restricting to rows whose `created_by` matches `required_creator` (case-insensitive)
/// so non-admin operators never claim or mutate another peer's schedule.
pub async fn claim_due_schedule_lease_for_actor(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    lease_owner: &str,
    lease_secs: i64,
    required_creator: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Option<SwarmSchedule>, StorageError> {
    require_scope(workspace_id, tenant_id)?;
    require_non_empty(lease_owner, "lease_owner")?;
    if !(1..=MAX_LEASE_SECS).contains(&lease_secs) {
        return Err(StorageError::Validation(format!(
            "lease_secs must be between 1 and {MAX_LEASE_SECS}."
        )));
    }
    let creator_filter = match required_creator {
        Some(c) => {
            let trimmed = c.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed.to_string()
        }
        None => String::new(),
    };
    let owner = redact_secrets(lease_owner);
    let now_s = fmt_dt(now);
    let lease_until_s = fmt_dt(now + Duration::seconds(lease_secs));

    let claimed = match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = sq.begin_with("BEGIN IMMEDIATE").await?;
            sqlx::query(
                "UPDATE swarm_schedules SET enabled = 0, leased_by = NULL, lease_until = NULL
                 WHERE workspace_id = ?1 AND tenant_id = ?2 AND kind = 'watch' AND enabled = 1
                   AND expires_at IS NOT NULL AND expires_at <> '' AND expires_at <= ?3
                   AND (?4 = '' OR LOWER(created_by) = LOWER(?4))",
            )
            .bind(workspace_id)
            .bind(tenant_id)
            .bind(&now_s)
            .bind(&creator_filter)
            .execute(&mut *tx)
            .await?;
            let row = sqlx::query(
                "UPDATE swarm_schedules SET leased_by = ?1, lease_until = ?2
                 WHERE id = (
                   SELECT id FROM swarm_schedules
                   WHERE workspace_id = ?3 AND tenant_id = ?4 AND enabled = 1
                     AND next_run_at IS NOT NULL AND next_run_at <> '' AND next_run_at <= ?5
                     AND (lease_until IS NULL OR lease_until = '' OR lease_until < ?5)
                     AND (expires_at IS NULL OR expires_at = '' OR expires_at > ?5)
                     AND (?6 = '' OR LOWER(created_by) = LOWER(?6))
                   ORDER BY next_run_at ASC, id ASC LIMIT 1
                 )
                 RETURNING id, kind, cron_expr, timezone, ttl_secs, enabled, approved_by, workspace_id, tenant_id, prompt, last_run_at, next_run_at, created_by, created_at, leased_by, lease_until, expires_at",
            )
            .bind(&owner)
            .bind(&lease_until_s)
            .bind(workspace_id)
            .bind(tenant_id)
            .bind(&now_s)
            .bind(&creator_filter)
            .fetch_optional(&mut *tx)
            .await?;
            tx.commit().await?;
            row.as_ref().map(map_schedule_row).transpose()?
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            sqlx::query(
                "UPDATE swarm_schedules SET enabled = 0, leased_by = NULL, lease_until = NULL
                 WHERE workspace_id = $1 AND tenant_id = $2 AND kind = 'watch' AND enabled = 1
                   AND expires_at IS NOT NULL AND expires_at <> '' AND expires_at <= $3
                   AND ($4 = '' OR LOWER(created_by) = LOWER($4))",
            )
            .bind(workspace_id)
            .bind(tenant_id)
            .bind(&now_s)
            .bind(&creator_filter)
            .execute(&mut *tx)
            .await?;
            let row = sqlx::query(
                "UPDATE swarm_schedules SET leased_by = $1, lease_until = $2
                 WHERE id = (
                   SELECT id FROM swarm_schedules
                   WHERE workspace_id = $3 AND tenant_id = $4 AND enabled = 1
                     AND next_run_at IS NOT NULL AND next_run_at <> '' AND next_run_at <= $5
                     AND (lease_until IS NULL OR lease_until = '' OR lease_until < $5)
                     AND (expires_at IS NULL OR expires_at = '' OR expires_at > $5)
                     AND ($6 = '' OR LOWER(created_by) = LOWER($6))
                   ORDER BY next_run_at ASC, id ASC LIMIT 1
                   FOR UPDATE SKIP LOCKED
                 )
                 RETURNING id, kind, cron_expr, timezone, ttl_secs, enabled, approved_by, workspace_id, tenant_id, prompt, last_run_at, next_run_at, created_by, created_at, leased_by, lease_until, expires_at",
            )
            .bind(&owner)
            .bind(&lease_until_s)
            .bind(workspace_id)
            .bind(tenant_id)
            .bind(&now_s)
            .bind(&creator_filter)
            .fetch_optional(&mut *tx)
            .await?;
            tx.commit().await?;
            row.as_ref().map(map_schedule_row).transpose()?
        }
    };
    if let Some(ref sched) = claimed {
        publish_pg_notify(
            pool,
            "swarm_schedule_updated",
            "workspace",
            &sched.workspace_id,
            &sched.id,
        )
        .await;
    }
    Ok(claimed)
}

/// Startup crash-recovery sweep: transitions orphaned `running` missions to `paused_checkpoint`
/// across all scopes (local desktop recovery; not a user-facing tenant query).
pub async fn mark_orphaned_running_missions_paused(pool: &DbPool) -> Result<u64, StorageError> {
    let now_s = fmt_dt(Utc::now());
    let affected = exec_dual!(
        pool,
        "UPDATE swarm_missions SET status = 'paused_checkpoint', updated_at = ?1 WHERE status = 'running'",
        "UPDATE swarm_missions SET status = 'paused_checkpoint', updated_at = $1 WHERE status = 'running'",
        &now_s
    );
    Ok(affected)
}

pub async fn list_unread_steer_events(
    pool: &DbPool,
    mission_id: &str,
    workspace_id: &str,
    tenant_id: &str,
    after_created_at: Option<DateTime<Utc>>,
    limit: i64,
) -> Result<Vec<SwarmBoardEvent>, StorageError> {
    if limit <= 0 {
        return Ok(Vec::new());
    }
    let bounded = limit.min(MAX_LIST_LIMIT);
    let cursor = after_created_at.map(fmt_dt).unwrap_or_default();
    fetch_all_mapped!(
        pool,
        "SELECT id, mission_id, workspace_id, tenant_id, author, role, event_kind, content, evidence_json, created_at FROM swarm_board_events WHERE mission_id = ?1 AND workspace_id = ?2 AND tenant_id = ?3 AND event_kind = 'steer' AND (?4 = '' OR created_at > ?4) ORDER BY created_at ASC, id ASC LIMIT ?5",
        "SELECT id, mission_id, workspace_id, tenant_id, author, role, event_kind, content, evidence_json, created_at FROM swarm_board_events WHERE mission_id = $1 AND workspace_id = $2 AND tenant_id = $3 AND event_kind = 'steer' AND ($4 = '' OR created_at > $4) ORDER BY created_at ASC, id ASC LIMIT $5",
        map_board_row,
        mission_id, workspace_id, tenant_id, &cursor, bounded
    )
}
