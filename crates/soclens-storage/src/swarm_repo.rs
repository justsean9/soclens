use crate::{DbPool, StorageError, WorkspaceSyncEvent};
use chrono::{DateTime, Utc};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    SwarmBoardEvent, SwarmEscalationRequest, SwarmEvidenceItem, SwarmMission, SwarmRole,
    SwarmSchedule, SwarmWorkerState,
};
use sqlx::Row;

macro_rules! exec_dual {
    ($pool:expr, $sq_sql:expr, $pg_sql:expr $(, $arg:expr)*) => {
        match $pool {
            DbPool::Sqlite(sq) => sqlx::query($sq_sql)$(.bind($arg))*.execute(sq).await?.rows_affected(),
            DbPool::Postgres(pg) => sqlx::query($pg_sql)$(.bind($arg))*.execute(pg).await?.rows_affected(),
        }
    };
}

macro_rules! fetch_all_mapped {
    ($pool:expr, $sq_sql:expr, $pg_sql:expr, $mapper:expr $(, $arg:expr)*) => {
        match $pool {
            DbPool::Sqlite(sq) => {
                let rows = sqlx::query($sq_sql)$(.bind($arg))*.fetch_all(sq).await?;
                rows.iter().map($mapper).collect::<Result<Vec<_>, StorageError>>()
            }
            DbPool::Postgres(pg) => {
                let rows = sqlx::query($pg_sql)$(.bind($arg))*.fetch_all(pg).await?;
                rows.iter().map($mapper).collect::<Result<Vec<_>, StorageError>>()
            }
        }
    };
}

fn parse_dt(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn parse_opt_dt(raw: Option<String>) -> Option<DateTime<Utc>> {
    raw.and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
        .map(|d| d.with_timezone(&Utc))
}

fn redact_evidence(items: &[SwarmEvidenceItem]) -> Vec<SwarmEvidenceItem> {
    items
        .iter()
        .map(|item| SwarmEvidenceItem {
            id: item.id.clone(),
            source: redact_secrets(&item.source),
            summary: redact_secrets(&item.summary),
            entities: item.entities.iter().map(|e| redact_secrets(e)).collect(),
            confidence: item.confidence,
            observed_at: item.observed_at,
            verdict: item.verdict,
            bisection_window: item.bisection_window.as_deref().map(redact_secrets),
            artifact_id: item.artifact_id.clone(),
        })
        .collect()
}

async fn publish_pg_notify(
    pool: &DbPool,
    event_type: &str,
    scope_type: &str,
    scope_id: &str,
    sub_id: &str,
) {
    if let DbPool::Postgres(pg) = pool {
        let evt = WorkspaceSyncEvent {
            event_type: event_type.to_string(),
            scope_type: scope_type.to_string(),
            scope_id: scope_id.to_string(),
            sub_id: sub_id.to_string(),
            timestamp: Utc::now(),
        };
        if let Ok(payload) = serde_json::to_string(&evt) {
            let _ = sqlx::query("SELECT pg_notify('soclens_events', $1)")
                .bind(payload)
                .execute(pg)
                .await;
        }
    }
}

pub async fn upsert_mission(pool: &DbPool, mission: &SwarmMission) -> Result<(), StorageError> {
    let title = redact_secrets(&mission.title);
    let objective = redact_secrets(&mission.objective);
    let created_by = redact_secrets(&mission.created_by);
    let created_at = mission.created_at.to_rfc3339();
    let updated_at = mission.updated_at.to_rfc3339();
    let completed_at = mission.completed_at.map(|d| d.to_rfc3339());

    exec_dual!(
        pool,
        "INSERT INTO swarm_missions (id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(id) DO UPDATE SET title=excluded.title, objective=excluded.objective, status=excluded.status, coordinator_model=excluded.coordinator_model, updated_at=excluded.updated_at, completed_at=excluded.completed_at",
        "INSERT INTO swarm_missions (id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT(id) DO UPDATE SET title=EXCLUDED.title, objective=EXCLUDED.objective, status=EXCLUDED.status, coordinator_model=EXCLUDED.coordinator_model, updated_at=EXCLUDED.updated_at, completed_at=EXCLUDED.completed_at",
        &mission.id, &mission.workspace_id, &mission.tenant_id, &mission.scope_type, &mission.scope_id, &mission.sub_id,
        &title, &objective, &mission.status, &mission.coordinator_model, &created_by, &created_at, &updated_at, &completed_at
    );
    publish_pg_notify(
        pool,
        "swarm_mission_updated",
        &mission.scope_type,
        &mission.scope_id,
        &mission.id,
    )
    .await;
    Ok(())
}

fn map_mission_row<R: Row>(r: &R) -> Result<SwarmMission, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    Ok(SwarmMission {
        id: r.try_get("id")?,
        workspace_id: r.try_get("workspace_id")?,
        tenant_id: r.try_get("tenant_id")?,
        scope_type: r.try_get("scope_type")?,
        scope_id: r.try_get("scope_id")?,
        sub_id: r.try_get("sub_id")?,
        title: r.try_get("title")?,
        objective: r.try_get("objective")?,
        status: r.try_get("status")?,
        coordinator_model: r.try_get("coordinator_model")?,
        created_by: r.try_get("created_by")?,
        created_at: parse_dt(&r.try_get::<String, _>("created_at")?),
        updated_at: parse_dt(&r.try_get::<String, _>("updated_at")?),
        completed_at: parse_opt_dt(r.try_get("completed_at")?),
        ..Default::default()
    })
}

pub async fn get_mission(
    pool: &DbPool,
    mission_id: &str,
    workspace_id: &str,
    tenant_id: &str,
) -> Result<Option<SwarmMission>, StorageError> {
    let mut rows = fetch_all_mapped!(
        pool,
        "SELECT id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at FROM swarm_missions WHERE id = ?1 AND workspace_id = ?2 AND tenant_id = ?3 LIMIT 1",
        "SELECT id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at FROM swarm_missions WHERE id = $1 AND workspace_id = $2 AND tenant_id = $3 LIMIT 1",
        map_mission_row,
        mission_id, workspace_id, tenant_id
    )?;
    Ok(rows.pop())
}

pub async fn list_missions(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
    limit: i64,
) -> Result<Vec<SwarmMission>, StorageError> {
    fetch_all_mapped!(
        pool,
        "SELECT id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at FROM swarm_missions WHERE workspace_id = ?1 AND tenant_id = ?2 ORDER BY updated_at DESC LIMIT ?3",
        "SELECT id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at FROM swarm_missions WHERE workspace_id = $1 AND tenant_id = $2 ORDER BY updated_at DESC LIMIT $3",
        map_mission_row,
        workspace_id, tenant_id, limit
    )
}

pub async fn upsert_worker(pool: &DbPool, worker: &SwarmWorkerState) -> Result<(), StorageError> {
    let name = redact_secrets(&worker.name);
    let task_summary = redact_secrets(&worker.task_summary);
    let output_summary = redact_secrets(&worker.output_summary);
    let evidence_json = serde_json::to_string(&redact_evidence(&worker.evidence))?;
    let started_at = worker.started_at.to_rfc3339();
    let updated_at = worker.updated_at.to_rfc3339();
    let completed_at = worker.completed_at.map(|d| d.to_rfc3339());
    let role = worker.role.as_str();

    exec_dual!(
        pool,
        "INSERT INTO swarm_workers (id, mission_id, workspace_id, tenant_id, role, name, model_id, status, task_summary, output_summary, evidence_json, started_at, updated_at, completed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(id) DO UPDATE SET status=excluded.status, task_summary=excluded.task_summary, output_summary=excluded.output_summary, evidence_json=excluded.evidence_json, updated_at=excluded.updated_at, completed_at=excluded.completed_at",
        "INSERT INTO swarm_workers (id, mission_id, workspace_id, tenant_id, role, name, model_id, status, task_summary, output_summary, evidence_json, started_at, updated_at, completed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT(id) DO UPDATE SET status=EXCLUDED.status, task_summary=EXCLUDED.task_summary, output_summary=EXCLUDED.output_summary, evidence_json=EXCLUDED.evidence_json, updated_at=EXCLUDED.updated_at, completed_at=EXCLUDED.completed_at",
        &worker.id, &worker.mission_id, &worker.workspace_id, &worker.tenant_id, role, &name, &worker.model_id, &worker.status,
        &task_summary, &output_summary, &evidence_json, &started_at, &updated_at, &completed_at
    );
    publish_pg_notify(
        pool,
        "swarm_worker_updated",
        "swarm_mission",
        &worker.mission_id,
        &worker.id,
    )
    .await;
    Ok(())
}

fn map_worker_row<R: Row>(r: &R) -> Result<SwarmWorkerState, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let ev_s: String = r.try_get("evidence_json")?;
    Ok(SwarmWorkerState {
        id: r.try_get("id")?,
        mission_id: r.try_get("mission_id")?,
        workspace_id: r.try_get("workspace_id")?,
        tenant_id: r.try_get("tenant_id")?,
        role: SwarmRole::from_str_lossy(&r.try_get::<String, _>("role")?),
        name: r.try_get("name")?,
        provider: None,
        model_id: r.try_get("model_id")?,
        status: r.try_get("status")?,
        task_summary: r.try_get("task_summary")?,
        output_summary: r.try_get("output_summary")?,
        evidence: serde_json::from_str(&ev_s).unwrap_or_default(),
        started_at: parse_dt(&r.try_get::<String, _>("started_at")?),
        updated_at: parse_dt(&r.try_get::<String, _>("updated_at")?),
        completed_at: parse_opt_dt(r.try_get("completed_at")?),
        thinking_text: None,
        latency_ms: None,
        bisection_window: None,
        ..Default::default()
    })
}

pub async fn list_mission_workers(
    pool: &DbPool,
    mission_id: &str,
    tenant_id: &str,
) -> Result<Vec<SwarmWorkerState>, StorageError> {
    fetch_all_mapped!(
        pool,
        "SELECT id, mission_id, workspace_id, tenant_id, role, name, model_id, status, task_summary, output_summary, evidence_json, started_at, updated_at, completed_at FROM swarm_workers WHERE mission_id = ?1 AND tenant_id = ?2 ORDER BY started_at ASC",
        "SELECT id, mission_id, workspace_id, tenant_id, role, name, model_id, status, task_summary, output_summary, evidence_json, started_at, updated_at, completed_at FROM swarm_workers WHERE mission_id = $1 AND tenant_id = $2 ORDER BY started_at ASC",
        map_worker_row,
        mission_id, tenant_id
    )
}

pub async fn append_board_event(
    pool: &DbPool,
    event: &SwarmBoardEvent,
) -> Result<(), StorageError> {
    let author = redact_secrets(&event.author);
    let content = redact_secrets(&event.content);
    let evidence_json = serde_json::to_string(&redact_evidence(&event.evidence))?;
    let role = event.role.map(|r| r.as_str().to_string());
    let created_at = event.created_at.to_rfc3339();

    exec_dual!(
        pool,
        "INSERT INTO swarm_board_events (id, mission_id, workspace_id, tenant_id, author, role, event_kind, content, evidence_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) ON CONFLICT(id) DO NOTHING",
        "INSERT INTO swarm_board_events (id, mission_id, workspace_id, tenant_id, author, role, event_kind, content, evidence_json, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT(id) DO NOTHING",
        &event.id, &event.mission_id, &event.workspace_id, &event.tenant_id, &author, &role, &event.event_kind, &content, &evidence_json, &created_at
    );
    publish_pg_notify(
        pool,
        "swarm_board_event",
        "swarm_mission",
        &event.mission_id,
        &event.id,
    )
    .await;
    Ok(())
}

fn map_board_row<R: Row>(r: &R) -> Result<SwarmBoardEvent, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let role_s: Option<String> = r.try_get("role")?;
    let ev_s: String = r.try_get("evidence_json")?;
    Ok(SwarmBoardEvent {
        id: r.try_get("id")?,
        mission_id: r.try_get("mission_id")?,
        workspace_id: r.try_get("workspace_id")?,
        tenant_id: r.try_get("tenant_id")?,
        author: r.try_get("author")?,
        role: role_s.as_deref().map(SwarmRole::from_str_lossy),
        event_kind: r.try_get("event_kind")?,
        content: r.try_get("content")?,
        evidence: serde_json::from_str(&ev_s).unwrap_or_default(),
        created_at: parse_dt(&r.try_get::<String, _>("created_at")?),
    })
}

pub async fn list_board_events(
    pool: &DbPool,
    mission_id: &str,
    tenant_id: &str,
    limit: i64,
) -> Result<Vec<SwarmBoardEvent>, StorageError> {
    fetch_all_mapped!(
        pool,
        "SELECT id, mission_id, workspace_id, tenant_id, author, role, event_kind, content, evidence_json, created_at FROM swarm_board_events WHERE mission_id = ?1 AND tenant_id = ?2 ORDER BY created_at ASC LIMIT ?3",
        "SELECT id, mission_id, workspace_id, tenant_id, author, role, event_kind, content, evidence_json, created_at FROM swarm_board_events WHERE mission_id = $1 AND tenant_id = $2 ORDER BY created_at ASC LIMIT $3",
        map_board_row,
        mission_id, tenant_id, limit
    )
}

pub async fn upsert_schedule(pool: &DbPool, sched: &SwarmSchedule) -> Result<(), StorageError> {
    let prompt = redact_secrets(&sched.prompt);
    let approved_by = sched.approved_by.as_deref().map(redact_secrets);
    let created_by = redact_secrets(&sched.created_by);
    let enabled_i: i64 = i64::from(sched.enabled);
    let last_run = sched.last_run_at.map(|d| d.to_rfc3339());
    let next_run = sched.next_run_at.map(|d| d.to_rfc3339());
    let created_at = sched.created_at.to_rfc3339();

    exec_dual!(
        pool,
        "INSERT INTO swarm_schedules (id, kind, cron_expr, timezone, ttl_secs, enabled, approved_by, workspace_id, tenant_id, prompt, last_run_at, next_run_at, created_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(id) DO UPDATE SET cron_expr=excluded.cron_expr, timezone=excluded.timezone, ttl_secs=excluded.ttl_secs, enabled=excluded.enabled, approved_by=excluded.approved_by, prompt=excluded.prompt, last_run_at=excluded.last_run_at, next_run_at=excluded.next_run_at",
        "INSERT INTO swarm_schedules (id, kind, cron_expr, timezone, ttl_secs, enabled, approved_by, workspace_id, tenant_id, prompt, last_run_at, next_run_at, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT(id) DO UPDATE SET cron_expr=EXCLUDED.cron_expr, timezone=EXCLUDED.timezone, ttl_secs=EXCLUDED.ttl_secs, enabled=EXCLUDED.enabled, approved_by=EXCLUDED.approved_by, prompt=EXCLUDED.prompt, last_run_at=EXCLUDED.last_run_at, next_run_at=EXCLUDED.next_run_at",
        &sched.id, &sched.kind, &sched.cron_expr, &sched.timezone, sched.ttl_secs, enabled_i, &approved_by, &sched.workspace_id,
        &sched.tenant_id, &prompt, &last_run, &next_run, &created_by, &created_at
    );
    publish_pg_notify(
        pool,
        "swarm_schedule_updated",
        "workspace",
        &sched.workspace_id,
        &sched.id,
    )
    .await;
    Ok(())
}

fn map_schedule_row<R: Row>(r: &R) -> Result<SwarmSchedule, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<i64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<i32>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let ttl_secs = r.try_get::<Option<i64>, _>("ttl_secs").or_else(|_| {
        r.try_get::<Option<i32>, _>("ttl_secs")
            .map(|opt| opt.map(i64::from))
    })?;
    let enabled_num = r
        .try_get::<i64, _>("enabled")
        .or_else(|_| r.try_get::<i32, _>("enabled").map(i64::from))?;
    Ok(SwarmSchedule {
        id: r.try_get("id")?,
        kind: r.try_get("kind")?,
        cron_expr: r.try_get("cron_expr")?,
        timezone: r.try_get("timezone")?,
        ttl_secs,
        enabled: enabled_num != 0,
        approved_by: r.try_get("approved_by")?,
        workspace_id: r.try_get("workspace_id")?,
        tenant_id: r.try_get("tenant_id")?,
        prompt: r.try_get("prompt")?,
        last_run_at: parse_opt_dt(r.try_get("last_run_at")?),
        next_run_at: parse_opt_dt(r.try_get("next_run_at")?),
        created_by: r.try_get("created_by")?,
        created_at: parse_dt(&r.try_get::<String, _>("created_at")?),
        ..Default::default()
    })
}

pub async fn list_schedules(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
) -> Result<Vec<SwarmSchedule>, StorageError> {
    fetch_all_mapped!(
        pool,
        "SELECT id, kind, cron_expr, timezone, ttl_secs, enabled, approved_by, workspace_id, tenant_id, prompt, last_run_at, next_run_at, created_by, created_at FROM swarm_schedules WHERE workspace_id = ?1 AND tenant_id = ?2 ORDER BY created_at DESC",
        "SELECT id, kind, cron_expr, timezone, ttl_secs, enabled, approved_by, workspace_id, tenant_id, prompt, last_run_at, next_run_at, created_by, created_at FROM swarm_schedules WHERE workspace_id = $1 AND tenant_id = $2 ORDER BY created_at DESC",
        map_schedule_row,
        workspace_id, tenant_id
    )
}

pub async fn create_escalation(
    pool: &DbPool,
    req: &SwarmEscalationRequest,
) -> Result<(), StorageError> {
    let requested_by = redact_secrets(&req.requested_by);
    let reason = redact_secrets(&req.reason);
    let created_at = req.created_at.to_rfc3339();

    exec_dual!(
        pool,
        "INSERT INTO swarm_escalations (id, workspace_id, tenant_id, scope_type, scope_id, requested_by, reason, status, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT(id) DO NOTHING",
        "INSERT INTO swarm_escalations (id, workspace_id, tenant_id, scope_type, scope_id, requested_by, reason, status, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT(id) DO NOTHING",
        &req.id, &req.workspace_id, &req.tenant_id, &req.scope_type, &req.scope_id, &requested_by, &reason, &req.status, &created_at
    );
    publish_pg_notify(
        pool,
        "swarm_escalation_created",
        &req.scope_type,
        &req.scope_id,
        &req.id,
    )
    .await;
    Ok(())
}

fn map_escalation_row<R: Row>(r: &R) -> Result<SwarmEscalationRequest, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    Ok(SwarmEscalationRequest {
        id: r.try_get("id")?,
        workspace_id: r.try_get("workspace_id")?,
        tenant_id: r.try_get("tenant_id")?,
        scope_type: r.try_get("scope_type")?,
        scope_id: r.try_get("scope_id")?,
        requested_by: r.try_get("requested_by")?,
        reason: r.try_get("reason")?,
        status: r.try_get("status")?,
        created_at: parse_dt(&r.try_get::<String, _>("created_at")?),
    })
}

pub async fn list_escalations(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
) -> Result<Vec<SwarmEscalationRequest>, StorageError> {
    fetch_all_mapped!(
        pool,
        "SELECT id, workspace_id, tenant_id, scope_type, scope_id, requested_by, reason, status, created_at FROM swarm_escalations WHERE workspace_id = ?1 AND tenant_id = ?2 ORDER BY created_at DESC",
        "SELECT id, workspace_id, tenant_id, scope_type, scope_id, requested_by, reason, status, created_at FROM swarm_escalations WHERE workspace_id = $1 AND tenant_id = $2 ORDER BY created_at DESC",
        map_escalation_row,
        workspace_id, tenant_id
    )
}

pub async fn update_escalation_status(
    pool: &DbPool,
    id: &str,
    workspace_id: &str,
    tenant_id: &str,
    status: &str,
) -> Result<bool, StorageError> {
    let affected = exec_dual!(
        pool,
        "UPDATE swarm_escalations SET status = ?1 WHERE id = ?2 AND workspace_id = ?3 AND tenant_id = ?4",
        "UPDATE swarm_escalations SET status = $1 WHERE id = $2 AND workspace_id = $3 AND tenant_id = $4",
        status, id, workspace_id, tenant_id
    );
    if affected > 0 {
        publish_pg_notify(
            pool,
            "swarm_escalation_updated",
            "workspace",
            workspace_id,
            id,
        )
        .await;
    }
    Ok(affected > 0)
}
