use crate::{DbPool, StorageError, WorkspaceSyncEvent};
use chrono::{DateTime, SecondsFormat, Utc};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    SwarmBoardEvent, SwarmEscalationRequest, SwarmEvidenceItem, SwarmMission, SwarmRole,
    SwarmSchedule, SwarmWorkerState, ToolTrace,
};
use sqlx::Row;

const MAX_REDACT_DEPTH: usize = 32;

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

pub(crate) use {exec_dual, fetch_all_mapped};

pub(crate) fn fmt_dt(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

pub(crate) fn parse_dt(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

pub(crate) fn parse_opt_dt(raw: Option<String>) -> Option<DateTime<Utc>> {
    raw.and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
        .map(|d| d.with_timezone(&Utc))
}

pub(crate) fn usize_to_i64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub(crate) fn i64_to_usize(value: i64) -> usize {
    usize::try_from(value.max(0)).unwrap_or(0)
}

fn is_sensitive_json_key(key: &str) -> bool {
    let norm: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect();
    matches!(
        norm.as_str(),
        "apikey"
            | "accesstoken"
            | "refreshtoken"
            | "clientsecret"
            | "secretkey"
            | "privatekey"
            | "password"
            | "passwd"
            | "authtoken"
            | "vaulttoken"
            | "bearertoken"
            | "sessiontoken"
            | "securitytoken"
            | "authorization"
            | "xapikey"
            | "xrftoken"
            | "xvaulttoken"
            | "xauthtoken"
            | "xgoogapikey"
            | "awssecretaccesskey"
            | "awssessiontoken"
    )
}

pub(crate) fn redact_json_value(value: &serde_json::Value) -> serde_json::Value {
    redact_json_value_inner(value, 0)
}

fn redact_json_value_inner(value: &serde_json::Value, depth: usize) -> serde_json::Value {
    if depth >= MAX_REDACT_DEPTH {
        return serde_json::Value::String("[REDACTED_MAX_DEPTH]".into());
    }
    match value {
        serde_json::Value::String(s) => serde_json::Value::String(redact_secrets(s)),
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|v| redact_json_value_inner(v, depth + 1))
                .collect(),
        ),
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_v = if is_sensitive_json_key(k) {
                    match v {
                        serde_json::Value::String(s) if !s.is_empty() => {
                            serde_json::Value::String("[REDACTED]".into())
                        }
                        other => redact_json_value_inner(other, depth + 1),
                    }
                } else {
                    redact_json_value_inner(v, depth + 1)
                };
                out.insert(redact_secrets(k), clean_v);
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

fn redact_json_str(raw: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(val) => {
            serde_json::to_string(&redact_json_value(&val)).unwrap_or_else(|_| redact_secrets(raw))
        }
        Err(_) => redact_secrets(raw),
    }
}

fn redact_tool_traces(traces: &[ToolTrace]) -> Vec<ToolTrace> {
    traces
        .iter()
        .map(|t| ToolTrace {
            tool_name: redact_secrets(&t.tool_name),
            summary: redact_secrets(&t.summary),
            status: redact_secrets(&t.status),
            duration_ms: t.duration_ms,
        })
        .collect()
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

pub(crate) async fn publish_pg_notify(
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
        let payload = if let Some(origin_id) = crate::lookup_pg_origin_id(pg) {
            crate::perf::pg_fast::encode_origin_pg_notify(&origin_id, evt).ok()
        } else {
            serde_json::to_string(&evt).ok()
        };
        if let Some(payload) = payload {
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
    let created_at = fmt_dt(mission.created_at);
    let updated_at = fmt_dt(mission.updated_at);
    let completed_at = mission.completed_at.map(fmt_dt);
    let phase_index = usize_to_i64(mission.phase_index);
    let max_phases = usize_to_i64(mission.max_phases);
    let budget_json = serde_json::to_string(&mission.budget)?;
    let usage_json = serde_json::to_string(&mission.usage)?;
    let seed_context_json = serde_json::to_string(&redact_json_value(&mission.seed_context))?;
    let final_report_md = redact_secrets(&mission.final_report_md);

    let affected = exec_dual!(
        pool,
        "INSERT INTO swarm_missions (id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at, phase_index, max_phases, budget_json, usage_json, seed_context_json, final_report_md, last_seq_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
         ON CONFLICT(id) DO UPDATE SET
           title=excluded.title, objective=excluded.objective, status=excluded.status,
           coordinator_model=excluded.coordinator_model, updated_at=excluded.updated_at,
           completed_at=excluded.completed_at, phase_index=excluded.phase_index,
           max_phases=excluded.max_phases, budget_json=excluded.budget_json,
           usage_json=excluded.usage_json, seed_context_json=excluded.seed_context_json,
           final_report_md=excluded.final_report_md,
           last_seq_id=MAX(swarm_missions.last_seq_id, excluded.last_seq_id)
         WHERE swarm_missions.workspace_id = excluded.workspace_id
           AND swarm_missions.tenant_id = excluded.tenant_id",
        "INSERT INTO swarm_missions (id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at, phase_index, max_phases, budget_json, usage_json, seed_context_json, final_report_md, last_seq_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
         ON CONFLICT(id) DO UPDATE SET
           title=EXCLUDED.title, objective=EXCLUDED.objective, status=EXCLUDED.status,
           coordinator_model=EXCLUDED.coordinator_model, updated_at=EXCLUDED.updated_at,
           completed_at=EXCLUDED.completed_at, phase_index=EXCLUDED.phase_index,
           max_phases=EXCLUDED.max_phases, budget_json=EXCLUDED.budget_json,
           usage_json=EXCLUDED.usage_json, seed_context_json=EXCLUDED.seed_context_json,
           final_report_md=EXCLUDED.final_report_md,
           last_seq_id=GREATEST(swarm_missions.last_seq_id, EXCLUDED.last_seq_id)
         WHERE swarm_missions.workspace_id = EXCLUDED.workspace_id
           AND swarm_missions.tenant_id = EXCLUDED.tenant_id",
        &mission.id, &mission.workspace_id, &mission.tenant_id, &mission.scope_type, &mission.scope_id, &mission.sub_id,
        &title, &objective, &mission.status, &mission.coordinator_model, &created_by, &created_at, &updated_at, &completed_at,
        phase_index, max_phases, &budget_json, &usage_json, &seed_context_json, &final_report_md, mission.last_seq_id
    );
    if affected == 0 {
        return Err(StorageError::Forbidden(
            "Mission ID belongs to a different workspace or tenant scope.".into(),
        ));
    }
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
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let budget_s: String = r.try_get("budget_json")?;
    let usage_s: String = r.try_get("usage_json")?;
    let seed_s: String = r.try_get("seed_context_json")?;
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
        phase_index: i64_to_usize(r.try_get("phase_index")?),
        max_phases: i64_to_usize(r.try_get("max_phases")?),
        budget: serde_json::from_str(&budget_s).unwrap_or_default(),
        usage: serde_json::from_str(&usage_s).unwrap_or_default(),
        seed_context: serde_json::from_str(&seed_s)
            .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new())),
        final_report_md: r.try_get("final_report_md")?,
        last_seq_id: r.try_get("last_seq_id")?,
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
        "SELECT id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at, phase_index, max_phases, budget_json, usage_json, seed_context_json, final_report_md, last_seq_id FROM swarm_missions WHERE id = ?1 AND workspace_id = ?2 AND tenant_id = ?3 LIMIT 1",
        "SELECT id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at, phase_index, max_phases, budget_json, usage_json, seed_context_json, final_report_md, last_seq_id FROM swarm_missions WHERE id = $1 AND workspace_id = $2 AND tenant_id = $3 LIMIT 1",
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
        "SELECT id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at, phase_index, max_phases, budget_json, usage_json, seed_context_json, final_report_md, last_seq_id FROM swarm_missions WHERE workspace_id = ?1 AND tenant_id = ?2 ORDER BY updated_at DESC LIMIT ?3",
        "SELECT id, workspace_id, tenant_id, scope_type, scope_id, sub_id, title, objective, status, coordinator_model, created_by, created_at, updated_at, completed_at, phase_index, max_phases, budget_json, usage_json, seed_context_json, final_report_md, last_seq_id FROM swarm_missions WHERE workspace_id = $1 AND tenant_id = $2 ORDER BY updated_at DESC LIMIT $3",
        map_mission_row,
        workspace_id, tenant_id, limit
    )
}

pub async fn upsert_worker(pool: &DbPool, worker: &SwarmWorkerState) -> Result<(), StorageError> {
    let name = redact_secrets(&worker.name);
    let provider = worker.provider.as_deref().map(redact_secrets);
    let task_summary = redact_secrets(&worker.task_summary);
    let output_summary = redact_secrets(&worker.output_summary);
    let evidence_json = serde_json::to_string(&redact_evidence(&worker.evidence))?;
    let started_at = fmt_dt(worker.started_at);
    let updated_at = fmt_dt(worker.updated_at);
    let completed_at = worker.completed_at.map(fmt_dt);
    let thinking_text = worker.thinking_text.as_deref().map(redact_secrets);
    let latency_ms = worker
        .latency_ms
        .map(|ms| i64::try_from(ms).unwrap_or(i64::MAX));
    let bisection_window = worker.bisection_window.as_deref().map(redact_secrets);
    let tool_traces_json = serde_json::to_string(&redact_tool_traces(&worker.tool_traces))?;
    let checkpoint_messages_json = redact_json_str(&worker.checkpoint_messages_json);
    let phase_index = usize_to_i64(worker.phase_index);
    let role = worker.role.as_str();

    let affected = exec_dual!(
        pool,
        "INSERT INTO swarm_workers (id, mission_id, workspace_id, tenant_id, task_id, phase_index, role, name, provider, model_id, status, task_summary, output_summary, evidence_json, started_at, updated_at, completed_at, thinking_text, latency_ms, bisection_window, tool_traces_json, checkpoint_messages_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)
         ON CONFLICT(id) DO UPDATE SET
           task_id=excluded.task_id, phase_index=excluded.phase_index, provider=excluded.provider,
           model_id=excluded.model_id, status=excluded.status, task_summary=excluded.task_summary,
           output_summary=excluded.output_summary, evidence_json=excluded.evidence_json,
           updated_at=excluded.updated_at, completed_at=excluded.completed_at,
           thinking_text=excluded.thinking_text, latency_ms=excluded.latency_ms,
           bisection_window=excluded.bisection_window, tool_traces_json=excluded.tool_traces_json,
           checkpoint_messages_json=excluded.checkpoint_messages_json
         WHERE swarm_workers.workspace_id = excluded.workspace_id
           AND swarm_workers.tenant_id = excluded.tenant_id
           AND swarm_workers.mission_id = excluded.mission_id",
        "INSERT INTO swarm_workers (id, mission_id, workspace_id, tenant_id, task_id, phase_index, role, name, provider, model_id, status, task_summary, output_summary, evidence_json, started_at, updated_at, completed_at, thinking_text, latency_ms, bisection_window, tool_traces_json, checkpoint_messages_json)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
         ON CONFLICT(id) DO UPDATE SET
           task_id=EXCLUDED.task_id, phase_index=EXCLUDED.phase_index, provider=EXCLUDED.provider,
           model_id=EXCLUDED.model_id, status=EXCLUDED.status, task_summary=EXCLUDED.task_summary,
           output_summary=EXCLUDED.output_summary, evidence_json=EXCLUDED.evidence_json,
           updated_at=EXCLUDED.updated_at, completed_at=EXCLUDED.completed_at,
           thinking_text=EXCLUDED.thinking_text, latency_ms=EXCLUDED.latency_ms,
           bisection_window=EXCLUDED.bisection_window, tool_traces_json=EXCLUDED.tool_traces_json,
           checkpoint_messages_json=EXCLUDED.checkpoint_messages_json
         WHERE swarm_workers.workspace_id = EXCLUDED.workspace_id
           AND swarm_workers.tenant_id = EXCLUDED.tenant_id
           AND swarm_workers.mission_id = EXCLUDED.mission_id",
        &worker.id, &worker.mission_id, &worker.workspace_id, &worker.tenant_id, &worker.task_id, phase_index, role, &name,
        &provider, &worker.model_id, &worker.status, &task_summary, &output_summary, &evidence_json, &started_at, &updated_at,
        &completed_at, &thinking_text, latency_ms, &bisection_window, &tool_traces_json, &checkpoint_messages_json
    );
    if affected == 0 {
        return Err(StorageError::Forbidden(
            "Worker ID belongs to a different mission or tenant scope.".into(),
        ));
    }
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
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<i64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let ev_s: String = r.try_get("evidence_json")?;
    let traces_s: String = r.try_get("tool_traces_json")?;
    let latency_ms = r
        .try_get::<Option<i64>, _>("latency_ms")?
        .and_then(|ms| u64::try_from(ms).ok());
    Ok(SwarmWorkerState {
        id: r.try_get("id")?,
        mission_id: r.try_get("mission_id")?,
        workspace_id: r.try_get("workspace_id")?,
        tenant_id: r.try_get("tenant_id")?,
        task_id: r.try_get("task_id")?,
        phase_index: i64_to_usize(r.try_get("phase_index")?),
        role: SwarmRole::from_str_lossy(&r.try_get::<String, _>("role")?),
        name: r.try_get("name")?,
        provider: r.try_get("provider")?,
        model_id: r.try_get("model_id")?,
        status: r.try_get("status")?,
        task_summary: r.try_get("task_summary")?,
        output_summary: r.try_get("output_summary")?,
        evidence: serde_json::from_str(&ev_s).unwrap_or_default(),
        started_at: parse_dt(&r.try_get::<String, _>("started_at")?),
        updated_at: parse_dt(&r.try_get::<String, _>("updated_at")?),
        completed_at: parse_opt_dt(r.try_get("completed_at")?),
        thinking_text: r.try_get("thinking_text")?,
        latency_ms,
        bisection_window: r.try_get("bisection_window")?,
        tool_traces: serde_json::from_str(&traces_s).unwrap_or_default(),
        checkpoint_messages_json: r.try_get("checkpoint_messages_json")?,
    })
}

pub async fn list_mission_workers(
    pool: &DbPool,
    mission_id: &str,
    tenant_id: &str,
) -> Result<Vec<SwarmWorkerState>, StorageError> {
    fetch_all_mapped!(
        pool,
        "SELECT id, mission_id, workspace_id, tenant_id, task_id, phase_index, role, name, provider, model_id, status, task_summary, output_summary, evidence_json, started_at, updated_at, completed_at, thinking_text, latency_ms, bisection_window, tool_traces_json, checkpoint_messages_json FROM swarm_workers WHERE mission_id = ?1 AND tenant_id = ?2 ORDER BY started_at ASC",
        "SELECT id, mission_id, workspace_id, tenant_id, task_id, phase_index, role, name, provider, model_id, status, task_summary, output_summary, evidence_json, started_at, updated_at, completed_at, thinking_text, latency_ms, bisection_window, tool_traces_json, checkpoint_messages_json FROM swarm_workers WHERE mission_id = $1 AND tenant_id = $2 ORDER BY started_at ASC",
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
    let created_at = fmt_dt(event.created_at);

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

pub(crate) fn map_board_row<R: Row>(r: &R) -> Result<SwarmBoardEvent, StorageError>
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
    let leased_by = sched.leased_by.as_deref().map(redact_secrets);
    let enabled_i: i64 = i64::from(sched.enabled);
    let last_run = sched.last_run_at.map(fmt_dt);
    let next_run = sched.next_run_at.map(fmt_dt);
    let created_at = fmt_dt(sched.created_at);
    let lease_until = sched.lease_until.map(fmt_dt);
    let expires_at = sched.expires_at.map(fmt_dt);

    let affected = exec_dual!(
        pool,
        "INSERT INTO swarm_schedules (id, kind, cron_expr, timezone, ttl_secs, enabled, approved_by, workspace_id, tenant_id, prompt, last_run_at, next_run_at, created_by, created_at, leased_by, lease_until, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
         ON CONFLICT(id) DO UPDATE SET
           cron_expr=excluded.cron_expr, timezone=excluded.timezone, ttl_secs=excluded.ttl_secs,
           enabled=excluded.enabled, approved_by=excluded.approved_by, prompt=excluded.prompt,
           last_run_at=excluded.last_run_at, next_run_at=excluded.next_run_at,
           leased_by=excluded.leased_by, lease_until=excluded.lease_until, expires_at=excluded.expires_at
         WHERE swarm_schedules.workspace_id = excluded.workspace_id
           AND swarm_schedules.tenant_id = excluded.tenant_id",
        "INSERT INTO swarm_schedules (id, kind, cron_expr, timezone, ttl_secs, enabled, approved_by, workspace_id, tenant_id, prompt, last_run_at, next_run_at, created_by, created_at, leased_by, lease_until, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
         ON CONFLICT(id) DO UPDATE SET
           cron_expr=EXCLUDED.cron_expr, timezone=EXCLUDED.timezone, ttl_secs=EXCLUDED.ttl_secs,
           enabled=EXCLUDED.enabled, approved_by=EXCLUDED.approved_by, prompt=EXCLUDED.prompt,
           last_run_at=EXCLUDED.last_run_at, next_run_at=EXCLUDED.next_run_at,
           leased_by=EXCLUDED.leased_by, lease_until=EXCLUDED.lease_until, expires_at=EXCLUDED.expires_at
         WHERE swarm_schedules.workspace_id = EXCLUDED.workspace_id
           AND swarm_schedules.tenant_id = EXCLUDED.tenant_id",
        &sched.id, &sched.kind, &sched.cron_expr, &sched.timezone, sched.ttl_secs, enabled_i, &approved_by, &sched.workspace_id,
        &sched.tenant_id, &prompt, &last_run, &next_run, &created_by, &created_at, &leased_by, &lease_until, &expires_at
    );
    if affected == 0 {
        return Err(StorageError::Forbidden(
            "Schedule ID belongs to a different workspace or tenant scope.".into(),
        ));
    }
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

pub(crate) fn map_schedule_row<R: Row>(r: &R) -> Result<SwarmSchedule, StorageError>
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
        leased_by: r.try_get("leased_by")?,
        lease_until: parse_opt_dt(r.try_get("lease_until")?),
        expires_at: parse_opt_dt(r.try_get("expires_at")?),
    })
}

pub async fn list_schedules(
    pool: &DbPool,
    workspace_id: &str,
    tenant_id: &str,
) -> Result<Vec<SwarmSchedule>, StorageError> {
    fetch_all_mapped!(
        pool,
        "SELECT id, kind, cron_expr, timezone, ttl_secs, enabled, approved_by, workspace_id, tenant_id, prompt, last_run_at, next_run_at, created_by, created_at, leased_by, lease_until, expires_at FROM swarm_schedules WHERE workspace_id = ?1 AND tenant_id = ?2 ORDER BY created_at DESC",
        "SELECT id, kind, cron_expr, timezone, ttl_secs, enabled, approved_by, workspace_id, tenant_id, prompt, last_run_at, next_run_at, created_by, created_at, leased_by, lease_until, expires_at FROM swarm_schedules WHERE workspace_id = $1 AND tenant_id = $2 ORDER BY created_at DESC",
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
