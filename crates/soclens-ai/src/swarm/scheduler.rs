use crate::AiError;
use chrono::{DateTime, Duration, Utc};
use chrono_tz::Tz;
use croner::Cron;
use soclens_core::redaction::redact_secrets;
use soclens_core::SwarmSchedule;
use soclens_storage::{swarm_repo, StorageEngine};
use std::str::FromStr;
use uuid::Uuid;

/// Maximum TTL for `/watch` schedules (8 hours = 28,800 seconds).
pub const MAX_WATCH_TTL_SECS: i64 = 28_800;

/// Validate `/watch` TTL in seconds (`1 <= ttl_secs <= 28_800`).
pub fn validate_watch_ttl(ttl_secs: i64) -> Result<i64, AiError> {
    if !(1..=MAX_WATCH_TTL_SECS).contains(&ttl_secs) {
        return Err(AiError::Provider(format!(
            "Watch TTL must be between 1 and {MAX_WATCH_TTL_SECS} seconds (8h max); got {ttl_secs}."
        )));
    }
    Ok(ttl_secs)
}

/// Validate a 5-field cron expression and IANA timezone (`chrono-tz`), returning the next UTC run time.
pub fn validate_cron_expression(cron_expr: &str, timezone: &str) -> Result<DateTime<Utc>, AiError> {
    let trimmed_expr = cron_expr.trim();
    let field_count = trimmed_expr.split_whitespace().count();
    if field_count != 5 {
        return Err(AiError::Provider(format!(
            "Cron expression must have exactly 5 fields (min hour dom mon dow); got {field_count}."
        )));
    }
    let tz: Tz = timezone.trim().parse().map_err(|_| {
        AiError::Provider(format!(
            "Invalid IANA timezone `{}`.",
            redact_secrets(timezone)
        ))
    })?;
    let cron = Cron::from_str(trimmed_expr)
        .map_err(|e| AiError::Provider(format!("Invalid cron expression: {e}")))?;
    let now_tz = Utc::now().with_timezone(&tz);
    let next_tz = cron
        .find_next_occurrence(&now_tz, false)
        .map_err(|e| AiError::Provider(format!("Cron has no upcoming occurrence: {e}")))?;
    Ok(next_tz.with_timezone(&Utc))
}

/// Create and persist a time-bounded `/watch` schedule (`ttl_secs <= 28_800`).
pub async fn create_watch_schedule(
    storage: &StorageEngine,
    workspace_id: &str,
    tenant_id: &str,
    prompt: &str,
    ttl_secs: i64,
    created_by: &str,
) -> Result<SwarmSchedule, AiError> {
    let valid_ttl = validate_watch_ttl(ttl_secs)?;
    let clean_prompt = redact_secrets(prompt.trim());
    if clean_prompt.is_empty() {
        return Err(AiError::Provider("Watch prompt cannot be empty.".into()));
    }
    let now = Utc::now();
    let sched = SwarmSchedule {
        id: format!("sched_{}", Uuid::new_v4().simple()),
        kind: "watch".into(),
        cron_expr: String::new(),
        timezone: "UTC".into(),
        ttl_secs: Some(valid_ttl),
        enabled: true,
        approved_by: None,
        workspace_id: workspace_id.to_string(),
        tenant_id: if tenant_id.trim().is_empty() {
            "global".to_string()
        } else {
            tenant_id.trim().to_string()
        },
        prompt: clean_prompt,
        last_run_at: None,
        next_run_at: Some(now + Duration::seconds(60)),
        created_by: redact_secrets(created_by),
        created_at: now,
        ..Default::default()
    };
    swarm_repo::upsert_schedule(&storage.pool, &sched).await?;
    Ok(sched)
}

/// Create and persist a standing 5-field Cron hunt schedule validated with `croner` + `chrono-tz`.
pub async fn create_cron_schedule(
    storage: &StorageEngine,
    workspace_id: &str,
    tenant_id: &str,
    cron_expr: &str,
    timezone: &str,
    prompt: &str,
    created_by: &str,
) -> Result<SwarmSchedule, AiError> {
    let next_run = validate_cron_expression(cron_expr, timezone)?;
    let clean_prompt = redact_secrets(prompt.trim());
    if clean_prompt.is_empty() {
        return Err(AiError::Provider(
            "Cron hunt prompt cannot be empty.".into(),
        ));
    }
    let sched = SwarmSchedule {
        id: format!("sched_{}", Uuid::new_v4().simple()),
        kind: "cron".into(),
        cron_expr: cron_expr.trim().to_string(),
        timezone: timezone.trim().to_string(),
        ttl_secs: None,
        enabled: true,
        approved_by: None,
        workspace_id: workspace_id.to_string(),
        tenant_id: if tenant_id.trim().is_empty() {
            "global".to_string()
        } else {
            tenant_id.trim().to_string()
        },
        prompt: clean_prompt,
        last_run_at: None,
        next_run_at: Some(next_run),
        created_by: redact_secrets(created_by),
        created_at: Utc::now(),
        ..Default::default()
    };
    swarm_repo::upsert_schedule(&storage.pool, &sched).await?;
    Ok(sched)
}
