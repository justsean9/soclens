//! Tenant-scoped Splunk telemetry catalog and SQL-pushed tenant knowledge summary IPC commands.

use crate::commands::auth::{ensure_still_unlocked_at_epoch, require_unlocked_epoch};
use crate::commands::connectors::{build_splunk_connector, resolve_connector_http_options};
use crate::commands::rbac::{authorize_analyst_or_admin, redacted_audit_log};
use crate::commands::splunk_sync::collect_tenant_fields;
use crate::state::AppState;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;
use soclens_core::entity_map::require_explicit_entity_tenant;
use soclens_core::multi_instance::{resolve_integration_instances, DEFAULT_INSTANCE_ID};
use soclens_core::redaction::{is_forbidden_invisible_char, redact_secrets};
use soclens_core::splunk_catalog::{
    build_tenant_scoped_tstats_discovery_spl, tag_cim_data_models, validate_splunk_index_name,
    validate_splunk_source_name, validate_splunk_sourcetype_name, SplunkCatalogRecord,
    SplunkTelemetryCatalogResponse, TenantKnowledgeSummary, DEFAULT_TSTATS_LOOKBACK,
    MAX_TSTATS_INDEXES,
};
use soclens_storage::{audit_repo, splunk_catalog};
use std::collections::BTreeSet;
use tauri::State;

const MAX_CATALOG_SYNC_ROWS: usize = 5_000;
const MAX_INSTANCE_ID_LEN: usize = 128;
const MAX_SUMMARY_LIMIT: u32 = 500;
const DEFAULT_SUMMARY_LIMIT: u32 = 100;

async fn append_catalog_audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    status: &str,
    detail: &str,
) {
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(actor, action, target, status, detail),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
}

fn validate_optional_instance_id(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val
        .chars()
        .any(|c| c.is_control() || is_forbidden_invisible_char(c))
    {
        return Err("Validation error: instance_id contains forbidden characters.".into());
    }
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_INSTANCE_ID_LEN {
        return Err("Validation error: instance_id exceeds 128 characters.".into());
    }
    Ok(Some(trimmed.to_string()))
}

fn parse_splunk_count(val: Option<&Value>) -> i64 {
    match val {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))
            .unwrap_or(0)
            .max(0),
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .or_else(|_| s.trim().parse::<f64>().map(|f| f as i64))
            .unwrap_or(0)
            .max(0),
        _ => 0,
    }
}

fn parse_splunk_timestamp(val: Option<&Value>) -> Option<DateTime<Utc>> {
    let raw = match val {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => return None,
    };
    if raw.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(&raw) {
        return Some(dt.with_timezone(&Utc));
    }
    let epoch_f = raw
        .parse::<f64>()
        .ok()
        .filter(|f| f.is_finite() && *f >= 0.0)?;
    let secs = epoch_f.trunc() as i64;
    let nanos = ((epoch_f.fract()) * 1_000_000_000.0).round() as u32;
    Utc.timestamp_opt(secs, nanos.min(999_999_999)).single()
}

fn row_matches_tenant(row: &Value, clean_tenant: &str, tenant_fields: &[String]) -> bool {
    let tenant = clean_tenant.trim();
    if tenant.is_empty() || tenant.eq_ignore_ascii_case("global") || tenant_fields.is_empty() {
        return false;
    }
    let Some(obj) = row.as_object() else {
        return false;
    };
    let mut matched = false;
    for field in tenant_fields {
        for (k, v) in obj {
            if k.eq_ignore_ascii_case(field) {
                match v {
                    Value::Null => continue,
                    Value::String(s) => {
                        let found = s.trim();
                        if found.is_empty() {
                            continue;
                        }
                        if found.eq_ignore_ascii_case(tenant) {
                            matched = true;
                        } else {
                            return false;
                        }
                    }
                    Value::Array(arr) => {
                        for elem in arr {
                            match elem {
                                Value::Null => continue,
                                Value::String(s) => {
                                    let found = s.trim();
                                    if found.is_empty() {
                                        continue;
                                    }
                                    if found.eq_ignore_ascii_case(tenant) {
                                        matched = true;
                                    } else {
                                        return false;
                                    }
                                }
                                _ => return false,
                            }
                        }
                    }
                    _ => return false,
                }
            }
        }
    }
    matched
}

fn parse_tstats_rows(
    raw_rows: &[Value],
    clean_tenant: &str,
    storage_instance_id: &str,
    tenant_fields: &[String],
    now: DateTime<Utc>,
) -> Vec<SplunkCatalogRecord> {
    let mut records = Vec::new();
    for row in raw_rows.iter().take(MAX_CATALOG_SYNC_ROWS) {
        if !row_matches_tenant(row, clean_tenant, tenant_fields) {
            continue;
        }
        let Some(raw_idx) = row.get("index").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(raw_st) = row.get("sourcetype").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(index_name) = validate_splunk_index_name(raw_idx) else {
            continue;
        };
        let Ok(sourcetype) = validate_splunk_sourcetype_name(raw_st) else {
            continue;
        };
        let raw_src = row.get("source").and_then(|v| v.as_str()).unwrap_or("");
        let source = validate_splunk_source_name(raw_src).unwrap_or_default();
        let event_count = parse_splunk_count(row.get("count"));
        let host_count = parse_splunk_count(row.get("dc(host)").or_else(|| row.get("host_count")));
        let first_seen_at = parse_splunk_timestamp(
            row.get("min(_time)")
                .or_else(|| row.get("first_seen_at"))
                .or_else(|| row.get("firstTime")),
        );
        let last_seen_at = parse_splunk_timestamp(
            row.get("max(_time)")
                .or_else(|| row.get("last_seen_at"))
                .or_else(|| row.get("lastTime")),
        );
        let cim_data_models = tag_cim_data_models(&sourcetype, &index_name);
        records.push(SplunkCatalogRecord {
            tenant_id: clean_tenant.to_string(),
            instance_id: storage_instance_id.to_string(),
            index_name,
            sourcetype,
            source,
            event_count,
            host_count,
            first_seen_at,
            last_seen_at,
            cim_data_models,
            updated_at: now,
        });
    }
    records
}

pub async fn list_splunk_telemetry_catalog_inner(
    state: &AppState,
    tenant_id: String,
    search: Option<String>,
    silent_only: Option<bool>,
) -> Result<SplunkTelemetryCatalogResponse, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let _actor = authorize_analyst_or_admin(state, "list_splunk_telemetry_catalog").await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;

    let clean_tenant = require_explicit_entity_tenant(&tenant_id)?;
    let resp = splunk_catalog::list_splunk_catalog(
        &state.pool(),
        &clean_tenant,
        search.as_deref(),
        silent_only.unwrap_or(false),
        Utc::now(),
    )
    .await
    .map_err(|e| redact_secrets(&e.to_string()))?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    Ok(resp)
}

#[tauri::command]
pub async fn list_splunk_telemetry_catalog(
    state: State<'_, AppState>,
    tenant_id: String,
    search: Option<String>,
    silent_only: Option<bool>,
) -> Result<SplunkTelemetryCatalogResponse, String> {
    crate::commands::auth::require_unlocked(state.inner())?;
    let _start_epoch = state.current_auth_epoch();
    list_splunk_telemetry_catalog_inner(state.inner(), tenant_id, search, silent_only).await
}

pub async fn sync_splunk_telemetry_catalog_inner(
    state: &AppState,
    tenant_id: String,
    instance_id: Option<String>,
) -> Result<SplunkTelemetryCatalogResponse, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let actor = authorize_analyst_or_admin(state, "sync_splunk_telemetry_catalog").await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;

    let clean_tenant = require_explicit_entity_tenant(&tenant_id)?;
    let wanted_inst = validate_optional_instance_id(instance_id.as_deref())?;

    let snap = state.snapshot()?;
    let settings = snap.settings.clone();
    let secrets = snap.effective_secrets.clone();
    let tenant_fields = collect_tenant_fields(&settings, &snap.policy.env_tenant_fields);

    let instances: Vec<_> = resolve_integration_instances("splunk", &settings, &secrets)
        .into_iter()
        .filter(|i| i.enabled)
        .filter(|i| match &wanted_inst {
            Some(target) => i.instance_id.eq_ignore_ascii_case(target),
            None => true,
        })
        .collect();
    if instances.is_empty() {
        let msg = "No matching enabled Splunk instance is configured.".to_string();
        append_catalog_audit(
            state,
            &actor,
            "sync_splunk_telemetry_catalog",
            &clean_tenant,
            "unconfigured",
            &msg,
        )
        .await;
        return Err(msg);
    }

    let existing =
        splunk_catalog::list_splunk_catalog(&state.pool(), &clean_tenant, None, false, Utc::now())
            .await
            .ok();
    let seed_indexes: Vec<String> = existing
        .map(|cat| {
            cat.indexes
                .into_iter()
                .map(|i| i.index)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(MAX_TSTATS_INDEXES)
                .collect()
        })
        .unwrap_or_default();
    if seed_indexes.is_empty() && tenant_fields.is_empty() {
        let msg = "Validation error: Splunk telemetry catalog sync requires either existing tenant-scoped indexes or configured tenant_fields.".to_string();
        append_catalog_audit(
            state,
            &actor,
            "sync_splunk_telemetry_catalog",
            &clean_tenant,
            "blocked",
            &msg,
        )
        .await;
        return Err(msg);
    }
    let discovery_spl = build_tenant_scoped_tstats_discovery_spl(
        &seed_indexes,
        DEFAULT_TSTATS_LOOKBACK,
        &clean_tenant,
        &tenant_fields,
    )?;
    let now = Utc::now();
    let mut total_upserted = 0usize;

    for inst in instances {
        let splunk = build_splunk_connector(&inst.settings, &inst.secrets);
        if splunk.base_url.trim().is_empty() || !splunk.has_auth() {
            continue;
        }
        let (_, inst_proxy) = resolve_connector_http_options(&inst.settings);
        let search_res = splunk
            .oneshot_search_with_http_options(
                &discovery_spl,
                DEFAULT_TSTATS_LOOKBACK,
                "now",
                MAX_CATALOG_SYNC_ROWS,
                splunk.app.as_deref(),
                30,
                inst_proxy.as_deref(),
            )
            .await;
        ensure_still_unlocked_at_epoch(state, start_epoch)?;

        let result = match search_res {
            Ok(r) => r,
            Err(err) => {
                let mut safe = err.to_string();
                let tok = splunk.token.trim();
                if !tok.is_empty() {
                    safe = safe.replace(tok, "[REDACTED]");
                }
                let safe = redact_secrets(&safe);
                append_catalog_audit(
                    state,
                    &actor,
                    "sync_splunk_telemetry_catalog",
                    &clean_tenant,
                    "error",
                    &safe,
                )
                .await;
                return Err(safe);
            }
        };

        let storage_inst_id = if inst.instance_id == DEFAULT_INSTANCE_ID {
            String::new()
        } else {
            inst.instance_id.clone()
        };
        let records = parse_tstats_rows(
            &result.results,
            &clean_tenant,
            &storage_inst_id,
            &tenant_fields,
            now,
        );
        if !records.is_empty() {
            ensure_still_unlocked_at_epoch(state, start_epoch)?;
            total_upserted +=
                splunk_catalog::upsert_splunk_catalog(&state.pool(), &clean_tenant, &records)
                    .await
                    .map_err(|e| redact_secrets(&e.to_string()))?;
        }
    }

    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let resp = splunk_catalog::list_splunk_catalog(&state.pool(), &clean_tenant, None, false, now)
        .await
        .map_err(|e| redact_secrets(&e.to_string()))?;
    append_catalog_audit(
        state,
        &actor,
        "sync_splunk_telemetry_catalog",
        &clean_tenant,
        "ok",
        &format!(
            "Synced {total_upserted} telemetry row(s) for tenant `{clean_tenant}` ({} index(es), {} silent)",
            resp.total_indexes, resp.silent_sources
        ),
    )
    .await;
    Ok(resp)
}

#[tauri::command]
pub async fn sync_splunk_telemetry_catalog(
    state: State<'_, AppState>,
    tenant_id: String,
    instance_id: Option<String>,
) -> Result<SplunkTelemetryCatalogResponse, String> {
    crate::commands::auth::require_unlocked(state.inner())?;
    let _start_epoch = state.current_auth_epoch();
    sync_splunk_telemetry_catalog_inner(state.inner(), tenant_id, instance_id).await
}

pub async fn list_tenant_knowledge_summaries_inner(
    state: &AppState,
    search: Option<String>,
    issues_only: Option<bool>,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Vec<TenantKnowledgeSummary>, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let actor = authorize_analyst_or_admin(state, "list_tenant_knowledge_summaries").await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;

    let eff_limit = limit
        .unwrap_or(DEFAULT_SUMMARY_LIMIT)
        .clamp(1, MAX_SUMMARY_LIMIT) as usize;
    let eff_offset = offset.unwrap_or(0) as usize;
    let rows = splunk_catalog::list_tenant_summaries(
        &state.pool(),
        search.as_deref(),
        issues_only.unwrap_or(false),
        eff_limit,
        eff_offset,
        Utc::now(),
    )
    .await
    .map_err(|e| redact_secrets(&e.to_string()))?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    append_catalog_audit(
        state,
        &actor,
        "list_tenant_knowledge_summaries",
        "tenant_summaries",
        "ok",
        &format!(
            "Listed {} tenant knowledge summary row(s) (issues_only={}, limit={eff_limit}, offset={eff_offset})",
            rows.len(),
            issues_only.unwrap_or(false)
        ),
    )
    .await;
    Ok(rows)
}

#[tauri::command]
pub async fn list_tenant_knowledge_summaries(
    state: State<'_, AppState>,
    search: Option<String>,
    issues_only: Option<bool>,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Vec<TenantKnowledgeSummary>, String> {
    crate::commands::auth::require_unlocked(state.inner())?;
    let _start_epoch = state.current_auth_epoch();
    list_tenant_knowledge_summaries_inner(state.inner(), search, issues_only, limit, offset).await
}
