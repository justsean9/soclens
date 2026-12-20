//! Tenant-scoped Splunk telemetry catalog repository and SQL-pushed tenant summaries.

use super::validate_entity_tenant;
use crate::perf::pool_config::begin_immediate_sqlite;
use crate::{DbPool, StorageError};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use soclens_core::splunk_catalog::{
    build_catalog_response, build_tstats_discovery_spl, merge_cim_data_models,
    validate_splunk_index_name, validate_splunk_source_name, validate_splunk_sourcetype_name,
    SplunkCatalogRecord, SplunkTelemetryCatalogResponse, TenantKnowledgeSummary,
    DEFAULT_TSTATS_LOOKBACK, MAX_TSTATS_INDEXES, SILENT_SOURCE_THRESHOLD_SECS,
};
use soclens_core::validate_instance_slug;
use sqlx::{Database, Encode, QueryBuilder, Row, Type};
use std::collections::BTreeSet;

const MAX_SUMMARY_LIMIT: usize = 500;
const MAX_SEARCH_BYTES: usize = 512;

fn fmt_utc_secs(dt: DateTime<Utc>) -> String {
    dt.with_timezone(&Utc)
        .to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_opt_dt(raw: Option<String>) -> Option<DateTime<Utc>> {
    raw.as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

fn parse_dt(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn get_i64<R: Row>(r: &R, col: &str) -> Result<i64, sqlx::Error>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + Type<R::Database>,
{
    r.try_get::<i64, _>(col)
        .or_else(|_| r.try_get::<i32, _>(col).map(i64::from))
}

fn escape_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn validate_search_term(search: Option<&str>) -> Result<Option<String>, StorageError> {
    let Some(raw) = search else {
        return Ok(None);
    };
    if raw.chars().any(char::is_control) {
        return Err(StorageError::Validation(
            "Search query must not contain control characters.".into(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_SEARCH_BYTES {
        return Err(StorageError::Validation(format!(
            "Search query exceeds {MAX_SEARCH_BYTES} bytes."
        )));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

struct PreparedCatalogRow {
    tenant_id: String,
    instance_id: String,
    index_name: String,
    sourcetype: String,
    source: String,
    event_count: i64,
    host_count: i64,
    first_seen_at: Option<String>,
    last_seen_at: Option<String>,
    cim_json: String,
    updated_at: String,
}

fn prepare_catalog_records(
    tenant_id: &str,
    records: &[SplunkCatalogRecord],
) -> Result<Vec<PreparedCatalogRow>, StorageError> {
    let clean_tenant = validate_entity_tenant(tenant_id)?;
    let tenant_lc = clean_tenant.to_ascii_lowercase();
    let mut out = Vec::with_capacity(records.len());

    for rec in records {
        let rec_tenant = validate_entity_tenant(&rec.tenant_id)?;
        if !rec_tenant.eq_ignore_ascii_case(&tenant_lc) {
            return Err(StorageError::Validation(
                "Cross-tenant Splunk catalog write rejected.".into(),
            ));
        }
        let instance_id = if rec.instance_id.trim().is_empty() {
            String::new()
        } else {
            validate_instance_slug(&rec.instance_id).map_err(StorageError::Validation)?
        };
        let index_name =
            validate_splunk_index_name(&rec.index_name).map_err(StorageError::Validation)?;
        let sourcetype =
            validate_splunk_sourcetype_name(&rec.sourcetype).map_err(StorageError::Validation)?;
        let source = validate_splunk_source_name(&rec.source).map_err(StorageError::Validation)?;
        if rec.event_count < 0 || rec.host_count < 0 {
            return Err(StorageError::Validation(
                "Splunk catalog counts must be non-negative.".into(),
            ));
        }
        let cim = merge_cim_data_models(&rec.cim_data_models, &sourcetype, &index_name);
        out.push(PreparedCatalogRow {
            tenant_id: tenant_lc.clone(),
            instance_id,
            index_name,
            sourcetype,
            source,
            event_count: rec.event_count,
            host_count: rec.host_count,
            first_seen_at: rec.first_seen_at.map(fmt_utc_secs),
            last_seen_at: rec.last_seen_at.map(fmt_utc_secs),
            cim_json: serde_json::to_string(&cim)?,
            updated_at: fmt_utc_secs(rec.updated_at),
        });
    }
    Ok(out)
}

/// Atomically upsert tenant-scoped Splunk telemetry catalog rows, rejecting cross-tenant batches.
pub async fn upsert_splunk_catalog(
    pool: &DbPool,
    tenant_id: &str,
    records: &[SplunkCatalogRecord],
) -> Result<usize, StorageError> {
    let prepared = prepare_catalog_records(tenant_id, records)?;
    if prepared.is_empty() {
        return Ok(0);
    }

    match pool {
        DbPool::Sqlite(sq) => {
            let mut tx = begin_immediate_sqlite(sq).await?;
            for r in &prepared {
                sqlx::query(
                    "INSERT INTO splunk_telemetry_catalog (tenant_id, instance_id, index_name, sourcetype, source, event_count, host_count, first_seen_at, last_seen_at, cim_data_models_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     ON CONFLICT(tenant_id, instance_id, index_name, sourcetype, source) DO UPDATE SET
                         event_count = excluded.event_count,
                         host_count = excluded.host_count,
                         first_seen_at = COALESCE(excluded.first_seen_at, splunk_telemetry_catalog.first_seen_at),
                         last_seen_at = excluded.last_seen_at,
                         cim_data_models_json = excluded.cim_data_models_json,
                         updated_at = excluded.updated_at",
                )
                .bind(&r.tenant_id)
                .bind(&r.instance_id)
                .bind(&r.index_name)
                .bind(&r.sourcetype)
                .bind(&r.source)
                .bind(r.event_count)
                .bind(r.host_count)
                .bind(&r.first_seen_at)
                .bind(&r.last_seen_at)
                .bind(&r.cim_json)
                .bind(&r.updated_at)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
        DbPool::Postgres(pg) => {
            let mut tx = pg.begin().await?;
            for r in &prepared {
                sqlx::query(
                    "INSERT INTO splunk_telemetry_catalog (tenant_id, instance_id, index_name, sourcetype, source, event_count, host_count, first_seen_at, last_seen_at, cim_data_models_json, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                     ON CONFLICT(tenant_id, instance_id, index_name, sourcetype, source) DO UPDATE SET
                         event_count = EXCLUDED.event_count,
                         host_count = EXCLUDED.host_count,
                         first_seen_at = COALESCE(EXCLUDED.first_seen_at, splunk_telemetry_catalog.first_seen_at),
                         last_seen_at = EXCLUDED.last_seen_at,
                         cim_data_models_json = EXCLUDED.cim_data_models_json,
                         updated_at = EXCLUDED.updated_at",
                )
                .bind(&r.tenant_id)
                .bind(&r.instance_id)
                .bind(&r.index_name)
                .bind(&r.sourcetype)
                .bind(&r.source)
                .bind(r.event_count)
                .bind(r.host_count)
                .bind(&r.first_seen_at)
                .bind(&r.last_seen_at)
                .bind(&r.cim_json)
                .bind(&r.updated_at)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
    }
    Ok(prepared.len())
}

fn map_catalog_row<R: Row>(r: &R) -> Result<SplunkCatalogRecord, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + Type<R::Database>,
{
    let cim_json: String = r
        .try_get("cim_data_models_json")
        .unwrap_or_else(|_| "[]".into());
    Ok(SplunkCatalogRecord {
        tenant_id: r.try_get("tenant_id")?,
        instance_id: r.try_get("instance_id").unwrap_or_default(),
        index_name: r.try_get("index_name")?,
        sourcetype: r.try_get("sourcetype")?,
        source: r.try_get("source").unwrap_or_default(),
        event_count: get_i64(r, "event_count")?,
        host_count: get_i64(r, "host_count")?,
        first_seen_at: parse_opt_dt(r.try_get("first_seen_at").ok().flatten()),
        last_seen_at: parse_opt_dt(r.try_get("last_seen_at").ok().flatten()),
        cim_data_models: serde_json::from_str(&cim_json).unwrap_or_default(),
        updated_at: parse_dt(&r.try_get::<String, _>("updated_at")?),
    })
}

/// Fetch a single tenant's Splunk telemetry catalog hierarchy, failing closed on blank/`global` tenants.
pub async fn list_splunk_catalog(
    pool: &DbPool,
    tenant_id: &str,
    search: Option<&str>,
    silent_only: bool,
    now: DateTime<Utc>,
) -> Result<SplunkTelemetryCatalogResponse, StorageError> {
    let clean_tenant = validate_entity_tenant(tenant_id)?;
    let tenant_lc = clean_tenant.to_ascii_lowercase();
    let search_clean = validate_search_term(search)?;

    let mut rows = match pool {
        DbPool::Sqlite(sq) => {
            let read_pool = crate::lookup_read_pool(sq);
            sqlx::query(
                "SELECT tenant_id, instance_id, index_name, sourcetype, source, event_count, host_count, first_seen_at, last_seen_at, cim_data_models_json, updated_at
                 FROM splunk_telemetry_catalog
                 WHERE LOWER(TRIM(tenant_id)) = ?1
                 ORDER BY index_name ASC, sourcetype ASC, source ASC",
            )
            .bind(&tenant_lc)
            .fetch_all(&read_pool)
            .await?
            .iter()
            .map(map_catalog_row)
            .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(pg) => sqlx::query(
            "SELECT tenant_id, instance_id, index_name, sourcetype, source, event_count, host_count, first_seen_at, last_seen_at, cim_data_models_json, updated_at
             FROM splunk_telemetry_catalog
             WHERE LOWER(TRIM(tenant_id)) = $1
             ORDER BY index_name ASC, sourcetype ASC, source ASC",
        )
        .bind(&tenant_lc)
        .fetch_all(pg)
        .await?
        .iter()
        .map(map_catalog_row)
        .collect::<Result<Vec<_>, _>>()?,
    };

    // Defense-in-depth strict single-tenant filter.
    rows.retain(|r| r.tenant_id.trim().eq_ignore_ascii_case(&tenant_lc));

    let distinct_indexes: Vec<String> = rows
        .iter()
        .map(|r| r.index_name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(MAX_TSTATS_INDEXES)
        .collect();
    let discovery_spl = build_tstats_discovery_spl(&distinct_indexes, DEFAULT_TSTATS_LOOKBACK)
        .unwrap_or_else(|_| {
            "| tstats summariesonly=true count min(_time) max(_time) dc(host) by index sourcetype"
                .to_string()
        });

    build_catalog_response(
        &clean_tenant,
        &rows,
        now,
        search_clean.as_deref(),
        silent_only,
        discovery_spl,
    )
    .map_err(StorageError::Validation)
}

fn build_summaries_query<DB: Database>(
    silent_cutoff: &str,
    like_pat: Option<&str>,
    issues_only: bool,
    limit: i64,
    offset: i64,
) -> QueryBuilder<DB>
where
    for<'q> String: Encode<'q, DB> + Type<DB>,
    for<'q> i64: Encode<'q, DB> + Type<DB>,
{
    let mut qb = QueryBuilder::<DB>::new(
        "WITH tenants AS (
            SELECT LOWER(TRIM(tenant_id)) AS tenant_id FROM soc_entities
            WHERE TRIM(tenant_id) <> '' AND LOWER(TRIM(tenant_id)) <> 'global'
              AND COALESCE(tenant_quarantined, 0) = 0
            UNION
            SELECT LOWER(TRIM(tenant_id)) AS tenant_id FROM soc_learnings
            WHERE TRIM(tenant_id) <> '' AND LOWER(TRIM(tenant_id)) <> 'global'
            UNION
            SELECT LOWER(TRIM(tenant_id)) AS tenant_id FROM soc_static_context
            WHERE TRIM(tenant_id) <> '' AND LOWER(TRIM(tenant_id)) <> 'global'
            UNION
            SELECT LOWER(TRIM(tenant_id)) AS tenant_id FROM soc_entity_suggestions
            WHERE TRIM(tenant_id) <> '' AND LOWER(TRIM(tenant_id)) <> 'global'
            UNION
            SELECT LOWER(TRIM(tenant_id)) AS tenant_id FROM splunk_telemetry_catalog
            WHERE TRIM(tenant_id) <> '' AND LOWER(TRIM(tenant_id)) <> 'global'
        ),
        ent_agg AS (
            SELECT LOWER(TRIM(tenant_id)) AS tenant_id, COUNT(*) AS entity_count, MAX(last_seen_at) AS last_seen_at
            FROM soc_entities
            WHERE TRIM(tenant_id) <> '' AND LOWER(TRIM(tenant_id)) <> 'global'
              AND COALESCE(tenant_quarantined, 0) = 0
            GROUP BY LOWER(TRIM(tenant_id))
        ),
        lrn_agg AS (
            SELECT LOWER(TRIM(tenant_id)) AS tenant_id, COUNT(*) AS learning_count
            FROM soc_learnings
            WHERE TRIM(tenant_id) <> '' AND LOWER(TRIM(tenant_id)) <> 'global'
            GROUP BY LOWER(TRIM(tenant_id))
        ),
        sc_agg AS (
            SELECT LOWER(TRIM(tenant_id)) AS tenant_id, COUNT(*) AS static_context_count
            FROM soc_static_context
            WHERE TRIM(tenant_id) <> '' AND LOWER(TRIM(tenant_id)) <> 'global'
            GROUP BY LOWER(TRIM(tenant_id))
        ),
        sug_agg AS (
            SELECT LOWER(TRIM(tenant_id)) AS tenant_id, COUNT(*) AS open_suggestion_count
            FROM soc_entity_suggestions
            WHERE TRIM(tenant_id) <> '' AND LOWER(TRIM(tenant_id)) <> 'global'
              AND LOWER(TRIM(status)) = 'open'
            GROUP BY LOWER(TRIM(tenant_id))
        ),
        cat_agg AS (
            SELECT LOWER(TRIM(tenant_id)) AS tenant_id,
                   COUNT(DISTINCT index_name) AS index_count,
                   COUNT(DISTINCT index_name || ':' || sourcetype) AS sourcetype_count,
                   SUM(CASE WHEN last_seen_at IS NULL OR last_seen_at < ",
    );
    qb.push_bind(silent_cutoff.to_string()).push(
        " THEN 1 ELSE 0 END) AS silent_sources,
                   MAX(last_seen_at) AS last_seen_at
            FROM splunk_telemetry_catalog
            WHERE TRIM(tenant_id) <> '' AND LOWER(TRIM(tenant_id)) <> 'global'
            GROUP BY LOWER(TRIM(tenant_id))
        )
        SELECT t.tenant_id,
               COALESCE(e.entity_count, 0) AS entity_count,
               COALESCE(l.learning_count, 0) AS learning_count,
               COALESCE(sc.static_context_count, 0) AS static_context_count,
               COALESCE(sg.open_suggestion_count, 0) AS open_suggestion_count,
               COALESCE(c.index_count, 0) AS index_count,
               COALESCE(c.sourcetype_count, 0) AS sourcetype_count,
               COALESCE(c.silent_sources, 0) AS silent_sources,
               CASE
                   WHEN e.last_seen_at IS NULL THEN c.last_seen_at
                   WHEN c.last_seen_at IS NULL THEN e.last_seen_at
                   WHEN e.last_seen_at >= c.last_seen_at THEN e.last_seen_at
                   ELSE c.last_seen_at
               END AS last_seen_at
        FROM tenants t
        LEFT JOIN ent_agg e ON e.tenant_id = t.tenant_id
        LEFT JOIN lrn_agg l ON l.tenant_id = t.tenant_id
        LEFT JOIN sc_agg sc ON sc.tenant_id = t.tenant_id
        LEFT JOIN sug_agg sg ON sg.tenant_id = t.tenant_id
        LEFT JOIN cat_agg c ON c.tenant_id = t.tenant_id
        WHERE 1 = 1",
    );
    if let Some(pat) = like_pat {
        qb.push(" AND t.tenant_id LIKE ")
            .push_bind(pat.to_string())
            .push(r" ESCAPE '\'");
    }
    if issues_only {
        qb.push(" AND COALESCE(c.silent_sources, 0) > 0");
    }
    qb.push(" ORDER BY COALESCE(c.silent_sources, 0) DESC, t.tenant_id ASC LIMIT ")
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind(offset);
    qb
}

fn map_summary_row<R: Row>(r: &R) -> Result<TenantKnowledgeSummary, StorageError>
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + Type<R::Database>,
{
    Ok(TenantKnowledgeSummary {
        tenant_id: r.try_get("tenant_id")?,
        entity_count: get_i64(r, "entity_count")?,
        learning_count: get_i64(r, "learning_count")?,
        static_context_count: get_i64(r, "static_context_count")?,
        open_suggestion_count: get_i64(r, "open_suggestion_count")?,
        index_count: get_i64(r, "index_count")?,
        sourcetype_count: get_i64(r, "sourcetype_count")?,
        silent_sources: get_i64(r, "silent_sources")?,
        last_seen_at: parse_opt_dt(r.try_get("last_seen_at").ok().flatten()),
    })
}

/// SQL-pushed paginated tenant summary query supporting 50+ tenants without loading entity graphs.
pub async fn list_tenant_summaries(
    pool: &DbPool,
    search: Option<&str>,
    issues_only: bool,
    limit: usize,
    offset: usize,
    now: DateTime<Utc>,
) -> Result<Vec<TenantKnowledgeSummary>, StorageError> {
    let like_pat = validate_search_term(search)?.map(|q| format!("%{}%", escape_like(&q)));
    let cutoff = fmt_utc_secs(now - Duration::seconds(SILENT_SOURCE_THRESHOLD_SECS));
    let lim = i64::try_from(limit.clamp(1, MAX_SUMMARY_LIMIT)).unwrap_or(MAX_SUMMARY_LIMIT as i64);
    let off = i64::try_from(offset).unwrap_or(i64::MAX);

    let rows = match pool {
        DbPool::Sqlite(sq) => {
            let read_pool = crate::lookup_read_pool(sq);
            build_summaries_query::<sqlx::Sqlite>(
                &cutoff,
                like_pat.as_deref(),
                issues_only,
                lim,
                off,
            )
            .build()
            .fetch_all(&read_pool)
            .await?
            .iter()
            .map(map_summary_row)
            .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(pg) => build_summaries_query::<sqlx::Postgres>(
            &cutoff,
            like_pat.as_deref(),
            issues_only,
            lim,
            off,
        )
        .build()
        .fetch_all(pg)
        .await?
        .iter()
        .map(map_summary_row)
        .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(rows)
}
