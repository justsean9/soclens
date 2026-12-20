//! Tenant-scoped Splunk telemetry catalog domain models, fail-closed identifier
//! validation, read-only `tstats` discovery SPL generation, silent-source
//! detection, and deterministic CIM data model tagging.

use crate::entity_map::require_explicit_entity_tenant;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soclens_guards::{is_forbidden_invisible_char, validate_readonly_spl, validate_spl_time_bound};
use std::collections::{BTreeMap, BTreeSet};

/// Sources with no events for strictly more than 24 hours are flagged silent.
pub const SILENT_SOURCE_THRESHOLD_SECS: i64 = 86_400;
pub const DEFAULT_TSTATS_LOOKBACK: &str = "-7d";
pub const MAX_SPLUNK_INDEX_LEN: usize = 128;
pub const MAX_SPLUNK_SOURCETYPE_LEN: usize = 128;
pub const MAX_SPLUNK_SOURCE_LEN: usize = 256;
pub const MAX_TSTATS_INDEXES: usize = 64;

/// Persisted row representation in `splunk_telemetry_catalog`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SplunkCatalogRecord {
    pub tenant_id: String,
    #[serde(default)]
    pub instance_id: String,
    pub index_name: String,
    pub sourcetype: String,
    #[serde(default)]
    pub source: String,
    pub event_count: i64,
    pub host_count: i64,
    pub first_seen_at: Option<DateTime<Utc>>,
    pub last_seen_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub cim_data_models: Vec<String>,
    pub updated_at: DateTime<Utc>,
}

/// Source-level telemetry catalog entry rolled up under a sourcetype.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SplunkSourceRecord {
    pub source: String,
    pub sourcetype: String,
    pub index: String,
    pub event_count: i64,
    pub host_count: i64,
    pub first_seen_at: Option<DateTime<Utc>>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub silent: bool,
    pub cim_data_models: Vec<String>,
}

/// Sourcetype-level telemetry catalog rollup under an index.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SplunkSourcetypeRecord {
    pub sourcetype: String,
    pub index: String,
    pub event_count: i64,
    pub host_count: i64,
    pub first_seen_at: Option<DateTime<Utc>>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub silent: bool,
    pub cim_data_models: Vec<String>,
    pub sources: Vec<SplunkSourceRecord>,
}

/// Index-level telemetry catalog rollup for a single tenant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SplunkIndexRecord {
    pub index: String,
    pub event_count: i64,
    pub host_count: i64,
    pub first_seen_at: Option<DateTime<Utc>>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub silent_sources: usize,
    pub cim_data_models: Vec<String>,
    pub sourcetypes: Vec<SplunkSourcetypeRecord>,
}

/// Hierarchical tenant-scoped Splunk telemetry catalog payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SplunkTelemetryCatalogResponse {
    pub tenant_id: String,
    pub indexes: Vec<SplunkIndexRecord>,
    pub total_indexes: usize,
    pub total_sourcetypes: usize,
    pub total_sources: usize,
    pub silent_sources: usize,
    pub cim_data_models: Vec<String>,
    pub discovery_spl: String,
    pub refreshed_at: Option<DateTime<Utc>>,
}

/// SQL-pushed per-tenant knowledge and telemetry summary row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantKnowledgeSummary {
    pub tenant_id: String,
    pub entity_count: i64,
    pub learning_count: i64,
    pub static_context_count: i64,
    pub open_suggestion_count: i64,
    pub index_count: i64,
    pub sourcetype_count: i64,
    pub silent_sources: i64,
    pub last_seen_at: Option<DateTime<Utc>>,
}

fn has_control_or_invisible(raw: &str) -> bool {
    raw.chars()
        .any(|ch| ch.is_control() || is_forbidden_invisible_char(ch))
}

/// Strictly validate a Splunk index name (`^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}$`).
pub fn validate_splunk_index_name(raw: &str) -> Result<String, String> {
    if has_control_or_invisible(raw) {
        return Err("Splunk index name contains forbidden control or invisible characters.".into());
    }
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_SPLUNK_INDEX_LEN {
        return Err("Splunk index name must be 1..=128 ASCII characters.".into());
    }
    if s.contains("..") {
        return Err("Splunk index name must not contain '..'.".into());
    }
    let bytes = s.as_bytes();
    let valid_start = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_';
    let valid_rest = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-'));
    if !valid_start || !valid_rest {
        return Err(
            "Splunk index name must start with [A-Za-z0-9_] and contain only [A-Za-z0-9_-].".into(),
        );
    }
    Ok(s.to_string())
}

/// Strictly validate a Splunk sourcetype (`^[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,127}$`).
pub fn validate_splunk_sourcetype_name(raw: &str) -> Result<String, String> {
    if has_control_or_invisible(raw) {
        return Err("Splunk sourcetype contains forbidden control or invisible characters.".into());
    }
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_SPLUNK_SOURCETYPE_LEN {
        return Err("Splunk sourcetype must be 1..=128 ASCII characters.".into());
    }
    if s.contains("..") || s.contains("//") {
        return Err("Splunk sourcetype must not contain '..' or '//'.".into());
    }
    let bytes = s.as_bytes();
    let valid_start = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_';
    let valid_end = !matches!(bytes[bytes.len() - 1], b'.' | b':' | b'/');
    let valid_rest = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b':' | b'/' | b'-'));
    if !valid_start || !valid_end || !valid_rest {
        return Err(
            "Splunk sourcetype must contain only [A-Za-z0-9_.:/-] without trailing punctuation."
                .into(),
        );
    }
    Ok(s.to_string())
}

/// Validate a Splunk `source` value (empty string permitted for sourcetype-level rollups).
pub fn validate_splunk_source_name(raw: &str) -> Result<String, String> {
    if has_control_or_invisible(raw) {
        return Err("Splunk source contains forbidden control or invisible characters.".into());
    }
    let s = raw.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > MAX_SPLUNK_SOURCE_LEN {
        return Err("Splunk source must not exceed 256 characters.".into());
    }
    if s.contains("..") || s.chars().any(|c| matches!(c, '"' | '\'' | '`' | '|' | ';')) {
        return Err("Splunk source contains forbidden SPL metacharacters or '..'.".into());
    }
    Ok(s.to_string())
}

/// Validate a Splunk tenant field identifier (`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`).
pub fn validate_splunk_tenant_field(raw: &str) -> Result<String, String> {
    if has_control_or_invisible(raw) {
        return Err(
            "Splunk tenant field contains forbidden control or invisible characters.".into(),
        );
    }
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 || s.contains("..") {
        return Err("Splunk tenant field must be 1..=64 ASCII characters without '..'.".into());
    }
    let bytes = s.as_bytes();
    let valid_start = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    let valid_rest = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-'));
    if !valid_start || !valid_rest {
        return Err(
            "Splunk tenant field must start with [A-Za-z_] and contain only [A-Za-z0-9_.-].".into(),
        );
    }
    Ok(s.to_string())
}

fn validate_splunk_tenant_filter_value(raw: &str) -> Result<String, String> {
    let clean = require_explicit_entity_tenant(raw)?;
    if clean.chars().any(|c| {
        matches!(
            c,
            '"' | '\'' | '`' | '\\' | '|' | ';' | '(' | ')' | '*' | '\n' | '\r' | '\0'
        )
    }) {
        return Err("Splunk tenant filter value contains forbidden SPL metacharacters.".into());
    }
    Ok(clean)
}

/// Generate a strictly tenant-scoped read-only `tstats` discovery SPL query.
/// Fails closed when neither an index allowlist nor configured tenant fields are provided.
pub fn build_tenant_scoped_tstats_discovery_spl(
    indexes: &[String],
    lookback: &str,
    tenant_id: &str,
    tenant_fields: &[String],
) -> Result<String, String> {
    if indexes.len() > MAX_TSTATS_INDEXES {
        return Err(format!(
            "Too many indexes for discovery query (max {MAX_TSTATS_INDEXES})."
        ));
    }
    let clean_tenant = validate_splunk_tenant_filter_value(tenant_id)?;
    let mut clean_indexes = BTreeSet::new();
    for raw in indexes {
        clean_indexes.insert(validate_splunk_index_name(raw)?);
    }
    let mut clean_fields = BTreeSet::new();
    for raw in tenant_fields.iter().take(16) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            clean_fields.insert(validate_splunk_tenant_field(trimmed)?);
        }
    }
    if clean_indexes.is_empty() && clean_fields.is_empty() {
        return Err(
            "Validation error: Splunk telemetry catalog sync requires either existing tenant-scoped indexes or configured tenant_fields."
                .into(),
        );
    }

    let time_clause = if lookback.is_empty() {
        None
    } else if lookback.trim().is_empty() {
        return Err("Discovery SPL lookback must not be whitespace-only.".into());
    } else {
        let bound = validate_spl_time_bound(lookback, "earliest").map_err(|e| e.to_string())?;
        if bound
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '|' | ';' | '"' | '\'' | '`' | '\0'))
        {
            return Err("Discovery SPL lookback contains forbidden characters.".into());
        }
        Some(format!("earliest={bound} latest=now"))
    };

    let mut where_parts = Vec::new();
    if !clean_indexes.is_empty() {
        let expr = clean_indexes
            .iter()
            .map(|idx| format!("index=\"{idx}\""))
            .collect::<Vec<_>>()
            .join(" OR ");
        where_parts.push(if clean_indexes.len() > 1 {
            format!("({expr})")
        } else {
            expr
        });
    }
    if !clean_fields.is_empty() {
        let expr = clean_fields
            .iter()
            .map(|field| format!("{field}=\"{clean_tenant}\""))
            .collect::<Vec<_>>()
            .join(" OR ");
        where_parts.push(if clean_fields.len() > 1 {
            format!("({expr})")
        } else {
            expr
        });
    }
    if let Some(tc) = time_clause {
        where_parts.push(tc);
    }

    let spl = format!(
        "| tstats summariesonly=true count min(_time) max(_time) dc(host) where {} by index sourcetype",
        where_parts.join(" ")
    );
    validate_readonly_spl(&spl).map_err(|e| e.to_string())?;
    Ok(spl)
}

/// Generate a validated read-only `tstats` discovery SPL query over explicit indexes and lookback.
pub fn build_tstats_discovery_spl(indexes: &[String], lookback: &str) -> Result<String, String> {
    if indexes.len() > MAX_TSTATS_INDEXES {
        return Err(format!(
            "Too many indexes for discovery query (max {MAX_TSTATS_INDEXES})."
        ));
    }
    let mut clean_indexes = BTreeSet::new();
    for raw in indexes {
        clean_indexes.insert(validate_splunk_index_name(raw)?);
    }

    let time_clause = if lookback.is_empty() {
        None
    } else if lookback.trim().is_empty() {
        return Err("Discovery SPL lookback must not be whitespace-only.".into());
    } else {
        let bound = validate_spl_time_bound(lookback, "earliest").map_err(|e| e.to_string())?;
        if bound
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '|' | ';' | '"' | '\'' | '`' | '\0'))
        {
            return Err("Discovery SPL lookback contains forbidden characters.".into());
        }
        Some(format!("earliest={bound} latest=now"))
    };

    let mut where_parts = Vec::new();
    if !clean_indexes.is_empty() {
        let expr = clean_indexes
            .iter()
            .map(|idx| format!("index=\"{idx}\""))
            .collect::<Vec<_>>()
            .join(" OR ");
        where_parts.push(if clean_indexes.len() > 1 {
            format!("({expr})")
        } else {
            expr
        });
    }
    if let Some(tc) = time_clause {
        where_parts.push(tc);
    }

    let spl = if where_parts.is_empty() {
        "| tstats summariesonly=true count min(_time) max(_time) dc(host) by index sourcetype"
            .to_string()
    } else {
        format!(
            "| tstats summariesonly=true count min(_time) max(_time) dc(host) where {} by index sourcetype",
            where_parts.join(" ")
        )
    };

    validate_readonly_spl(&spl).map_err(|e| e.to_string())?;
    Ok(spl)
}

/// Return `true` if `last_seen_at` is missing or strictly older than 24 hours relative to `now`.
pub fn is_silent_source(last_seen_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    match last_seen_at {
        None => true,
        Some(ts) => now.signed_duration_since(ts).num_seconds() > SILENT_SOURCE_THRESHOLD_SECS,
    }
}

const CIM_TAG_RULES: &[(&str, &[&str])] = &[
    (
        "sysmon|wineventlog:security|crowdstrike|carbonblack|osquery|sentinelone|auditd",
        &["Endpoint.Processes"],
    ),
    (
        "sysmon|carbonblack",
        &["Endpoint.Filesystem", "Endpoint.Registry"],
    ),
    (
        "wineventlog:security|okta|azure:aad|entra|duo|linux_secure|sshd|o365:management:activity|aws:cloudtrail",
        &["Authentication"],
    ),
    (
        "wineventlog:security|aws:cloudtrail|azure:activity|gcp:audit|o365:management:activity|servicenow",
        &["Change"],
    ),
    (
        "pan:traffic|cisco:asa|fortinet|firewall|zeek:conn|bro:conn|vpcflow|aws:vpc:flowlogs|suricata|snort|stream:tcp",
        &["Network_Traffic"],
    ),
    (
        "zeek:dns|bro:dns|stream:dns|infoblox|ms:dns|bind",
        &["Network_Resolution"],
    ),
    (
        "stream:http|iis|nginx|apache|proxy|bluecoat|zscaler|cloudflare|zeek:http",
        &["Web"],
    ),
    (
        "o365:reporting:messagetrace|exchange|proofpoint|mimecast|msexchange|stream:smtp|email",
        &["Email"],
    ),
    (
        "suricata|snort|pan:threat|defender:alerts|splunk:notable",
        &["Intrusion_Detection"],
    ),
    ("notable|sentinelone:threats|risk", &["Alerts"]),
    (
        "antivirus|symantec|mcafee|defender|sentinelone|crowdstrike",
        &["Malware"],
    ),
    (
        "nessus|qualys|tenable|rapid7|wiz:vuln",
        &["Vulnerabilities"],
    ),
    ("asset|identity|cmdb", &["Inventory"]),
];

/// Deterministically tag a `(sourcetype, index)` pair with matching Splunk CIM data models.
pub fn tag_cim_data_models(sourcetype: &str, index: &str) -> Vec<String> {
    let st = sourcetype.trim().to_ascii_lowercase();
    let idx = index.trim().to_ascii_lowercase();
    let hay = format!("{st} {idx}");
    let mut tags = BTreeSet::new();
    for (needles, models) in CIM_TAG_RULES {
        if needles.split('|').any(|n| hay.contains(n)) {
            tags.extend(models.iter().map(|m| (*m).to_string()));
        }
    }
    if st == "dns" {
        tags.insert("Network_Resolution".to_string());
    }
    tags.into_iter().collect()
}

/// Merge explicit and inferred CIM tags in sorted, deduplicated order.
pub fn merge_cim_data_models(explicit: &[String], sourcetype: &str, index: &str) -> Vec<String> {
    let mut set: BTreeSet<String> = tag_cim_data_models(sourcetype, index).into_iter().collect();
    for tag in explicit {
        let t = tag.trim();
        if !t.is_empty() && !has_control_or_invisible(t) && t.len() <= 64 {
            set.insert(t.to_string());
        }
    }
    set.into_iter().collect()
}

fn opt_min(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn opt_max(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Roll up flat validated `SplunkCatalogRecord` rows into a tenant-scoped catalog hierarchy.
pub fn build_catalog_response(
    tenant_id: &str,
    records: &[SplunkCatalogRecord],
    now: DateTime<Utc>,
    search: Option<&str>,
    silent_only: bool,
    discovery_spl: String,
) -> Result<SplunkTelemetryCatalogResponse, String> {
    let clean_tenant = require_explicit_entity_tenant(tenant_id)?;
    let needle = search
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut grouped: BTreeMap<String, BTreeMap<String, Vec<SplunkSourceRecord>>> = BTreeMap::new();
    let mut refreshed_at: Option<DateTime<Utc>> = None;

    for rec in records {
        let rec_tenant = require_explicit_entity_tenant(&rec.tenant_id)?;
        if !rec_tenant.eq_ignore_ascii_case(&clean_tenant) {
            return Err("Cross-tenant Splunk catalog record rejected.".into());
        }
        let idx_name = validate_splunk_index_name(&rec.index_name)?;
        let st_name = validate_splunk_sourcetype_name(&rec.sourcetype)?;
        let src_name = validate_splunk_source_name(&rec.source)?;
        let cim = merge_cim_data_models(&rec.cim_data_models, &st_name, &idx_name);
        let silent = is_silent_source(rec.last_seen_at, now);
        refreshed_at = opt_max(refreshed_at, Some(rec.updated_at));

        if silent_only && !silent {
            continue;
        }
        if let Some(ref q) = needle {
            let matches_text = idx_name.to_ascii_lowercase().contains(q)
                || st_name.to_ascii_lowercase().contains(q)
                || src_name.to_ascii_lowercase().contains(q)
                || cim.iter().any(|c| c.to_ascii_lowercase().contains(q));
            if !matches_text {
                continue;
            }
        }

        grouped
            .entry(idx_name.clone())
            .or_default()
            .entry(st_name.clone())
            .or_default()
            .push(SplunkSourceRecord {
                source: src_name,
                sourcetype: st_name,
                index: idx_name,
                event_count: rec.event_count.max(0),
                host_count: rec.host_count.max(0),
                first_seen_at: rec.first_seen_at,
                last_seen_at: rec.last_seen_at,
                silent,
                cim_data_models: cim,
            });
    }

    let mut indexes = Vec::with_capacity(grouped.len());
    let mut total_sourcetypes = 0usize;
    let mut total_sources = 0usize;
    let mut total_silent = 0usize;
    let mut all_cim = BTreeSet::new();

    for (idx_name, st_map) in grouped {
        let mut sourcetypes = Vec::with_capacity(st_map.len());
        let mut idx_events = 0i64;
        let mut idx_hosts = 0i64;
        let mut idx_first = None;
        let mut idx_last = None;
        let mut idx_silent = 0usize;
        let mut idx_cim = BTreeSet::new();

        for (st_name, mut sources) in st_map {
            sources.sort_by(|a, b| a.source.cmp(&b.source));
            let mut st_events = 0i64;
            let mut st_hosts = 0i64;
            let mut st_first = None;
            let mut st_last = None;
            let mut st_silent = false;
            let mut st_cim = BTreeSet::new();

            for src in &sources {
                st_events = st_events.saturating_add(src.event_count);
                st_hosts = st_hosts.max(src.host_count);
                st_first = opt_min(st_first, src.first_seen_at);
                st_last = opt_max(st_last, src.last_seen_at);
                if src.silent {
                    st_silent = true;
                    idx_silent += 1;
                }
                for tag in &src.cim_data_models {
                    st_cim.insert(tag.clone());
                    idx_cim.insert(tag.clone());
                    all_cim.insert(tag.clone());
                }
                total_sources += 1;
            }

            idx_events = idx_events.saturating_add(st_events);
            idx_hosts = idx_hosts.max(st_hosts);
            idx_first = opt_min(idx_first, st_first);
            idx_last = opt_max(idx_last, st_last);
            total_sourcetypes += 1;

            sourcetypes.push(SplunkSourcetypeRecord {
                sourcetype: st_name,
                index: idx_name.clone(),
                event_count: st_events,
                host_count: st_hosts,
                first_seen_at: st_first,
                last_seen_at: st_last,
                silent: st_silent,
                cim_data_models: st_cim.into_iter().collect(),
                sources,
            });
        }

        total_silent += idx_silent;
        indexes.push(SplunkIndexRecord {
            index: idx_name,
            event_count: idx_events,
            host_count: idx_hosts,
            first_seen_at: idx_first,
            last_seen_at: idx_last,
            silent_sources: idx_silent,
            cim_data_models: idx_cim.into_iter().collect(),
            sourcetypes,
        });
    }

    let total_indexes = indexes.len();
    Ok(SplunkTelemetryCatalogResponse {
        tenant_id: clean_tenant,
        indexes,
        total_indexes,
        total_sourcetypes,
        total_sources,
        silent_sources: total_silent,
        cim_data_models: all_cim.into_iter().collect(),
        discovery_spl,
        refreshed_at,
    })
}
