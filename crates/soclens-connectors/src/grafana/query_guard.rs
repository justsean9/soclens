//! Thin adapter delegating LogQL, PromQL, Grafana org ID, Unix timestamp,
//! and instance slug guardrails to the standalone `soclens-guards` crate.

use crate::ConnectorError;

pub use soclens_guards::grafana::{
    DEFAULT_LOKI_LIMIT, MAX_LOGQL_LEN, MAX_LOKI_LIMIT, MAX_LOKI_RANGE_SECS, MAX_PROMQL_LEN,
    MAX_PROM_POINTS, MAX_PROM_RANGE_SECS, MAX_UNIX_SECS,
};

/// Validate a positive bounded Unix timestamp in seconds (`1..=4_102_444_800`).
pub fn validate_unix_secs(ts: i64, label: &str) -> Result<i64, ConnectorError> {
    soclens_guards::grafana::validate_unix_secs(ts, label).map_err(Into::into)
}

/// Validate a Grafana instance slug (`[a-z0-9][a-z0-9_-]{0,31}`).
pub fn validate_instance_slug(raw: &str) -> Result<String, ConnectorError> {
    soclens_guards::grafana::validate_instance_slug(raw).map_err(Into::into)
}

/// Validate an optional Grafana Org ID (empty -> `None`, otherwise positive integer digits only).
pub fn validate_org_id(raw: &str) -> Result<Option<String>, ConnectorError> {
    soclens_guards::grafana::validate_org_id(raw).map_err(Into::into)
}

/// Validate a read-only LogQL query.
pub fn validate_readonly_logql(expr: &str) -> Result<String, ConnectorError> {
    soclens_guards::grafana::validate_readonly_logql(expr).map_err(Into::into)
}

/// Validate a read-only PromQL query.
pub fn validate_readonly_promql(expr: &str) -> Result<String, ConnectorError> {
    soclens_guards::grafana::validate_readonly_promql(expr).map_err(Into::into)
}

/// Validate Loki nanosecond time range (max 7 days) and clamp limit to `1..=500` (0 -> 100).
pub fn validate_loki_window(
    start_ns: i64,
    end_ns: i64,
    limit: usize,
) -> Result<(i64, i64, usize), ConnectorError> {
    soclens_guards::grafana::validate_loki_window(start_ns, end_ns, limit).map_err(Into::into)
}

/// Validate Prometheus range query window (max 30 days) and step (must be > 0 and <= 1000 points).
pub fn validate_prom_range_window(
    start_secs: i64,
    end_secs: i64,
    step_secs: i64,
) -> Result<(i64, i64, u64), ConnectorError> {
    soclens_guards::grafana::validate_prom_range_window(start_secs, end_secs, step_secs)
        .map_err(Into::into)
}
