//! Read-only Prometheus / Mimir (PromQL) query and label discovery adapter.

use crate::adapters::{
    build_ds_headers, optional_bool_arg, optional_i64_arg, optional_string_arg, optional_u64_arg,
    require_string_arg,
};
use crate::config::McpConfig;
use crate::error::McpError;
use crate::http::{
    validate_and_encode_path_segment, validate_outbound_url, HttpExecutor, HttpMethod, HttpRequest,
};
use crate::redact::SecretScrubber;
use chrono::Utc;
use serde_json::{json, Map, Value};
use soclens_guards::{
    validate_prom_range_window, validate_readonly_promql, validate_unix_secs, GuardError,
    MAX_PROM_RANGE_SECS,
};

const MAX_LABELS_RETURNED: usize = 500;

/// Execute a read-only PromQL instant or range query (`grafana_promql_query`) via HTTP `GET`.
pub async fn execute_promql_query(
    args: &Map<String, Value>,
    config: &McpConfig,
    executor: &dyn HttpExecutor,
    scrubber: &SecretScrubber,
) -> Result<Value, McpError> {
    let query = require_string_arg(args, "query")?;
    let clean_query = validate_readonly_promql(query)?;

    let range_query = optional_bool_arg(args, "range_query")?.unwrap_or(false);
    let now_secs = Utc::now().timestamp();
    let end_opt = optional_i64_arg(args, "end_secs")?;
    let end_secs = validate_unix_secs(end_opt.unwrap_or(now_secs), "Prometheus end_secs")?;
    let lookback_mins = optional_u64_arg(args, "lookback_minutes")?
        .unwrap_or(60)
        .clamp(1, 30 * 24 * 60) as i64;
    let start_secs = validate_unix_secs(
        optional_i64_arg(args, "start_secs")?
            .unwrap_or_else(|| end_secs.saturating_sub(lookback_mins * 60)),
        "Prometheus start_secs",
    )?;

    let range_bounds = if range_query {
        let span = end_secs
            .checked_sub(start_secs)
            .ok_or_else(|| GuardError::QueryBlocked("Prometheus time window overflow.".into()))?;
        if span <= 0 {
            return Err(GuardError::QueryBlocked(
                "Prometheus time window requires end_secs > start_secs.".into(),
            )
            .into());
        }
        let step_in = match optional_u64_arg(args, "step_secs")? {
            Some(s) => i64::try_from(s).unwrap_or(i64::MAX),
            None => (span / 200).max(15),
        };
        Some(validate_prom_range_window(start_secs, end_secs, step_in)?)
    } else {
        None
    };

    // Fail closed if Prometheus is unconfigured.
    let Some(prom) = config.prometheus.as_ref() else {
        return Err(McpError::NotConfigured(
            "Prometheus is not configured (set PROMETHEUS_URL).".into(),
        ));
    };
    validate_outbound_url(&prom.base_url)?;

    let base = prom.base_url.trim_end_matches('/');
    let (url, query_params) = if let Some((s, e, step)) = range_bounds {
        (
            format!("{base}/api/v1/query_range"),
            vec![
                ("query".into(), clean_query.clone()),
                ("start".into(), s.to_string()),
                ("end".into(), e.to_string()),
                ("step".into(), step.to_string()),
            ],
        )
    } else {
        let mut params = vec![("query".into(), clean_query.clone())];
        if end_opt.is_some() {
            params.push(("time".into(), end_secs.to_string()));
        }
        (format!("{base}/api/v1/query"), params)
    };

    let req = HttpRequest {
        method: HttpMethod::Get,
        url,
        headers: build_ds_headers(prom),
        query: query_params,
        form: Vec::new(),
        verify_ssl: prom.verify_ssl,
        ca_bundle: prom.ca_bundle.clone(),
        https_proxy: prom.https_proxy.clone(),
        timeout_secs: prom.timeout_secs,
        max_response_bytes: prom.max_response_bytes,
    };

    let resp = executor.execute(req, scrubber).await?;
    let parsed: Value = serde_json::from_str(&resp.body).map_err(|e| {
        McpError::Http(scrubber.scrub(&format!("Invalid Prometheus JSON response: {e}")))
    })?;
    let result_type = parsed
        .pointer("/data/resultType")
        .and_then(Value::as_str)
        .unwrap_or("vector")
        .to_string();
    let raw_series = parsed
        .pointer("/data/result")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let total_series = raw_series.len();
    let truncated = total_series > prom.max_rows;
    let series: Vec<Value> = raw_series.iter().take(prom.max_rows).cloned().collect();

    Ok(json!({
        "executed_query": clean_query,
        "range_query": range_query,
        "result_type": result_type,
        "series_count": series.len(),
        "total_series": total_series,
        "truncated": truncated,
        "series": series,
    }))
}

/// Discover Prometheus label names or values (`grafana_promql_labels`) via HTTP `GET`.
pub async fn execute_promql_labels(
    args: &Map<String, Value>,
    config: &McpConfig,
    executor: &dyn HttpExecutor,
    scrubber: &SecretScrubber,
) -> Result<Value, McpError> {
    let label_name = optional_string_arg(args, "label_name")?
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let encoded_label = match label_name {
        Some(name) => Some(validate_and_encode_path_segment(name)?),
        None => None,
    };

    let start_opt = optional_i64_arg(args, "start_secs")?
        .map(|s| validate_unix_secs(s, "Prometheus label start_secs"))
        .transpose()?;
    let end_opt = optional_i64_arg(args, "end_secs")?
        .map(|e| validate_unix_secs(e, "Prometheus label end_secs"))
        .transpose()?;

    let mut query_params = Vec::new();
    match (start_opt, end_opt) {
        (Some(s), Some(e)) => {
            let span = e.checked_sub(s).ok_or_else(|| {
                GuardError::QueryBlocked("Prometheus label window overflow.".into())
            })?;
            if span <= 0 || span > MAX_PROM_RANGE_SECS {
                return Err(GuardError::QueryBlocked(
                    "Prometheus label window must be positive and <= 30 days.".into(),
                )
                .into());
            }
            query_params.push(("start".into(), s.to_string()));
            query_params.push(("end".into(), e.to_string()));
        }
        (Some(s), None) => {
            let now = Utc::now().timestamp();
            let span = now.checked_sub(s).ok_or_else(|| {
                GuardError::QueryBlocked("Prometheus label window overflow.".into())
            })?;
            if span <= 0 || span > MAX_PROM_RANGE_SECS {
                return Err(GuardError::QueryBlocked(
                    "Prometheus label window must be positive and <= 30 days.".into(),
                )
                .into());
            }
            query_params.push(("start".into(), s.to_string()));
        }
        (None, Some(e)) => {
            let lookback_mins = optional_u64_arg(args, "lookback_minutes")?
                .unwrap_or(60)
                .clamp(1, (MAX_PROM_RANGE_SECS as u64) / 60) as i64;
            let s = e.saturating_sub(lookback_mins * 60);
            let span = e.checked_sub(s).ok_or_else(|| {
                GuardError::QueryBlocked("Prometheus label window overflow.".into())
            })?;
            if span <= 0 || span > MAX_PROM_RANGE_SECS {
                return Err(GuardError::QueryBlocked(
                    "Prometheus label window must be positive and <= 30 days.".into(),
                )
                .into());
            }
            query_params.push(("start".into(), s.to_string()));
            query_params.push(("end".into(), e.to_string()));
        }
        (None, None) => {}
    }

    let Some(prom) = config.prometheus.as_ref() else {
        return Err(McpError::NotConfigured(
            "Prometheus is not configured (set PROMETHEUS_URL).".into(),
        ));
    };
    validate_outbound_url(&prom.base_url)?;

    let base = prom.base_url.trim_end_matches('/');
    let url = match encoded_label {
        Some(enc) => format!("{base}/api/v1/label/{enc}/values"),
        None => format!("{base}/api/v1/labels"),
    };
    let req = HttpRequest {
        method: HttpMethod::Get,
        url,
        headers: build_ds_headers(prom),
        query: query_params,
        form: Vec::new(),
        verify_ssl: prom.verify_ssl,
        ca_bundle: prom.ca_bundle.clone(),
        https_proxy: prom.https_proxy.clone(),
        timeout_secs: prom.timeout_secs,
        max_response_bytes: prom.max_response_bytes,
    };

    let resp = executor.execute(req, scrubber).await?;
    let parsed: Value = serde_json::from_str(&resp.body).map_err(|e| {
        McpError::Http(scrubber.scrub(&format!("Invalid Prometheus JSON response: {e}")))
    })?;
    let labels: Vec<String> = parsed
        .get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .take(MAX_LABELS_RETURNED.min(prom.max_rows))
        .collect();
    Ok(json!({
        "label_name": label_name,
        "count": labels.len(),
        "values": labels,
    }))
}
