//! Read-only Loki (LogQL) query and label discovery adapter.

use crate::adapters::{
    build_ds_headers, optional_i64_arg, optional_string_arg, optional_u64_arg, require_string_arg,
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
    validate_loki_window, validate_readonly_logql, validate_unix_secs, GuardError,
    DEFAULT_LOKI_LIMIT, MAX_LOKI_LIMIT,
};

const MAX_LABELS_RETURNED: usize = 500;

/// Execute a read-only LogQL range query (`grafana_loki_query`) via HTTP `GET`.
pub async fn execute_loki_query(
    args: &Map<String, Value>,
    config: &McpConfig,
    executor: &dyn HttpExecutor,
    scrubber: &SecretScrubber,
) -> Result<Value, McpError> {
    let query = require_string_arg(args, "query")?;
    let clean_query = validate_readonly_logql(query)?;

    let now_secs = Utc::now().timestamp();
    let end_secs = validate_unix_secs(
        optional_i64_arg(args, "end_secs")?.unwrap_or(now_secs),
        "Loki end_secs",
    )?;
    let lookback_mins = optional_u64_arg(args, "lookback_minutes")?
        .unwrap_or(60)
        .clamp(1, 7 * 24 * 60) as i64;
    let start_secs = validate_unix_secs(
        optional_i64_arg(args, "start_secs")?
            .unwrap_or_else(|| end_secs.saturating_sub(lookback_mins * 60)),
        "Loki start_secs",
    )?;
    let start_ns = start_secs
        .checked_mul(1_000_000_000)
        .ok_or_else(|| GuardError::QueryBlocked("Loki start timestamp overflow.".into()))?;
    let end_ns = end_secs
        .checked_mul(1_000_000_000)
        .ok_or_else(|| GuardError::QueryBlocked("Loki end timestamp overflow.".into()))?;
    let req_limit = optional_u64_arg(args, "limit")?
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
        .unwrap_or(DEFAULT_LOKI_LIMIT);
    let (valid_start_ns, valid_end_ns, guard_limit) =
        validate_loki_window(start_ns, end_ns, req_limit)?;
    let direction = match optional_string_arg(args, "direction")?.map(str::trim) {
        Some("forward") => "forward",
        Some("backward") | Some("") | None => "backward",
        Some(other) => {
            return Err(GuardError::QueryBlocked(format!(
                "Invalid Loki direction '{other}'; expected 'forward' or 'backward'."
            ))
            .into());
        }
    };

    // Fail closed if Loki is unconfigured.
    let Some(loki) = config.loki.as_ref() else {
        return Err(McpError::NotConfigured(
            "Loki is not configured (set LOKI_URL).".into(),
        ));
    };
    validate_outbound_url(&loki.base_url)?;

    let effective_limit = guard_limit.min(loki.max_rows).clamp(1, MAX_LOKI_LIMIT);
    let base = loki.base_url.trim_end_matches('/');
    let url = format!("{base}/loki/api/v1/query_range");
    let req = HttpRequest {
        method: HttpMethod::Get,
        url,
        headers: build_ds_headers(loki),
        query: vec![
            ("query".into(), clean_query.clone()),
            ("start".into(), valid_start_ns.to_string()),
            ("end".into(), valid_end_ns.to_string()),
            ("limit".into(), effective_limit.to_string()),
            ("direction".into(), direction.into()),
        ],
        form: Vec::new(),
        verify_ssl: loki.verify_ssl,
        ca_bundle: loki.ca_bundle.clone(),
        https_proxy: loki.https_proxy.clone(),
        timeout_secs: loki.timeout_secs,
        max_response_bytes: loki.max_response_bytes,
    };

    let resp = executor.execute(req, scrubber).await?;
    let parsed: Value = serde_json::from_str(&resp.body)
        .map_err(|e| McpError::Http(scrubber.scrub(&format!("Invalid Loki JSON response: {e}"))))?;
    let result_type = parsed
        .pointer("/data/resultType")
        .and_then(Value::as_str)
        .unwrap_or("streams")
        .to_string();
    let raw_items = parsed
        .pointer("/data/result")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    if result_type == "streams" {
        let mut entries = Vec::new();
        let mut total_entries = 0usize;
        for stream in raw_items {
            let labels = stream.get("stream").cloned().unwrap_or_else(|| json!({}));
            let values = stream
                .get("values")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            for pair in values {
                total_entries += 1;
                if entries.len() < effective_limit {
                    let ts = pair.get(0).and_then(Value::as_str).unwrap_or("");
                    let line = pair.get(1).and_then(Value::as_str).unwrap_or("");
                    entries.push(json!({
                        "timestamp_ns": ts,
                        "line": line,
                        "labels": labels,
                    }));
                }
            }
        }
        let truncated = total_entries > entries.len();
        Ok(json!({
            "executed_query": clean_query,
            "result_type": result_type,
            "entry_count": entries.len(),
            "total_entries": total_entries,
            "truncated": truncated,
            "entries": entries,
        }))
    } else {
        let total_series = raw_items.len();
        let truncated = total_series > effective_limit;
        let series: Vec<Value> = raw_items.iter().take(effective_limit).cloned().collect();
        Ok(json!({
            "executed_query": clean_query,
            "result_type": result_type,
            "series_count": series.len(),
            "total_series": total_series,
            "truncated": truncated,
            "series": series,
        }))
    }
}

/// Discover Loki label names or values for a label (`grafana_loki_labels`) via HTTP `GET`.
pub async fn execute_loki_labels(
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
        .map(|s| validate_unix_secs(s, "Loki label start_secs"))
        .transpose()?;
    let end_opt = optional_i64_arg(args, "end_secs")?
        .map(|e| validate_unix_secs(e, "Loki label end_secs"))
        .transpose()?;

    let mut query_params = Vec::new();
    match (start_opt, end_opt) {
        (Some(s), Some(e)) => {
            let s_ns = s
                .checked_mul(1_000_000_000)
                .ok_or_else(|| GuardError::QueryBlocked("Loki label start overflow.".into()))?;
            let e_ns = e
                .checked_mul(1_000_000_000)
                .ok_or_else(|| GuardError::QueryBlocked("Loki label end overflow.".into()))?;
            validate_loki_window(s_ns, e_ns, DEFAULT_LOKI_LIMIT)?;
            query_params.push(("start".into(), s_ns.to_string()));
            query_params.push(("end".into(), e_ns.to_string()));
        }
        (Some(s), None) => {
            let s_ns = s
                .checked_mul(1_000_000_000)
                .ok_or_else(|| GuardError::QueryBlocked("Loki label start overflow.".into()))?;
            let now_ns = Utc::now()
                .timestamp()
                .checked_mul(1_000_000_000)
                .ok_or_else(|| GuardError::QueryBlocked("Loki label end overflow.".into()))?;
            validate_loki_window(s_ns, now_ns, DEFAULT_LOKI_LIMIT)?;
            query_params.push(("start".into(), s_ns.to_string()));
        }
        (None, Some(e)) => {
            let lookback_mins = optional_u64_arg(args, "lookback_minutes")?
                .unwrap_or(60)
                .clamp(1, 7 * 24 * 60) as i64;
            let s = e.saturating_sub(lookback_mins * 60);
            let s_ns = s
                .checked_mul(1_000_000_000)
                .ok_or_else(|| GuardError::QueryBlocked("Loki label start overflow.".into()))?;
            let e_ns = e
                .checked_mul(1_000_000_000)
                .ok_or_else(|| GuardError::QueryBlocked("Loki label end overflow.".into()))?;
            validate_loki_window(s_ns, e_ns, DEFAULT_LOKI_LIMIT)?;
            query_params.push(("start".into(), s_ns.to_string()));
            query_params.push(("end".into(), e_ns.to_string()));
        }
        (None, None) => {}
    }

    let Some(loki) = config.loki.as_ref() else {
        return Err(McpError::NotConfigured(
            "Loki is not configured (set LOKI_URL).".into(),
        ));
    };
    validate_outbound_url(&loki.base_url)?;

    let base = loki.base_url.trim_end_matches('/');
    let url = match encoded_label {
        Some(enc) => format!("{base}/loki/api/v1/label/{enc}/values"),
        None => format!("{base}/loki/api/v1/labels"),
    };
    let req = HttpRequest {
        method: HttpMethod::Get,
        url,
        headers: build_ds_headers(loki),
        query: query_params,
        form: Vec::new(),
        verify_ssl: loki.verify_ssl,
        ca_bundle: loki.ca_bundle.clone(),
        https_proxy: loki.https_proxy.clone(),
        timeout_secs: loki.timeout_secs,
        max_response_bytes: loki.max_response_bytes,
    };

    let resp = executor.execute(req, scrubber).await?;
    let parsed: Value = serde_json::from_str(&resp.body)
        .map_err(|e| McpError::Http(scrubber.scrub(&format!("Invalid Loki JSON response: {e}"))))?;
    let labels: Vec<String> = parsed
        .get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .take(MAX_LABELS_RETURNED.min(loki.max_rows))
        .collect();
    Ok(json!({
        "label_name": label_name,
        "count": labels.len(),
        "values": labels,
    }))
}
