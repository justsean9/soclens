//! Bounded, read-only Grafana Loki LogQL live validation (`/loki/api/v1/query_range`
//! and `/ready`).

use super::{
    failure_result, sanitize_error, truncate_diagnostic, validate_validation_base_url,
    LokiValidationConfig, SigmaLiveTarget, SigmaLiveValidationRequest, SigmaLiveValidationResult,
    SigmaValidationTargetStatus, DEFAULT_LOKI_LOOKBACK_SECS, MAX_SAMPLE_EVENTS,
    MAX_VALIDATION_RESULTS,
};
use crate::grafana::{validate_loki_window, validate_readonly_logql, validate_unix_secs};
use crate::http_client::TLS_VERIFICATION_REQUIRED_MSG;
use crate::transport::{HttpJsonTransport, TransportRequest};
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::time::Instant;

fn parse_loki_time_bound(
    raw: Option<&str>,
    default_secs: i64,
    label: &str,
) -> Result<i64, ConnectorError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return validate_unix_secs(default_secs, label);
    };
    if s.eq_ignore_ascii_case("now") {
        return validate_unix_secs(Utc::now().timestamp(), label);
    }
    if let Ok(secs) = s.parse::<i64>() {
        return validate_unix_secs(secs, label);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return validate_unix_secs(dt.timestamp(), label);
    }
    if let Some(rel) = s.strip_prefix('-') {
        let (num_str, mult) = if let Some(n) = rel.strip_suffix('s') {
            (n, 1i64)
        } else if let Some(n) = rel.strip_suffix('m') {
            (n, 60i64)
        } else if let Some(n) = rel.strip_suffix('h') {
            (n, 3600i64)
        } else if let Some(n) = rel.strip_suffix('d') {
            (n, 86_400i64)
        } else {
            return Err(ConnectorError::GuardBlocked(format!(
                "Invalid Loki {label} '{s}'; expected unix seconds, RFC3339, 'now', or relative '-15m'/'-1h'."
            )));
        };
        let amount: i64 = num_str
            .parse()
            .map_err(|_| ConnectorError::GuardBlocked(format!("Invalid Loki {label} '{s}'.")))?;
        if amount <= 0 {
            return Err(ConnectorError::GuardBlocked(format!(
                "Invalid Loki {label} '{s}'; duration must be positive."
            )));
        }
        let offset_secs = amount.checked_mul(mult).ok_or_else(|| {
            ConnectorError::GuardBlocked(format!("Loki {label} duration '{s}' overflowed."))
        })?;
        let ts = Utc::now()
            .timestamp()
            .checked_sub(offset_secs)
            .ok_or_else(|| {
                ConnectorError::GuardBlocked(format!("Loki {label} timestamp '{s}' out of range."))
            })?;
        return validate_unix_secs(ts, label);
    }
    Err(ConnectorError::GuardBlocked(format!(
        "Invalid Loki {label} '{s}'; expected unix seconds, RFC3339, 'now', or relative '-15m'/'-1h'."
    )))
}

pub async fn validate_loki_live_with_transport(
    config: &LokiValidationConfig,
    req: &SigmaLiveValidationRequest,
    tx: &dyn HttpJsonTransport,
) -> SigmaLiveValidationResult {
    let started = Instant::now();
    let scrub = |s: &str| config.scrub_text(s);
    let fail = |diags: Vec<String>, err: String| {
        failure_result(SigmaLiveTarget::Loki, false, started, diags, err, &scrub)
    };

    if !config.is_configured() {
        return fail(vec![], "Loki validation target is not configured.".into());
    }
    if !config.verify_ssl {
        return fail(vec![], TLS_VERIFICATION_REQUIRED_MSG.into());
    }
    let base =
        match validate_validation_base_url(&config.base_url, config.allow_loopback_http, "Loki") {
            Ok(b) => b,
            Err(e) => return fail(vec![], sanitize_error(&e, &scrub)),
        };
    let clean_query = match validate_readonly_logql(&req.query) {
        Ok(q) => q,
        Err(e) => return fail(vec![], sanitize_error(&e, &scrub)),
    };
    let now_secs = Utc::now().timestamp();
    let end_secs = match parse_loki_time_bound(req.latest.as_deref(), now_secs, "latest") {
        Ok(v) => v,
        Err(e) => return fail(vec![], sanitize_error(&e, &scrub)),
    };
    let start_secs = match parse_loki_time_bound(
        req.earliest.as_deref(),
        end_secs.saturating_sub(DEFAULT_LOKI_LOOKBACK_SECS),
        "earliest",
    ) {
        Ok(v) => v,
        Err(e) => return fail(vec![], sanitize_error(&e, &scrub)),
    };
    let Some(start_ns) = start_secs.checked_mul(1_000_000_000) else {
        return fail(vec![], "Loki earliest timestamp overflow.".into());
    };
    let Some(end_ns) = end_secs.checked_mul(1_000_000_000) else {
        return fail(vec![], "Loki latest timestamp overflow.".into());
    };
    let (valid_start_ns, valid_end_ns, valid_limit) =
        match validate_loki_window(start_ns, end_ns, MAX_VALIDATION_RESULTS) {
            Ok(v) => v,
            Err(e) => return fail(vec![], sanitize_error(&e, &scrub)),
        };

    let mut http_req = match config.apply_auth(TransportRequest::get(format!(
        "{base}/loki/api/v1/query_range"
    ))) {
        Ok(r) => r,
        Err(e) => return fail(vec![], sanitize_error(&e, &scrub)),
    };
    http_req.query = vec![
        ("query".into(), clean_query),
        ("start".into(), valid_start_ns.to_string()),
        ("end".into(), valid_end_ns.to_string()),
        ("limit".into(), valid_limit.to_string()),
        ("direction".into(), "backward".into()),
    ];

    let resp = match tx.execute(http_req).await {
        Ok(r) => r,
        Err(e) => return fail(vec![], sanitize_error(&e, &scrub)),
    };
    if resp.status == 401 || resp.status == 403 {
        return fail(vec![], "Loki authentication failed (HTTP 401/403).".into());
    }
    if (300..400).contains(&resp.status) {
        return fail(
            vec![],
            format!("Loki blocked unexpected redirect (HTTP {}).", resp.status),
        );
    }
    if resp.status >= 400 {
        let detail = config.scrub_text(&resp.body);
        let msg = if detail.trim().is_empty() {
            format!("Loki query validation failed (HTTP {}).", resp.status)
        } else {
            format!(
                "Loki query validation failed (HTTP {}): {detail}",
                resp.status
            )
        };
        return fail(vec![msg.clone()], msg);
    }
    if !(200..300).contains(&resp.status) {
        return fail(
            vec![],
            format!("Loki unexpected HTTP status {}.", resp.status),
        );
    }
    let json = match resp.json() {
        Ok(v) => v,
        Err(e) => return fail(vec![], sanitize_error(&e, &scrub)),
    };
    if json.get("status").and_then(Value::as_str) != Some("success") {
        let err_msg = json
            .get("error")
            .or_else(|| json.get("message"))
            .and_then(Value::as_str)
            .map(|s| config.scrub_text(s))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Loki reported a non-success query status.".into());
        return fail(vec![err_msg.clone()], err_msg);
    }

    let data_obj = json.get("data");
    let result_type = data_obj
        .and_then(|d| d.get("resultType"))
        .and_then(Value::as_str)
        .unwrap_or("streams");
    let arr = data_obj
        .and_then(|d| d.get("result"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let (sample_events, match_count) = if result_type == "streams" {
        let mut samples = Vec::new();
        let mut total = 0usize;
        for stream in arr {
            let labels = stream.get("stream").cloned().unwrap_or(Value::Null);
            if let Some(values) = stream.get("values").and_then(Value::as_array) {
                for pair in values {
                    total = total.saturating_add(1);
                    if samples.len() < MAX_SAMPLE_EVENTS {
                        let ts = pair
                            .get(0)
                            .and_then(Value::as_str)
                            .map(|s| truncate_diagnostic(config.scrub_text(s)))
                            .unwrap_or_default();
                        let line = pair
                            .get(1)
                            .and_then(Value::as_str)
                            .map(|s| config.scrub_text(s))
                            .unwrap_or_default();
                        samples.push(serde_json::json!({
                            "timestamp": ts,
                            "labels": config.scrub_json(&labels),
                            "line": line,
                        }));
                    }
                }
            }
        }
        (samples, Some(total.min(valid_limit)))
    } else {
        let samples = arr
            .iter()
            .take(MAX_SAMPLE_EVENTS)
            .map(|item| config.scrub_json(item))
            .collect();
        (samples, Some(arr.len().min(valid_limit)))
    };

    SigmaLiveValidationResult {
        target: SigmaLiveTarget::Loki,
        valid: true,
        syntax_ok: true,
        execution_ms: started.elapsed().as_millis() as u64,
        match_count,
        sample_events,
        diagnostics: vec![truncate_diagnostic(format!(
            "Loki resultType={}",
            config.scrub_text(result_type)
        ))],
        error: None,
    }
}

pub async fn check_loki_health_with_transport(
    config: &LokiValidationConfig,
    tx: &dyn HttpJsonTransport,
) -> SigmaValidationTargetStatus {
    let endpoint = config.display_endpoint();
    let label = "Loki".to_string();
    let scrub = |s: &str| config.scrub_text(s);
    let status = |configured: bool, healthy: bool, msg: String| SigmaValidationTargetStatus {
        target: SigmaLiveTarget::Loki,
        label: label.clone(),
        endpoint: endpoint.clone(),
        configured,
        healthy,
        message: Some(msg),
    };

    if !config.is_configured() {
        return status(false, false, "Loki URL not configured.".into());
    }
    if !config.verify_ssl {
        return status(true, false, TLS_VERIFICATION_REQUIRED_MSG.into());
    }
    let base =
        match validate_validation_base_url(&config.base_url, config.allow_loopback_http, "Loki") {
            Ok(b) => b,
            Err(e) => return status(true, false, sanitize_error(&e, &scrub)),
        };
    let req = match config.apply_auth(TransportRequest::get(format!("{base}/ready"))) {
        Ok(r) => r,
        Err(e) => return status(true, false, sanitize_error(&e, &scrub)),
    };
    match tx.execute(req).await {
        Ok(resp) if (200..300).contains(&resp.status) => status(true, true, "Loki ready".into()),
        Ok(resp) if resp.status == 401 || resp.status == 403 => status(
            true,
            false,
            "Loki authentication failed (HTTP 401/403).".into(),
        ),
        Ok(resp) => status(
            true,
            false,
            format!("Loki health check HTTP {}", resp.status),
        ),
        Err(e) => status(true, false, sanitize_error(&e, &scrub)),
    }
}
