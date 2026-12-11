//! Read-only Splunk (SPL) query guard and oneshot search adapter.

use crate::adapters::{
    base64_basic::encode_basic_auth, optional_string_arg, optional_u64_arg, require_string_arg,
};
use crate::config::McpConfig;
use crate::error::McpError;
use crate::http::{
    validate_and_encode_path_segment, validate_outbound_url, HttpExecutor, HttpMethod, HttpRequest,
};
use crate::redact::SecretScrubber;
use serde_json::{json, Map, Value};
use soclens_guards::{validate_readonly_spl, validate_spl_time_bound, validate_splunk_app};

const DEFAULT_SPLUNK_EARLIEST: &str = "-24h";
const DEFAULT_SPLUNK_LATEST: &str = "now";
const DEFAULT_SPLUNK_COUNT: usize = 100;

/// Local fail-closed SPL validator (`spl_readonly_guard`) — performs zero network I/O.
pub fn validate_spl_tool(args: &Map<String, Value>) -> Result<Value, McpError> {
    let query = require_string_arg(args, "query")?;
    let safe_spl = validate_readonly_spl(query)?;
    let earliest = match optional_string_arg(args, "earliest_time")? {
        Some(e) if !e.trim().is_empty() => Some(validate_spl_time_bound(e, "earliest_time")?),
        _ => None,
    };
    let latest = match optional_string_arg(args, "latest_time")? {
        Some(l) if !l.trim().is_empty() => Some(validate_spl_time_bound(l, "latest_time")?),
        _ => None,
    };
    let app = match optional_string_arg(args, "app")? {
        Some(a) if !a.trim().is_empty() => Some(validate_splunk_app(a)?.to_string()),
        _ => None,
    };
    Ok(json!({
        "allowed": true,
        "sanitized_query": safe_spl,
        "earliest_time": earliest,
        "latest_time": latest,
        "app": app,
    }))
}

/// Execute a read-only Splunk oneshot search (`splunk_search`).
///
/// Deterministic SPL, time-bound, and app guards ALWAYS execute before checking
/// datasource configuration or issuing any HTTP request.
pub async fn execute_splunk_search(
    args: &Map<String, Value>,
    config: &McpConfig,
    executor: &dyn HttpExecutor,
    scrubber: &SecretScrubber,
) -> Result<Value, McpError> {
    let query = require_string_arg(args, "query")?;
    let earliest_raw = optional_string_arg(args, "earliest_time")?
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SPLUNK_EARLIEST);
    let latest_raw = optional_string_arg(args, "latest_time")?
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SPLUNK_LATEST);
    let app_arg = optional_string_arg(args, "app")?
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // 1. Deterministic fail-closed guards FIRST (zero HTTP on blocked queries).
    let safe_spl = validate_readonly_spl(query)?;
    let safe_earliest = validate_spl_time_bound(earliest_raw, "earliest_time")?;
    let safe_latest = validate_spl_time_bound(latest_raw, "latest_time")?;
    if let Some(app_ns) = app_arg {
        validate_splunk_app(app_ns)?;
    }

    // 2. Fail closed if Splunk is unconfigured or lacks credentials.
    let Some(sp) = config.splunk.as_ref() else {
        return Err(McpError::NotConfigured(
            "Splunk is not configured (set SPLUNK_URL and SPLUNK_TOKEN or SPLUNK_USERNAME/SPLUNK_PASSWORD).".into(),
        ));
    };
    if !sp.has_auth() {
        return Err(McpError::NotConfigured(
            "Splunk credentials are not configured (set SPLUNK_TOKEN or SPLUNK_USERNAME/SPLUNK_PASSWORD).".into(),
        ));
    }
    validate_outbound_url(&sp.base_url)?;

    let effective_app =
        app_arg.or_else(|| sp.app.as_deref().map(str::trim).filter(|s| !s.is_empty()));
    let base = sp.base_url.trim_end_matches('/');
    let url = match effective_app {
        Some(ns) => {
            let valid_app = validate_splunk_app(ns)?;
            let enc = validate_and_encode_path_segment(valid_app)?;
            format!("{base}/servicesNS/nobody/{enc}/search/jobs/oneshot")
        }
        None => format!("{base}/services/search/jobs/oneshot"),
    };

    let requested_count = optional_u64_arg(args, "max_count")?
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
        .unwrap_or(DEFAULT_SPLUNK_COUNT);
    let capped_count = requested_count.clamp(1, sp.max_rows);

    let mut headers = Vec::new();
    if let Some(tok) = sp
        .token
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        headers.push(("Authorization".into(), format!("Bearer {tok}")));
    } else if let (Some(u), Some(p)) = (
        sp.username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        sp.password
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty()),
    ) {
        headers.push(("Authorization".into(), encode_basic_auth(u, p)));
    }

    let req = HttpRequest {
        method: HttpMethod::Post,
        url,
        headers,
        query: Vec::new(),
        form: vec![
            ("search".into(), safe_spl.clone()),
            ("earliest_time".into(), safe_earliest.clone()),
            ("latest_time".into(), safe_latest.clone()),
            ("output_mode".into(), "json".into()),
            ("count".into(), capped_count.to_string()),
        ],
        verify_ssl: sp.verify_ssl,
        ca_bundle: sp.ca_bundle.clone(),
        https_proxy: sp.https_proxy.clone(),
        timeout_secs: sp.timeout_secs,
        max_response_bytes: sp.max_response_bytes,
    };

    let resp = executor.execute(req, scrubber).await?;
    let parsed: Value = serde_json::from_str(&resp.body).map_err(|e| {
        McpError::Http(scrubber.scrub(&format!("Invalid Splunk JSON response: {e}")))
    })?;
    let all_rows = parsed
        .get("results")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let total_rows = all_rows.len();
    let truncated = total_rows > capped_count;
    let results: Vec<Value> = all_rows.into_iter().take(capped_count).collect();

    Ok(json!({
        "executed_query": safe_spl,
        "earliest_time": safe_earliest,
        "latest_time": safe_latest,
        "row_count": results.len(),
        "total_rows": total_rows,
        "truncated": truncated,
        "results": results,
    }))
}
