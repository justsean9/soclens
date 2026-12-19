use super::handlers_external::connector_http_options;
use super::ToolExecutionOutput;
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::adaptive_search::AdaptiveSearchConfig;
use soclens_connectors::transport::ReqwestTransport;
use soclens_core::redaction::redact_secrets;
use std::collections::HashMap;

/// Extract least-privilege 16-feed OSINT API keys (case-insensitive, excluding RF/DB/LLM secrets).
pub(crate) fn osint_api_keys(params: &ChatTurnParams) -> HashMap<String, String> {
    soclens_connectors::osint::filter_osint_16_feed_secrets(&params.secrets)
}

pub(crate) fn setting_str(params: &ChatTurnParams, key: &str) -> String {
    params
        .settings
        .custom_fields
        .get(key)
        .map(|v| v.trim().to_string())
        .unwrap_or_default()
}

pub(crate) fn setting_or_default(params: &ChatTurnParams, key: &str, default: &str) -> String {
    let v = setting_str(params, key);
    if v.is_empty() {
        default.to_string()
    } else {
        v
    }
}

pub(crate) fn secret_str(params: &ChatTurnParams, keys: &[&str]) -> String {
    for &key in keys {
        if let Some(val) = params.secrets.get(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

pub(crate) fn verify_ssl_flag(params: &ChatTurnParams, _key: &str) -> bool {
    params.settings.effective_verify_ssl()
}

pub(crate) fn build_reqwest_transport(
    params: &ChatTurnParams,
    verify_ssl_key: &str,
) -> ReqwestTransport {
    let (ca_bundle, https_proxy) = connector_http_options(params);
    ReqwestTransport {
        verify_ssl: verify_ssl_flag(params, verify_ssl_key),
        ca_bundle: ca_bundle.map(str::to_string),
        https_proxy: https_proxy.map(str::to_string),
        timeout_secs: 30,
        allow_loopback_http: true,
    }
}

pub(crate) fn arg_str(args: &Value, key: &str) -> String {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

pub(crate) fn arg_first_str(args: &Value, keys: &[&str]) -> String {
    for &k in keys {
        let v = arg_str(args, k);
        if !v.is_empty() {
            return v;
        }
    }
    String::new()
}

pub(crate) fn arg_opt_str(args: &Value, keys: &[&str]) -> Option<String> {
    let v = arg_first_str(args, keys);
    (!v.is_empty()).then_some(v)
}

pub(crate) fn arg_limit(args: &Value, default: usize) -> usize {
    args.get("limit")
        .and_then(|v| v.as_u64())
        .map(|n| (n as usize).clamp(1, 50))
        .unwrap_or(default)
}

pub(crate) fn arg_u32(args: &Value, key: &str, default: u32, min: u32, max: u32) -> u32 {
    args.get(key)
        .and_then(|v| v.as_u64())
        .map(|n| (n as u32).clamp(min, max))
        .unwrap_or(default)
}

pub(crate) fn adaptive_search_config(params: &ChatTurnParams) -> AdaptiveSearchConfig {
    if params.is_swarm_worker {
        AdaptiveSearchConfig::for_swarm()
    } else {
        AdaptiveSearchConfig::default()
    }
}

pub(crate) fn ok_out(summary: impl Into<String>, result_json: Value) -> ToolExecutionOutput {
    ToolExecutionOutput {
        summary: redact_secrets(&summary.into()),
        result_json,
        status: "ok".into(),
        matched_findings: vec![],
        sigma_card: None,
        bisection_window: None,
    }
}

pub(crate) fn err_out(summary: impl Into<String>, err: impl ToString) -> ToolExecutionOutput {
    let clean_err = redact_secrets(&err.to_string());
    let clean_sum = redact_secrets(&summary.into());
    ToolExecutionOutput {
        summary: format!("{clean_sum}: {clean_err}"),
        result_json: json!({ "error": clean_err }),
        status: "error".into(),
        matched_findings: vec![],
        sigma_card: None,
        bisection_window: None,
    }
}

pub(crate) fn not_configured_out(platform: &str, detail: &str) -> ToolExecutionOutput {
    ToolExecutionOutput {
        summary: format!("{platform} is not configured"),
        result_json: json!({ "error": format!("{platform} is not configured ({detail}).") }),
        status: "error".into(),
        matched_findings: vec![],
        sigma_card: None,
        bisection_window: None,
    }
}

pub(crate) fn blocked_out(
    summary: impl Into<String>,
    reason: impl ToString,
) -> ToolExecutionOutput {
    let clean_reason = redact_secrets(&reason.to_string());
    ToolExecutionOutput {
        summary: redact_secrets(&summary.into()),
        result_json: json!({ "ok": false, "error": clean_reason }),
        status: "blocked".into(),
        matched_findings: vec![],
        sigma_card: None,
        bisection_window: None,
    }
}

pub(crate) fn missing_arg_out(tool: &str, field: &str) -> ToolExecutionOutput {
    ToolExecutionOutput {
        summary: format!("{tool} requires `{field}`"),
        result_json: json!({ "error": format!("Missing required parameter `{field}` for `{tool}`.") }),
        status: "error".into(),
        matched_findings: vec![],
        sigma_card: None,
        bisection_window: None,
    }
}
