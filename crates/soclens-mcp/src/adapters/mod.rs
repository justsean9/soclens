//! Read-only datasource adapters for Splunk (SPL), Loki (LogQL), and Prometheus (PromQL).
//!
//! Every adapter runs deterministic `soclens-guards` validation BEFORE issuing any HTTP request.

pub mod loki;
pub mod prometheus;
pub mod splunk;

use crate::config::{HttpDatasourceConfig, McpConfig};
use crate::error::McpError;
use crate::http::HttpExecutor;
use crate::redact::SecretScrubber;
use serde_json::{Map, Value};

/// Execute an already-authorized read-only tool via its corresponding adapter.
pub async fn dispatch_tool(
    tool_name: &str,
    args: &Map<String, Value>,
    config: &McpConfig,
    executor: &dyn HttpExecutor,
    scrubber: &SecretScrubber,
) -> Result<Value, McpError> {
    let mut out = match tool_name {
        "spl_readonly_guard" => splunk::validate_spl_tool(args)?,
        "splunk_search" => splunk::execute_splunk_search(args, config, executor, scrubber).await?,
        "grafana_loki_query" => loki::execute_loki_query(args, config, executor, scrubber).await?,
        "grafana_loki_labels" => {
            loki::execute_loki_labels(args, config, executor, scrubber).await?
        }
        "grafana_promql_query" => {
            prometheus::execute_promql_query(args, config, executor, scrubber).await?
        }
        "grafana_promql_labels" => {
            prometheus::execute_promql_labels(args, config, executor, scrubber).await?
        }
        other => {
            return Err(McpError::Guard(soclens_guards::GuardError::UnknownTool(
                other.to_string(),
            )));
        }
    };
    scrubber.scrub_json(&mut out);
    Ok(out)
}

pub(crate) fn require_string_arg<'a>(
    args: &'a Map<String, Value>,
    field: &str,
) -> Result<&'a str, McpError> {
    let raw = args.get(field).and_then(Value::as_str).ok_or_else(|| {
        McpError::InvalidParams(format!("Missing required string argument '{field}'."))
    })?;
    if raw.trim().is_empty() {
        return Err(McpError::InvalidParams(format!(
            "Argument '{field}' cannot be empty."
        )));
    }
    Ok(raw)
}

pub(crate) fn optional_string_arg<'a>(
    args: &'a Map<String, Value>,
    field: &str,
) -> Result<Option<&'a str>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(McpError::InvalidParams(format!(
            "Argument '{field}' must be a string."
        ))),
    }
}

pub(crate) fn optional_i64_arg(
    args: &Map<String, Value>,
    field: &str,
) -> Result<Option<i64>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or_else(|| {
            McpError::InvalidParams(format!("Argument '{field}' must be an integer."))
        }),
    }
}

pub(crate) fn optional_u64_arg(
    args: &Map<String, Value>,
    field: &str,
) -> Result<Option<u64>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            McpError::InvalidParams(format!(
                "Argument '{field}' must be a non-negative integer."
            ))
        }),
    }
}

pub(crate) fn optional_bool_arg(
    args: &Map<String, Value>,
    field: &str,
) -> Result<Option<bool>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_bool().map(Some).ok_or_else(|| {
            McpError::InvalidParams(format!("Argument '{field}' must be a boolean."))
        }),
    }
}

/// Build origin-bound auth/tenant headers for Loki or Prometheus datasources.
pub(crate) fn build_ds_headers(cfg: &HttpDatasourceConfig) -> Vec<(String, String)> {
    use base64_basic::encode_basic_auth;
    let mut headers = Vec::new();
    if let Some(tok) = cfg
        .token
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        headers.push(("Authorization".into(), format!("Bearer {tok}")));
    } else if let Some(key) = cfg
        .api_key
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        headers.push(("X-API-Key".into(), key.to_string()));
    } else if let (Some(u), Some(p)) = (
        cfg.username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        cfg.password
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty()),
    ) {
        headers.push(("Authorization".into(), encode_basic_auth(u, p)));
    }
    if let Some(tenant) = cfg
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        headers.push(("X-Scope-OrgID".into(), tenant.to_string()));
    }
    headers
}

pub(crate) mod base64_basic {
    use zeroize::Zeroizing;

    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    /// Base64-encode `username:password` into a `Zeroizing<String>` buffer.
    pub fn encode_basic_auth_token(username: &str, password: &str) -> Zeroizing<String> {
        let raw = Zeroizing::new(format!("{username}:{password}"));
        let bytes = raw.as_bytes();
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(triple & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
        Zeroizing::new(out)
    }

    pub fn encode_basic_auth(username: &str, password: &str) -> String {
        let b64 = encode_basic_auth_token(username, password);
        format!("Basic {}", b64.as_str())
    }
}
