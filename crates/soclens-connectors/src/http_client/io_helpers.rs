use crate::ConnectorError;
use reqwest::Response;
use soclens_core::redaction::redact_secrets;

/// Reject HTTP 3xx redirects as `ConnectorError::GuardBlocked` when `redirect::Policy::none()` is active.
pub fn ensure_no_redirect_status(status: u16, context: &str) -> Result<(), ConnectorError> {
    if (300..400).contains(&status) {
        return Err(ConnectorError::GuardBlocked(format!(
            "Redirect blocked ({status}) for {context}."
        )));
    }
    Ok(())
}

/// Read an HTTP response body with a strict byte cap and parse as JSON.
pub async fn read_bounded_json(
    res: Response,
    max_bytes: usize,
) -> Result<serde_json::Value, ConnectorError> {
    let body = read_bounded_text(res, max_bytes).await?;
    serde_json::from_str(&body)
        .map_err(|e| ConnectorError::Http(redact_secrets(&format!("Invalid JSON response: {e}"))))
}

/// Stream an HTTP response body incrementally and abort immediately if total bytes exceed `max_bytes`.
pub async fn read_bounded_text(
    mut res: Response,
    max_bytes: usize,
) -> Result<String, ConnectorError> {
    if let Some(len) = res.content_length() {
        if len > max_bytes as u64 {
            return Err(ConnectorError::GuardBlocked(format!(
                "HTTP response exceeds maximum allowed size ({max_bytes} bytes)."
            )));
        }
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ConnectorError::GuardBlocked(format!(
                "HTTP response exceeds maximum allowed size ({max_bytes} bytes)."
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Validate that a single URL path segment contains no traversal/query/fragment characters,
/// then percent-encode it per RFC 3986.
pub fn validate_and_encode_path_segment(segment: &str) -> Result<String, ConnectorError> {
    let trimmed = segment.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "URL path segment cannot be empty.".into(),
        ));
    }
    if trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('%')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ConnectorError::GuardBlocked(
            "URL path segment contains forbidden traversal or delimiter characters.".into(),
        ));
    }
    Ok(encode_path_segment(trimmed))
}

/// Percent-encode a single URL path segment per RFC 3986 unreserved characters.
pub fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

/// Return `true` when a connector error is transient (HTTP transport error, 429, or 5xx).
pub fn is_retryable_connector_error(err: &ConnectorError) -> bool {
    match err {
        ConnectorError::Http(_) => true,
        ConnectorError::Upstream { status, .. } => *status == 429 || *status >= 500,
        ConnectorError::NotConfigured(_) | ConnectorError::GuardBlocked(_) => false,
    }
}

/// Compute bounded exponential backoff delay in milliseconds (capped at `max_delay_ms`).
/// `attempt` is 1-based (`1` for the first retry).
pub fn compute_exponential_backoff_ms(
    attempt: usize,
    base_delay_ms: u64,
    max_delay_ms: u64,
) -> u64 {
    if base_delay_ms == 0 {
        return 0;
    }
    let shift = attempt.saturating_sub(1).min(4) as u32;
    base_delay_ms
        .saturating_mul(1u64 << shift)
        .min(max_delay_ms)
}

/// Sleep for the bounded exponential backoff duration when `base_delay_ms > 0`.
pub async fn sleep_retry_backoff(attempt: usize, base_delay_ms: u64, max_delay_ms: u64) {
    let delay = compute_exponential_backoff_ms(attempt, base_delay_ms, max_delay_ms);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
}
