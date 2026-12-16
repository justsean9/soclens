//! SentinelOne HTTP retry policy, idempotency guard, and RFC 9110 `Retry-After` parsing.

use crate::transport::HttpMethod;
use chrono::{DateTime, NaiveDateTime, Utc};
use std::collections::HashMap;

pub const MAX_S1_RETRIES: usize = 3;
pub const MAX_S1_RETRY_DELAY_MS: u64 = 10_000;
pub const DEFAULT_S1_RETRY_BASE_DELAY_MS: u64 = 250;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S1RetryPolicy {
    pub max_retries: usize,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    pub sleep_on_retry: bool,
}

impl Default for S1RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: MAX_S1_RETRIES,
            base_delay_ms: DEFAULT_S1_RETRY_BASE_DELAY_MS,
            max_delay_ms: MAX_S1_RETRY_DELAY_MS,
            sleep_on_retry: true,
        }
    }
}

/// Only retry non-idempotent methods (POST/PUT/PATCH/DELETE) on `429` (rate-limited before execution).
/// Transient gateway/upstream `502`/`503`/`504` responses are retried ONLY for idempotent `GET`.
pub fn is_s1_status_retryable(method: HttpMethod, status: u16) -> bool {
    match status {
        429 => true,
        502..=504 => method == HttpMethod::Get,
        _ => false,
    }
}

/// Parse RFC 9110 Section 5.6.7 HTTP-date formats (IMF-fixdate, RFC 850, ANSI C asctime).
fn parse_http_date_utc(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%a, %d %b %Y %H:%M:%S GMT",
        "%A, %d-%b-%y %H:%M:%S GMT",
        "%a %b %e %H:%M:%S %Y",
        "%a %b %d %H:%M:%S %Y",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(raw, fmt) {
            return Some(naive.and_utc());
        }
    }
    None
}

/// Parse `Retry-After` header (integer delay-seconds OR RFC 9110 HTTP-date) relative to `now`,
/// clamped to `MAX_S1_RETRY_DELAY_MS`.
pub fn parse_s1_retry_after_ms_at(
    headers: &HashMap<String, String>,
    now: DateTime<Utc>,
) -> Option<u64> {
    let raw = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .map(|(_, v)| v.trim())?;
    if raw.is_empty() {
        return None;
    }
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs.saturating_mul(1_000).min(MAX_S1_RETRY_DELAY_MS));
    }
    let target = parse_http_date_utc(raw)?;
    let delta_ms = (target - now).num_milliseconds();
    if delta_ms <= 0 {
        return Some(0);
    }
    Some((delta_ms as u64).min(MAX_S1_RETRY_DELAY_MS))
}

/// Parse `Retry-After` header (integer seconds or RFC 9110 HTTP-date), clamped to `MAX_S1_RETRY_DELAY_MS`.
pub fn parse_s1_retry_after_ms(headers: &HashMap<String, String>) -> Option<u64> {
    parse_s1_retry_after_ms_at(headers, Utc::now())
}

/// Compute bounded retry backoff delay in milliseconds for transient S1 status codes.
pub fn compute_s1_retry_delay_ms(
    status: u16,
    headers: &HashMap<String, String>,
    attempt: usize,
    base_delay_ms: u64,
    max_delay_ms: u64,
) -> u64 {
    let cap = max_delay_ms.min(MAX_S1_RETRY_DELAY_MS);
    if status == 429 {
        if let Some(ms) = parse_s1_retry_after_ms(headers) {
            return ms.min(cap);
        }
    }
    let exp = 1u64.checked_shl(attempt as u32).unwrap_or(u64::MAX);
    base_delay_ms.saturating_mul(exp).min(cap)
}
