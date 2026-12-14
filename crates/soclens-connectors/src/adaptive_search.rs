//! Adaptive time-windowed search runner with timeout auto-bisection and row-cap enforcement.
//!
//! When a SIEM/EDR search (Splunk SPL or SentinelOne Deep Visibility) hits an HTTP
//! timeout, 408/504 upstream timeout, or query job timeout, `run_adaptive_windowed_search`
//! steps down the lookback window along a configurable ladder and applies row caps while
//! preserving all read-only query guards on every retry.

use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use std::future::Future;

/// Default lookback window ladder in seconds: 7d, 24h, 6h, 1h, 15m.
pub const DEFAULT_WINDOW_LADDER: &[u64] = &[7 * 86_400, 86_400, 6 * 3_600, 3_600, 900];
pub const DEFAULT_ADAPTIVE_TIMEOUT_SECS: u64 = 25;
pub const DEFAULT_ADAPTIVE_MAX_RETRIES: usize = 4;
pub const DEFAULT_MAX_ROWS_CAP: usize = 200;

/// Configuration for adaptive time-windowed search with timeout bisection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdaptiveSearchConfig {
    pub timeout_secs: u64,
    pub max_retries: usize,
    pub window_ladder: Vec<u64>,
    pub max_rows_cap: usize,
}

impl Default for AdaptiveSearchConfig {
    fn default() -> Self {
        Self {
            timeout_secs: DEFAULT_ADAPTIVE_TIMEOUT_SECS,
            max_retries: DEFAULT_ADAPTIVE_MAX_RETRIES,
            window_ladder: DEFAULT_WINDOW_LADDER.to_vec(),
            max_rows_cap: DEFAULT_MAX_ROWS_CAP,
        }
    }
}

/// Telemetry for a single attempt within an adaptive windowed search.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SearchAttemptNote {
    pub attempt: usize,
    pub window_secs: u64,
    pub row_cap: usize,
    pub timed_out: bool,
    pub succeeded: bool,
    pub note: String,
}

/// Result and coverage metadata returned by an adaptive windowed search.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdaptiveSearchOutcome<T> {
    pub data: T,
    pub effective_window_secs: u64,
    pub bisected: bool,
    pub truncated_to_cap: bool,
    pub attempts: Vec<SearchAttemptNote>,
}

fn has_timeout_phrase(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    [
        "timed out",
        "timeout",
        "timed_out",
        "did not finish within",
        "deadline exceeded",
        "operation was canceled",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Returns `true` only for timeout errors (HTTP timeout, 408, 504, Splunk job timeout,
/// or SentinelOne DV query timeout). Guard, configuration, and auth errors always return `false`.
pub fn is_timeout_error(err: &ConnectorError) -> bool {
    match err {
        ConnectorError::GuardBlocked(_) | ConnectorError::NotConfigured(_) => false,
        ConnectorError::Upstream { status, detail } => {
            *status == 408 || *status == 504 || has_timeout_phrase(detail)
        }
        ConnectorError::Http(msg) => has_timeout_phrase(msg),
    }
}

/// Select the next strictly smaller positive window from `ladder`, or halve `current_window_secs`
/// down to a 60s floor if no smaller ladder entry exists.
pub fn next_smaller_window(current_window_secs: u64, ladder: &[u64]) -> Option<u64> {
    if let Some(&next) = ladder
        .iter()
        .filter(|&&w| w > 0 && w < current_window_secs)
        .max()
    {
        return Some(next);
    }
    if current_window_secs > 300 {
        Some((current_window_secs / 2).max(60))
    } else {
        None
    }
}

/// Run an async search closure with automatic time-window bisection on timeout.
///
/// Non-timeout errors (including `GuardBlocked`, `NotConfigured`, and 4xx/5xx non-timeout
/// upstream errors) fail closed immediately without retrying.
pub async fn run_adaptive_windowed_search<T, F, Fut>(
    initial_window_secs: u64,
    requested_max_rows: usize,
    config: &AdaptiveSearchConfig,
    execute: F,
) -> Result<AdaptiveSearchOutcome<T>, ConnectorError>
where
    F: FnMut(u64, usize) -> Fut,
    Fut: Future<Output = Result<T, ConnectorError>>,
{
    run_adaptive_inner(initial_window_secs, requested_max_rows, config, execute).await
}

/// Same as `run_adaptive_windowed_search`, except if every window attempt times out,
/// returns `Ok(AdaptiveSearchOutcome)` with `fallback(last_window)` and recorded
/// `attempts` metadata instead of failing the whole turn.
pub async fn run_adaptive_windowed_search_with_fallback<T, F, Fut, G>(
    initial_window_secs: u64,
    requested_max_rows: usize,
    config: &AdaptiveSearchConfig,
    execute: F,
    fallback: G,
) -> Result<AdaptiveSearchOutcome<T>, ConnectorError>
where
    F: FnMut(u64, usize) -> Fut,
    Fut: Future<Output = Result<T, ConnectorError>>,
    G: FnOnce(u64) -> T,
{
    let mut attempts = Vec::new();
    let effective_cap = requested_max_rows.clamp(1, config.max_rows_cap.max(1));
    let truncated_to_cap = requested_max_rows > effective_cap;
    let mut window_secs = initial_window_secs.max(1);
    let mut exec = execute;

    for idx in 0..=config.max_retries {
        match exec(window_secs, effective_cap).await {
            Ok(data) => {
                attempts.push(SearchAttemptNote {
                    attempt: idx + 1,
                    window_secs,
                    row_cap: effective_cap,
                    timed_out: false,
                    succeeded: true,
                    note: "ok".into(),
                });
                return Ok(AdaptiveSearchOutcome {
                    data,
                    effective_window_secs: window_secs,
                    bisected: idx > 0,
                    truncated_to_cap,
                    attempts,
                });
            }
            Err(err) if !is_timeout_error(&err) => return Err(err),
            Err(err) => {
                attempts.push(SearchAttemptNote {
                    attempt: idx + 1,
                    window_secs,
                    row_cap: effective_cap,
                    timed_out: true,
                    succeeded: false,
                    note: redact_secrets(&err.to_string()),
                });
                if idx >= config.max_retries {
                    break;
                }
                let Some(next_w) = next_smaller_window(window_secs, &config.window_ladder) else {
                    break;
                };
                window_secs = next_w;
            }
        }
    }

    Ok(AdaptiveSearchOutcome {
        data: fallback(window_secs),
        effective_window_secs: window_secs,
        bisected: attempts.len() > 1,
        truncated_to_cap,
        attempts,
    })
}

async fn run_adaptive_inner<T, F, Fut>(
    initial_window_secs: u64,
    requested_max_rows: usize,
    config: &AdaptiveSearchConfig,
    mut execute: F,
) -> Result<AdaptiveSearchOutcome<T>, ConnectorError>
where
    F: FnMut(u64, usize) -> Fut,
    Fut: Future<Output = Result<T, ConnectorError>>,
{
    let mut attempts = Vec::new();
    let effective_cap = requested_max_rows.clamp(1, config.max_rows_cap.max(1));
    let truncated_to_cap = requested_max_rows > effective_cap;
    let mut window_secs = initial_window_secs.max(1);
    let mut last_err: Option<ConnectorError> = None;

    for idx in 0..=config.max_retries {
        match execute(window_secs, effective_cap).await {
            Ok(data) => {
                attempts.push(SearchAttemptNote {
                    attempt: idx + 1,
                    window_secs,
                    row_cap: effective_cap,
                    timed_out: false,
                    succeeded: true,
                    note: "ok".into(),
                });
                return Ok(AdaptiveSearchOutcome {
                    data,
                    effective_window_secs: window_secs,
                    bisected: idx > 0,
                    truncated_to_cap,
                    attempts,
                });
            }
            Err(err) if !is_timeout_error(&err) => return Err(err),
            Err(err) => {
                attempts.push(SearchAttemptNote {
                    attempt: idx + 1,
                    window_secs,
                    row_cap: effective_cap,
                    timed_out: true,
                    succeeded: false,
                    note: redact_secrets(&err.to_string()),
                });
                last_err = Some(err);
                if idx >= config.max_retries {
                    break;
                }
                let Some(next_w) = next_smaller_window(window_secs, &config.window_ladder) else {
                    break;
                };
                window_secs = next_w;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| ConnectorError::Http("Adaptive search timed out.".into())))
}

/// Parse a Splunk relative lookback bound (e.g. `"-7d"`, `"-24h"`, `"-15m"`) into seconds.
pub fn parse_splunk_relative_window_secs(earliest: &str) -> u64 {
    let trimmed = earliest.trim().split('@').next().unwrap_or("").trim();
    let body = trimmed.strip_prefix('-').unwrap_or(trimmed);
    if body.len() < 2 {
        return 86_400;
    }
    let (num_part, unit) = body.split_at(body.len() - 1);
    let Ok(val) = num_part.parse::<u64>() else {
        return 86_400;
    };
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => return 86_400,
    };
    val.saturating_mul(mult).max(1)
}

/// Format a lookback window in seconds into a valid Splunk relative `earliest_time` bound.
pub fn format_splunk_earliest_for_window(window_secs: u64) -> String {
    let secs = window_secs.max(1);
    if secs == 86_400 {
        "-24h".into()
    } else if secs.is_multiple_of(86_400) {
        format!("-{}d", secs / 86_400)
    } else if secs.is_multiple_of(3_600) {
        format!("-{}h", secs / 3_600)
    } else if secs.is_multiple_of(60) {
        format!("-{}m", secs / 60)
    } else {
        format!("-{secs}s")
    }
}
