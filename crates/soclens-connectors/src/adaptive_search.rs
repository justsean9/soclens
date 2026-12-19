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

/// Swarm-tier lookback window ladder in seconds: 30d, 7d, 24h, 6h, 1h.
pub const SWARM_WINDOW_LADDER: &[u64] = &[30 * 86_400, 7 * 86_400, 86_400, 6 * 3_600, 3_600];
pub const SWARM_ADAPTIVE_TIMEOUT_SECS: u64 = 75;
pub const SWARM_ADAPTIVE_MAX_RETRIES: usize = 4;
pub const SWARM_MAX_ROWS_CAP: usize = 500;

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

impl AdaptiveSearchConfig {
    /// Swarm-tier adaptive search configuration for autonomous investigation workers.
    pub fn for_swarm() -> Self {
        Self {
            timeout_secs: SWARM_ADAPTIVE_TIMEOUT_SECS,
            max_retries: SWARM_ADAPTIVE_MAX_RETRIES,
            window_ladder: SWARM_WINDOW_LADDER.to_vec(),
            max_rows_cap: SWARM_MAX_ROWS_CAP,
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

impl<T> AdaptiveSearchOutcome<T> {
    /// Return a plain-ASCII bisection label (e.g. `"7d -> 24h"`) when a timeout narrowed
    /// the search window from its initial attempt, or `None` for non-bisected runs.
    pub fn format_bisection_label(&self) -> Option<String> {
        if !self.bisected {
            return None;
        }
        let initial_secs = self.attempts.first()?.window_secs;
        let final_secs = self.effective_window_secs;
        if initial_secs == final_secs {
            return None;
        }
        Some(format!(
            "{} -> {}",
            format_window_label(initial_secs),
            format_window_label(final_secs)
        ))
    }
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

/// Format a lookback window in seconds into a compact ASCII label (e.g. `"30d"`, `"24h"`, `"15m"`).
pub fn format_window_label(window_secs: u64) -> String {
    let secs = window_secs.max(1);
    if secs == 86_400 {
        "24h".into()
    } else if secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs.is_multiple_of(3_600) {
        format!("{}h", secs / 3_600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Format a lookback window in seconds into a valid Splunk relative `earliest_time` bound.
pub fn format_splunk_earliest_for_window(window_secs: u64) -> String {
    format!("-{}", format_window_label(window_secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn adaptive_search_config_for_swarm_sets_swarm_tier_budget_and_ladder() {
        let cfg = AdaptiveSearchConfig::for_swarm();
        assert_eq!(cfg.timeout_secs, 75);
        assert_eq!(cfg.max_retries, 4);
        assert_eq!(cfg.max_rows_cap, 500);
        assert_eq!(
            cfg.window_ladder,
            vec![2_592_000, 604_800, 86_400, 21_600, 3_600]
        );
    }

    #[tokio::test]
    async fn format_bisection_label_returns_ascii_transition_on_timeout_and_none_otherwise() {
        let swarm_cfg = AdaptiveSearchConfig::for_swarm();

        // Non-bisected run returns None.
        let direct = run_adaptive_windowed_search(7 * 86_400, 50, &swarm_cfg, |_w, _cap| async {
            Ok::<_, ConnectorError>("ok")
        })
        .await
        .expect("direct run should succeed");
        assert!(!direct.bisected);
        assert_eq!(direct.format_bisection_label(), None);

        // Single timeout bisects 30d -> 7d, 7d -> 24h, 24h -> 6h, 6h -> 1h.
        for (initial_secs, expected_label) in [
            (30 * 86_400, "30d -> 7d"),
            (7 * 86_400, "7d -> 24h"),
            (86_400, "24h -> 6h"),
            (6 * 3_600, "6h -> 1h"),
        ] {
            let calls = AtomicUsize::new(0);
            let outcome = run_adaptive_windowed_search(initial_secs, 50, &swarm_cfg, |_w, _cap| {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err(ConnectorError::Upstream {
                            status: 504,
                            detail: "Gateway Timeout".into(),
                        })
                    } else {
                        Ok("recovered")
                    }
                }
            })
            .await
            .expect("bisected run should recover");
            assert!(outcome.bisected);
            let label = outcome
                .format_bisection_label()
                .expect("bisected outcome must yield a label");
            assert!(label.is_ascii());
            assert_eq!(label, expected_label);
        }

        // Sub-hour default ladder transition 1h -> 15m.
        let default_cfg = AdaptiveSearchConfig::default();
        let calls = AtomicUsize::new(0);
        let sub_hour = run_adaptive_windowed_search(3_600, 50, &default_cfg, |_w, _cap| {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    Err(ConnectorError::Http("request timed out".into()))
                } else {
                    Ok("recovered")
                }
            }
        })
        .await
        .expect("sub-hour bisected run should recover");
        assert_eq!(
            sub_hour.format_bisection_label().as_deref(),
            Some("1h -> 15m")
        );

        // Manually marked bisected with empty attempts or unchanged window yields None.
        let empty_attempts = AdaptiveSearchOutcome {
            data: (),
            effective_window_secs: 86_400,
            bisected: true,
            truncated_to_cap: false,
            attempts: Vec::new(),
        };
        assert_eq!(empty_attempts.format_bisection_label(), None);

        let unchanged = AdaptiveSearchOutcome {
            data: (),
            effective_window_secs: 86_400,
            bisected: true,
            truncated_to_cap: false,
            attempts: vec![SearchAttemptNote {
                attempt: 1,
                window_secs: 86_400,
                row_cap: 50,
                timed_out: false,
                succeeded: true,
                note: "ok".into(),
            }],
        };
        assert_eq!(unchanged.format_bisection_label(), None);
    }
}
