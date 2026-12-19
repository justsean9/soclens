//! SentinelOne Deep Visibility (S1QL) query validation, bounded async polling, and event retrieval.

use super::client::{Res, S1RetryPolicy};
use super::models::{
    join_clean_csv, scrub_s1_json_value, S1DeepVisibilityResult, S1DvOptions, SentinelOneConnector,
};
use crate::adaptive_search::{
    run_adaptive_windowed_search_with_fallback, AdaptiveSearchConfig, AdaptiveSearchOutcome,
};
use crate::http_client::validate_and_encode_path_segment;
use crate::transport::{HttpJsonTransport, TransportBody, TransportRequest};
use crate::ConnectorError;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{json, Map, Value};
use std::time::{Duration, Instant};

pub const MAX_S1_DV_QUERY_BYTES: usize = 4096;
pub const MAX_S1_DV_LIMIT: usize = 100;
pub const DEFAULT_S1_DV_POLLS: usize = 15;
pub const MAX_S1_DV_POLLS: usize = 30;
pub const MAX_S1_DV_TIMEOUT_MS: u64 = 120_000;
pub const MAX_S1_DV_SPAN_DAYS: i64 = 30;

fn is_forbidden_invisible_unicode(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

/// Validate a SentinelOne Deep Visibility S1QL query fail-closed.
pub fn validate_s1_dv_query(query: &str) -> Result<String, ConnectorError> {
    if query
        .chars()
        .any(|c| c.is_control() || is_forbidden_invisible_unicode(c))
    {
        return Err(ConnectorError::GuardBlocked(
            "SentinelOne DV query contains forbidden control or invisible Unicode characters."
                .into(),
        ));
    }
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "SentinelOne DV query cannot be empty or whitespace-only.".into(),
        ));
    }
    if query.len() > MAX_S1_DV_QUERY_BYTES || trimmed.len() > MAX_S1_DV_QUERY_BYTES {
        return Err(ConnectorError::GuardBlocked(format!(
            "SentinelOne DV query exceeds {MAX_S1_DV_QUERY_BYTES} byte limit."
        )));
    }
    Ok(trimmed.to_string())
}

fn parse_dv_rfc3339(raw: Option<&str>, label: &str) -> Res<Option<DateTime<Utc>>> {
    let Some(orig) = raw else {
        return Ok(None);
    };
    if orig
        .chars()
        .any(|c| c.is_control() || is_forbidden_invisible_unicode(c))
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "SentinelOne DV {label} contains forbidden control or invisible characters."
        )));
    }
    let s = orig.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let dt = DateTime::parse_from_rfc3339(s).map_err(|_| {
        ConnectorError::GuardBlocked(format!(
            "SentinelOne DV {label} must be a valid RFC 3339 timestamp."
        ))
    })?;
    Ok(Some(dt.with_timezone(&Utc)))
}

/// Validate SentinelOne Deep Visibility `from_date` / `to_date` as RFC 3339, enforce
/// `from_date <= to_date`, and cap maximum query span to `MAX_S1_DV_SPAN_DAYS` (30 days).
pub fn validate_s1_dv_date_range(
    from_date: Option<&str>,
    to_date: Option<&str>,
) -> Res<(String, String)> {
    let now = Utc::now();
    let parsed_from = parse_dv_rfc3339(from_date, "from_date")?;
    let parsed_to = parse_dv_rfc3339(to_date, "to_date")?;
    let to_dt = parsed_to.unwrap_or(now);
    let from_dt = parsed_from.unwrap_or_else(|| to_dt - ChronoDuration::hours(24));
    if from_dt > to_dt {
        return Err(ConnectorError::GuardBlocked(
            "SentinelOne DV from_date must be earlier than or equal to to_date.".into(),
        ));
    }
    if to_dt - from_dt > ChronoDuration::days(MAX_S1_DV_SPAN_DAYS) {
        return Err(ConnectorError::GuardBlocked(format!(
            "SentinelOne DV date range exceeds maximum allowed span of {MAX_S1_DV_SPAN_DAYS} days."
        )));
    }
    Ok((from_dt.to_rfc3339(), to_dt.to_rfc3339()))
}

fn clean_list(values: &[String], label: &str) -> Res<Vec<String>> {
    let _ = join_clean_csv(values, label)?;
    Ok(values
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect())
}

impl SentinelOneConnector {
    pub async fn run_deep_visibility_query(
        &self,
        query: &str,
        opts: &S1DvOptions,
    ) -> Res<S1DeepVisibilityResult> {
        self.run_deep_visibility_query_with_http_options(query, opts, None, None)
            .await
    }

    pub async fn run_deep_visibility_query_with_http_options(
        &self,
        query: &str,
        opts: &S1DvOptions,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<S1DeepVisibilityResult> {
        let tx = self.transport_with_options(ca_bundle, https_proxy, 30);
        self.run_deep_visibility_query_with_transport(query, opts, &tx)
            .await
    }

    pub async fn run_deep_visibility_query_with_transport(
        &self,
        query: &str,
        opts: &S1DvOptions,
        tx: &dyn HttpJsonTransport,
    ) -> Res<S1DeepVisibilityResult> {
        self.run_deep_visibility_query_with_policy_and_transport(
            query,
            opts,
            S1RetryPolicy::default(),
            tx,
        )
        .await
    }

    pub async fn run_deep_visibility_query_with_policy_and_transport(
        &self,
        query: &str,
        opts: &S1DvOptions,
        policy: S1RetryPolicy,
        tx: &dyn HttpJsonTransport,
    ) -> Res<S1DeepVisibilityResult> {
        let clean_query = validate_s1_dv_query(query)?;
        let (base, auth) = self.validated_base_and_token()?;
        let clamped_limit = opts.limit.clamp(1, MAX_S1_DV_LIMIT);
        let max_polls = opts.max_polls.clamp(1, MAX_S1_DV_POLLS);
        let timeout_ms = opts.timeout_ms.clamp(1, MAX_S1_DV_TIMEOUT_MS);
        let site_ids = clean_list(&opts.site_ids, "siteIds")?;
        let account_ids = clean_list(&opts.account_ids, "accountIds")?;

        let (from_date, to_date) =
            validate_s1_dv_date_range(opts.from_date.as_deref(), opts.to_date.as_deref())?;

        let mut payload = Map::new();
        payload.insert("query".into(), json!(clean_query));
        payload.insert("fromDate".into(), json!(from_date));
        payload.insert("toDate".into(), json!(to_date));
        if !site_ids.is_empty() {
            payload.insert("siteIds".into(), json!(site_ids));
        }
        if !account_ids.is_empty() {
            payload.insert("accountIds".into(), json!(account_ids));
        }
        if let Some(qt) = opts.query_type.as_ref().filter(|v| !v.is_empty()) {
            payload.insert("queryType".into(), json!(clean_list(qt, "queryType")?));
        }

        let mut init_req = TransportRequest::post(format!("{base}/web/api/v2.1/dv/init-query"))
            .header("Authorization", auth.as_str())
            .header("Accept", "application/json");
        init_req.body = Some(TransportBody::Json(Value::Object(payload)));
        let (init_json, _) = self
            .send_json_with_retry_policy(init_req, tx, policy)
            .await?;

        let raw_qid = init_json
            .pointer("/data/queryId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ConnectorError::Upstream {
                status: 502,
                detail: "SentinelOne DV init-query response missing data.queryId.".into(),
            })?;
        let _encoded_qid = validate_and_encode_path_segment(raw_qid)?;
        let qid = raw_qid.to_string();

        let started = Instant::now();
        let mut final_state = String::new();
        let mut progress: u8 = 0;

        for poll_idx in 0..max_polls {
            let mut status_req =
                TransportRequest::get(format!("{base}/web/api/v2.1/dv/query-status"))
                    .header("Authorization", auth.as_str())
                    .header("Accept", "application/json");
            status_req.query = vec![("queryId".into(), qid.clone())];
            let (status_json, _) = self
                .send_json_with_retry_policy(status_req, tx, policy)
                .await?;

            let raw_state = status_json
                .pointer("/data/responseState")
                .or_else(|| status_json.pointer("/data/status"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            progress = status_json
                .pointer("/data/progressStatus")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(100) as u8;

            let upper = raw_state.to_ascii_uppercase();
            match upper.as_str() {
                "FINISHED" | "COMPLETED" => {
                    final_state = upper;
                    break;
                }
                "FAILED" | "CANCELED" | "CANCELLED" | "TIMED_OUT" | "ERROR" => {
                    return Err(ConnectorError::Upstream {
                        status: 502,
                        detail: self.scrub_text(&format!(
                            "SentinelOne DV query '{qid}' failed with state '{upper}'."
                        )),
                    });
                }
                _ => {
                    if poll_idx + 1 >= max_polls {
                        return Err(ConnectorError::Http(self.scrub_text(&format!(
                            "SentinelOne DV query '{qid}' did not finish within {max_polls} polls."
                        ))));
                    }
                    let elapsed = started.elapsed().as_millis() as u64;
                    if elapsed >= timeout_ms {
                        return Err(ConnectorError::Http(self.scrub_text(&format!(
                            "SentinelOne DV query '{qid}' timed out after {timeout_ms}ms."
                        ))));
                    }
                    let sleep_ms = opts
                        .poll_interval_ms
                        .min(timeout_ms.saturating_sub(elapsed));
                    if sleep_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                    }
                    if started.elapsed().as_millis() as u64 >= timeout_ms {
                        return Err(ConnectorError::Http(self.scrub_text(&format!(
                            "SentinelOne DV query '{qid}' timed out after {timeout_ms}ms."
                        ))));
                    }
                }
            }
        }

        let raw_events = self
            .paginate_s1_rows(
                "/web/api/v2.1/dv/events",
                vec![("queryId".into(), qid.clone())],
                None,
                clamped_limit,
                tx,
                policy,
            )
            .await?;
        let events: Vec<Value> = raw_events
            .iter()
            .map(|ev| scrub_s1_json_value(ev, &self.api_token))
            .collect();

        Ok(S1DeepVisibilityResult {
            query_id: qid,
            query: clean_query,
            status: final_state,
            progress: progress.max(100),
            total_events: events.len(),
            events,
        })
    }

    /// Run a SentinelOne Deep Visibility query with adaptive time-window bisection on timeout.
    pub async fn run_deep_visibility_query_adaptive(
        &self,
        query: &str,
        opts: &S1DvOptions,
        adaptive_cfg: &AdaptiveSearchConfig,
    ) -> Res<AdaptiveSearchOutcome<S1DeepVisibilityResult>> {
        self.run_deep_visibility_query_adaptive_with_http_options(
            query,
            opts,
            adaptive_cfg,
            None,
            None,
        )
        .await
    }

    /// Run a SentinelOne Deep Visibility query with adaptive time-window bisection and explicit
    /// CA bundle / proxy options, deriving the HTTP transport timeout from `adaptive_cfg`.
    pub async fn run_deep_visibility_query_adaptive_with_http_options(
        &self,
        query: &str,
        opts: &S1DvOptions,
        adaptive_cfg: &AdaptiveSearchConfig,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<AdaptiveSearchOutcome<S1DeepVisibilityResult>> {
        let tx =
            self.transport_with_options(ca_bundle, https_proxy, adaptive_cfg.timeout_secs.max(1));
        self.run_deep_visibility_query_adaptive_with_transport(
            query,
            opts,
            adaptive_cfg,
            S1RetryPolicy::default(),
            &tx,
        )
        .await
    }

    /// Run a SentinelOne Deep Visibility query with adaptive time-window bisection using
    /// an explicit `HttpJsonTransport` and retry policy.
    pub async fn run_deep_visibility_query_adaptive_with_transport(
        &self,
        query: &str,
        opts: &S1DvOptions,
        adaptive_cfg: &AdaptiveSearchConfig,
        policy: S1RetryPolicy,
        tx: &dyn HttpJsonTransport,
    ) -> Res<AdaptiveSearchOutcome<S1DeepVisibilityResult>> {
        let clean_query = validate_s1_dv_query(query)?;
        let (from_str, to_str) =
            validate_s1_dv_date_range(opts.from_date.as_deref(), opts.to_date.as_deref())?;
        let from_dt = DateTime::parse_from_rfc3339(&from_str)
            .map_err(|_| ConnectorError::GuardBlocked("Invalid SentinelOne DV from_date.".into()))?
            .with_timezone(&Utc);
        let to_dt = DateTime::parse_from_rfc3339(&to_str)
            .map_err(|_| ConnectorError::GuardBlocked("Invalid SentinelOne DV to_date.".into()))?
            .with_timezone(&Utc);
        let initial_window_secs = (to_dt - from_dt).num_seconds().max(1) as u64;
        let max_timeout_ms = adaptive_cfg.timeout_secs.saturating_mul(1000).max(1);

        run_adaptive_windowed_search_with_fallback(
            initial_window_secs,
            opts.limit,
            adaptive_cfg,
            |window_secs, row_cap| {
                let mut attempt_opts = opts.clone();
                let attempt_from = if window_secs == initial_window_secs {
                    from_dt
                } else {
                    to_dt - ChronoDuration::seconds(window_secs as i64)
                };
                attempt_opts.from_date = Some(attempt_from.to_rfc3339());
                attempt_opts.to_date = Some(to_dt.to_rfc3339());
                attempt_opts.limit = row_cap;
                attempt_opts.timeout_ms = opts.timeout_ms.min(max_timeout_ms);
                async move {
                    self.run_deep_visibility_query_with_policy_and_transport(
                        query,
                        &attempt_opts,
                        policy,
                        tx,
                    )
                    .await
                }
            },
            |_last_window| S1DeepVisibilityResult {
                query_id: String::new(),
                query: clean_query.clone(),
                status: "TIMED_OUT".into(),
                progress: 0,
                total_events: 0,
                events: Vec::new(),
            },
        )
        .await
    }
}
