//! SentinelOne Deep Visibility (S1QL) query validation, bounded async polling, and event retrieval.

use super::client::{Res, S1RetryPolicy};
use super::models::{
    join_clean_csv, scrub_s1_json_value, S1Activity, S1Agent, S1DeepVisibilityResult, S1DvOptions,
    SentinelOneConnector,
};
use crate::http_client::validate_and_encode_path_segment;
use crate::transport::{HttpJsonTransport, TransportBody, TransportRequest};
use crate::ConnectorError;
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{json, Map, Value};
use soclens_core::{AlertNote, AlertQueueItem};
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const MAX_S1_DV_QUERY_BYTES: usize = 4096;
pub const MAX_S1_DV_LIMIT: usize = 100;
pub const DEFAULT_S1_DV_POLLS: usize = 15;
pub const MAX_S1_DV_POLLS: usize = 30;
pub const MAX_S1_DV_TIMEOUT_MS: u64 = 120_000;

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

        let now = Utc::now();
        let to_date = opts
            .to_date
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| now.to_rfc3339());
        let from_date = opts
            .from_date
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| (now - ChronoDuration::hours(24)).to_rfc3339());
        if from_date.chars().any(char::is_control) || to_date.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne DV date range contains control characters.".into(),
            ));
        }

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

    /// Resolve matching SentinelOne site IDs for a specific tenant, failing closed
    /// (`no_matching_sites = true`) when a non-global tenant matches zero sites.
    pub async fn resolve_tenant_site_scope(
        &self,
        active_tenant: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Res<S1TenantScope> {
        let active = active_tenant.trim();
        if active.is_empty() || active.eq_ignore_ascii_case("global") {
            return Ok(S1TenantScope::default());
        }
        let sites = self.fetch_sites_with_transport(200, tx).await?;
        let mut site_ids = Vec::new();
        let mut site_tenant_map = HashMap::new();
        for s in sites {
            let (sid, sname, acct, tid) = (
                s.site_id.trim(),
                s.site_name.trim(),
                s.account_name.trim(),
                s.tenant_id.trim(),
            );
            let matches = tid.eq_ignore_ascii_case(active)
                || sname.eq_ignore_ascii_case(active)
                || acct.eq_ignore_ascii_case(active)
                || sid.eq_ignore_ascii_case(active);
            let mapped = if matches {
                active.to_string()
            } else if !tid.is_empty() {
                tid.to_string()
            } else if !acct.is_empty() {
                acct.to_string()
            } else if !sname.is_empty() {
                sname.to_string()
            } else {
                "global".to_string()
            };
            if !sid.is_empty() {
                site_tenant_map.insert(sid.to_string(), mapped.clone());
            }
            if !sname.is_empty() {
                site_tenant_map.insert(sname.to_string(), mapped);
            }
            if matches && !sid.is_empty() && !site_ids.iter().any(|x| x == sid) {
                site_ids.push(sid.to_string());
            }
        }
        let no_matching_sites = site_ids.is_empty();
        Ok(S1TenantScope {
            site_ids,
            site_tenant_map,
            no_matching_sites,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct S1TenantScope {
    pub site_ids: Vec<String>,
    pub site_tenant_map: HashMap<String, String>,
    pub no_matching_sites: bool,
}

fn s1_tenant_matches(item_tenant: &str, active_tenant: &str) -> bool {
    let active = active_tenant.trim();
    let item_t = item_tenant.trim();
    let item_is_global = item_t.is_empty() || item_t.eq_ignore_ascii_case("global");
    if active.is_empty() || active.eq_ignore_ascii_case("global") {
        return item_is_global;
    }
    item_t.eq_ignore_ascii_case(active) || item_is_global
}

impl S1TenantScope {
    pub fn row_matches(
        &self,
        site_id: &str,
        site_name: &str,
        account_name: &str,
        explicit_tenant: &str,
        active_tenant: &str,
    ) -> bool {
        if self.no_matching_sites {
            return false;
        }
        let active = active_tenant.trim();
        let is_global = active.is_empty() || active.eq_ignore_ascii_case("global");
        let (sid, sname, acct, etid) = (
            site_id.trim(),
            site_name.trim(),
            account_name.trim(),
            explicit_tenant.trim(),
        );
        if !etid.is_empty() && !s1_tenant_matches(etid, active) {
            return false;
        }
        if !sid.is_empty() {
            if let Some(mapped) = self.site_tenant_map.get(sid) {
                if !s1_tenant_matches(mapped, active) {
                    return false;
                }
            }
            if !is_global && !self.site_ids.is_empty() {
                return self.site_ids.iter().any(|allowed| allowed == sid);
            }
            if is_global
                && ((!sname.is_empty() && !sname.eq_ignore_ascii_case("global"))
                    || (!acct.is_empty() && !acct.eq_ignore_ascii_case("global")))
            {
                return false;
            }
            return true;
        }
        if !sname.is_empty() {
            let resolved = self
                .site_tenant_map
                .get(sname)
                .map(String::as_str)
                .unwrap_or(sname);
            if !s1_tenant_matches(resolved, active) {
                return false;
            }
        }
        acct.is_empty() || s1_tenant_matches(acct, active)
    }

    pub fn filter_agents(&self, active_tenant: &str, agents: Vec<S1Agent>) -> Vec<S1Agent> {
        agents
            .into_iter()
            .filter(|a| {
                let et = a
                    .raw
                    .get("tenant_id")
                    .or_else(|| a.raw.get("tenantId"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                self.row_matches(&a.site_id, &a.site_name, &a.account_name, et, active_tenant)
            })
            .collect()
    }

    pub fn filter_activities(
        &self,
        active_tenant: &str,
        activities: Vec<S1Activity>,
    ) -> Vec<S1Activity> {
        activities
            .into_iter()
            .filter(|a| {
                let et = a
                    .raw
                    .get("tenant_id")
                    .or_else(|| a.raw.get("tenantId"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                self.row_matches(&a.site_id, &a.site_name, &a.account_name, et, active_tenant)
            })
            .collect()
    }

    pub fn filter_dv_events(&self, active_tenant: &str, events: Vec<Value>) -> Vec<Value> {
        let pstr = |ev: &Value, ptrs: &[&str]| -> String {
            ptrs.iter()
                .find_map(|p| ev.pointer(p).and_then(Value::as_str))
                .unwrap_or("")
                .to_string()
        };
        events
            .into_iter()
            .filter(|ev| {
                self.row_matches(
                    &pstr(ev, &["/siteId", "/agent/siteId", "/site/id"]),
                    &pstr(ev, &["/siteName", "/agent/siteName", "/site/name"]),
                    &pstr(ev, &["/accountName", "/agent/accountName"]),
                    &pstr(ev, &["/tenant_id", "/tenantId"]),
                    active_tenant,
                )
            })
            .collect()
    }
}

pub fn build_s1_threat_timeline_payload(
    threats: &[AlertQueueItem],
    activities: &[S1Activity],
    notes: &[AlertNote],
    threat_id: &str,
) -> Value {
    let mut timeline: Vec<Value> = threats
        .iter()
        .map(|t| json!({ "kind": "threat", "timestamp": t.occurred_at.to_rfc3339(), "threat_id": t.external_id, "title": t.title, "severity": t.severity, "status": t.status, "tenant_id": t.tenant_id }))
        .chain(activities.iter().map(|a| json!({ "kind": "activity", "timestamp": a.created_at, "id": a.id, "activity_type": a.activity_type, "description": a.description, "threat_id": a.threat_id, "site_id": a.site_id })))
        .chain(notes.iter().map(|n| json!({ "kind": "note", "timestamp": n.created_at, "id": n.id, "author": n.author, "text": n.text, "threat_id": threat_id })))
        .collect();
    fn ts(v: &Value) -> &str {
        v.get("timestamp").and_then(Value::as_str).unwrap_or("")
    }
    timeline.sort_by(|a, b| ts(a).cmp(ts(b)));
    let threat_rows: Vec<_> = threats
        .iter()
        .map(|t| json!({ "id": t.external_id, "title": t.title, "severity": t.severity, "status": t.status, "tenant_id": t.tenant_id, "entities": t.entities }))
        .collect();
    json!({
        "count": timeline.len(),
        "threats": threat_rows,
        "activities": activities,
        "notes": notes,
        "timeline": timeline
    })
}
