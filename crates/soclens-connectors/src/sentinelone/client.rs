//! SentinelOne Singularity v2.1 HTTP/JSON transport client with retry backoff and cursor pagination.

use super::models::{
    clean_opt_text, join_clean_csv, parse_s1_activity_row, parse_s1_agent_package_row,
    parse_s1_agent_row, parse_s1_site_rows, parse_s1_unified_exclusion_row, scrub_s1_json_value,
    scrub_s1_text, S1Activity, S1ActivityFilter, S1Agent, S1AgentFilter, S1AgentPackage,
    S1SiteInfo, S1UnifiedExclusion, SentinelOneConnector,
};
pub use super::retry::{
    compute_s1_retry_delay_ms, is_s1_status_retryable, parse_s1_retry_after_ms,
    parse_s1_retry_after_ms_at, S1RetryPolicy, DEFAULT_S1_RETRY_BASE_DELAY_MS, MAX_S1_RETRIES,
    MAX_S1_RETRY_DELAY_MS,
};
use crate::http_client::{validate_outbound_url, MAX_PAYLOAD_BYTES};
use crate::transport::{HttpJsonTransport, ReqwestTransport, TransportRequest};
use crate::user_directory::{normalize_and_dedup_users, IntegrationUserOption};
use crate::ConnectorError;
use serde_json::Value;
use std::collections::HashSet;
use std::time::Duration;
use zeroize::Zeroizing;

pub const MAX_S1_PAGES: usize = 25;
pub const MAX_S1_TOTAL_LIMIT: usize = 2_500;
pub(crate) type Res<T> = Result<T, ConnectorError>;

impl SentinelOneConnector {
    pub(crate) fn transport_with_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
        timeout_secs: u64,
    ) -> ReqwestTransport {
        let clean = |v: Option<&str>| {
            v.map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        ReqwestTransport {
            verify_ssl: self.verify_ssl,
            ca_bundle: clean(ca_bundle),
            https_proxy: clean(https_proxy),
            timeout_secs: timeout_secs.max(1),
            allow_loopback_http: true,
        }
    }

    pub(crate) fn scrub_text(&self, text: &str) -> String {
        scrub_s1_text(text, &self.api_token)
    }

    pub(crate) fn scrub_err(&self, err: ConnectorError) -> ConnectorError {
        match err {
            ConnectorError::Http(m) => ConnectorError::Http(self.scrub_text(&m)),
            ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
                status,
                detail: self.scrub_text(&detail),
            },
            ConnectorError::GuardBlocked(m) => ConnectorError::GuardBlocked(self.scrub_text(&m)),
            ConnectorError::NotConfigured(m) => ConnectorError::NotConfigured(self.scrub_text(&m)),
        }
    }

    pub(crate) fn validated_base_and_token(&self) -> Res<(String, Zeroizing<String>)> {
        let base_raw = self.base_url.trim();
        let tok = self.api_token.trim();
        if base_raw.is_empty() || tok.is_empty() {
            return Err(ConnectorError::NotConfigured(
                "SentinelOne URL or token not configured.".into(),
            ));
        }
        if tok.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne API token contains invalid control characters.".into(),
            ));
        }
        let parsed = validate_outbound_url(base_raw).map_err(|e| self.scrub_err(e))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne URL must not embed credentials.".into(),
            ));
        }
        if parsed.query().is_some()
            || parsed.fragment().is_some()
            || base_raw.contains('?')
            || base_raw.contains('#')
        {
            return Err(ConnectorError::GuardBlocked(
                "SentinelOne URL must not contain query parameters or fragments.".into(),
            ));
        }
        Ok((
            base_raw.trim_end_matches('/').to_string(),
            Zeroizing::new(format!("ApiToken {tok}")),
        ))
    }

    pub async fn send_json_with_retry_policy(
        &self,
        req: TransportRequest,
        tx: &dyn HttpJsonTransport,
        policy: S1RetryPolicy,
    ) -> Res<(Value, Vec<u64>)> {
        let max_retries = policy.max_retries.min(MAX_S1_RETRIES);
        let mut delays = Vec::new();
        for attempt in 0..=max_retries {
            let resp = tx
                .execute(req.clone())
                .await
                .map_err(|e| self.scrub_err(e))?;
            if resp.body.len() > MAX_PAYLOAD_BYTES {
                return Err(ConnectorError::GuardBlocked(format!(
                    "SentinelOne HTTP response exceeds maximum allowed size ({MAX_PAYLOAD_BYTES} bytes)."
                )));
            }
            if is_s1_status_retryable(req.method, resp.status) && attempt < max_retries {
                let delay_ms = compute_s1_retry_delay_ms(
                    resp.status,
                    &resp.headers,
                    attempt,
                    policy.base_delay_ms,
                    policy.max_delay_ms,
                );
                delays.push(delay_ms);
                if policy.sleep_on_retry && delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                continue;
            }
            let ok_resp = resp.ensure_success().map_err(|e| self.scrub_err(e))?;
            let json = ok_resp.json().map_err(|e| self.scrub_err(e))?;
            return Ok((json, delays));
        }
        Err(ConnectorError::Http(
            "SentinelOne retry attempts exhausted.".into(),
        ))
    }

    pub(crate) async fn post_s1_json(
        &self,
        path: &str,
        payload: Value,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Value> {
        let (base, auth) = self.validated_base_and_token()?;
        let mut req = TransportRequest::post(format!("{base}{path}"))
            .header("Authorization", auth.as_str())
            .header("Accept", "application/json");
        req.body = Some(crate::transport::TransportBody::Json(payload));
        let (json, _) = self
            .send_json_with_retry_policy(req, tx, S1RetryPolicy::default())
            .await?;
        Ok(json)
    }

    pub(crate) async fn paginate_site_scoped(
        &self,
        path: &str,
        site_ids: &[String],
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<Value>> {
        let mut query = Vec::new();
        if let Some(sites) = join_clean_csv(site_ids, "siteIds")? {
            query.push(("siteIds".into(), sites));
        }
        self.paginate_s1_rows(path, query, None, limit, tx, S1RetryPolicy::default())
            .await
    }

    pub(crate) async fn paginate_s1_rows(
        &self,
        path: &str,
        base_query: Vec<(String, String)>,
        data_pointer: Option<&str>,
        limit: usize,
        tx: &dyn HttpJsonTransport,
        policy: S1RetryPolicy,
    ) -> Res<Vec<Value>> {
        let (base, auth) = self.validated_base_and_token()?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let effective_limit = limit.min(MAX_S1_TOTAL_LIMIT);
        let mut rows = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();

        for _ in 0..MAX_S1_PAGES {
            let remaining = effective_limit.saturating_sub(rows.len());
            if remaining == 0 {
                break;
            }
            let page_limit = remaining.clamp(1, 100);
            let mut req = TransportRequest::get(format!("{base}{path}"))
                .header("Authorization", auth.as_str())
                .header("Accept", "application/json");
            req.query = base_query.clone();
            req.query.push(("limit".into(), page_limit.to_string()));
            if let Some(ref cur) = cursor {
                req.query.push(("cursor".into(), cur.clone()));
            }
            let (json, _) = self.send_json_with_retry_policy(req, tx, policy).await?;
            let page_rows = data_pointer
                .and_then(|ptr| json.pointer(ptr))
                .or_else(|| json.get("data"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if page_rows.is_empty() {
                break;
            }
            rows.extend(
                page_rows
                    .iter()
                    .map(|r| scrub_s1_json_value(r, &self.api_token)),
            );
            if rows.len() >= effective_limit {
                rows.truncate(effective_limit);
                break;
            }
            let next_cursor = json
                .pointer("/pagination/nextCursor")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            match next_cursor {
                None => break,
                Some(next) => {
                    if next.chars().any(char::is_control) {
                        return Err(ConnectorError::GuardBlocked(
                            "SentinelOne pagination cursor contains control characters.".into(),
                        ));
                    }
                    if !seen_cursors.insert(next.clone()) {
                        return Err(ConnectorError::GuardBlocked(
                            "SentinelOne pagination cursor cycle detected.".into(),
                        ));
                    }
                    cursor = Some(next);
                }
            }
        }
        rows.truncate(effective_limit);
        Ok(rows)
    }

    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_http_options(None, None).await
    }

    pub async fn check_connection_with_http_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<String> {
        let tx = self.transport_with_options(ca_bundle, https_proxy, 6);
        self.check_connection_with_transport(&tx).await
    }

    pub async fn check_connection_with_transport(&self, tx: &dyn HttpJsonTransport) -> Res<String> {
        let (base, auth) = self.validated_base_and_token()?;
        let req = TransportRequest::get(format!("{base}/web/api/v2.1/system/info"))
            .header("Authorization", auth.as_str())
            .header("Accept", "application/json");
        let (json, _) = self
            .send_json_with_retry_policy(req, tx, S1RetryPolicy::default())
            .await?;
        let ver = json
            .pointer("/data/version")
            .or_else(|| json.pointer("/data/release"))
            .and_then(Value::as_str)
            .unwrap_or("connected");
        Ok(self.scrub_text(&format!("SentinelOne {ver} ({})", self.base_url)))
    }

    pub async fn fetch_sites(&self, limit: usize) -> Res<Vec<S1SiteInfo>> {
        self.fetch_sites_with_http_options(limit, None, None).await
    }

    pub async fn fetch_sites_with_http_options(
        &self,
        limit: usize,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<Vec<S1SiteInfo>> {
        let tx = self.transport_with_options(ca_bundle, https_proxy, 15);
        self.fetch_sites_with_transport(limit, &tx).await
    }

    pub async fn fetch_sites_with_transport(
        &self,
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<S1SiteInfo>> {
        let rows = self
            .paginate_s1_rows(
                "/web/api/v2.1/sites",
                Vec::new(),
                Some("/data/sites"),
                limit,
                tx,
                S1RetryPolicy::default(),
            )
            .await?;
        Ok(parse_s1_site_rows(&rows))
    }

    pub async fn fetch_agents(&self, filter: &S1AgentFilter) -> Res<Vec<S1Agent>> {
        self.fetch_agents_with_http_options(filter, None, None)
            .await
    }

    pub async fn fetch_agents_with_http_options(
        &self,
        filter: &S1AgentFilter,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<Vec<S1Agent>> {
        let tx = self.transport_with_options(ca_bundle, https_proxy, 30);
        self.fetch_agents_with_transport(filter, &tx).await
    }

    pub async fn fetch_agents_with_transport(
        &self,
        filter: &S1AgentFilter,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<S1Agent>> {
        let mut query = Vec::new();
        if let Some(ids) = join_clean_csv(&filter.ids, "ids")? {
            query.push(("ids".into(), ids));
        }
        if let Some(name) = clean_opt_text(
            filter.computer_name_contains.as_deref(),
            "computerName__contains",
        )? {
            query.push(("computerName__contains".into(), name));
        }
        if let Some(sites) = join_clean_csv(&filter.site_ids, "siteIds")? {
            query.push(("siteIds".into(), sites));
        }
        let rows = self
            .paginate_s1_rows(
                "/web/api/v2.1/agents",
                query,
                None,
                filter.limit.unwrap_or(100),
                tx,
                S1RetryPolicy::default(),
            )
            .await?;
        Ok(rows.iter().map(parse_s1_agent_row).collect())
    }

    pub async fn fetch_activities(&self, filter: &S1ActivityFilter) -> Res<Vec<S1Activity>> {
        self.fetch_activities_with_http_options(filter, None, None)
            .await
    }

    pub async fn fetch_activities_with_http_options(
        &self,
        filter: &S1ActivityFilter,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<Vec<S1Activity>> {
        let tx = self.transport_with_options(ca_bundle, https_proxy, 30);
        self.fetch_activities_with_transport(filter, &tx).await
    }

    pub async fn fetch_activities_with_transport(
        &self,
        filter: &S1ActivityFilter,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<S1Activity>> {
        let mut query = vec![
            ("sortBy".into(), "createdAt".into()),
            ("sortOrder".into(), "desc".into()),
        ];
        if let Some(threats) = join_clean_csv(&filter.threat_ids, "threatIds")? {
            query.push(("threatIds".into(), threats));
        }
        if let Some(sites) = join_clean_csv(&filter.site_ids, "siteIds")? {
            query.push(("siteIds".into(), sites));
        }
        if let Some(types) = join_clean_csv(&filter.activity_types, "activityTypes")? {
            query.push(("activityTypes".into(), types));
        }
        let rows = self
            .paginate_s1_rows(
                "/web/api/v2.1/activities",
                query,
                None,
                filter.limit.unwrap_or(100),
                tx,
                S1RetryPolicy::default(),
            )
            .await?;
        Ok(rows.iter().map(parse_s1_activity_row).collect())
    }

    pub async fn fetch_agent_packages(
        &self,
        site_ids: &[String],
        limit: usize,
    ) -> Res<Vec<S1AgentPackage>> {
        self.fetch_agent_packages_with_http_options(site_ids, limit, None, None)
            .await
    }

    pub async fn fetch_agent_packages_with_http_options(
        &self,
        site_ids: &[String],
        limit: usize,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<Vec<S1AgentPackage>> {
        let tx = self.transport_with_options(ca_bundle, https_proxy, 30);
        self.fetch_agent_packages_with_transport(site_ids, limit, &tx)
            .await
    }

    pub async fn fetch_agent_packages_with_transport(
        &self,
        site_ids: &[String],
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<S1AgentPackage>> {
        let rows = self
            .paginate_site_scoped("/web/api/v2.1/update/agent/packages", site_ids, limit, tx)
            .await?;
        Ok(rows.iter().map(parse_s1_agent_package_row).collect())
    }

    pub async fn fetch_unified_exclusions(
        &self,
        site_ids: &[String],
        limit: usize,
    ) -> Res<Vec<S1UnifiedExclusion>> {
        self.fetch_unified_exclusions_with_http_options(site_ids, limit, None, None)
            .await
    }

    pub async fn fetch_unified_exclusions_with_http_options(
        &self,
        site_ids: &[String],
        limit: usize,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Res<Vec<S1UnifiedExclusion>> {
        let tx = self.transport_with_options(ca_bundle, https_proxy, 30);
        self.fetch_unified_exclusions_with_transport(site_ids, limit, &tx)
            .await
    }

    pub async fn fetch_unified_exclusions_with_transport(
        &self,
        site_ids: &[String],
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<S1UnifiedExclusion>> {
        let rows = self
            .paginate_site_scoped("/web/api/v2.1/unified-exclusions", site_ids, limit, tx)
            .await?;
        Ok(rows.iter().map(parse_s1_unified_exclusion_row).collect())
    }

    pub async fn list_users(&self) -> Res<Vec<IntegrationUserOption>> {
        self.list_users_with_transport(&self.transport_with_options(None, None, 30))
            .await
    }

    pub async fn list_users_with_transport(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<IntegrationUserOption>> {
        let (base, auth) = self.validated_base_and_token()?;
        let mut req = TransportRequest::get(format!("{base}/web/api/v2.1/users"))
            .header("Authorization", auth.as_str())
            .header("Accept", "application/json");
        req.query.push(("limit".into(), "200".into()));
        let (json, _) = self
            .send_json_with_retry_policy(req, tx, S1RetryPolicy::default())
            .await?;
        let users = json
            .get("data")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|r| {
                let s = scrub_s1_json_value(r, &self.api_token);
                let g = |k: &str| {
                    s.get(k)
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string()
                };
                let uid = g("id");
                let email = g("email");
                let full_name = g("fullName");
                let id = if !email.is_empty() {
                    email.clone()
                } else {
                    uid
                };
                let username = if !email.is_empty() {
                    email.clone()
                } else {
                    full_name.clone()
                };
                let display_name = if !full_name.is_empty() {
                    full_name
                } else {
                    username.clone()
                };
                IntegrationUserOption {
                    id,
                    username,
                    display_name,
                    email: (!email.is_empty()).then_some(email),
                    source: "sentinelone".into(),
                }
            })
            .collect();
        Ok(normalize_and_dedup_users(users, 500))
    }
}
