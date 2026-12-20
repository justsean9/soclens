pub mod es_schema;
pub mod es_workflow;
mod notable_parser;
mod notable_sanitize;
pub mod notes;
mod spl_guard;
pub mod users;

pub use es_schema::{
    parse_comment_policy_payload, parse_reviewstatuses_payload, resolve_builtin_disposition,
    resolve_builtin_status, EsClosingSchema, EsCommentPolicy, EsDispositionMeta, EsStatusMeta,
};
pub use es_workflow::{
    build_es_notables_expandtoken_spl, expand_finding_text, hydrate_tokens, is_client_rejection,
    parse_reviewstatuses_workflow_payload, validate_es_finding_id,
    validate_transition_and_disposition, EsWorkflowViolation, ValidatedEsTransition,
};
pub use notable_parser::{parse_es_notable_row, parse_splunk_timestamp};
pub use notes::normalize_and_dedupe_notes;
pub use spl_guard::{
    validate_readonly_spl, validate_spl_time_bound, validate_splunk_app, MAX_SPL_QUERY_BYTES,
};
pub use users::{
    parse_splunk_current_context_payload, parse_splunk_owners_lookup_rows,
    parse_splunk_users_payload, validate_splunk_owner,
};

use crate::adaptive_search::{
    format_splunk_earliest_for_window, parse_splunk_relative_window_secs,
    run_adaptive_windowed_search_with_fallback, AdaptiveSearchConfig, AdaptiveSearchOutcome,
};
use crate::http_client::{
    build_http_client_with_options, encode_path_segment, read_bounded_json, read_bounded_text,
    validate_outbound_url, HttpClientOptions, MAX_ERROR_BODY_BYTES, MAX_PAYLOAD_BYTES,
};
use crate::ConnectorError;
use reqwest::RequestBuilder;
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertQueueItem;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplunkSearchResult {
    pub results: Vec<serde_json::Value>,
    pub executed_query: String,
}

#[derive(Debug, Clone)]
pub struct SplunkConnector {
    pub base_url: String,
    pub token: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub app: Option<String>,
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
}

impl Default for SplunkConnector {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            token: String::new(),
            username: None,
            password: None,
            app: None,
            verify_ssl: true,
            ca_bundle: None,
        }
    }
}

impl SplunkConnector {
    pub fn has_auth(&self) -> bool {
        !self.token.trim().is_empty()
            || (self
                .username
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
                && self
                    .password
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false))
    }

    fn apply_auth(&self, req: RequestBuilder) -> RequestBuilder {
        if !self.token.trim().is_empty() {
            req.bearer_auth(self.token.trim())
        } else if let (Some(u), Some(p)) = (&self.username, &self.password) {
            req.basic_auth(u.trim(), Some(p.trim()))
        } else {
            req
        }
    }

    fn effective_app(&self) -> Result<&str, ConnectorError> {
        let raw = self
            .app
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("SplunkEnterpriseSecuritySuite");
        validate_splunk_app(raw)
    }

    fn build_client(
        &self,
        timeout_secs: u64,
        https_proxy: Option<&str>,
    ) -> Result<reqwest::Client, ConnectorError> {
        build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: self.ca_bundle.as_deref(),
            https_proxy,
            timeout_secs,
            connect_timeout_secs: timeout_secs.clamp(1, 10),
        })
    }

    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with_http_options(None).await
    }

    pub async fn check_connection_with_http_options(
        &self,
        https_proxy: Option<&str>,
    ) -> Result<String, ConnectorError> {
        if self.base_url.trim().is_empty() || !self.has_auth() {
            return Err(ConnectorError::NotConfigured(
                "Splunk URL or credentials not configured.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        let client = self.build_client(6, https_proxy)?;
        let url = format!(
            "{}/services/server/info?output_mode=json",
            self.base_url.trim_end_matches('/')
        );
        let res = self
            .apply_auth(client.get(url))
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        crate::http_client::ensure_no_redirect_status(status, "Splunk server info")?;
        if status >= 400 {
            let detail = redact_secrets(
                &read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
            );
            return Err(ConnectorError::Upstream { status, detail });
        }
        let json = read_bounded_json(res, MAX_PAYLOAD_BYTES).await?;
        let ver = json
            .pointer("/entry/0/content/version")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let host = json
            .pointer("/entry/0/content/serverName")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(if host.is_empty() {
            format!("Splunk {ver} ({})", self.base_url)
        } else {
            format!("Splunk {ver} ({host})")
        })
    }

    pub async fn check_es_access(&self) -> Result<String, ConnectorError> {
        self.check_es_access_with_http_options(None).await
    }

    pub async fn check_es_access_with_http_options(
        &self,
        https_proxy: Option<&str>,
    ) -> Result<String, ConnectorError> {
        let app = self.effective_app()?;
        match self
            .oneshot_search_with_http_options(
                "`notable` | head 1",
                "-7d",
                "now",
                1,
                Some(app),
                8,
                https_proxy,
            )
            .await
        {
            Ok(res) => Ok(format!(
                "ES active ({app}, {} sample notable)",
                res.results.len()
            )),
            Err(_) => {
                let res = self
                    .oneshot_search_with_http_options(
                        "index=notable | head 1",
                        "-7d",
                        "now",
                        1,
                        Some(app),
                        8,
                        https_proxy,
                    )
                    .await?;
                Ok(format!(
                    "ES index=notable active ({app}, {} sample)",
                    res.results.len()
                ))
            }
        }
    }

    pub async fn oneshot_search(
        &self,
        query: &str,
        earliest_time: &str,
        latest_time: &str,
        max_count: usize,
    ) -> Result<SplunkSearchResult, ConnectorError> {
        self.oneshot_search_with_http_options(
            query,
            earliest_time,
            latest_time,
            max_count,
            self.app.as_deref(),
            30,
            None,
        )
        .await
    }

    pub async fn oneshot_search_in_app(
        &self,
        query: &str,
        earliest_time: &str,
        latest_time: &str,
        max_count: usize,
        app: Option<&str>,
        timeout_secs: u64,
    ) -> Result<SplunkSearchResult, ConnectorError> {
        self.oneshot_search_with_http_options(
            query,
            earliest_time,
            latest_time,
            max_count,
            app,
            timeout_secs,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn oneshot_search_with_http_options(
        &self,
        query: &str,
        earliest_time: &str,
        latest_time: &str,
        max_count: usize,
        app: Option<&str>,
        timeout_secs: u64,
        https_proxy: Option<&str>,
    ) -> Result<SplunkSearchResult, ConnectorError> {
        if self.base_url.trim().is_empty() || !self.has_auth() {
            return Err(ConnectorError::NotConfigured(
                "Splunk URL or token not configured.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        let safe_spl = validate_readonly_spl(query)?;
        let safe_earliest = validate_spl_time_bound(earliest_time, "earliest_time")?;
        let safe_latest = validate_spl_time_bound(latest_time, "latest_time")?;
        let client = self.build_client(timeout_secs, https_proxy)?;
        let base = self.base_url.trim_end_matches('/');
        let url = match app.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ns) => {
                let valid_app = validate_splunk_app(ns)?;
                let encoded = encode_path_segment(valid_app);
                format!("{base}/servicesNS/nobody/{encoded}/search/jobs/oneshot")
            }
            None => format!("{base}/services/search/jobs/oneshot"),
        };
        let count_s = max_count.clamp(1, 10_000).to_string();
        let res = self
            .apply_auth(client.post(url))
            .form(&[
                ("search", safe_spl.as_str()),
                ("earliest_time", safe_earliest.as_str()),
                ("latest_time", safe_latest.as_str()),
                ("output_mode", "json"),
                ("count", count_s.as_str()),
            ])
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        crate::http_client::ensure_no_redirect_status(status, "Splunk search")?;
        if status >= 400 {
            let detail = redact_secrets(
                &read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
            );
            return Err(ConnectorError::Upstream { status, detail });
        }
        let json = read_bounded_json(res, MAX_PAYLOAD_BYTES).await?;
        let results = json
            .get("results")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(SplunkSearchResult {
            results,
            executed_query: safe_spl,
        })
    }

    /// Execute a read-only Splunk oneshot search with bounded timeout and automatic
    /// time-window bisection on timeout, preserving `validate_readonly_spl` on every retry.
    pub async fn oneshot_search_adaptive(
        &self,
        query: &str,
        earliest_time: &str,
        latest_time: &str,
        max_count: usize,
        adaptive_cfg: &AdaptiveSearchConfig,
    ) -> Result<AdaptiveSearchOutcome<SplunkSearchResult>, ConnectorError> {
        self.oneshot_search_adaptive_with_http_options(
            query,
            earliest_time,
            latest_time,
            max_count,
            self.app.as_deref(),
            adaptive_cfg,
            None,
        )
        .await
    }

    /// Execute a read-only Splunk oneshot search with adaptive time-window bisection
    /// and explicit app/proxy options, preserving `validate_readonly_spl` on every retry.
    #[allow(clippy::too_many_arguments)]
    pub async fn oneshot_search_adaptive_with_http_options(
        &self,
        query: &str,
        earliest_time: &str,
        latest_time: &str,
        max_count: usize,
        app: Option<&str>,
        adaptive_cfg: &AdaptiveSearchConfig,
        https_proxy: Option<&str>,
    ) -> Result<AdaptiveSearchOutcome<SplunkSearchResult>, ConnectorError> {
        let safe_spl = validate_readonly_spl(query)?;
        let safe_earliest = validate_spl_time_bound(earliest_time, "earliest_time")?;
        let safe_latest = validate_spl_time_bound(latest_time, "latest_time")?;
        let initial_window_secs = parse_splunk_relative_window_secs(&safe_earliest);
        let timeout_secs = adaptive_cfg.timeout_secs.max(1);

        run_adaptive_windowed_search_with_fallback(
            initial_window_secs,
            max_count,
            adaptive_cfg,
            |window_secs, row_cap| {
                let attempt_earliest = if window_secs == initial_window_secs {
                    safe_earliest.clone()
                } else {
                    format_splunk_earliest_for_window(window_secs)
                };
                let latest_ref = safe_latest.clone();
                async move {
                    // Re-validate read-only SPL inside oneshot_search_with_http_options on every retry.
                    self.oneshot_search_with_http_options(
                        query,
                        &attempt_earliest,
                        &latest_ref,
                        row_cap,
                        app,
                        timeout_secs,
                        https_proxy,
                    )
                    .await
                }
            },
            |_last_window| SplunkSearchResult {
                results: Vec::new(),
                executed_query: safe_spl.clone(),
            },
        )
        .await
    }

    pub async fn fetch_es_notables(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_es_notables_with_http_options(workspace_id, limit, &[], None)
            .await
    }

    pub async fn fetch_es_notables_configured(
        &self,
        workspace_id: &str,
        limit: usize,
        tenant_fields: &[String],
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_es_notables_with_http_options(workspace_id, limit, tenant_fields, None)
            .await
    }

    fn is_redirect_guard_error(err: &ConnectorError) -> bool {
        matches!(err, ConnectorError::GuardBlocked(msg) if msg.contains("Redirect blocked"))
    }

    pub async fn fetch_es_notables_with_http_options(
        &self,
        workspace_id: &str,
        limit: usize,
        tenant_fields: &[String],
        https_proxy: Option<&str>,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let app = self.effective_app()?;
        let bounded = limit.clamp(1, 500);
        let expand_macro_spl = es_workflow::build_es_notables_expandtoken_spl(bounded);
        let macro_spl = format!("`notable` | head {bounded}");
        let index_spl = format!("index=notable | head {bounded}");

        let mut data = match self
            .oneshot_search_with_http_options(
                &expand_macro_spl,
                "-24h",
                "now",
                bounded,
                Some(app),
                25,
                https_proxy,
            )
            .await
        {
            Ok(res) => res,
            Err(err) if Self::is_redirect_guard_error(&err) => return Err(err),
            Err(_) => {
                match self
                    .oneshot_search_with_http_options(
                        &macro_spl,
                        "-24h",
                        "now",
                        bounded,
                        Some(app),
                        25,
                        https_proxy,
                    )
                    .await
                {
                    Ok(res) => res,
                    Err(err) if Self::is_redirect_guard_error(&err) => return Err(err),
                    Err(_) => {
                        self.oneshot_search_with_http_options(
                            &index_spl,
                            "-24h",
                            "now",
                            bounded,
                            Some(app),
                            25,
                            https_proxy,
                        )
                        .await?
                    }
                }
            }
        };
        if data.results.is_empty() {
            for spl in [&expand_macro_spl, &macro_spl, &index_spl] {
                match self
                    .oneshot_search_with_http_options(
                        spl,
                        "-7d",
                        "now",
                        bounded,
                        Some(app),
                        25,
                        https_proxy,
                    )
                    .await
                {
                    Ok(wider) if !wider.results.is_empty() => {
                        data = wider;
                        break;
                    }
                    Err(err) if Self::is_redirect_guard_error(&err) => return Err(err),
                    _ => {}
                }
            }
        }
        Ok(data
            .results
            .iter()
            .map(|row| parse_es_notable_row(row, workspace_id, tenant_fields))
            .collect())
    }

    pub async fn update_notable(
        &self,
        event_id: &str,
        status: &str,
        disposition: &str,
        comment: &str,
    ) -> Result<(), ConnectorError> {
        self.update_notable_with_http_options(
            event_id,
            status,
            disposition,
            comment,
            None,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_notable_with_http_options(
        &self,
        event_id: &str,
        status: &str,
        disposition: &str,
        comment: &str,
        owner: Option<&str>,
        es_schema: Option<&EsClosingSchema>,
        https_proxy: Option<&str>,
    ) -> Result<(), ConnectorError> {
        if self.base_url.trim().is_empty() || !self.has_auth() {
            return Err(ConnectorError::NotConfigured(
                "Splunk URL or token not configured.".into(),
            ));
        }
        let clean_id = notes::validate_notable_event_id(event_id)?;
        validate_outbound_url(&self.base_url)?;
        let client = self.build_client(30, https_proxy)?;
        let base = self.base_url.trim_end_matches('/');

        let (status_label, _status_code) = match es_schema {
            Some(s) => s.resolve_status(status),
            None => resolve_builtin_status(status),
        };
        let (_, es_disp_id) = match es_schema {
            Some(s) => s.resolve_disposition(disposition),
            None => resolve_builtin_disposition(disposition),
        };
        let clean_comment = redact_secrets(comment.trim());
        let clean_owner = match owner {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() || t.eq_ignore_ascii_case("unassigned") {
                    None
                } else {
                    Some(validate_splunk_owner(t)?)
                }
            }
            None => None,
        };

        // Primary: Splunk ES 8 Mission Control v2 investigations bulk_update.
        let mc_url =
            format!("{base}/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update");
        let mc_body = build_mc_bulk_update_payload(
            clean_id,
            &status_label,
            &es_disp_id,
            &clean_comment,
            clean_owner.as_deref(),
        );

        let mc_res = self
            .apply_auth(client.post(&mc_url))
            .json(&mc_body)
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let mc_code = mc_res.status().as_u16();
        crate::http_client::ensure_no_redirect_status(mc_code, "Splunk ES notable update")?;
        if (200..300).contains(&mc_code) {
            let body = read_bounded_text(mc_res, MAX_PAYLOAD_BYTES).await?;
            validate_mc_bulk_update_response(&body)?;
            return Ok(());
        }
        let detail = redact_secrets(
            &read_bounded_text(mc_res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default(),
        );
        Err(ConnectorError::Upstream {
            status: mc_code,
            detail,
        })
    }
}

pub fn build_mc_bulk_update_payload(
    event_id: &str,
    status_label: &str,
    es_disp_id: &str,
    clean_comment: &str,
    clean_owner: Option<&str>,
) -> serde_json::Value {
    let mut mc_body = serde_json::json!({ "record_ids": [event_id] });
    if !status_label.is_empty() {
        mc_body["status"] = serde_json::Value::String(status_label.to_string());
    }
    if !es_disp_id.is_empty() {
        mc_body["disposition"] = serde_json::Value::String(es_disp_id.to_string());
    }
    if let Some(own) = clean_owner {
        mc_body["owner"] = serde_json::Value::String(own.to_string());
    }
    if !clean_comment.is_empty() {
        mc_body["investigation_note"] = serde_json::json!({ "content": clean_comment });
    }
    mc_body
}

fn is_explicit_false_flag(val: Option<&serde_json::Value>) -> bool {
    match val {
        Some(serde_json::Value::Bool(false)) => true,
        Some(serde_json::Value::Number(n)) => n.as_i64() == Some(0),
        Some(serde_json::Value::String(s)) => {
            matches!(s.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no")
        }
        _ => false,
    }
}

fn is_failure_status_str(val: Option<&serde_json::Value>) -> bool {
    val.and_then(serde_json::Value::as_str).is_some_and(|s| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "failed" | "failure" | "error"
        )
    })
}

fn is_nonempty_error_value(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::Null | serde_json::Value::Bool(false) => false,
        serde_json::Value::Bool(true) => true,
        serde_json::Value::Number(n) => n.as_i64() != Some(0),
        serde_json::Value::String(s) => !s.trim().is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(o) => !o.is_empty(),
    }
}

pub fn validate_mc_bulk_update_response(body: &str) -> Result<(), ConnectorError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Ok(());
    };
    let reject = |detail: String| -> ConnectorError {
        ConnectorError::Upstream {
            status: 400,
            detail: redact_secrets(&detail),
        }
    };
    if is_explicit_false_flag(val.get("success")) {
        let msg = val
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Splunk MC bulk_update reported success=false");
        return Err(reject(format!("Splunk MC bulk_update error: {msg}")));
    }
    if is_failure_status_str(val.get("status")) {
        let msg = val
            .get("message")
            .or_else(|| val.get("error"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Splunk MC bulk_update reported failed status");
        return Err(reject(format!("Splunk MC bulk_update error: {msg}")));
    }
    if let Some(errs) = val.get("errors").filter(|e| is_nonempty_error_value(e)) {
        return Err(reject(format!("Splunk MC bulk_update error: {errs}")));
    }
    let items: &[serde_json::Value] = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val.get("results").and_then(serde_json::Value::as_array) {
        arr.as_slice()
    } else {
        &[]
    };
    for item in items {
        if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return Err(reject(format!("Splunk MC bulk_update error: {s}")));
        }
        if is_explicit_false_flag(item.get("success")) {
            let msg = item
                .get("message")
                .or_else(|| item.get("error"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("item update failed");
            return Err(reject(format!("Splunk MC bulk_update error: {msg}")));
        }
        if let Some(err) = item.get("error").filter(|e| is_nonempty_error_value(e)) {
            let msg = err
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| err.to_string());
            return Err(reject(format!("Splunk MC bulk_update error: {msg}")));
        }
        if is_failure_status_str(item.get("status")) {
            let msg = item
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("item update failed");
            return Err(reject(format!("Splunk MC bulk_update error: {msg}")));
        }
    }
    for key in ["failed", "failed_count", "failure_count"] {
        if let Some(fv) = val.get(key) {
            let nonzero_num = fv.as_u64().is_some_and(|n| n > 0)
                || fv.as_i64().is_some_and(|n| n > 0)
                || fv.as_f64().is_some_and(|n| n.is_finite() && n > 0.0)
                || fv
                    .as_str()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .is_some_and(|n| n > 0);
            if nonzero_num
                || fv.as_array().is_some_and(|a| !a.is_empty())
                || fv.as_object().is_some_and(|o| !o.is_empty())
            {
                return Err(reject(format!("Splunk MC bulk_update {key}: {fv}")));
            }
        }
    }
    if let Some(err) = val.get("error").filter(|e| is_nonempty_error_value(e)) {
        let msg = err
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| err.to_string());
        return Err(reject(format!("Splunk MC bulk_update error: {msg}")));
    }
    if let Some(messages) = val.get("messages").and_then(serde_json::Value::as_array) {
        for m in messages {
            if m.get("type")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|t| {
                    matches!(t.trim().to_ascii_lowercase().as_str(), "error" | "fatal")
                })
            {
                let text = m
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Splunk update error");
                return Err(reject(format!("Splunk MC bulk_update error: {text}")));
            }
        }
    }
    if let Some(msg) = val.get("message").and_then(serde_json::Value::as_str) {
        let low = msg.trim().to_ascii_lowercase();
        if low.starts_with("failed") || low.contains("failure") || low.contains(" failed") {
            return Err(reject(format!("Splunk MC bulk_update failed: {msg}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use soclens_core::AlertNote;

    #[test]
    fn parses_live_conf_reviewstatuses_with_custom_codes_dispositions_and_comment_policy() {
        let payload = serde_json::json!({
            "entry": [
                {"name": "transitioner:1", "content": {"status_type": "transitioner", "label": "skip"}},
                {"name": "investigation:1", "content": {"status_type": "investigation", "label": "skip"}},
                {"name": "0", "content": {"status_type": "notable", "label": "Unassigned", "end": "0", "disabled": false}},
                {"name": "1", "content": {"status_type": "notable", "label": "New", "end": "0", "default": "1"}},
                {"name": "2", "content": {"status_type": "notable", "label": "In Progress", "end": "0"}},
                {"name": "4", "content": {"status_type": "notable", "label": "Resolved", "end": "1"}},
                {"name": "5", "content": {"status_type": "notable", "label": "Closed", "end": "1"}},
                {"name": "6", "content": {"status_type": "notable", "label": "CUSTOM - Escalated to Client (Malicious)", "end": "0"}},
                {"name": "9", "content": {"status_type": "notable", "label": "CUSTOM - Closed (SOC Verified)", "end": "1"}},
                {"name": "10", "content": {"status_type": "notable", "label": "Hidden Status", "hidden": "1"}},
                {"name": "disposition:0", "content": {"status_type": "disposition", "label": "Unassigned", "hidden": "1"}},
                {"name": "disposition:1", "content": {"status_type": "disposition", "label": "True Positive - Suspicious Activity"}},
                {"name": "disposition:3", "content": {"status_type": "disposition", "label": "False Positive - Incorrect Analytic Logic"}},
                {"name": "disposition:4", "content": {"status_type": "disposition", "label": "False Positive - Inaccurate Data"}},
                {"name": "disposition:6", "content": {"status_type": "disposition", "label": "Undetermined"}},
                {"name": "disposition:7", "content": {"status_type": "disposition", "label": "CUSTOM - True Positive (Confirmed Malicious)"}},
                {"name": "disposition:9", "content": {"status_type": "disposition", "label": "CUSTOM - Authorized Pentest / Red Team"}},
                {"name": "disposition:10", "content": {"status_type": "disposition", "label": "CUSTOM - Known Noise / Tuning Needed"}}
            ]
        });
        let schema = parse_reviewstatuses_payload(&payload, "SA-ThreatIntelligence");
        let st_vals: Vec<&str> = schema.statuses.iter().map(|s| s.value.as_str()).collect();
        assert_eq!(
            st_vals,
            vec![
                "unassigned",
                "new",
                "in_progress",
                "resolved",
                "closed",
                "6",
                "9"
            ]
        );
        let s6 = schema.statuses.iter().find(|s| s.value == "6").unwrap();
        assert!(s6.is_custom && !s6.is_closed && s6.label.contains("Escalated to Client"));
        let s9 = schema.statuses.iter().find(|s| s.value == "9").unwrap();
        assert!(s9.is_custom && s9.is_closed);
        assert!(!schema
            .dispositions
            .iter()
            .any(|d| d.value == "disposition:0"));
        let d7 = schema
            .dispositions
            .iter()
            .find(|d| d.value == "disposition:7")
            .unwrap();
        assert_eq!(d7.tone, "danger");
        let d9 = schema
            .dispositions
            .iter()
            .find(|d| d.value == "disposition:9")
            .unwrap();
        assert_eq!(d9.tone, "ok");

        assert_eq!(
            schema.resolve_status("closed"),
            ("Closed".into(), "5".into())
        );
        assert_eq!(
            schema.resolve_status("9"),
            ("CUSTOM - Closed (SOC Verified)".into(), "9".into())
        );
        assert_eq!(
            schema.resolve_disposition("true_positive").1,
            "disposition:1"
        );
        assert_eq!(
            schema.resolve_disposition("disposition:7").1,
            "disposition:7"
        );
        assert!(schema.is_status_closed("9"));
        assert!(!schema.is_status_closed("6"));

        let log_rev = serde_json::json!({
            "entry": [
                {"name": "comment", "content": {"disabled": false, "is_required": "1", "minimum_length": "20"}},
                {"name": "disposition", "content": {"disabled": false, "is_required": "1"}}
            ]
        });
        let pol = parse_comment_policy_payload(&log_rev);
        assert!(pol.is_required && pol.minimum_length == 20 && pol.require_disposition);
    }

    #[test]
    fn validates_mc_bulk_responses_and_notes_dedupe() {
        assert!(validate_mc_bulk_update_response(
            r#"{"results":[{"id":"e1","error":"invalid disposition"}]}"#
        )
        .is_err());
        assert!(validate_mc_bulk_update_response(r#"[{"id":"e1","status":"Closed"}]"#).is_ok());

        assert!(notes::validate_notable_event_id("abc-123@@notable@@time1796564170").is_ok());
        for bad_id in [
            "../admin",
            "id?foo=1",
            "abc\" | delete",
            "abc`evil`",
            "abc\n| collect",
            "abc;drop",
            "abc$var",
        ] {
            assert!(
                notes::validate_notable_event_id(bad_id).is_err(),
                "expected bad notable event_id blocked: {bad_id}"
            );
        }
        assert!(
            validate_readonly_spl("`incident_review` | where isnotnull(comment) | head 10").is_ok()
        );
        for evil_spl in [
            "`incident_review` | collect index=summary",
            "`incident_review` | outputlookup evil.csv",
            "`incident_review` | sendemail to=a@b.example",
            "`incident_review(| delete)`",
            "`incident_review` [ | rest /services/server/info ]",
        ] {
            assert!(
                validate_readonly_spl(evil_spl).is_err(),
                "expected SPL guard to block: {evil_spl}"
            );
        }

        let secret = ["sk-proj-", "abcdefghijklmnopqrstuvwxyz1234"].concat();
        let parsed_mc = notes::parse_mc_note_item(&serde_json::json!({
            "id": "mc1",
            "title": format!("Title {secret}"),
            "content": format!("Body {secret}"),
            "author": { "username": format!("user-{secret}") },
            "create_time": "2026-12-06T12:00:00Z"
        }))
        .expect("parsed mc note");
        assert!(!parsed_mc.title.contains(&secret));
        assert!(!parsed_mc.text.contains(&secret));
        assert!(!parsed_mc.author.contains(&secret));
        let deduped = normalize_and_dedupe_notes(vec![
            AlertNote {
                id: "n1".into(),
                title: "Triage".into(),
                text: format!("Triage\nConfirmed IOC with {secret}"),
                author: "analyst".into(),
                created_at: "2026-12-06T12:00:00Z".into(),
                source: "splunk_mc".into(),
                kind: "note".into(),
            },
            AlertNote {
                id: "n2".into(),
                title: "".into(),
                text: format!("Confirmed IOC with {secret}"),
                author: "analyst".into(),
                created_at: "2026-12-06T12:00:30Z".into(),
                source: "splunk_es".into(),
                kind: "comment".into(),
            },
            AlertNote {
                id: "n3".into(),
                title: "".into(),
                text: "Newer follow-up".into(),
                author: "lead".into(),
                created_at: "2026-12-06T13:00:00Z".into(),
                source: "splunk_mc".into(),
                kind: "note".into(),
            },
        ]);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].text, "Newer follow-up");
        assert!(!deduped[1].text.contains(&secret));
        assert!(deduped[1].text.contains("[REDACTED_API_KEY]"));
        assert!(!deduped[1].text.starts_with("Triage\n"));
    }
}
