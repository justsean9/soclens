pub mod es_schema;
mod notable_parser;
pub mod notes;
mod spl_guard;
pub mod users;

pub use es_schema::{
    parse_comment_policy_payload, parse_reviewstatuses_payload, resolve_builtin_disposition,
    resolve_builtin_status, EsClosingSchema, EsCommentPolicy, EsDispositionMeta, EsStatusMeta,
};
pub use notable_parser::parse_es_notable_row;
pub use notes::normalize_and_dedupe_notes;
pub use spl_guard::{
    validate_readonly_spl, validate_spl_time_bound, validate_splunk_app, MAX_SPL_QUERY_BYTES,
};
pub use users::{
    parse_splunk_current_context_payload, parse_splunk_owners_lookup_rows,
    parse_splunk_users_payload, validate_splunk_owner,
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

    pub async fn fetch_es_notables_with_http_options(
        &self,
        workspace_id: &str,
        limit: usize,
        tenant_fields: &[String],
        https_proxy: Option<&str>,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let app = self.effective_app()?;
        let bounded = limit.clamp(1, 500);
        let macro_spl = format!("`notable` | head {bounded}");
        let index_spl = format!("index=notable | head {bounded}");

        let mut data = match self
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
        };
        if data.results.is_empty() {
            if let Ok(wider) = self
                .oneshot_search_with_http_options(
                    &macro_spl,
                    "-7d",
                    "now",
                    bounded,
                    Some(app),
                    25,
                    https_proxy,
                )
                .await
            {
                if !wider.results.is_empty() {
                    data = wider;
                }
            }
            if data.results.is_empty() {
                if let Ok(wider) = self
                    .oneshot_search_with_http_options(
                        &index_spl,
                        "-7d",
                        "now",
                        bounded,
                        Some(app),
                        25,
                        https_proxy,
                    )
                    .await
                {
                    if !wider.results.is_empty() {
                        data = wider;
                    }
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

        let (status_label, status_code) = match es_schema {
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
        if (200..300).contains(&mc_code) {
            let body = read_bounded_text(mc_res, MAX_PAYLOAD_BYTES).await?;
            validate_mc_bulk_update_response(&body)?;
            return Ok(());
        }
        if mc_code != 404 {
            let detail = redact_secrets(
                &read_bounded_text(mc_res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
            );
            return Err(ConnectorError::Upstream {
                status: mc_code,
                detail,
            });
        }

        // Legacy fallback: Splunk ES notable_update with numeric status, real disposition ID, and clean comment.
        let legacy_url = format!("{base}/services/notable_update?output_mode=json");
        let form_fields = build_notable_update_form_fields(
            clean_id,
            &status_code,
            &es_disp_id,
            &clean_comment,
            clean_owner.as_deref(),
        );

        let res = self
            .apply_auth(client.post(&legacy_url))
            .form(&form_fields)
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let code = res.status().as_u16();
        if code >= 400 {
            let body = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            return Err(ConnectorError::Upstream {
                status: code,
                detail: redact_secrets(&body),
            });
        }
        let body = read_bounded_text(res, MAX_PAYLOAD_BYTES).await?;
        validate_notable_update_json_response(&body)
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

pub fn build_notable_update_form_fields(
    event_id: &str,
    status_code: &str,
    es_disp_id: &str,
    clean_comment: &str,
    clean_owner: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut form_fields: Vec<(&'static str, String)> = vec![("ruleUIDs", event_id.to_string())];
    if !status_code.is_empty() {
        form_fields.push(("status", status_code.to_string()));
    }
    if !es_disp_id.is_empty() {
        form_fields.push(("disposition", es_disp_id.to_string()));
    }
    if let Some(own) = clean_owner {
        form_fields.push(("newOwner", own.to_string()));
    }
    if !clean_comment.is_empty() {
        form_fields.push(("comment", clean_comment.to_string()));
    }
    form_fields
}

pub fn validate_mc_bulk_update_response(body: &str) -> Result<(), ConnectorError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Ok(());
    };
    if val.get("success").and_then(serde_json::Value::as_bool) == Some(false) {
        let msg = val
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Splunk MC bulk_update reported success=false");
        return Err(ConnectorError::Upstream {
            status: 400,
            detail: redact_secrets(&format!("Splunk MC bulk_update error: {msg}")),
        });
    }
    if let Some(errs) = val.get("errors").and_then(serde_json::Value::as_array) {
        if !errs.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 400,
                detail: redact_secrets(&format!("Splunk MC bulk_update error: {errs:?}")),
            });
        }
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
            return Err(ConnectorError::Upstream {
                status: 400,
                detail: redact_secrets(&format!("Splunk MC bulk_update error: {s}")),
            });
        }
        if item.get("success").and_then(serde_json::Value::as_bool) == Some(false) {
            let msg = item
                .get("message")
                .or_else(|| item.get("error"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("item update failed");
            return Err(ConnectorError::Upstream {
                status: 400,
                detail: redact_secrets(&format!("Splunk MC bulk_update error: {msg}")),
            });
        }
        if let Some(err) = item.get("error").filter(|e| !e.is_null()) {
            let msg = err
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| err.to_string());
            if !msg.trim().is_empty() {
                return Err(ConnectorError::Upstream {
                    status: 400,
                    detail: redact_secrets(&format!("Splunk MC bulk_update error: {msg}")),
                });
            }
        }
    }
    if let Some(err) = val.get("error").filter(|e| !e.is_null()) {
        let msg = err
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| err.to_string());
        if !msg.trim().is_empty() {
            return Err(ConnectorError::Upstream {
                status: 400,
                detail: redact_secrets(&format!("Splunk MC bulk_update error: {msg}")),
            });
        }
    }
    if let Some(msg) = val.get("message").and_then(serde_json::Value::as_str) {
        let low = msg.trim().to_ascii_lowercase();
        if low == "failure" || low == "partial failure" {
            return Err(ConnectorError::Upstream {
                status: 400,
                detail: redact_secrets(&format!("Splunk MC bulk_update failed: {msg}")),
            });
        }
    }
    Ok(())
}

pub fn validate_notable_update_json_response(body: &str) -> Result<(), ConnectorError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Ok(());
    };
    if val.get("success").and_then(serde_json::Value::as_bool) == Some(false) {
        let detail = val
            .get("message")
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                val.get("messages")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|a| a.first())
                    .and_then(|m| m.get("text"))
                    .and_then(serde_json::Value::as_str)
            })
            .unwrap_or("Splunk notable_update reported success=false");
        return Err(ConnectorError::Upstream {
            status: 400,
            detail: redact_secrets(detail),
        });
    }
    if let Some(msgs) = val.get("messages").and_then(serde_json::Value::as_array) {
        for m in msgs {
            let is_err = m
                .get("type")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("error"));
            if is_err {
                let text = m
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Splunk notable_update returned an ERROR message");
                return Err(ConnectorError::Upstream {
                    status: 400,
                    detail: redact_secrets(text),
                });
            }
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
    fn validates_notable_update_and_mc_bulk_responses_and_notes_dedupe() {
        assert!(validate_notable_update_json_response(r#"{"success":true}"#).is_ok());
        assert!(validate_notable_update_json_response(
            r#"{"success":false,"message":"Invalid transition"}"#
        )
        .is_err());
        assert!(validate_notable_update_json_response(
            r#"{"messages":[{"type":"ERROR","text":"Bad status"}]}"#
        )
        .is_err());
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
