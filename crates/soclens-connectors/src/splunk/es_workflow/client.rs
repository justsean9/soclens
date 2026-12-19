use crate::http_client::{
    build_http_client_with_options, encode_path_segment, ensure_no_redirect_status,
    read_bounded_json, read_bounded_text, validate_and_encode_path_segment, validate_outbound_url,
    HttpClientOptions, MAX_ERROR_BODY_BYTES, MAX_PAYLOAD_BYTES,
};
use crate::splunk::es_schema::{truthy_flag, EsClosingSchema, EsCommentPolicy};
use crate::splunk::es_workflow::policy::parse_reviewstatuses_workflow_payload;
use crate::splunk::{parse_es_notable_row, SplunkConnector};
use crate::ConnectorError;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertQueueItem;
use soclens_guards::is_forbidden_invisible_char;

pub const MAX_ES_FINDING_ID_LEN: usize = 256;

/// Build the primary Splunk ES notable search SPL that strips `comment` before running
/// read-only `expandtoken` on `rule_title` and `rule_description` (Threat T-01).
pub fn build_es_notables_expandtoken_spl(limit: usize) -> String {
    let bounded = limit.clamp(1, 500);
    format!(
        "`notable` | fields - comment | expandtoken rule_title,rule_description | head {bounded}"
    )
}

/// Strictly validate a Splunk ES finding/notable ID before embedding in a URL path segment.
pub fn validate_es_finding_id(id: &str) -> Result<&str, ConnectorError> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ES_FINDING_ID_LEN
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || is_forbidden_invisible_char(c)
                || matches!(c, '/' | '\\' | '?' | '#' | '%')
        })
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'@' | b'.' | b':'))
    {
        return Err(ConnectorError::GuardBlocked(
            "Invalid Splunk ES finding identifier.".into(),
        ));
    }
    Ok(trimmed)
}

/// Return `true` when `err` represents a deterministic client/policy/guard rejection
/// (HTTP `4xx` excluding transient `408`/`429`, or `GuardBlocked`) that MUST abort local
/// state mutation rather than silently saving locally.
pub fn is_client_rejection(err: &ConnectorError) -> bool {
    match err {
        ConnectorError::Upstream { status, .. } => {
            (400..500).contains(status) && !matches!(status, 408 | 429)
        }
        ConnectorError::GuardBlocked(_) => true,
        ConnectorError::Http(_) | ConnectorError::NotConfigured(_) => false,
    }
}

impl ConnectorError {
    /// Return `true` for fail-closed client/policy/guard rejections (non-transient `4xx` or `GuardBlocked`).
    pub fn is_client_rejection(&self) -> bool {
        is_client_rejection(self)
    }
}

fn merge_log_review_policy_payload(
    policy: &mut EsCommentPolicy,
    json: &Value,
    default_stanza: Option<&str>,
    saw_comment: &mut bool,
    saw_disposition: &mut bool,
) {
    let Some(entries) = json.get("entry").and_then(Value::as_array) else {
        return;
    };
    for entry in entries {
        let raw_name = entry
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let name = if raw_name.is_empty() {
            default_stanza.unwrap_or("")
        } else {
            raw_name.as_str()
        };
        let Some(content) = entry.get("content") else {
            continue;
        };
        if truthy_flag(content.get("disabled")) {
            continue;
        }
        if name == "comment" && !*saw_comment {
            policy.is_required = truthy_flag(content.get("is_required"));
            policy.minimum_length = content
                .get("minimum_length")
                .or_else(|| content.get("comment_minimum_length"))
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                })
                .unwrap_or(0) as usize;
            *saw_comment = true;
        } else if name == "disposition" && !*saw_disposition {
            policy.require_disposition = truthy_flag(content.get("is_required"))
                || truthy_flag(content.get("require_disposition"));
            *saw_disposition = true;
        }
    }
}

impl SplunkConnector {
    fn workflow_client(
        &self,
        timeout_secs: u64,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<reqwest::Client, ConnectorError> {
        if self.base_url.trim().is_empty() || !self.has_auth() {
            return Err(ConnectorError::NotConfigured(
                "Splunk URL or credentials not configured.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle.or(self.ca_bundle.as_deref()),
            https_proxy,
            timeout_secs,
            connect_timeout_secs: timeout_secs.clamp(1, 10),
        })
    }

    /// Fetch the live Splunk ES workflow schema (`conf-reviewstatuses` preferring
    /// `SA-ThreatIntelligence` before wildcard `-/-`, merged with `alerts/log_review`
    /// disposition/comment policy and caller roles from `/services/authentication/current-context`).
    /// Rejects any HTTP 3xx redirect fail-closed.
    pub async fn fetch_es_closing_schema_with_http_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<EsClosingSchema, ConnectorError> {
        let client = self.workflow_client(10, ca_bundle, https_proxy)?;
        let base = self.base_url.trim_end_matches('/');
        let app_pref = self.effective_app().unwrap_or("SA-ThreatIntelligence");

        let mut paths: Vec<(String, String)> = vec![
            (
                "SA-ThreatIntelligence".into(),
                format!("{base}/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses?output_mode=json&count=0"),
            ),
            (
                "SplunkEnterpriseSecuritySuite".into(),
                format!("{base}/servicesNS/nobody/SplunkEnterpriseSecuritySuite/configs/conf-reviewstatuses?output_mode=json&count=0"),
            ),
            (
                "missioncontrol".into(),
                format!("{base}/servicesNS/nobody/missioncontrol/configs/conf-reviewstatuses?output_mode=json&count=0"),
            ),
            (
                "all".into(),
                format!("{base}/servicesNS/-/-/configs/conf-reviewstatuses?output_mode=json&count=0"),
            ),
            (
                "global".into(),
                format!("{base}/services/configs/conf-reviewstatuses?output_mode=json&count=0"),
            ),
        ];
        if !matches!(
            app_pref,
            "SA-ThreatIntelligence" | "SplunkEnterpriseSecuritySuite" | "missioncontrol"
        ) {
            let enc = encode_path_segment(app_pref);
            paths.insert(
                3,
                (
                    app_pref.into(),
                    format!("{base}/servicesNS/nobody/{enc}/configs/conf-reviewstatuses?output_mode=json&count=0"),
                ),
            );
        }

        let (mut schema, mut last_err) = (None, None);
        for (app_label, url) in paths {
            match self.apply_auth(client.get(&url)).send().await {
                Err(e) => last_err = Some(ConnectorError::Http(redact_secrets(&e.to_string()))),
                Ok(res) => {
                    let status = res.status().as_u16();
                    ensure_no_redirect_status(status, "Splunk ES conf-reviewstatuses")?;
                    if status >= 400 {
                        let detail = redact_secrets(
                            &read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                                .await
                                .unwrap_or_default(),
                        );
                        let err = ConnectorError::Upstream {
                            status,
                            detail: if detail.is_empty() {
                                format!("conf-reviewstatuses HTTP {status}")
                            } else {
                                detail
                            },
                        };
                        if app_label == "SA-ThreatIntelligence" && matches!(status, 401 | 403) {
                            return Err(err);
                        }
                        last_err = Some(err);
                        continue;
                    }
                    match read_bounded_json(res, MAX_PAYLOAD_BYTES).await {
                        Ok(json) => {
                            let parsed = parse_reviewstatuses_workflow_payload(&json, &app_label);
                            if !parsed.statuses.is_empty()
                                || !parsed.dispositions.is_empty()
                                || parsed.has_status_catalog
                                || parsed.has_disposition_catalog
                                || parsed.workflow_enforced()
                            {
                                schema = Some(parsed);
                                break;
                            }
                        }
                        Err(err @ ConnectorError::GuardBlocked(_)) => return Err(err),
                        Err(err) => last_err = Some(err),
                    }
                }
            }
        }
        let mut out = schema.ok_or_else(|| {
            last_err.unwrap_or_else(|| ConnectorError::Upstream {
                status: 404,
                detail: "No Splunk ES reviewstatuses entries found.".into(),
            })
        })?;

        let (mut saw_comment, mut saw_disposition) = (false, false);
        let mut comment_hard_err: Option<ConnectorError> = None;
        let mut disposition_hard_err: Option<ConnectorError> = None;
        let policy_endpoints: [(&str, Option<&str>); 5] = [
            (
                "/servicesNS/nobody/SA-ThreatIntelligence/alerts/log_review/disposition?output_mode=json",
                Some("disposition"),
            ),
            (
                "/servicesNS/nobody/SA-ThreatIntelligence/alerts/log_review/comment?output_mode=json",
                Some("comment"),
            ),
            (
                "/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-log_review?output_mode=json&count=0",
                None,
            ),
            (
                "/servicesNS/-/-/configs/conf-log_review?output_mode=json&count=0",
                None,
            ),
            (
                "/servicesNS/-/-/configs/conf-incident_review?output_mode=json&count=0",
                None,
            ),
        ];
        let record_policy_err = |covers_disp: bool,
                                 covers_comm: bool,
                                 disp_err: &mut Option<ConnectorError>,
                                 comm_err: &mut Option<ConnectorError>,
                                 err: ConnectorError| {
            let duplicate = match &err {
                ConnectorError::NotConfigured(s) => ConnectorError::NotConfigured(s.clone()),
                ConnectorError::GuardBlocked(s) => ConnectorError::GuardBlocked(s.clone()),
                ConnectorError::Http(s) => ConnectorError::Http(s.clone()),
                ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
                    status: *status,
                    detail: detail.clone(),
                },
            };
            if covers_disp && disp_err.is_none() {
                *disp_err = Some(err);
            }
            if covers_comm && comm_err.is_none() {
                *comm_err = Some(duplicate);
            }
        };
        for (suffix, default_stanza) in policy_endpoints {
            if saw_comment && saw_disposition {
                break;
            }
            let covers_disposition =
                default_stanza.is_none() || default_stanza == Some("disposition");
            let covers_comment = default_stanza.is_none() || default_stanza == Some("comment");
            let url = format!("{base}{suffix}");
            match self.apply_auth(client.get(&url)).send().await {
                Err(e) => {
                    record_policy_err(
                        covers_disposition,
                        covers_comment,
                        &mut disposition_hard_err,
                        &mut comment_hard_err,
                        ConnectorError::Http(redact_secrets(&e.to_string())),
                    );
                }
                Ok(res) => {
                    let status = res.status().as_u16();
                    ensure_no_redirect_status(status, "Splunk ES log_review policy")?;
                    if (200..300).contains(&status) {
                        match read_bounded_json(res, MAX_PAYLOAD_BYTES).await {
                            Ok(json) => {
                                merge_log_review_policy_payload(
                                    &mut out.comment_policy,
                                    &json,
                                    default_stanza,
                                    &mut saw_comment,
                                    &mut saw_disposition,
                                );
                            }
                            Err(err @ ConnectorError::GuardBlocked(_)) => return Err(err),
                            Err(err) => {
                                record_policy_err(
                                    covers_disposition,
                                    covers_comment,
                                    &mut disposition_hard_err,
                                    &mut comment_hard_err,
                                    err,
                                );
                            }
                        }
                    } else if status != 404 {
                        let detail = redact_secrets(
                            &read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                                .await
                                .unwrap_or_default(),
                        );
                        let err = ConnectorError::Upstream {
                            status,
                            detail: if detail.is_empty() {
                                format!("Splunk ES log_review policy HTTP {status}")
                            } else {
                                detail
                            },
                        };
                        record_policy_err(
                            covers_disposition,
                            covers_comment,
                            &mut disposition_hard_err,
                            &mut comment_hard_err,
                            err,
                        );
                    }
                }
            }
        }
        if !saw_disposition {
            if let Some(err) = disposition_hard_err {
                return Err(err);
            }
        }
        if !saw_comment {
            if let Some(err) = comment_hard_err {
                return Err(err);
            }
        }

        match self
            .fetch_current_context_user_with_http_options(ca_bundle, https_proxy)
            .await
        {
            Ok(user) => out.caller_roles = user.roles,
            Err(err @ ConnectorError::GuardBlocked(_)) => return Err(err),
            Err(_) => {}
        }

        Ok(out)
    }

    /// Fetch findings from Splunk ES 8.x Mission Control `GET /public/v2/findings` (limit capped `1..=100`),
    /// enforcing `ensure_no_redirect_status`, nested field extraction, token hydration, and post-hydration redaction.
    pub async fn fetch_es_findings_v2_with_http_options(
        &self,
        workspace_id: &str,
        limit: usize,
        tenant_fields: &[String],
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let client = self.workflow_client(20, ca_bundle, https_proxy)?;
        let base = self.base_url.trim_end_matches('/');
        let bounded = limit.clamp(1, 100).to_string();
        let url = format!("{base}/servicesNS/nobody/missioncontrol/public/v2/findings");
        let res = self
            .apply_auth(client.get(&url))
            .query(&[("limit", bounded.as_str())])
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        ensure_no_redirect_status(status, "Splunk ES v2 findings")?;
        if status >= 400 {
            let detail = redact_secrets(
                &read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
            );
            return Err(ConnectorError::Upstream { status, detail });
        }
        let json = read_bounded_json(res, MAX_PAYLOAD_BYTES).await?;
        let rows = json
            .get("items")
            .or_else(|| json.get("results"))
            .or_else(|| json.get("data"))
            .and_then(Value::as_array)
            .or_else(|| json.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(rows
            .iter()
            .map(|row| parse_es_notable_row(row, workspace_id, tenant_fields))
            .collect())
    }

    /// Fetch a single finding from Splunk ES 8.x Mission Control `GET /public/v2/findings/:id`,
    /// strictly validating and percent-encoding `finding_id` and rejecting HTTP 3xx redirects.
    pub async fn fetch_es_finding_by_id_v2_with_http_options(
        &self,
        finding_id: &str,
        workspace_id: &str,
        tenant_fields: &[String],
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<AlertQueueItem, ConnectorError> {
        let clean_id = validate_es_finding_id(finding_id)?;
        let encoded = validate_and_encode_path_segment(clean_id)?;
        let client = self.workflow_client(15, ca_bundle, https_proxy)?;
        let base = self.base_url.trim_end_matches('/');
        let url = format!("{base}/servicesNS/nobody/missioncontrol/public/v2/findings/{encoded}");
        let res = self
            .apply_auth(client.get(&url))
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        ensure_no_redirect_status(status, "Splunk ES v2 finding detail")?;
        if status >= 400 {
            let detail = redact_secrets(
                &read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
            );
            return Err(ConnectorError::Upstream { status, detail });
        }
        let json = read_bounded_json(res, MAX_PAYLOAD_BYTES).await?;
        let mut row = json
            .get("item")
            .or_else(|| json.get("data"))
            .cloned()
            .unwrap_or(json);
        if let Some(obj) = row.as_object_mut() {
            let has_id = ["event_id", "finding_id", "id", "_cd"].iter().any(|k| {
                obj.get(*k)
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
            });
            if !has_id {
                obj.insert("finding_id".into(), Value::String(clean_id.to_string()));
            }
        }
        Ok(parse_es_notable_row(&row, workspace_id, tenant_fields))
    }
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
