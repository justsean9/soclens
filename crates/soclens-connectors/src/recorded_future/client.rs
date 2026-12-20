use super::parsers::{
    append_rf_classic_note, build_rf_classic_update_payload,
    build_rf_classic_update_payload_with_assignee, build_rf_playbook_update_payload,
    build_rf_playbook_update_payload_with_assignee, is_rf_playbook_alert, map_rf_classic_status,
    map_rf_playbook_status, parse_rf_classic_review_note, parse_rf_playbook_alert,
    parse_rf_playbook_notes, parse_rf_v3_alert, validate_rf_classic_update_response,
    validate_rf_playbook_response,
};
use super::{validate_rf_entity_lookup, RecordedFutureConnector, RfEnrichment};
use crate::http_client::{
    build_http_client_with_options, read_bounded_json, read_bounded_text,
    validate_and_encode_path_segment, validate_outbound_url, HttpClientOptions,
    MAX_ERROR_BODY_BYTES, MAX_PAYLOAD_BYTES,
};
use crate::provider::CloseoutWritebackResult;
use crate::user_directory::{normalize_and_dedup_users, IntegrationUserOption};
use crate::ConnectorError;
use chrono::Utc;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertNote, AlertQueueItem};

impl RecordedFutureConnector {
    pub(super) fn root_base(&self) -> String {
        let trimmed = self.base_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            "https://api.recordedfuture.com".to_string()
        } else {
            trimmed
                .strip_suffix("/v2")
                .unwrap_or(trimmed)
                .trim_end_matches('/')
                .to_string()
        }
    }

    pub(super) fn validated_root_base(&self) -> Result<String, ConnectorError> {
        let base = self.root_base();
        validate_outbound_url(&base)?;
        Ok(base)
    }

    pub(super) fn scrub_rf_text(&self, text: &str) -> String {
        let tok = self.api_token.trim();
        crate::osint::scrub_secret(text, (!tok.is_empty()).then_some(tok))
    }

    pub(super) fn scrub_rf_error(&self, err: ConnectorError) -> ConnectorError {
        match err {
            ConnectorError::Http(msg) => ConnectorError::Http(self.scrub_rf_text(&msg)),
            ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
                status,
                detail: self.scrub_rf_text(&detail),
            },
            ConnectorError::GuardBlocked(msg) => {
                ConnectorError::GuardBlocked(self.scrub_rf_text(&msg))
            }
            ConnectorError::NotConfigured(msg) => ConnectorError::NotConfigured(msg),
        }
    }

    pub(super) fn prepare_client(
        &self,
        timeout_secs: u64,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<(reqwest::Client, String), ConnectorError> {
        if self.api_token.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Recorded Future API token not configured.".into(),
            ));
        }
        let base = self.validated_root_base()?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle,
            https_proxy,
            timeout_secs,
            connect_timeout_secs: timeout_secs.clamp(1, 10),
        })?;
        Ok((client, base))
    }

    pub(super) async fn finish_rf_json(
        &self,
        res: reqwest::Response,
    ) -> Result<serde_json::Value, ConnectorError> {
        let status = res.status().as_u16();
        crate::http_client::ensure_no_redirect_status(status, "Recorded Future")?;
        if status >= 400 {
            let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            return Err(ConnectorError::Upstream {
                status,
                detail: self.scrub_rf_text(&detail),
            });
        }
        read_bounded_json(res, MAX_PAYLOAD_BYTES)
            .await
            .map_err(|e| self.scrub_rf_error(e))
    }

    async fn finish_rf_mutation_response(
        &self,
        res: reqwest::Response,
        is_playbook: bool,
    ) -> Result<(), ConnectorError> {
        let code = res.status().as_u16();
        crate::http_client::ensure_no_redirect_status(code, "Recorded Future mutation")?;
        if code >= 400 {
            let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            return Err(ConnectorError::Upstream {
                status: code,
                detail: self.scrub_rf_text(&detail),
            });
        }
        let body = read_bounded_text(res, MAX_PAYLOAD_BYTES)
            .await
            .map_err(|e| self.scrub_rf_error(e))?;
        let trimmed = body.trim();
        if !trimmed.is_empty() {
            let json: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|e| ConnectorError::Upstream {
                    status: code,
                    detail: self
                        .scrub_rf_text(&format!("Invalid JSON in Recorded Future response: {e}")),
                })?;
            if is_playbook {
                validate_rf_playbook_response(&json)?;
            } else {
                validate_rf_classic_update_response(&json)?;
            }
        }
        Ok(())
    }

    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with_http_options(None, None).await
    }

    pub async fn check_connection_with_http_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<String, ConnectorError> {
        let (client, base) = self.prepare_client(6, ca_bundle, https_proxy)?;
        let res = client
            .get(format!("{base}/alert/v3?limit=1"))
            .header("X-RFToken", self.api_token.trim())
            .send()
            .await
            .map_err(|e| ConnectorError::Http(self.scrub_rf_text(&e.to_string())))?;
        let status = res.status().as_u16();
        crate::http_client::ensure_no_redirect_status(status, "Recorded Future")?;
        if status < 400 {
            return Ok(format!("Recorded Future API connected ({base})"));
        }
        if status == 404 {
            let fb = client
                .get(format!("{base}/v2/ip/203.0.113.1?fields=entity,risk"))
                .header("X-RFToken", self.api_token.trim())
                .send()
                .await
                .map_err(|e| ConnectorError::Http(self.scrub_rf_text(&e.to_string())))?;
            let fb_status = fb.status().as_u16();
            crate::http_client::ensure_no_redirect_status(fb_status, "Recorded Future v2")?;
            if fb_status < 400 {
                return Ok(format!("Recorded Future v2 API connected ({base})"));
            }
            let _ = self.finish_rf_json(fb).await?;
        }
        let _ = self.finish_rf_json(res).await?;
        Ok(format!("Recorded Future API connected ({base})"))
    }

    pub async fn fetch_alerts(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_alerts_with_http_options(workspace_id, limit, None, None)
            .await
    }

    pub async fn fetch_alerts_with_http_options(
        &self,
        workspace_id: &str,
        limit: usize,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let (client, base) = self.prepare_client(30, ca_bundle, https_proxy)?;
        let res = client
            .get(format!("{base}/alert/v3?limit={limit}"))
            .header("X-RFToken", self.api_token.trim())
            .send()
            .await
            .map_err(|e| ConnectorError::Http(self.scrub_rf_text(&e.to_string())))?;
        let json = self.finish_rf_json(res).await?;
        let rows = json
            .pointer("/data/results")
            .or_else(|| json.get("data"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(rows
            .iter()
            .map(|r| parse_rf_v3_alert(r, workspace_id))
            .collect())
    }

    pub async fn fetch_playbook_alerts(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_playbook_alerts_with_http_options(workspace_id, limit, None, None)
            .await
    }

    pub async fn fetch_playbook_alerts_with_http_options(
        &self,
        workspace_id: &str,
        limit: usize,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let (client, base) = self.prepare_client(30, ca_bundle, https_proxy)?;
        let res = client
            .post(format!("{base}/playbook-alert/search"))
            .header("X-RFToken", self.api_token.trim())
            .json(&serde_json::json!({ "limit": limit }))
            .send()
            .await
            .map_err(|e| ConnectorError::Http(self.scrub_rf_text(&e.to_string())))?;
        let json = self.finish_rf_json(res).await?;
        let rows = json
            .get("data")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(rows
            .iter()
            .map(|r| parse_rf_playbook_alert(r, workspace_id))
            .collect())
    }

    pub async fn lookup_entity(
        &self,
        entity_type: &str,
        value: &str,
    ) -> Result<RfEnrichment, ConnectorError> {
        self.lookup_entity_with_http_options(entity_type, value, None, None)
            .await
    }

    pub async fn lookup_entity_with_http_options(
        &self,
        entity_type: &str,
        value: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<RfEnrichment, ConnectorError> {
        let (client, base) = self.prepare_client(30, ca_bundle, https_proxy)?;
        let (safe_type, encoded_val) = validate_rf_entity_lookup(entity_type, value)?;
        let res = client
            .get(format!(
                "{base}/v2/{safe_type}/{encoded_val}?fields=entity,risk"
            ))
            .header("X-RFToken", self.api_token.trim())
            .send()
            .await
            .map_err(|e| ConnectorError::Http(self.scrub_rf_text(&e.to_string())))?;
        let json = self.finish_rf_json(res).await?;
        Ok(parse_rf_enrichment_json(value, &json, &self.api_token))
    }

    pub async fn update_alert_status(
        &self,
        alert_id: &str,
        status: &str,
        note: &str,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let is_pb = is_rf_playbook_alert("", alert_id, &serde_json::Value::Null);
        self.update_alert_status_with_http_options(alert_id, is_pb, status, note, None, None)
            .await
    }

    pub async fn update_alert_status_with_http_options(
        &self,
        alert_id: &str,
        is_playbook: bool,
        status: &str,
        note: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        self.update_alert_status_with_owner_and_http_options(
            alert_id,
            is_playbook,
            status,
            note,
            None,
            ca_bundle,
            https_proxy,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_alert_status_with_owner_and_http_options(
        &self,
        alert_id: &str,
        is_playbook: bool,
        status: &str,
        note: &str,
        assignee: Option<&str>,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let (client, base) = self.prepare_client(30, ca_bundle, https_proxy)?;
        let aid = alert_id.trim();
        let encoded = validate_and_encode_path_segment(aid)?;
        let clean_note = redact_secrets(note.trim());
        let note_opt = (!clean_note.is_empty()).then_some(clean_note.as_str());
        let clean_assignee = match assignee {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() || t.eq_ignore_ascii_case("unassigned") {
                    None
                } else {
                    Some(crate::splunk::validate_splunk_owner(t)?)
                }
            }
            None => None,
        };
        let res = if is_playbook {
            client
                .put(format!("{base}/playbook-alert/common/{encoded}"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_playbook_update_payload_with_assignee(
                    Some(status),
                    note_opt,
                    clean_assignee.as_deref(),
                ))
                .send()
                .await
        } else {
            client
                .post(format!("{base}/alert/v2/update"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_classic_update_payload_with_assignee(
                    aid,
                    Some(status),
                    note_opt,
                    clean_assignee.as_deref(),
                ))
                .send()
                .await
        }
        .map_err(|e| ConnectorError::Http(self.scrub_rf_text(&e.to_string())))?;
        self.finish_rf_mutation_response(res, is_playbook).await?;
        let eff_st = if is_playbook {
            map_rf_playbook_status(status)
        } else {
            map_rf_classic_status(status)
        };
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Recorded Future alert status updated to '{eff_st}'."),
            upstream_action: format!("rf_status({eff_st})"),
        })
    }

    pub async fn assign_alert_owner_with_http_options(
        &self,
        alert_id: &str,
        is_playbook: bool,
        assignee: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let clean_assignee = crate::splunk::validate_splunk_owner(assignee)?;
        let (client, base) = self.prepare_client(20, ca_bundle, https_proxy)?;
        let aid = alert_id.trim();
        let encoded = validate_and_encode_path_segment(aid)?;
        let res = if is_playbook {
            client
                .put(format!("{base}/playbook-alert/common/{encoded}"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_playbook_update_payload_with_assignee(
                    None,
                    None,
                    Some(&clean_assignee),
                ))
                .send()
                .await
        } else {
            client
                .post(format!("{base}/alert/v2/update"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_classic_update_payload_with_assignee(
                    aid,
                    None,
                    None,
                    Some(&clean_assignee),
                ))
                .send()
                .await
        }
        .map_err(|e| ConnectorError::Http(self.scrub_rf_text(&e.to_string())))?;
        self.finish_rf_mutation_response(res, is_playbook).await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Assigned Recorded Future alert to '{clean_assignee}'."),
            upstream_action: format!("rf_assign({clean_assignee})"),
        })
    }

    pub async fn fetch_alert_notes_with_http_options(
        &self,
        alert_id: &str,
        is_playbook: bool,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<AlertNote>, ConnectorError> {
        let (client, base) = self.prepare_client(15, ca_bundle, https_proxy)?;
        let aid = alert_id.trim();
        let encoded = validate_and_encode_path_segment(aid)?;
        let url = if is_playbook {
            format!("{base}/playbook-alert/common/{encoded}")
        } else {
            format!("{base}/alert/v3/{encoded}")
        };
        let res = client
            .get(&url)
            .header("X-RFToken", self.api_token.trim())
            .send()
            .await
            .map_err(|e| ConnectorError::Http(self.scrub_rf_text(&e.to_string())))?;
        let json = self.finish_rf_json(res).await?;
        let data = json.get("data").unwrap_or(&json);
        Ok(if is_playbook {
            parse_rf_playbook_notes(data)
        } else {
            parse_rf_classic_review_note(data, aid)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn add_note_only_with_http_options(
        &self,
        alert_id: &str,
        is_playbook: bool,
        note: &str,
        prior_note: Option<&str>,
        actor: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<AlertNote, ConnectorError> {
        let (client, base) = self.prepare_client(15, ca_bundle, https_proxy)?;
        let aid = alert_id.trim();
        let encoded = validate_and_encode_path_segment(aid)?;
        let clean_note = crate::splunk::notes::validate_alert_note_text(note)?;
        let res = if is_playbook {
            client
                .put(format!("{base}/playbook-alert/common/{encoded}"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_playbook_update_payload(None, Some(&clean_note)))
                .send()
                .await
        } else {
            let eff_note = append_rf_classic_note(prior_note, &clean_note, actor);
            client
                .post(format!("{base}/alert/v2/update"))
                .header("X-RFToken", self.api_token.trim())
                .json(&build_rf_classic_update_payload(aid, None, Some(&eff_note)))
                .send()
                .await
        }
        .map_err(|e| ConnectorError::Http(self.scrub_rf_text(&e.to_string())))?;
        let json = self.finish_rf_json(res).await?;
        if is_playbook {
            validate_rf_playbook_response(&json)?;
        } else {
            validate_rf_classic_update_response(&json)?;
        }
        Ok(AlertNote {
            id: format!("rf_note_{}", Utc::now().timestamp_millis()),
            text: clean_note,
            title: String::new(),
            author: redact_secrets(actor.trim()),
            created_at: Utc::now().to_rfc3339(),
            source: if is_playbook {
                "recorded_future_playbook"
            } else {
                "recorded_future"
            }
            .into(),
            kind: if is_playbook {
                "log_entry"
            } else {
                "review_note"
            }
            .into(),
        })
    }

    pub async fn list_users(&self) -> Result<Vec<IntegrationUserOption>, ConnectorError> {
        self.list_users_with_http_options(None, None).await
    }

    pub async fn list_users_with_http_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<IntegrationUserOption>, ConnectorError> {
        let (client, base) = self.prepare_client(15, ca_bundle, https_proxy)?;
        let res = client
            .get(format!("{base}/gw/enterprise-users/v1/users"))
            .header("X-RFToken", self.api_token.trim())
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| {
                let tok = self.api_token.trim();
                ConnectorError::Http(crate::osint::scrub_secret(
                    &e.to_string(),
                    (!tok.is_empty()).then_some(tok),
                ))
            })?;
        let json = self.finish_rf_json(res).await?;
        let users = json
            .get("data")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .map(|r| {
                let g = |k: &str| {
                    r.get(k)
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string()
                };
                let uid = g("id");
                let email = g("email");
                let name = g("name");
                let id = if !email.is_empty() {
                    email.clone()
                } else {
                    uid
                };
                let username = if !email.is_empty() {
                    email.clone()
                } else {
                    id.clone()
                };
                let display_name = if !name.is_empty() {
                    name
                } else {
                    username.clone()
                };
                IntegrationUserOption {
                    id,
                    username,
                    display_name,
                    email: (!email.is_empty()).then_some(email),
                    source: "recorded_future".into(),
                }
            })
            .collect();
        Ok(normalize_and_dedup_users(users, 500))
    }
}

pub(crate) fn parse_rf_enrichment_json(
    value: &str,
    json: &serde_json::Value,
    api_token: &str,
) -> RfEnrichment {
    let tok = api_token.trim();
    let tok_opt = (!tok.is_empty()).then_some(tok);
    let raw_crit = json
        .pointer("/data/risk/criticalityLabel")
        .and_then(|v| v.as_str())
        .unwrap_or("Unusual");
    let raw_summary = json
        .pointer("/data/risk/riskString")
        .and_then(|v| v.as_str())
        .unwrap_or("No risk string");
    RfEnrichment {
        entity: crate::osint::redact_indicator_for_display(value),
        risk_score: json
            .pointer("/data/risk/score")
            .and_then(|v| v.as_i64())
            .unwrap_or(0),
        criticality: crate::osint::truncate_chars(
            &crate::osint::scrub_secret(raw_crit, tok_opt),
            80,
        ),
        summary: crate::osint::truncate_chars(
            &crate::osint::scrub_secret(raw_summary, tok_opt),
            500,
        ),
    }
}

#[cfg(test)]
mod rf_enrichment_security_tests {
    use super::*;

    #[test]
    fn parse_rf_enrichment_json_scrubs_opaque_token_and_bounds_fields() {
        let tok = "rf-opaque-200-canary+val/9=1";
        let json = serde_json::json!({
            "data": {
                "risk": {
                    "score": 88,
                    "criticalityLabel": format!("High-{tok}-{}", "X".repeat(200)),
                    "riskString": format!("Echo {tok} and rf-opaque-200-canary%2bval%2f9%3d1 {}", "Y".repeat(900))
                }
            }
        });
        let res = parse_rf_enrichment_json("1.1.1.1", &json, tok);
        assert_eq!(res.risk_score, 88);
        assert!(res.criticality.chars().count() <= 83);
        assert!(res.summary.chars().count() <= 503);
        assert!(!res.criticality.contains(tok));
        assert!(!res.summary.contains(tok));
        assert!(!res.summary.contains("rf-opaque-200-canary%2bval%2f9%3d1"));
    }
}
