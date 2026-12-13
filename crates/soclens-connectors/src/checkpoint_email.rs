use crate::email_util::{
    collect_email_entities_and_observables, extract_domain_from_email, json_rfc3339_at,
    json_str_at, json_str_list_at, parse_json_attachments, parse_json_headers, parse_json_links,
    redact_json_value, split_mailbox,
};
use crate::http_client::{
    build_http_client_with_options, ensure_no_redirect_status, read_bounded_text,
    validate_outbound_url, HttpClientOptions, MAX_ERROR_BODY_BYTES, MAX_PAYLOAD_BYTES,
};
use crate::provider::{
    compute_alert_fingerprint, parse_email_auth_headers, CloseoutWritebackResult,
};
use crate::ConnectorError;
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EmailEvidence, EvidenceFact, NormalizedAlertEvidence,
};
use uuid::Uuid;

fn default_region() -> String {
    "us".into()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckPointEmailConfig {
    #[serde(default)]
    pub api_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for CheckPointEmailConfig {
    fn default() -> Self {
        Self {
            api_url: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            region: default_region(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl CheckPointEmailConfig {
    pub fn has_credentials(&self) -> bool {
        !self.client_id.trim().is_empty() && !self.client_secret.trim().is_empty()
    }

    pub fn resolved_base_url(&self) -> String {
        let custom = self.api_url.trim().trim_end_matches('/');
        if !custom.is_empty() {
            return custom.to_string();
        }
        match self.region.trim().to_ascii_lowercase().as_str() {
            "eu" => "https://cloudinfra-gw.eu.portal.checkpoint.com".into(),
            "au" | "ap" => "https://cloudinfra-gw.ap.portal.checkpoint.com".into(),
            "ca" => "https://cloudinfra-gw.ca.portal.checkpoint.com".into(),
            "uk" => "https://cloudinfra-gw.uk.portal.checkpoint.com".into(),
            "ae" => "https://cloudinfra-gw.ae.portal.checkpoint.com".into(),
            "in" => "https://cloudinfra-gw.in.portal.checkpoint.com".into(),
            _ => "https://cloudinfra-gw.portal.checkpoint.com".into(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CheckPointEmailConnector {
    pub config: CheckPointEmailConfig,
}

impl CheckPointEmailConnector {
    pub fn new(config: CheckPointEmailConfig) -> Self {
        Self { config }
    }

    async fn authenticate(&self, client: &reqwest::Client) -> Result<String, ConnectorError> {
        if !self.config.has_credentials() {
            return Err(ConnectorError::NotConfigured(
                "Check Point Harmony Email client_id and client_secret are not configured.".into(),
            ));
        }
        let base = self.config.resolved_base_url();
        validate_outbound_url(&base)?;
        let res = client
            .post(format!("{base}/auth/external"))
            .json(&json!({
                "clientId": self.config.client_id.trim(),
                "accessKey": self.config.client_secret.trim(),
            }))
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        ensure_no_redirect_status(status, "Check Point Harmony Email auth")?;
        if status >= 400 {
            let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_else(|_| "(error body exceeded 64 KiB cap)".into());
            return Err(ConnectorError::Upstream {
                status,
                detail: redact_secrets(&detail),
            });
        }
        let body_text = read_bounded_text(res, MAX_PAYLOAD_BYTES).await?;
        let body: Value = serde_json::from_str(&body_text)
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        body.pointer("/data/token")
            .or_else(|| body.get("token"))
            .or_else(|| body.get("access_token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| ConnectorError::Upstream {
                status: 502,
                detail: "Check Point auth response missing bearer token.".into(),
            })
    }

    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.config.verify_ssl,
            ca_bundle_path: self.config.ca_bundle.as_deref(),
            https_proxy: self.config.https_proxy.as_deref(),
            timeout_secs: 10,
            connect_timeout_secs: 10,
        })?;
        self.authenticate(&client).await?;
        Ok(format!(
            "Check Point Harmony Email connected ({})",
            self.config.resolved_base_url()
        ))
    }

    pub async fn fetch_events(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.config.verify_ssl,
            ca_bundle_path: self.config.ca_bundle.as_deref(),
            https_proxy: self.config.https_proxy.as_deref(),
            timeout_secs: 25,
            connect_timeout_secs: 10,
        })?;
        let token = self.authenticate(&client).await?;
        let base = self.config.resolved_base_url();
        let start_date = (Utc::now() - ChronoDuration::days(7)).to_rfc3339();
        let res = client
            .post(format!("{base}/app/hec-api/v1.0/event/query"))
            .bearer_auth(&token)
            .header("x-av-req-id", Uuid::new_v4().to_string())
            .json(&json!({ "requestData": { "startDate": start_date, "limit": limit.clamp(1, 200) } }))
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        ensure_no_redirect_status(status, "Check Point Harmony Email query")?;
        if status >= 400 {
            let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_else(|_| "(error body exceeded 64 KiB cap)".into());
            return Err(ConnectorError::Upstream {
                status,
                detail: redact_secrets(&detail),
            });
        }
        let body_text = read_bounded_text(res, MAX_PAYLOAD_BYTES).await?;
        let body: Value = serde_json::from_str(&body_text)
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let rows = body
            .get("responseData")
            .or_else(|| body.get("data"))
            .or_else(|| body.get("events"))
            .or_else(|| body.get("items"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(rows
            .iter()
            .map(|r| parse_checkpoint_event_to_alert(r, workspace_id))
            .collect())
    }

    pub async fn execute_event_action(
        &self,
        event_id: &str,
        action: &str,
        comment: &str,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let api_action = map_checkpoint_action(action)?;
        if event_id.trim().is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "Check Point event_id cannot be empty.".into(),
            ));
        }
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.config.verify_ssl,
            ca_bundle_path: self.config.ca_bundle.as_deref(),
            https_proxy: self.config.https_proxy.as_deref(),
            timeout_secs: 20,
            connect_timeout_secs: 10,
        })?;
        let token = self.authenticate(&client).await?;
        let base = self.config.resolved_base_url();
        let res = client
            .post(format!("{base}/app/hec-api/v1.0/action/create"))
            .bearer_auth(&token)
            .header("x-av-req-id", Uuid::new_v4().to_string())
            .json(&json!({
                "requestData": {
                    "entityIds": [event_id.trim()],
                    "actionName": api_action,
                    "reason": redact_secrets(comment.trim()),
                }
            }))
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        ensure_no_redirect_status(status, "Check Point Harmony Email action")?;
        if status >= 400 {
            let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_else(|_| "(error body exceeded 64 KiB cap)".into());
            return Err(ConnectorError::Upstream {
                status,
                detail: redact_secrets(&detail),
            });
        }
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Check Point Harmony Email action '{api_action}' executed."),
            upstream_action: api_action.to_string(),
        })
    }
}

pub fn map_checkpoint_action(action: &str) -> Result<&'static str, ConnectorError> {
    match action.trim().to_ascii_lowercase().as_str() {
        "quarantine" => Ok("quarantine"),
        "restore" => Ok("restore"),
        "decline_restore_request" => Ok("declineRestoreRequest"),
        "close_malicious_keep_quarantined" => Ok("resolveKeepQuarantined"),
        other => Err(ConnectorError::GuardBlocked(format!(
            "Unsupported Check Point Harmony Email action '{other}'."
        ))),
    }
}

pub fn parse_checkpoint_event_to_alert(row: &Value, workspace_id: &str) -> AlertQueueItem {
    let raw_id = json_str_at(
        row,
        &[
            "/eventId",
            "/id",
            "/entityId",
            "/entityPayload/internetMessageId",
        ],
    );
    let ext_id = if raw_id.is_empty() {
        format!("cp_{}", Uuid::new_v4().simple())
    } else {
        raw_id
    };
    let raw_sender = json_str_at(
        row,
        &[
            "/entityPayload/fromEmail",
            "/emailInfo/sender",
            "/senderEmail",
            "/sender",
            "/from",
        ],
    );
    let (parsed_name, sender_email) = split_mailbox(&raw_sender);
    let explicit_name = json_str_at(
        row,
        &[
            "/entityPayload/fromName",
            "/emailInfo/senderDisplayName",
            "/senderDisplayName",
        ],
    );
    let sender_display_name = if explicit_name.is_empty() {
        parsed_name
    } else {
        explicit_name
    };
    let sender_domain = extract_domain_from_email(&sender_email);
    let return_path = json_str_at(
        row,
        &[
            "/entityPayload/returnPath",
            "/emailInfo/returnPath",
            "/returnPath",
        ],
    );
    let reply_to = json_str_at(
        row,
        &["/entityPayload/replyTo", "/emailInfo/replyTo", "/replyTo"],
    );
    let recipients = json_str_list_at(
        row,
        &[
            "/entityPayload/recipients",
            "/emailInfo/recipients",
            "/recipients",
            "/to",
        ],
    );
    let cc = json_str_list_at(row, &["/entityPayload/cc", "/emailInfo/cc", "/cc"]);
    let subject = redact_secrets(&json_str_at(
        row,
        &[
            "/entityPayload/subject",
            "/emailInfo/subject",
            "/subject",
            "/title",
        ],
    ));
    let headers = parse_json_headers(
        row.pointer("/entityPayload/headers")
            .or_else(|| row.pointer("/emailInfo/headers"))
            .or_else(|| row.get("headers")),
    );
    let mut auth = parse_email_auth_headers(&headers);
    for (dst, ptrs) in [
        (
            &mut auth.spf,
            &["/entityPayload/spf", "/auth/spf", "/spf"][..],
        ),
        (
            &mut auth.dkim,
            &["/entityPayload/dkim", "/auth/dkim", "/dkim"][..],
        ),
        (
            &mut auth.dmarc,
            &["/entityPayload/dmarc", "/auth/dmarc", "/dmarc"][..],
        ),
    ] {
        let ex = json_str_at(row, ptrs).to_ascii_lowercase();
        if !ex.is_empty() {
            *dst = ex;
        }
    }
    let threat_type = {
        let t = json_str_at(
            row,
            &["/type", "/threatType", "/securityResult", "/category"],
        );
        if t.is_empty() {
            "Phishing".into()
        } else {
            t
        }
    };
    let detecting_engine = {
        let e = json_str_at(row, &["/detectingEngine", "/engine", "/saas"]);
        if e.is_empty() {
            "Harmony Anti-Phishing".into()
        } else {
            e
        }
    };
    let quarantine_status: String =
        match json_str_at(row, &["/quarantineStatus", "/state", "/action"])
            .to_ascii_lowercase()
            .as_str()
        {
            "quarantined" | "quarantine" | "blocked" | "" => "quarantined".into(),
            "restored" | "released" => "restored".into(),
            "pending_restore" | "restore_requested" | "pending" => "pending_restore".into(),
            "delivered" | "allowed" => "delivered".into(),
            other => other.to_string(),
        };
    let attachments = parse_json_attachments(
        row.pointer("/entityPayload/attachments")
            .or_else(|| row.pointer("/emailInfo/attachments"))
            .or_else(|| row.get("attachments")),
    );
    let links = parse_json_links(
        row.pointer("/entityPayload/links")
            .or_else(|| row.pointer("/emailInfo/links"))
            .or_else(|| row.get("links"))
            .or_else(|| row.get("urls")),
        "suspicious",
    );
    let raw_tenant = json_str_at(
        row,
        &[
            "/tenantId",
            "/tenant_id",
            "/tenant",
            "/customer",
            "/saasTenant",
        ],
    );
    let tenant_id = if raw_tenant.is_empty() {
        "global".into()
    } else {
        raw_tenant
    };
    let severity = match json_str_at(row, &["/severity", "/confidence"])
        .to_ascii_lowercase()
        .as_str()
    {
        "critical" | "5" | "very_high" => "critical",
        "high" | "4" => "high",
        "medium" | "moderate" | "3" => "medium",
        "low" | "2" => "low",
        "info" | "informational" | "1" => "info",
        _ => "high",
    }
    .to_string();
    let status = match json_str_at(row, &["/eventState", "/status"])
        .to_ascii_lowercase()
        .as_str()
    {
        "closed" | "resolved" | "remediated" => "closed",
        "in_progress" | "investigating" => "in_progress",
        _ => "new",
    }
    .to_string();
    let occurred_at = json_rfc3339_at(
        row,
        &[
            "/eventCreated",
            "/createdAt",
            "/occurred_at",
            "/entityPayload/received",
        ],
    );
    let sender_rep = if auth.dmarc == "fail" || auth.spf == "fail" {
        "malicious"
    } else {
        "suspicious"
    };
    let body_preview = redact_secrets(
        &json_str_at(
            row,
            &["/entityPayload/bodyPreview", "/bodyPreview", "/snippet"],
        )
        .chars()
        .take(600)
        .collect::<String>(),
    );
    let title = if subject.is_empty() {
        format!("Check Point {threat_type} Event")
    } else {
        format!("{threat_type}: {subject}")
    };
    let summary = redact_secrets(&format!(
        "{threat_type} from {} to {} ({quarantine_status}; SPF={}, DKIM={}, DMARC={})",
        if sender_email.is_empty() {
            "unknown sender"
        } else {
            &sender_email
        },
        recipients
            .first()
            .map(String::as_str)
            .unwrap_or("recipient"),
        auth.spf,
        auth.dkim,
        auth.dmarc,
    ));
    let message_id = json_str_at(
        row,
        &[
            "/entityPayload/internetMessageId",
            "/messageId",
            "/message_id",
        ],
    );
    let fingerprint = compute_alert_fingerprint(
        &AlertSource::CheckpointHarmonyEmail,
        &tenant_id,
        &[&sender_domain, &subject, &threat_type],
    );
    let facts = vec![
        EvidenceFact {
            label: "Tenant".into(),
            value: tenant_id.clone(),
            group: "overview".into(),
        },
        EvidenceFact {
            label: "Threat Type".into(),
            value: threat_type.clone(),
            group: "email".into(),
        },
        EvidenceFact {
            label: "Engine".into(),
            value: detecting_engine.clone(),
            group: "email".into(),
        },
        EvidenceFact {
            label: "Quarantine".into(),
            value: quarantine_status.clone(),
            group: "email".into(),
        },
        EvidenceFact {
            label: "Email Auth".into(),
            value: format!("SPF={} DKIM={} DMARC={}", auth.spf, auth.dkim, auth.dmarc),
            group: "auth".into(),
        },
    ];
    let email_ev = EmailEvidence {
        message_id,
        sender_email,
        sender_display_name,
        sender_domain,
        return_path,
        reply_to,
        recipients,
        cc,
        subject,
        auth,
        threat_type,
        detecting_engine,
        quarantine_status,
        pab_reported: false,
        is_simulated_phish: false,
        attachments,
        links,
        headers,
        body_preview,
    };
    let (entities, observables) =
        collect_email_entities_and_observables(&email_ev, sender_rep, String::new());
    AlertQueueItem {
        id: format!("cp_email_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::CheckpointHarmonyEmail,
        external_id: ext_id,
        title: redact_secrets(&title),
        severity,
        status,
        disposition: "undetermined".into(),
        tenant_id,
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at,
        updated_at: Utc::now(),
        unread: true,
        source_label: "Check Point Harmony Email".into(),
        source_category: "email_security".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "email_security".into(),
            email: Some(email_ev),
            endpoint: None,
            network: None,
            facts,
            observables,
        }),
        fingerprint,
        ..AlertQueueItem::default()
    }
}
