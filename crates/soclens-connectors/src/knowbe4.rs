use crate::email_util::{
    collect_email_entities_and_observables, extract_domain_from_email, json_rfc3339_at,
    json_str_at, parse_json_attachments, parse_json_headers, parse_json_links, redact_json_value,
    split_mailbox,
};
use crate::http_client::{
    build_http_client_with_options, ensure_no_redirect_status, read_bounded_text,
    validate_outbound_url, HttpClientOptions, MAX_ERROR_BODY_BYTES, MAX_PAYLOAD_BYTES,
};
use crate::provider::{
    compute_alert_fingerprint, parse_email_auth_headers, CloseoutWritebackResult,
};
use crate::ConnectorError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EmailEvidence, EvidenceFact, NormalizedAlertEvidence,
};
use uuid::Uuid;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowBe4Config {
    #[serde(default)]
    pub phisher_api_url: String,
    #[serde(default)]
    pub phisher_api_token: String,
    #[serde(default)]
    pub kmsat_api_url: String,
    #[serde(default)]
    pub kmsat_api_token: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for KnowBe4Config {
    fn default() -> Self {
        Self {
            phisher_api_url: String::new(),
            phisher_api_token: String::new(),
            kmsat_api_url: String::new(),
            kmsat_api_token: String::new(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl KnowBe4Config {
    pub fn has_phisher(&self) -> bool {
        !self.phisher_api_url.trim().is_empty() && !self.phisher_api_token.trim().is_empty()
    }
    pub fn has_kmsat(&self) -> bool {
        !self.kmsat_api_url.trim().is_empty() && !self.kmsat_api_token.trim().is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct KnowBe4Connector {
    pub config: KnowBe4Config,
}

impl KnowBe4Connector {
    pub fn new(config: KnowBe4Config) -> Self {
        Self { config }
    }

    async fn phisher_graphql(
        &self,
        query: &str,
        variables: Value,
        timeout_secs: u64,
    ) -> Result<Value, ConnectorError> {
        if !self.config.has_phisher() {
            return Err(ConnectorError::NotConfigured(
                "KnowBe4 PhishER URL or API token is not configured.".into(),
            ));
        }
        let url = self.config.phisher_api_url.trim();
        validate_outbound_url(url)?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.config.verify_ssl,
            ca_bundle_path: self.config.ca_bundle.as_deref(),
            https_proxy: self.config.https_proxy.as_deref(),
            timeout_secs,
            connect_timeout_secs: timeout_secs.clamp(1, 10),
        })?;
        let res = client
            .post(url)
            .bearer_auth(self.config.phisher_api_token.trim())
            .json(&json!({ "query": query, "variables": variables }))
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        ensure_no_redirect_status(status, "KnowBe4 PhishER")?;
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
        if let Some(errs) = body.get("errors").and_then(Value::as_array) {
            if !errs.is_empty() {
                let msg = errs
                    .iter()
                    .filter_map(|e| e.get("message").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(ConnectorError::Upstream {
                    status: 422,
                    detail: redact_secrets(&msg),
                });
            }
        }
        Ok(body)
    }

    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        if self.config.has_phisher() {
            let body = self
                .phisher_graphql(
                    "query { phisherMessages(per: 1) { pagination { totalCount } } }",
                    json!({}),
                    10,
                )
                .await?;
            let total = body
                .pointer("/data/phisherMessages/pagination/totalCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            return Ok(format!(
                "KnowBe4 PhishER connected ({total} total messages)"
            ));
        }
        if self.config.has_kmsat() {
            let base = self.config.kmsat_api_url.trim().trim_end_matches('/');
            validate_outbound_url(base)?;
            let client = build_http_client_with_options(&HttpClientOptions {
                verify_ssl: self.config.verify_ssl,
                ca_bundle_path: self.config.ca_bundle.as_deref(),
                https_proxy: self.config.https_proxy.as_deref(),
                timeout_secs: 10,
                connect_timeout_secs: 10,
            })?;
            let res = client
                .get(format!("{base}/v1/account"))
                .bearer_auth(self.config.kmsat_api_token.trim())
                .send()
                .await
                .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
            let status = res.status().as_u16();
            ensure_no_redirect_status(status, "KnowBe4 KMSAT")?;
            if status >= 400 {
                let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_else(|_| "(error body exceeded 64 KiB cap)".into());
                return Err(ConnectorError::Upstream {
                    status,
                    detail: redact_secrets(&detail),
                });
            }
            return Ok(format!("KnowBe4 KMSAT connected ({base})"));
        }
        Err(ConnectorError::NotConfigured(
            "KnowBe4 PhishER or KMSAT credentials are not configured.".into(),
        ))
    }

    pub async fn fetch_phisher_messages(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let query = "query FetchPhisherMessages($per: Int!) { phisherMessages(per: $per) { nodes { id subject from replyTo cc reportedBy pabReported category actionStatus pipelineStatus severity reportedAt sentAt headers { header data } attachments { filename contentType size sha256 } links { url targetUrl } tags { name } comments { body createdAt } rules { id name description matchedCount } phishmlReport { confidenceClean confidenceSpam confidenceThreat } } } }";
        let body = self
            .phisher_graphql(query, json!({ "per": limit.clamp(1, 100) }), 25)
            .await?;
        let nodes = body
            .pointer("/data/phisherMessages/nodes")
            .or_else(|| body.pointer("/data/phisherMessages/items"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(nodes
            .iter()
            .map(|n| parse_knowbe4_message_to_alert(n, workspace_id))
            .collect())
    }

    pub async fn closeout_phisher_message(
        &self,
        message_id: &str,
        category: &str,
        status: &str,
        comment: &str,
        run_phishrip: bool,
        phishrip_action_id: Option<&str>,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let id = message_id.trim();
        if id.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "KnowBe4 PhishER message_id cannot be empty.".into(),
            ));
        }
        let (kb_cat, kb_status) = (map_knowbe4_category(category), map_knowbe4_status(status));
        let clean_comment = redact_secrets(comment.trim());
        if !clean_comment.is_empty() {
            let m = "mutation CreateComment($id: String!, $comment: String!) { phisherCommentCreate(id: $id, comment: $comment) { errors } }";
            self.phisher_graphql(m, json!({ "id": id, "comment": clean_comment }), 15)
                .await?;
        }
        let upd = "mutation UpdateMessage($id: String!, $category: CategoryType, $status: StatusType) { phisherMessageUpdate(id: $id, payload: { category: $category, status: $status }) { node { id category actionStatus } errors } }";
        self.phisher_graphql(
            upd,
            json!({ "id": id, "category": kb_cat, "status": kb_status }),
            15,
        )
        .await?;

        let mut upstream_action = format!("phisherMessageUpdate({kb_cat}/{kb_status})");
        if run_phishrip {
            let action_id = phishrip_action_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("phishrip");
            let act_m = "mutation RunAction($messageId: String!, $actionId: String!) { phisherActionRun(messageId: $messageId, actionId: $actionId) { errors } }";
            self.phisher_graphql(act_m, json!({ "messageId": id, "actionId": action_id }), 20)
                .await?;
            upstream_action = format!("{upstream_action}+phisherActionRun({action_id})");
        }
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("KnowBe4 PhishER updated: {upstream_action}."),
            upstream_action,
        })
    }
}

pub fn map_knowbe4_category(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "threat" | "true_positive" | "malicious" => "THREAT",
        "spam" | "benign_positive" => "SPAM",
        "clean" | "false_positive" | "benign" => "CLEAN",
        _ => "UNKNOWN",
    }
}

pub fn map_knowbe4_status(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "closed" | "resolved" | "done" => "RESOLVED",
        "in_progress" | "in_review" => "IN_REVIEW",
        _ => "RECEIVED",
    }
}

pub fn parse_knowbe4_message_to_alert(row: &Value, workspace_id: &str) -> AlertQueueItem {
    let raw_id = json_str_at(row, &["/id", "/messageId", "/phisher_id"]);
    let ext_id = if raw_id.is_empty() {
        format!("kb4_{}", Uuid::new_v4().simple())
    } else {
        raw_id
    };
    let (sender_display_name, sender_email) =
        split_mailbox(&json_str_at(row, &["/from", "/sender", "/senderEmail"]));
    let sender_domain = extract_domain_from_email(&sender_email);
    let reported_by = json_str_at(row, &["/reportedBy", "/reported_by", "/recipient"]);
    let subject = redact_secrets(&json_str_at(row, &["/subject", "/title"]));
    let headers = parse_json_headers(row.get("headers"));
    let auth = parse_email_auth_headers(&headers);

    let (mut return_path, mut reply_to, mut message_id) =
        (String::new(), String::new(), String::new());
    let mut unverified_phish_test_header: Option<String> = None;
    for (k, v) in &headers {
        match k.trim().to_ascii_lowercase().as_str() {
            "return-path" if return_path.is_empty() => return_path = v.clone(),
            "reply-to" if reply_to.is_empty() => reply_to = v.clone(),
            "message-id" if message_id.is_empty() => message_id = v.clone(),
            "x-phish-test" | "x-kb4-phish-test" | "x-knowbe4-simulated"
                if !v.trim().is_empty()
                    && !v.eq_ignore_ascii_case("false")
                    && unverified_phish_test_header.is_none() =>
            {
                unverified_phish_test_header = Some(format!("{k}: {v}"));
            }
            _ => {}
        }
    }
    // Only trust KnowBe4 API's explicit server-verified boolean flag — never raw untrusted email headers.
    let is_simulated_phish = row
        .get("isSimulatedPhish")
        .or_else(|| row.get("is_simulated_phish"))
        .or_else(|| row.get("simulated_phish"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let pab_reported = row
        .get("pabReported")
        .or_else(|| row.get("pab_reported"))
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let mut recipients = Vec::new();
    if !reported_by.is_empty() {
        recipients.push(reported_by.clone());
    }
    if let Some(arr) = row.get("recipients").and_then(Value::as_array) {
        for r in arr
            .iter()
            .filter_map(|x| x.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
        {
            if !recipients.iter().any(|x| x.eq_ignore_ascii_case(r)) {
                recipients.push(r.into());
            }
        }
    }
    let attachments = parse_json_attachments(row.get("attachments"));
    let links = parse_json_links(row.get("links"), "unknown");
    let ml_threat = row
        .pointer("/phishmlReport/confidenceThreat")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let disposition = match json_str_at(row, &["/category"])
        .to_ascii_lowercase()
        .as_str()
    {
        "threat" => "threat",
        "spam" => "spam",
        "clean" => "clean",
        _ => "undetermined",
    }
    .to_string();
    let status = match json_str_at(row, &["/actionStatus", "/status"])
        .to_ascii_lowercase()
        .as_str()
    {
        "resolved" | "closed" => "closed",
        "in_review" | "in_progress" => "in_progress",
        _ => "new",
    }
    .to_string();
    let severity = if is_simulated_phish {
        "info".into()
    } else {
        match json_str_at(row, &["/severity"])
            .to_ascii_lowercase()
            .as_str()
        {
            "critical" => "critical".into(),
            "high" => "high".into(),
            "medium" => "medium".into(),
            "low" => "low".into(),
            _ if ml_threat >= 0.7 => "high".into(),
            _ => "medium".into(),
        }
    };
    let raw_tenant = json_str_at(row, &["/tenantId", "/tenant_id", "/tenant", "/accountName"]);
    let tenant_id = if raw_tenant.is_empty() {
        "global".into()
    } else {
        raw_tenant
    };
    let occurred_at = json_rfc3339_at(row, &["/reportedAt", "/createdAt", "/occurred_at"]);
    let sender_rep = if is_simulated_phish {
        "benign"
    } else if ml_threat >= 0.7 || auth.dmarc == "fail" {
        "malicious"
    } else {
        "suspicious"
    };
    let sender_detail = if is_simulated_phish {
        "KnowBe4 API-verified simulated phish".into()
    } else {
        format!("PhishML threat {:.0}%", ml_threat * 100.0)
    };
    let threat_type = if is_simulated_phish {
        "Simulated Phish"
    } else if disposition == "spam" {
        "Spam"
    } else {
        "User-Reported Phish"
    }
    .to_string();
    let title = if subject.is_empty() {
        format!("KnowBe4 {threat_type}")
    } else if is_simulated_phish {
        format!("[Simulated Phish] {subject}")
    } else {
        format!("PAB Report: {subject}")
    };
    let summary = redact_secrets(&format!(
        "{threat_type} reported by {} from {} (SPF={}, DKIM={}, DMARC={}, PhishML {:.0}%)",
        if reported_by.is_empty() {
            "user"
        } else {
            &reported_by
        },
        if sender_email.is_empty() {
            "unknown"
        } else {
            &sender_email
        },
        auth.spf,
        auth.dkim,
        auth.dmarc,
        ml_threat * 100.0
    ));
    let fingerprint = compute_alert_fingerprint(
        &AlertSource::KnowBe4Phisher,
        &tenant_id,
        &[&sender_domain, &subject, &threat_type],
    );
    let mut facts = vec![
        EvidenceFact {
            label: "Tenant".into(),
            value: tenant_id.clone(),
            group: "overview".into(),
        },
        EvidenceFact {
            label: "Simulated Phish".into(),
            value: if is_simulated_phish {
                "Yes (API Verified)"
            } else {
                "No"
            }
            .into(),
            group: "email".into(),
        },
        EvidenceFact {
            label: "PAB Reported".into(),
            value: if pab_reported { "Yes" } else { "No" }.into(),
            group: "email".into(),
        },
        EvidenceFact {
            label: "PhishML Threat".into(),
            value: format!("{:.0}%", ml_threat * 100.0),
            group: "email".into(),
        },
    ];
    if !is_simulated_phish {
        if let Some(hdr_val) = unverified_phish_test_header {
            facts.push(EvidenceFact {
                label: "unverified_phish_test_header".into(),
                value: hdr_val,
                group: "email".into(),
            });
        }
    }
    let email_ev = EmailEvidence {
        message_id,
        sender_email,
        sender_display_name,
        sender_domain,
        return_path,
        reply_to,
        recipients,
        cc: Vec::new(),
        subject,
        auth,
        threat_type,
        detecting_engine: "KnowBe4 PhishER / PhishML".into(),
        quarantine_status: "reported".into(),
        pab_reported,
        is_simulated_phish,
        attachments,
        links,
        headers,
        body_preview: redact_secrets(&json_str_at(row, &["/bodyPreview", "/snippet"])),
    };
    let (entities, observables) =
        collect_email_entities_and_observables(&email_ev, sender_rep, sender_detail);
    AlertQueueItem {
        id: format!("kb4_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::KnowBe4Phisher,
        external_id: ext_id,
        title: redact_secrets(&title),
        severity,
        status,
        disposition,
        tenant_id,
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at,
        updated_at: Utc::now(),
        unread: true,
        source_label: "KnowBe4 PhishER".into(),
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
