//! Proofpoint TAP (Targeted Attack Protection) v2 connector (HTTP Basic, SIEM + Threat Summary).

use crate::email_util::{
    collect_email_entities_and_observables, defang_url_for_display, extract_domain_from_email,
    extract_host_from_url, json_rfc3339_at, json_str_at, json_str_list_at, redact_json_value,
    split_mailbox,
};
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::compute_alert_fingerprint;
use crate::transport::{HttpJsonTransport, ReqwestTransport, TransportRequest};
use crate::ConnectorError;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EmailAttachment, EmailEvidence, EmailLink, EvidenceFact,
    NormalizedAlertEvidence,
};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DEFAULT_PROOFPOINT_TAP_BASE_URL: &str = "https://tap-api-v2.proofpoint.com";
pub const MIN_SIEM_SINCE_SECONDS: u32 = 60;
pub const MAX_SIEM_SINCE_SECONDS: u32 = 3600;
type Res<T> = Result<T, ConnectorError>;

fn def_tap_base() -> String {
    DEFAULT_PROOFPOINT_TAP_BASE_URL.into()
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ProofpointTapConfig {
    #[serde(default = "def_tap_base")]
    pub base_url: String,
    #[serde(default)]
    pub principal: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default = "crate::tenable::default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for ProofpointTapConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_PROOFPOINT_TAP_BASE_URL.into(),
            principal: String::new(),
            secret: String::new(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for ProofpointTapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProofpointTapConfig")
            .field("base_url", &self.base_url)
            .field("principal", &self.principal)
            .field("secret", &"[REDACTED]")
            .field("verify_ssl", &self.verify_ssl)
            .finish()
    }
}

impl ProofpointTapConfig {
    pub fn has_credentials(&self) -> bool {
        !self.principal.trim().is_empty() && !self.secret.trim().is_empty()
    }
    pub fn resolved_base_url(&self) -> String {
        let u = self.base_url.trim().trim_end_matches('/');
        if u.is_empty() {
            DEFAULT_PROOFPOINT_TAP_BASE_URL.into()
        } else {
            u.into()
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProofpointTapConnector {
    pub config: ProofpointTapConfig,
}

impl ProofpointTapConnector {
    pub fn new(config: ProofpointTapConfig) -> Self {
        Self { config }
    }

    fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            ..ReqwestTransport::default()
        }
    }

    fn scrub(&self, text: &str) -> String {
        let out = redact_secrets(text);
        let s = self.config.secret.trim();
        if s.is_empty() {
            out
        } else {
            out.replace(s, "[REDACTED]")
        }
    }

    fn scrub_err(&self, err: ConnectorError) -> ConnectorError {
        match err {
            ConnectorError::Http(m) => ConnectorError::Http(self.scrub(&m)),
            ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
                status,
                detail: self.scrub(&detail),
            },
            other => other,
        }
    }

    fn basic_auth_header(&self) -> Res<(String, Zeroizing<String>)> {
        if !self.config.has_credentials() {
            return Err(ConnectorError::NotConfigured(
                "Proofpoint TAP principal and secret are required.".into(),
            ));
        }
        let (user, pass) = (self.config.principal.trim(), self.config.secret.trim());
        if user.contains(':')
            || user.chars().any(char::is_control)
            || pass.chars().any(char::is_control)
        {
            return Err(ConnectorError::GuardBlocked(
                "Proofpoint TAP credentials contain disallowed ':' or control characters.".into(),
            ));
        }
        let base = self.config.resolved_base_url();
        validate_outbound_url(&base)?;
        let raw = Zeroizing::new(format!("{user}:{pass}"));
        Ok((
            base,
            Zeroizing::new(format!("Basic {}", BASE64.encode(raw.as_bytes()))),
        ))
    }

    async fn get_json(
        &self,
        path: &str,
        query: Vec<(String, String)>,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Value> {
        let (base, auth) = self.basic_auth_header()?;
        let mut req = TransportRequest::get(format!("{base}{path}"))
            .header("Authorization", auth.as_str())
            .header("Accept", "application/json");
        req.query = query;
        let json = tx
            .execute(req)
            .await
            .and_then(|r| r.ensure_success())
            .and_then(|r| r.json())
            .map_err(|e| self.scrub_err(e))?;
        Ok(redact_json_value(&json))
    }

    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.transport())
            .await
    }

    pub async fn check_connection_with_transport(&self, tx: &dyn HttpJsonTransport) -> Res<String> {
        let _ = self
            .get_siem_events_with_transport(MIN_SIEM_SINCE_SECONDS, tx)
            .await?;
        Ok(format!(
            "Proofpoint TAP connected ({})",
            self.config.resolved_base_url()
        ))
    }

    pub async fn get_siem_events(&self, since_seconds: u32) -> Res<Value> {
        self.get_siem_events_with_transport(since_seconds, &self.transport())
            .await
    }

    pub async fn get_siem_events_with_transport(
        &self,
        since_seconds: u32,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Value> {
        let clamped = since_seconds.clamp(MIN_SIEM_SINCE_SECONDS, MAX_SIEM_SINCE_SECONDS);
        let q = vec![
            ("format".into(), "json".into()),
            ("sinceSeconds".into(), clamped.to_string()),
        ];
        self.get_json("/v2/siem/all", q, tx).await
    }

    pub async fn fetch_siem_alerts(
        &self,
        workspace_id: &str,
        since_seconds: u32,
    ) -> Res<Vec<AlertQueueItem>> {
        self.fetch_siem_alerts_with_transport(workspace_id, since_seconds, &self.transport())
            .await
    }

    pub async fn fetch_siem_alerts_with_transport(
        &self,
        workspace_id: &str,
        since_seconds: u32,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<AlertQueueItem>> {
        let payload = self
            .get_siem_events_with_transport(since_seconds, tx)
            .await?;
        Ok(parse_proofpoint_siem_bundle(&payload, workspace_id))
    }

    pub async fn get_threat_summary(&self, threat_id: &str) -> Res<Value> {
        self.get_threat_summary_with_transport(threat_id, &self.transport())
            .await
    }

    pub async fn get_threat_summary_with_transport(
        &self,
        threat_id: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Value> {
        let enc_id = validate_and_encode_path_segment(threat_id)?;
        self.get_json(&format!("/v2/threat/summary/{enc_id}"), Vec::new(), tx)
            .await
    }
}

pub fn parse_proofpoint_siem_bundle(bundle: &Value, workspace_id: &str) -> Vec<AlertQueueItem> {
    let mut out = Vec::new();
    for (field, bucket, is_click) in [
        ("clicksPermitted", "click_permitted", true),
        ("messagesDelivered", "delivered", false),
        ("clicksBlocked", "click_blocked", true),
        ("messagesBlocked", "blocked", false),
    ] {
        if let Some(arr) = bundle.get(field).and_then(Value::as_array) {
            out.extend(
                arr.iter()
                    .map(|r| parse_event(r, workspace_id, bucket, is_click)),
            );
        }
    }
    out
}

fn parse_tap_attachments(row: &Value) -> Vec<EmailAttachment> {
    let Some(parts) = row.get("messageParts").and_then(Value::as_array) else {
        return Vec::new();
    };
    parts
        .iter()
        .filter_map(|p| {
            let (filename, sha256) = (
                json_str_at(p, &["/filename"]),
                json_str_at(p, &["/sha256", "/md5"]),
            );
            if filename.is_empty() && sha256.is_empty() {
                return None;
            }
            let v = json_str_at(p, &["/sandboxStatus"]).to_ascii_lowercase();
            Some(EmailAttachment {
                filename,
                content_type: json_str_at(p, &["/contentType"]),
                size_bytes: None,
                sha256,
                verdict: if v.is_empty() { "unknown".into() } else { v },
            })
        })
        .collect()
}

fn parse_tap_links(row: &Value) -> Vec<EmailLink> {
    let mut links = Vec::new();
    let click_url = json_str_at(row, &["/url"]);
    if !click_url.is_empty() {
        let safe = redact_secrets(&click_url);
        links.push(EmailLink {
            display_url: defang_url_for_display(&safe),
            final_domain: extract_host_from_url(&safe),
            domain_age_days: None,
            verdict: "malicious".into(),
            detections: json_str_at(row, &["/classification", "/threatID"]),
        });
    }
    if let Some(threats) = row.get("threatsInfoMap").and_then(Value::as_array) {
        for t in threats {
            let u = json_str_at(t, &["/threatUrl", "/threat"]);
            if u.starts_with("http://") || u.starts_with("https://") {
                let safe = redact_secrets(&u);
                links.push(EmailLink {
                    display_url: defang_url_for_display(&safe),
                    final_domain: extract_host_from_url(&safe),
                    domain_age_days: None,
                    verdict: json_str_at(t, &["/classification"]),
                    detections: json_str_at(t, &["/threatID"]),
                });
            }
        }
    }
    links
}

fn parse_event(row: &Value, workspace_id: &str, bucket: &str, is_click: bool) -> AlertQueueItem {
    let raw_id = json_str_at(row, &["/GUID", "/id", "/QID", "/threatID"]);
    let ext_id = if raw_id.is_empty() {
        "unknown".into()
    } else {
        raw_id
    };
    let raw_sender = json_str_at(row, &["/fromAddress/0", "/fromAddress", "/sender"]);
    let (sender_display_name, sender_email) = split_mailbox(&raw_sender);
    let sender_domain = extract_domain_from_email(&sender_email);
    let recipients = json_str_list_at(row, &["/recipient", "/toAddresses"]);
    let raw_tt = json_str_at(
        row,
        &[
            "/classification",
            "/threatsInfoMap/0/classification",
            "/threatsInfoMap/0/threatType",
        ],
    );
    let threat_type = if raw_tt.is_empty() {
        "phish".into()
    } else {
        raw_tt
    };
    let raw_sub = json_str_at(row, &["/subject"]);
    let subject = redact_secrets(&if raw_sub.is_empty() && is_click {
        format!("TAP URL Click ({threat_type})")
    } else {
        raw_sub
    });
    let t_status =
        json_str_at(row, &["/threatStatus", "/threatsInfoMap/0/threatStatus"]).to_ascii_lowercase();
    let status = match t_status.as_str() {
        "cleared" | "falsepositive" => "cleared",
        _ => "active",
    }
    .to_string();
    let severity = match (bucket, threat_type.to_ascii_lowercase().as_str()) {
        ("click_permitted", _) => "critical",
        ("delivered", "malware" | "phish" | "impostor") => "high",
        ("delivered", _) | ("click_blocked" | "blocked", "malware" | "phish" | "impostor") => {
            "medium"
        }
        _ => "low",
    }
    .to_string();
    let email_ev = EmailEvidence {
        message_id: json_str_at(row, &["/messageID", "/GUID"]),
        sender_email: sender_email.clone(),
        sender_display_name,
        sender_domain: sender_domain.clone(),
        recipients: recipients.clone(),
        cc: json_str_list_at(row, &["/ccAddresses"]),
        subject: subject.clone(),
        threat_type: threat_type.clone(),
        detecting_engine: "Proofpoint TAP".into(),
        quarantine_status: bucket.into(),
        attachments: parse_tap_attachments(row),
        links: parse_tap_links(row),
        ..EmailEvidence::default()
    };
    let rep = if matches!(bucket, "click_permitted" | "delivered") {
        "malicious"
    } else {
        "suspicious"
    };
    let (entities, observables) =
        collect_email_entities_and_observables(&email_ev, rep, format!("Proofpoint TAP {bucket}"));
    let title = redact_secrets(&if subject.is_empty() {
        format!("Proofpoint TAP {threat_type} ({bucket})")
    } else {
        format!("TAP {threat_type}: {subject}")
    });
    let from = if sender_email.is_empty() {
        "unknown sender"
    } else {
        &sender_email
    };
    let to = recipients
        .first()
        .map(String::as_str)
        .unwrap_or("recipient");
    let summary = redact_secrets(&format!(
        "Proofpoint TAP {bucket} ({threat_type}) from {from} to {to}"
    ));
    let fp = compute_alert_fingerprint(
        &AlertSource::ProofpointTap,
        "global",
        &[&ext_id, &sender_domain, &subject],
    );
    let fact = |l: &str, v: String, g: &str| EvidenceFact {
        label: l.into(),
        value: v,
        group: g.into(),
    };
    AlertQueueItem {
        id: format!("pptap_{bucket}_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::ProofpointTap,
        external_id: ext_id,
        title,
        severity,
        status,
        tenant_id: "global".into(),
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at: json_rfc3339_at(row, &["/clickTime", "/messageTime", "/threatTime"]),
        updated_at: Utc::now(),
        source_label: "Proofpoint TAP".into(),
        source_category: "email_security".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "email_security".into(),
            email: Some(email_ev),
            facts: vec![
                fact("SIEM Bucket", bucket.into(), "email"),
                fact("Threat Type", threat_type, "email"),
                fact(
                    "Sender IP",
                    json_str_at(row, &["/senderIP", "/clickIP"]),
                    "network",
                ),
            ],
            observables,
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}
