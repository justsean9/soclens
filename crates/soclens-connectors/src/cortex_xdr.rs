//! Palo Alto Cortex XDR connector (Advanced SHA-256 + Standard auth, POST RPC v1).

use crate::email_util::{json_str_at, redact_json_value};
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::transport::{HttpJsonTransport, ReqwestTransport, TransportBody, TransportRequest};
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use rand::{rngs::SysRng, TryRng};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EndpointEvidence, EvidenceFact, NormalizedAlertEvidence,
    NormalizedObservable,
};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type Res<T> = Result<T, ConnectorError>;

fn guard(msg: impl Into<String>) -> ConnectorError {
    ConnectorError::GuardBlocked(msg.into())
}
fn or_default(raw: &str, fb: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        fb.into()
    } else {
        t.into()
    }
}

fn def_cortex_mode() -> String {
    "advanced".into()
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CortexXdrConfig {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub api_key_id: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "def_cortex_mode")]
    pub auth_mode: String,
    #[serde(default = "crate::tenable::default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for CortexXdrConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            api_key_id: String::new(),
            api_key: String::new(),
            auth_mode: "advanced".into(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for CortexXdrConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CortexXdrConfig")
            .field("base_url", &self.base_url)
            .field("api_key_id", &self.api_key_id)
            .field("api_key", &"[REDACTED]")
            .field("auth_mode", &self.auth_mode)
            .field("verify_ssl", &self.verify_ssl)
            .finish()
    }
}

impl CortexXdrConfig {
    pub fn has_credentials(&self) -> bool {
        !self.base_url.trim().is_empty()
            && !self.api_key_id.trim().is_empty()
            && !self.api_key.trim().is_empty()
    }
    pub fn resolved_base_url(&self) -> String {
        self.base_url.trim().trim_end_matches('/').into()
    }
}

/// Generate a 64-character CSPRNG alphanumeric nonce for Cortex XDR Advanced auth.
pub fn generate_cortex_nonce() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const LIMIT: u8 = (256u16 - (256u16 % 62)) as u8;
    let (mut out, mut buf) = (String::with_capacity(64), [0u8; 96]);
    while out.len() < 64 {
        SysRng
            .try_fill_bytes(&mut buf)
            .expect("OS CSPRNG unavailable");
        for &b in &buf {
            if b < LIMIT {
                out.push(ALPHABET[(b % 62) as usize] as char);
                if out.len() == 64 {
                    break;
                }
            }
        }
    }
    out
}

/// Verified Palo Alto Cortex XDR Advanced Auth digest: `hex(SHA256(api_key + nonce + timestamp_ms))`.
pub fn compute_cortex_advanced_signature(api_key: &str, nonce: &str, timestamp_ms: &str) -> String {
    let material = Zeroizing::new(format!("{api_key}{nonce}{timestamp_ms}"));
    hex::encode(Sha256::digest(material.as_bytes()))
}

#[derive(Debug, Clone, Default)]
pub struct CortexXdrConnector {
    pub config: CortexXdrConfig,
}

impl CortexXdrConnector {
    pub fn new(config: CortexXdrConfig) -> Self {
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
        let k = self.config.api_key.trim();
        if k.is_empty() {
            out
        } else {
            out.replace(k, "[REDACTED]")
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

    async fn post_rpc(
        &self,
        path: &str,
        request_data: Value,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Value> {
        if !self.config.has_credentials() {
            return Err(ConnectorError::NotConfigured(
                "Cortex XDR base_url, api_key_id, and api_key are required.".into(),
            ));
        }
        let base = self.config.resolved_base_url();
        validate_outbound_url(&base)?;
        let (key_id, api_key) = (self.config.api_key_id.trim(), self.config.api_key.trim());
        if key_id.chars().any(char::is_control) || api_key.chars().any(char::is_control) {
            return Err(guard("Cortex XDR credentials contain control characters."));
        }
        let mut req = TransportRequest::post(format!("{base}{path}"))
            .header("Accept", "application/json")
            .header("x-xdr-auth-id", key_id);
        match self.config.auth_mode.trim().to_ascii_lowercase().as_str() {
            "" | "advanced" => {
                let (ts, nonce) = (
                    Utc::now().timestamp_millis().to_string(),
                    generate_cortex_nonce(),
                );
                let sig = compute_cortex_advanced_signature(api_key, &nonce, &ts);
                req = req
                    .header("x-xdr-timestamp", ts)
                    .header("x-xdr-nonce", nonce)
                    .header("Authorization", sig);
            }
            "standard" => req = req.header("Authorization", api_key),
            other => {
                return Err(guard(format!(
                    "Unsupported Cortex XDR auth_mode '{other}'."
                )))
            }
        }
        req.body = Some(TransportBody::Json(json!({ "request_data": request_data })));
        let json = tx
            .execute(req)
            .await
            .and_then(|r| r.ensure_success())
            .and_then(|r| r.json())
            .map_err(|e| self.scrub_err(e))?;
        let reply = json.get("reply").ok_or_else(|| ConnectorError::Upstream {
            status: 502,
            detail: "Cortex XDR response missing 'reply' envelope.".into(),
        })?;
        if reply.get("err_code").is_some() {
            let msg = json_str_at(reply, &["/err_msg", "/err_extra"]);
            return Err(ConnectorError::Upstream {
                status: 400,
                detail: self.scrub(&format!("Cortex XDR RPC error: {msg}")),
            });
        }
        Ok(reply.clone())
    }

    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.transport())
            .await
    }

    pub async fn check_connection_with_transport(&self, tx: &dyn HttpJsonTransport) -> Res<String> {
        let body = json!({ "search_from": 0, "search_to": 1 });
        let _ = self
            .post_rpc("/public_api/v1/incidents/get_incidents", body, tx)
            .await?;
        Ok(format!(
            "Cortex XDR connected ({})",
            self.config.resolved_base_url()
        ))
    }

    pub async fn list_incidents(&self, limit: usize) -> Res<Vec<Value>> {
        self.list_incidents_with_transport(limit, &self.transport())
            .await
    }

    pub async fn list_incidents_with_transport(
        &self,
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<Value>> {
        let body = json!({
            "search_from": 0,
            "search_to": limit.clamp(1, 100),
            "sort": { "field": "creation_time", "keyword": "desc" }
        });
        let reply = self
            .post_rpc("/public_api/v1/incidents/get_incidents", body, tx)
            .await?;
        let arr = reply.get("incidents").and_then(Value::as_array);
        Ok(arr
            .map(|a| a.iter().map(redact_json_value).collect())
            .unwrap_or_default())
    }

    pub async fn fetch_incidents(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Res<Vec<AlertQueueItem>> {
        self.fetch_incidents_with_transport(workspace_id, limit, &self.transport())
            .await
    }

    pub async fn fetch_incidents_with_transport(
        &self,
        workspace_id: &str,
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<AlertQueueItem>> {
        let rows = self.list_incidents_with_transport(limit, tx).await?;
        Ok(rows
            .iter()
            .map(|r| parse_cortex_incident_row(r, workspace_id))
            .collect())
    }

    pub async fn update_incident(
        &self,
        incident_id: &str,
        status: &str,
        resolve_comment: Option<&str>,
    ) -> Res<CloseoutWritebackResult> {
        self.update_incident_with_transport(incident_id, status, resolve_comment, &self.transport())
            .await
    }

    pub async fn update_incident_with_transport(
        &self,
        incident_id: &str,
        status: &str,
        resolve_comment: Option<&str>,
        tx: &dyn HttpJsonTransport,
    ) -> Res<CloseoutWritebackResult> {
        let clean_id = incident_id.trim();
        let _ = validate_and_encode_path_segment(clean_id)?;
        let xdr_status = match status.trim().to_ascii_lowercase().as_str() {
            "new" => "new",
            "under_investigation" | "in_progress" => "under_investigation",
            "resolved_threat_handled" | "resolved" | "closed" => "resolved_threat_handled",
            "resolved_true_positive" => "resolved_true_positive",
            "resolved_false_positive" => "resolved_false_positive",
            "resolved_known_issue" => "resolved_known_issue",
            "resolved_duplicate" => "resolved_duplicate",
            "resolved_security_testing" => "resolved_security_testing",
            "resolved_other" => "resolved_other",
            "resolved_auto" => "resolved_auto",
            "resolved_auto_resolve" => "resolved_auto_resolve",
            other => return Err(guard(format!("Unsupported Cortex XDR status '{other}'."))),
        };
        let mut data =
            serde_json::Map::from_iter([("status".into(), Value::String(xdr_status.into()))]);
        if let Some(c) = resolve_comment.map(str::trim).filter(|s| !s.is_empty()) {
            let clean = self.scrub(c);
            data.insert("resolve_comment".into(), Value::String(clean.clone()));
            data.insert(
                "comment".into(),
                json!({ "comment_action": "add", "value": clean }),
            );
        }
        let body = json!({ "incident_id": clean_id, "update_data": Value::Object(data) });
        let reply = self
            .post_rpc("/public_api/v1/incidents/update_incident", body, tx)
            .await?;
        if reply.get("success").and_then(Value::as_bool) == Some(false) {
            return Err(ConnectorError::Upstream {
                status: 400,
                detail: "Cortex XDR update_incident returned success=false.".into(),
            });
        }
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Cortex XDR incident '{clean_id}' updated to '{xdr_status}'."),
            upstream_action: format!("update_incident:{xdr_status}"),
        })
    }

    pub async fn isolate_endpoint(
        &self,
        endpoint_id: &str,
        isolate: bool,
    ) -> Res<CloseoutWritebackResult> {
        self.isolate_endpoint_with_transport(endpoint_id, isolate, &self.transport())
            .await
    }

    pub async fn isolate_endpoint_with_transport(
        &self,
        endpoint_id: &str,
        isolate: bool,
        tx: &dyn HttpJsonTransport,
    ) -> Res<CloseoutWritebackResult> {
        let clean_id = endpoint_id.trim();
        let _ = validate_and_encode_path_segment(clean_id)?;
        let (path, action) = if isolate {
            ("/public_api/v1/endpoints/isolate", "isolate")
        } else {
            ("/public_api/v1/endpoints/unisolate", "unisolate")
        };
        let reply = self
            .post_rpc(path, json!({ "endpoint_id": clean_id }), tx)
            .await?;
        if reply.get("success").and_then(Value::as_bool) == Some(false) {
            return Err(ConnectorError::Upstream {
                status: 400,
                detail: format!("Cortex XDR endpoint {action} returned success=false."),
            });
        }
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Cortex XDR endpoint '{clean_id}' {action} queued."),
            upstream_action: action.into(),
        })
    }
}

pub fn parse_cortex_incident_row(row: &Value, workspace_id: &str) -> AlertQueueItem {
    let ext_id = row
        .get("incident_id")
        .and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_else(|| "unknown".into());
    let raw_t = json_str_at(row, &["/name", "/description"]);
    let title = redact_secrets(&or_default(
        &raw_t,
        &format!("Cortex XDR Incident #{ext_id}"),
    ));
    let severity = match json_str_at(row, &["/severity"])
        .to_ascii_lowercase()
        .as_str()
    {
        "critical" => "critical",
        "high" => "high",
        "low" => "low",
        "informational" | "info" => "info",
        _ => "medium",
    }
    .to_string();
    let status = or_default(&json_str_at(row, &["/status"]).to_ascii_lowercase(), "new");
    let occurred_at = row
        .get("creation_time")
        .and_then(Value::as_i64)
        .and_then(DateTime::from_timestamp_millis)
        .unwrap_or_else(Utc::now);
    let host = json_str_at(row, &["/hosts/0", "/host_name"]);
    let (mut entities, mut observables) = (Vec::new(), Vec::new());
    if !host.is_empty() {
        entities.push(host.clone());
        observables.push(NormalizedObservable {
            kind: "host".into(),
            value: host.clone(),
            role: "endpoint".into(),
            reputation: "unknown".into(),
            detail: String::new(),
        });
    }
    let fb_sum = format!("Cortex XDR incident #{ext_id} ({severity}, status={status})");
    let summary = redact_secrets(&or_default(
        &json_str_at(row, &["/description", "/resolve_comment"]),
        &fb_sum,
    ));
    let fp = compute_alert_fingerprint(&AlertSource::CortexXdr, "global", &[&ext_id, &title]);
    AlertQueueItem {
        id: format!("cortex_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::CortexXdr,
        external_id: ext_id.clone(),
        title,
        severity,
        status,
        assignee: json_str_at(row, &["/assigned_user_mail", "/assigned_user_pretty_name"]),
        tenant_id: "global".into(),
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at,
        updated_at: Utc::now(),
        source_label: "Cortex XDR".into(),
        source_category: "edr".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "endpoint_process".into(),
            endpoint: Some(EndpointEvidence {
                hostname: host,
                username: json_str_at(row, &["/users/0"]),
                ..EndpointEvidence::default()
            }),
            facts: vec![
                EvidenceFact {
                    label: "Incident ID".into(),
                    value: ext_id,
                    group: "overview".into(),
                },
                EvidenceFact {
                    label: "Matching Status".into(),
                    value: json_str_at(row, &["/matching_status"]),
                    group: "edr".into(),
                },
            ],
            observables,
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}
