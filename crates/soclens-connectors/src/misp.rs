//! MISP (2.4 / 2.5) Threat Intelligence Platform connector.
//!
//! Verified MISP REST rules:
//! - RAW `Authorization: <api_key>` header (NEVER `Bearer ` prefix!) + `Accept: application/json`
//! - Probe: `GET /servers/getPyMISPVersion.json`
//! - Attribute search: `POST /attributes/restSearch`
//! - Event search: `POST /events/restSearch`
//! - Sightings: `POST /sightings/add` (`type`: `0` positive / `1` false-positive / `2` expiration)

use crate::email_util::redact_json_value;
use crate::http_client::validate_outbound_url;
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::transport::{HttpJsonTransport, ReqwestTransport, TransportBody, TransportRequest};
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence, NormalizedObservable,
};
use std::fmt;
use uuid::Uuid;
use zeroize::Zeroize;

pub const MISP_SIGHTING_POSITIVE: u8 = 0;
pub const MISP_SIGHTING_FALSE_POSITIVE: u8 = 1;
pub const MISP_SIGHTING_EXPIRATION: u8 = 2;

fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MispConfig {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for MispConfig {
    fn default() -> Self {
        Self {
            base_url: "".into(),
            api_key: "".into(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl Drop for MispConfig {
    fn drop(&mut self) {
        self.api_key.zeroize();
    }
}

impl fmt::Debug for MispConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = |s: &str| if s.is_empty() { "" } else { "[REDACTED]" };
        f.debug_struct("MispConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &m(&self.api_key))
            .field("verify_ssl", &self.verify_ssl)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MispAttribute {
    pub id: String,
    pub uuid: String,
    pub event_id: String,
    pub category: String,
    pub attr_type: String,
    pub value: String,
    pub to_ids: bool,
    pub timestamp: String,
    pub comment: String,
    pub event_info: String,
}

#[derive(Debug, Clone, Default)]
pub struct MispConnector {
    pub config: MispConfig,
}

impl MispConnector {
    pub fn new(config: MispConfig) -> Self {
        Self { config }
    }

    pub fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            ..ReqwestTransport::default()
        }
    }

    pub(crate) fn base_and_raw_key(&self) -> Result<(String, String), ConnectorError> {
        let base = self.config.base_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Err(ConnectorError::NotConfigured(
                "MISP base_url missing.".into(),
            ));
        }
        let parsed = validate_outbound_url(base)?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ConnectorError::GuardBlocked(
                "MISP URL must not embed credentials.".into(),
            ));
        }
        let key = self.config.api_key.trim();
        if key.is_empty() {
            return Err(ConnectorError::NotConfigured(
                "MISP api_key missing.".into(),
            ));
        }
        if key.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ConnectorError::GuardBlocked(
                "MISP api_key must be raw token without whitespace/control chars.".into(),
            ));
        }
        Ok((base.to_string(), key.to_string()))
    }

    pub(crate) fn scrub(&self, text: &str) -> String {
        let mut out = redact_secrets(text);
        let key = self.config.api_key.trim();
        if key.len() >= 4 {
            out = out.replace(key, "[REDACTED]");
        }
        out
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

    pub(crate) async fn exec_json(
        &self,
        tx: &dyn HttpJsonTransport,
        req: TransportRequest,
    ) -> Result<Value, ConnectorError> {
        let res = tx
            .execute(req)
            .await
            .and_then(|r| r.ensure_success())
            .map_err(|e| self.scrub_err(e))?;
        res.json().map_err(|e| self.scrub_err(e))
    }

    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with_transport(&self.transport())
            .await
    }

    pub async fn check_connection_with_transport(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<String, ConnectorError> {
        let (base, key) = self.base_and_raw_key()?;
        let req = TransportRequest::get(format!("{base}/servers/getPyMISPVersion.json"))
            .header("Authorization", key)
            .header("Accept", "application/json");
        let body = self.exec_json(tx, req).await?;
        let ver = body
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        Ok(self.scrub(&format!("MISP connected (PyMISP version {ver})")))
    }

    pub async fn search_attributes(
        &self,
        value: &str,
        limit: usize,
    ) -> Result<Vec<MispAttribute>, ConnectorError> {
        self.search_attributes_with_transport(value, limit, &self.transport())
            .await
    }

    pub async fn search_attributes_with_transport(
        &self,
        value: &str,
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Result<Vec<MispAttribute>, ConnectorError> {
        let (base, key) = self.base_and_raw_key()?;
        let needle = value.trim();
        if needle.is_empty() || needle.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "MISP search value must be non-empty without control chars.".into(),
            ));
        }
        let mut req = TransportRequest::post(format!("{base}/attributes/restSearch"))
            .header("Authorization", key)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        req.body = Some(TransportBody::Json(json!({
            "returnFormat": "json", "value": needle, "includeEventTags": true,
            "limit": limit.clamp(1, 200), "page": 1
        })));
        let body = self.exec_json(tx, req).await?;
        let attrs = body
            .pointer("/response/Attribute")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(attrs
            .iter()
            .map(|a| MispAttribute {
                id: str_at(a, "/id"),
                uuid: str_at(a, "/uuid"),
                event_id: str_at(a, "/event_id"),
                category: str_at(a, "/category"),
                attr_type: str_at(a, "/type"),
                value: redact_secrets(&str_at(a, "/value")),
                to_ids: a.get("to_ids").and_then(Value::as_bool).unwrap_or(false),
                timestamp: str_at(a, "/timestamp"),
                comment: redact_secrets(&str_at(a, "/comment")),
                event_info: redact_secrets(&str_at(a, "/Event/info")),
            })
            .collect())
    }

    pub async fn fetch_recent_events(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_recent_events_with_transport(workspace_id, limit, &self.transport())
            .await
    }

    pub async fn fetch_recent_events_with_transport(
        &self,
        workspace_id: &str,
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let (base, key) = self.base_and_raw_key()?;
        let mut req = TransportRequest::post(format!("{base}/events/restSearch"))
            .header("Authorization", key)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        req.body = Some(TransportBody::Json(json!({
            "returnFormat": "json", "published": 1, "last": "7d",
            "limit": limit.clamp(1, 200), "page": 1
        })));
        let body = self.exec_json(tx, req).await?;
        let rows = body
            .get("response")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(rows
            .iter()
            .map(|r| parse_misp_event(r.get("Event").unwrap_or(r), workspace_id))
            .collect())
    }

    pub async fn add_sighting(
        &self,
        value_or_uuid: &str,
        sighting_type: u8,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        self.add_sighting_with_transport(value_or_uuid, sighting_type, &self.transport())
            .await
    }

    pub async fn add_sighting_with_transport(
        &self,
        value_or_uuid: &str,
        sighting_type: u8,
        tx: &dyn HttpJsonTransport,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        if sighting_type > MISP_SIGHTING_EXPIRATION {
            return Err(ConnectorError::GuardBlocked(format!(
                "Invalid MISP sighting type '{sighting_type}'; expected 0..=2."
            )));
        }
        let target = value_or_uuid.trim();
        if target.is_empty() || target.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "MISP sighting target must be non-empty without control chars.".into(),
            ));
        }
        let (base, key) = self.base_and_raw_key()?;
        let payload = if Uuid::parse_str(target).is_ok() {
            json!({"uuid": target, "type": sighting_type, "source": "SOCLens-Triage"})
        } else {
            json!({"values": [target], "type": sighting_type, "source": "SOCLens-Triage"})
        };
        let mut req = TransportRequest::post(format!("{base}/sightings/add"))
            .header("Authorization", key)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        req.body = Some(TransportBody::Json(payload));
        let body = self.exec_json(tx, req).await?;
        let sid = {
            let s = str_at(&body, "/id");
            if s.is_empty() {
                str_at(&body, "/Sighting/id")
            } else {
                s
            }
        };
        let (label, action) = match sighting_type {
            MISP_SIGHTING_POSITIVE => ("positive sighting", "add_sighting"),
            MISP_SIGHTING_FALSE_POSITIVE => {
                ("false-positive sighting", "add_false_positive_sighting")
            }
            _ => ("expiration sighting", "add_expiration_sighting"),
        };
        Ok(CloseoutWritebackResult {
            synced: true,
            message: self.scrub(&format!(
                "MISP recorded {label} (type={sighting_type}, id={sid})"
            )),
            upstream_action: action.into(),
        })
    }
}

fn str_at(val: &Value, ptr: &str) -> String {
    val.pointer(ptr)
        .and_then(|v| match v {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .unwrap_or_default()
}

pub fn parse_misp_event(ev: &Value, workspace_id: &str) -> AlertQueueItem {
    let (uuid, ev_id) = (str_at(ev, "/uuid"), str_at(ev, "/id"));
    let ext_id = if !uuid.is_empty() {
        uuid
    } else if !ev_id.is_empty() {
        ev_id.clone()
    } else {
        "misp-unknown".into()
    };
    let info = str_at(ev, "/info");
    let title = redact_secrets(if info.is_empty() {
        "MISP Threat Intelligence Event"
    } else {
        &info
    });
    let level = str_at(ev, "/threat_level_id");
    let severity = match level.as_str() {
        "1" => "high",
        "2" => "medium",
        "3" => "low",
        "4" => "info",
        _ => "medium",
    }
    .to_string();
    let org = redact_secrets(&str_at(ev, "/Orgc/name"));
    let tenant_id = if org.is_empty() {
        "global".into()
    } else {
        org.clone()
    };
    let ts_s = {
        let p = str_at(ev, "/publish_timestamp");
        if p.is_empty() {
            str_at(ev, "/timestamp")
        } else {
            p
        }
    };
    let occurred_at = ts_s
        .parse::<i64>()
        .ok()
        .and_then(|s| DateTime::from_timestamp(s, 0))
        .unwrap_or_else(Utc::now);
    let (mut entities, mut observables) = (Vec::new(), Vec::new());
    for a in ev
        .get("Attribute")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (val, kind) = (redact_secrets(&str_at(a, "/value")), str_at(a, "/type"));
        if !val.is_empty() {
            if !entities.iter().any(|e| e == &val) {
                entities.push(val.clone());
            }
            observables.push(NormalizedObservable {
                kind: if kind.is_empty() { "ioc".into() } else { kind },
                value: val,
                role: "indicator".into(),
                reputation: "malicious".into(),
                detail: str_at(a, "/category"),
            });
        }
    }
    let cnt = str_at(ev, "/attribute_count");
    let summary = redact_secrets(&format!(
        "MISP Event #{ev_id} ({title}) from {} — {} attribute(s)",
        if org.is_empty() { "unknown org" } else { &org },
        if cnt.is_empty() {
            observables.len().to_string()
        } else {
            cnt
        }
    ));
    let fingerprint = compute_alert_fingerprint(&AlertSource::Misp, &tenant_id, &[&ext_id, &title]);
    AlertQueueItem {
        id: format!("misp_{ext_id}"),
        workspace_id: workspace_id.to_string(),
        source: AlertSource::Misp,
        external_id: ext_id,
        title,
        severity,
        status: "new".into(),
        disposition: "undetermined".into(),
        assignee: crate::misp_notes::parse_misp_event_assignee(ev),
        tenant_id,
        entities,
        summary,
        notes: crate::misp_notes::parse_misp_event_notes(ev),
        raw_json: redact_json_value(ev),
        occurred_at,
        updated_at: Utc::now(),
        unread: true,
        source_label: "MISP".into(),
        source_category: "threat_intel".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "threat_intel".into(),
            email: None,
            endpoint: None,
            network: None,
            facts: vec![
                EvidenceFact {
                    label: "MISP Event ID".into(),
                    value: ev_id,
                    group: "threat_intel".into(),
                },
                EvidenceFact {
                    label: "Threat Level".into(),
                    value: level,
                    group: "threat_intel".into(),
                },
                EvidenceFact {
                    label: "Org".into(),
                    value: org,
                    group: "threat_intel".into(),
                },
            ],
            observables,
        }),
        fingerprint,
        ..AlertQueueItem::default()
    }
}
