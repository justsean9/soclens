//! Microsoft Sentinel connector (ARM SecurityInsights 2025-09-01 + Log Analytics read-only KQL).

use crate::email_util::{json_rfc3339_at, json_str_at, redact_json_value};
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
pub use crate::kql_guard::validate_readonly_kql;
use crate::ms_defender_xdr::acquire_entra_token;
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::tenable::{ev_fact, or_def, scrub_secret_err, scrub_secret_text};
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
};
use crate::ConnectorError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, NormalizedAlertEvidence};
use std::fmt;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const SENTINEL_API_VERSION: &str = "2025-09-01";
pub const DEFAULT_SENTINEL_AUTH_BASE_URL: &str = "https://login.microsoftonline.com";
pub const DEFAULT_SENTINEL_ARM_BASE_URL: &str = "https://management.azure.com";
pub const DEFAULT_SENTINEL_LOGS_BASE_URL: &str = "https://api.loganalytics.azure.com";
type Res<T> = Result<T, ConnectorError>;
fn guard(m: impl Into<String>) -> ConnectorError {
    ConnectorError::GuardBlocked(m.into())
}

fn def_arm() -> String {
    DEFAULT_SENTINEL_ARM_BASE_URL.into()
}
fn def_logs() -> String {
    DEFAULT_SENTINEL_LOGS_BASE_URL.into()
}
fn def_auth() -> String {
    DEFAULT_SENTINEL_AUTH_BASE_URL.into()
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MsSentinelConfig {
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub subscription_id: String,
    #[serde(default)]
    pub resource_group: String,
    #[serde(default)]
    pub workspace_name: String,
    #[serde(default)]
    pub workspace_id: String,
    #[serde(default = "def_arm")]
    pub arm_base_url: String,
    #[serde(default = "def_logs")]
    pub logs_base_url: String,
    #[serde(default = "def_auth")]
    pub auth_base_url: String,
    #[serde(default = "crate::tenable::default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for MsSentinelConfig {
    fn default() -> Self {
        Self {
            tenant_id: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            subscription_id: String::new(),
            resource_group: String::new(),
            workspace_name: String::new(),
            workspace_id: String::new(),
            arm_base_url: DEFAULT_SENTINEL_ARM_BASE_URL.into(),
            logs_base_url: DEFAULT_SENTINEL_LOGS_BASE_URL.into(),
            auth_base_url: DEFAULT_SENTINEL_AUTH_BASE_URL.into(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for MsSentinelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MsSentinelConfig {{ tenant_id: {:?}, workspace: {:?}, client_secret: \"[REDACTED]\", verify_ssl: {} }}",
            self.tenant_id, self.workspace_name, self.verify_ssl
        )
    }
}

impl MsSentinelConfig {
    pub fn has_credentials(&self) -> bool {
        [&self.tenant_id, &self.client_id, &self.client_secret]
            .iter()
            .all(|s| !s.trim().is_empty())
    }
    pub fn resolved_arm_base_url(&self) -> String {
        or_def(&self.arm_base_url, DEFAULT_SENTINEL_ARM_BASE_URL)
    }
    pub fn resolved_logs_base_url(&self) -> String {
        let u = or_def(&self.logs_base_url, DEFAULT_SENTINEL_LOGS_BASE_URL);
        u.strip_suffix("/v1").unwrap_or(&u).into()
    }
    pub fn derive_scope_from_base_url(base_url: &str) -> Res<String> {
        let p = validate_outbound_url(base_url)?;
        let h = p
            .host_str()
            .ok_or_else(|| guard("Sentinel URL missing host."))?;
        Ok(format!("https://{h}/.default"))
    }
}

#[derive(Debug, Clone, Default)]
pub struct MsSentinelConnector {
    pub config: MsSentinelConfig,
}

impl MsSentinelConnector {
    pub fn new(config: MsSentinelConfig) -> Self {
        Self { config }
    }

    fn tx(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            ..ReqwestTransport::default()
        }
    }

    async fn send_json(&self, req: TransportRequest, tx: &dyn HttpJsonTransport) -> Res<Value> {
        let sec = &self.config.client_secret;
        let r = tx.execute(req).await.and_then(|r| r.ensure_success());
        r.and_then(|r| r.json())
            .map_err(|e| scrub_secret_err(e, sec))
    }

    fn arm_prefix(&self) -> Res<String> {
        let c = &self.config;
        let parts = [
            c.subscription_id.trim(),
            c.resource_group.trim(),
            c.workspace_name.trim(),
        ];
        if parts.iter().any(|s| s.is_empty()) {
            return Err(ConnectorError::NotConfigured(
                "Sentinel ARM identifiers required.".into(),
            ));
        }
        let base = c.resolved_arm_base_url();
        validate_outbound_url(&base)?;
        let sub = validate_and_encode_path_segment(parts[0])?;
        let rg = validate_and_encode_path_segment(parts[1])?;
        let ws = validate_and_encode_path_segment(parts[2])?;
        Ok(format!(
            "{base}/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{ws}/providers/Microsoft.SecurityInsights"
        ))
    }

    async fn token(&self, scope: &str, tx: &dyn HttpJsonTransport) -> Res<Zeroizing<String>> {
        let c = &self.config;
        let creds = (
            c.tenant_id.as_str(),
            c.client_id.as_str(),
            c.client_secret.as_str(),
        );
        acquire_entra_token(&c.auth_base_url, creds, scope, tx).await
    }

    fn arm_req(m: HttpMethod, url: String, tok: &str, body: Option<Value>) -> TransportRequest {
        let mut req = TransportRequest::new(m, url)
            .header("Authorization", format!("Bearer {tok}"))
            .header("Accept", "application/json");
        req.query
            .push(("api-version".into(), SENTINEL_API_VERSION.into()));
        req.body = body.map(TransportBody::Json);
        req
    }

    async fn arm_ctx(&self, tx: &dyn HttpJsonTransport) -> Res<(String, Zeroizing<String>)> {
        let prefix = self.arm_prefix()?;
        let scope =
            MsSentinelConfig::derive_scope_from_base_url(&self.config.resolved_arm_base_url())?;
        Ok((prefix, self.token(&scope, tx).await?))
    }

    async fn arm_list_incidents(
        &self,
        top: usize,
        order: bool,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Value> {
        let (prefix, tok) = self.arm_ctx(tx).await?;
        let mut req = Self::arm_req(HttpMethod::Get, format!("{prefix}/incidents"), &tok, None);
        req.query
            .push(("$top".into(), top.clamp(1, 200).to_string()));
        if order {
            req.query
                .push(("$orderby".into(), "properties/createdTimeUtc desc".into()));
        }
        self.send_json(req, tx).await
    }

    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.tx()).await
    }

    pub async fn check_connection_with_transport(&self, tx: &dyn HttpJsonTransport) -> Res<String> {
        let _ = self.arm_list_incidents(1, false, tx).await?;
        Ok(format!(
            "Microsoft Sentinel connected ({})",
            self.config.workspace_name.trim()
        ))
    }

    pub async fn fetch_incidents(&self, ws_id: &str, limit: usize) -> Res<Vec<AlertQueueItem>> {
        self.fetch_incidents_with_transport(ws_id, limit, &self.tx())
            .await
    }

    pub async fn fetch_incidents_with_transport(
        &self,
        ws_id: &str,
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<AlertQueueItem>> {
        let json = self.arm_list_incidents(limit, true, tx).await?;
        let ws = &self.config.workspace_name;
        Ok(json
            .get("value")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|r| parse_sentinel_incident_row(r, ws_id, ws))
                    .collect()
            })
            .unwrap_or_default())
    }

    pub async fn update_incident_closeout(
        &self,
        id: &str,
        status: &str,
        cls: Option<&str>,
        reason: Option<&str>,
        comment: Option<&str>,
    ) -> Res<CloseoutWritebackResult> {
        self.update_incident_closeout_with_transport(id, status, cls, reason, comment, &self.tx())
            .await
    }

    pub async fn update_incident_closeout_with_transport(
        &self,
        id: &str,
        status: &str,
        cls: Option<&str>,
        reason: Option<&str>,
        comment: Option<&str>,
        tx: &dyn HttpJsonTransport,
    ) -> Res<CloseoutWritebackResult> {
        let enc_id = validate_and_encode_path_segment(id)?;
        let arm_status = match status.trim().to_ascii_lowercase().as_str() {
            "new" => "New",
            "active" | "in_progress" => "Active",
            "closed" | "resolved" => "Closed",
            other => return Err(guard(format!("Unsupported Sentinel status '{other}'."))),
        };
        let (prefix, tok) = self.arm_ctx(tx).await?;
        let url = format!("{prefix}/incidents/{enc_id}");
        let cur = self
            .send_json(Self::arm_req(HttpMethod::Get, url.clone(), &tok, None), tx)
            .await?;
        let mut props = cur
            .get("properties")
            .and_then(Value::as_object)
            .cloned()
            .ok_or_else(|| ConnectorError::Upstream {
                status: 502,
                detail: "Sentinel GET missing properties.".into(),
            })?;
        props.insert("status".into(), Value::String(arm_status.into()));
        const CLS: &str = "truepositive:TruePositive,falsepositive:FalsePositive,benignpositive:BenignPositive,undetermined:Undetermined,unknown:Undetermined";
        const RSN: &str = "suspiciousactivity:SuspiciousActivity,suspiciousbutexpected:SuspiciousButExpected,incorrectalertlogic:IncorrectAlertLogic,inaccuratedata:InaccurateData";
        for (k, v, tbl) in [
            ("classification", cls, CLS),
            ("classificationReason", reason, RSN),
        ] {
            if let Some(s) = v.map(str::trim).filter(|s| !s.is_empty()) {
                props.insert(k.into(), Value::String(map_arm_enum(k, s, tbl)?.into()));
            }
        }
        let sec = &self.config.client_secret;
        let note = comment
            .map(|c| scrub_secret_text(c.trim(), sec))
            .filter(|s| !s.is_empty());
        if let Some(c) = note.as_ref().filter(|_| arm_status == "Closed") {
            props.insert("classificationComment".into(), Value::String(c.clone()));
        }
        let mut put_body =
            serde_json::Map::from_iter([("properties".into(), Value::Object(props))]);
        if let Some(etag) = cur.get("etag").cloned() {
            put_body.insert("etag".into(), etag);
        }
        let put = Self::arm_req(HttpMethod::Put, url, &tok, Some(Value::Object(put_body)));
        let _ = self.send_json(put, tx).await?;
        if let Some(msg) = note {
            let c_url = format!("{prefix}/incidents/{enc_id}/comments/{}", Uuid::new_v4());
            let body = Some(json!({ "properties": { "message": msg } }));
            let _ = self
                .send_json(Self::arm_req(HttpMethod::Put, c_url, &tok, body), tx)
                .await?;
        }
        let msg = format!("Microsoft Sentinel incident '{enc_id}' updated to '{arm_status}'.");
        Ok(CloseoutWritebackResult {
            synced: true,
            message: msg,
            upstream_action: format!("sentinel:{arm_status}"),
        })
    }

    pub async fn query_kql_readonly(&self, kql: &str, timespan: Option<&str>) -> Res<Value> {
        self.query_kql_readonly_with_transport(kql, timespan, &self.tx())
            .await
    }

    pub async fn query_kql_readonly_with_transport(
        &self,
        kql: &str,
        timespan: Option<&str>,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Value> {
        let safe_kql = validate_readonly_kql(kql)?;
        if self.config.workspace_id.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Sentinel workspace_id GUID required.".into(),
            ));
        }
        let enc_ws_id = validate_and_encode_path_segment(&self.config.workspace_id)?;
        let logs_base = self.config.resolved_logs_base_url();
        let logs_scope = MsSentinelConfig::derive_scope_from_base_url(&logs_base)?;
        let tok = self.token(&logs_scope, tx).await?;
        let mut payload = serde_json::Map::from_iter([("query".into(), Value::String(safe_kql))]);
        if let Some(ts) = timespan.map(str::trim).filter(|s| !s.is_empty()) {
            if ts.chars().any(char::is_control) {
                return Err(guard("KQL timespan contains control characters."));
            }
            payload.insert("timespan".into(), Value::String(ts.into()));
        }
        let mut req =
            TransportRequest::post(format!("{logs_base}/v1/workspaces/{enc_ws_id}/query"))
                .header("Authorization", format!("Bearer {}", tok.as_str()))
                .header("Accept", "application/json")
                .header("Prefer", "wait=180");
        req.body = Some(TransportBody::Json(Value::Object(payload)));
        Ok(redact_json_value(&self.send_json(req, tx).await?))
    }
}

fn map_arm_enum<'a>(kind: &str, raw: &str, table: &'a str) -> Res<&'a str> {
    let key = raw.trim().to_ascii_lowercase().replace('_', "");
    table
        .split(',')
        .filter_map(|p| p.split_once(':'))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
        .ok_or_else(|| guard(format!("Unsupported Sentinel {kind} '{}'.", raw.trim())))
}

pub fn parse_sentinel_incident_row(row: &Value, ws_id: &str, sentinel_ws: &str) -> AlertQueueItem {
    let p = |ptrs: &[&str]| json_str_at(row, ptrs);
    let ext_id = or_def(&p(&["/name", "/id"]), "unknown");
    let tenant_id = or_def(sentinel_ws, "global");
    let title = redact_secrets(&or_def(
        &p(&["/properties/title", "/title"]),
        &format!("Microsoft Sentinel Incident {ext_id}"),
    ));
    let sev = p(&["/properties/severity"]).to_ascii_lowercase();
    let severity = match sev.as_str() {
        "critical" | "high" | "low" => sev,
        "informational" => "info".into(),
        _ => "medium".into(),
    };
    let st = p(&["/properties/status"]).to_ascii_lowercase();
    let status = match st.as_str() {
        "closed" | "active" => st,
        _ => "new".into(),
    };
    let cls = p(&["/properties/classification"]);
    let disposition = match cls.to_ascii_lowercase().as_str() {
        "truepositive" => "true_positive",
        "falsepositive" => "false_positive",
        "benignpositive" => "benign_positive",
        _ => "undetermined",
    }
    .into();
    let fp = compute_alert_fingerprint(
        &AlertSource::MicrosoftSentinel,
        &tenant_id,
        &[&ext_id, &title],
    );
    let owner_ptrs = [
        "/properties/owner/email",
        "/properties/owner/userPrincipalName",
        "/properties/owner/name",
    ];
    let ts_ptrs = [
        "/properties/createdTimeUtc",
        "/properties/firstActivityTimeUtc",
    ];
    AlertQueueItem {
        id: format!("sentinel_{ext_id}"),
        workspace_id: ws_id.into(),
        source: AlertSource::MicrosoftSentinel,
        external_id: ext_id,
        title,
        severity,
        status,
        disposition,
        assignee: p(&owner_ptrs),
        tenant_id: tenant_id.clone(),
        summary: redact_secrets(&p(&["/properties/description"])),
        raw_json: redact_json_value(row),
        occurred_at: json_rfc3339_at(row, &ts_ptrs),
        updated_at: Utc::now(),
        source_label: "Microsoft Sentinel".into(),
        source_category: "siem".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "siem_notable".into(),
            facts: vec![
                ev_fact("Workspace", tenant_id, "overview"),
                ev_fact("ETag", p(&["/etag"]), "siem"),
                ev_fact("Classification", cls, "triage"),
            ],
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}
