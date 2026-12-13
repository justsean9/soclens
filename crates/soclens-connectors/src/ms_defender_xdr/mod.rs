//! Microsoft Defender XDR connector (two-plane Entra OAuth2: Graph Security + MDE Isolation
//! plus Graph Beta Tenant Allow/Block List email threat submission).

mod email_threats;
mod parser;

pub use email_threats::EmailThreatBlockResult;
pub use parser::parse_defender_incident_row;

use crate::email_util::redact_json_value;
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::CloseoutWritebackResult;
use crate::tenable::{or_def, scrub_secret_err, scrub_secret_text, scrub_secrets_err};
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
    TransportResponse,
};
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::AlertQueueItem;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DEFAULT_ENTRA_AUTH_BASE_URL: &str = "https://login.microsoftonline.com";
pub const DEFAULT_GRAPH_BASE_URL: &str = "https://graph.microsoft.com";
pub const DEFAULT_MDE_BASE_URL: &str = "https://api.security.microsoft.com";
pub const GRAPH_OAUTH_SCOPE: &str = "https://graph.microsoft.com/.default";
pub const DEFAULT_MDE_OAUTH_SCOPE: &str = "https://api.securitycenter.microsoft.com/.default";

pub(super) type Res<T> = Result<T, ConnectorError>;

pub(super) fn guard(m: impl Into<String>) -> ConnectorError {
    ConnectorError::GuardBlocked(m.into())
}

pub(crate) async fn acquire_entra_token(
    auth_base_raw: &str,
    creds: (&str, &str, &str),
    scope: &str,
    tx: &dyn HttpJsonTransport,
) -> Res<Zeroizing<String>> {
    let (tenant, cid, secret) = creds;
    if tenant.trim().is_empty() || cid.trim().is_empty() || secret.trim().is_empty() {
        return Err(ConnectorError::NotConfigured(
            "Entra tenant/client credentials required.".into(),
        ));
    }
    let enc_tenant = validate_and_encode_path_segment(tenant)?;
    let auth_base = or_def(auth_base_raw, DEFAULT_ENTRA_AUTH_BASE_URL);
    validate_outbound_url(&auth_base)?;
    let mut req = TransportRequest::post(format!("{auth_base}/{enc_tenant}/oauth2/v2.0/token"))
        .header("Accept", "application/json");
    req.body = Some(TransportBody::Form(vec![
        ("grant_type".into(), "client_credentials".into()),
        ("client_id".into(), cid.trim().into()),
        ("client_secret".into(), secret.trim().into()),
        ("scope".into(), scope.trim().into()),
    ]));
    let json = tx
        .execute(req)
        .await
        .and_then(|r| r.ensure_success())
        .and_then(|r| r.json());
    let json = json.map_err(|e| scrub_secret_err(e, secret))?;
    let tok = json
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ConnectorError::Upstream {
            status: 502,
            detail: "Entra OAuth2 missing access_token.".into(),
        })?;
    Ok(Zeroizing::new(tok.to_string()))
}

fn def_graph() -> String {
    DEFAULT_GRAPH_BASE_URL.into()
}
fn def_mde() -> String {
    DEFAULT_MDE_BASE_URL.into()
}
fn def_mde_scope() -> String {
    DEFAULT_MDE_OAUTH_SCOPE.into()
}
fn def_entra() -> String {
    DEFAULT_ENTRA_AUTH_BASE_URL.into()
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MsDefenderXdrConfig {
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "def_graph")]
    pub graph_base_url: String,
    #[serde(default = "def_mde")]
    pub mde_base_url: String,
    #[serde(default = "def_mde_scope")]
    pub mde_scope: String,
    #[serde(default = "def_entra")]
    pub auth_base_url: String,
    #[serde(default = "crate::tenable::default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for MsDefenderXdrConfig {
    fn default() -> Self {
        Self {
            tenant_id: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            graph_base_url: DEFAULT_GRAPH_BASE_URL.into(),
            mde_base_url: DEFAULT_MDE_BASE_URL.into(),
            mde_scope: DEFAULT_MDE_OAUTH_SCOPE.into(),
            auth_base_url: DEFAULT_ENTRA_AUTH_BASE_URL.into(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for MsDefenderXdrConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MsDefenderXdrConfig {{ tenant_id: {:?}, client_id: {:?}, client_secret: \"[REDACTED]\", verify_ssl: {} }}",
            self.tenant_id, self.client_id, self.verify_ssl
        )
    }
}

impl MsDefenderXdrConfig {
    pub fn has_credentials(&self) -> bool {
        [&self.tenant_id, &self.client_id, &self.client_secret]
            .iter()
            .all(|s| !s.trim().is_empty())
    }
    pub fn resolved_graph_base_url(&self) -> String {
        let u = or_def(&self.graph_base_url, DEFAULT_GRAPH_BASE_URL);
        let low = u.to_ascii_lowercase();
        let stripped = if low.ends_with("/v1.0") || low.ends_with("/beta") {
            &u[..u.len() - 5]
        } else {
            u.as_str()
        };
        stripped.trim_end_matches('/').to_string()
    }
    pub fn resolved_mde_base_url(&self) -> String {
        or_def(&self.mde_base_url, DEFAULT_MDE_BASE_URL)
    }
    pub fn resolved_mde_scope(&self) -> String {
        or_def(&self.mde_scope, DEFAULT_MDE_OAUTH_SCOPE)
    }
}

#[derive(Debug, Clone, Default)]
pub struct MsDefenderXdrConnector {
    pub config: MsDefenderXdrConfig,
}

impl MsDefenderXdrConnector {
    pub fn new(config: MsDefenderXdrConfig) -> Self {
        Self { config }
    }

    pub(super) fn tx(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            ..ReqwestTransport::default()
        }
    }

    pub(super) fn scrub_err_with_token(&self, err: ConnectorError, tok: &str) -> ConnectorError {
        scrub_secrets_err(err, &[self.config.client_secret.as_str(), tok])
    }

    pub(super) async fn send_ok_with_token(
        &self,
        req: TransportRequest,
        tok: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Res<TransportResponse> {
        tx.execute(req)
            .await
            .and_then(|r| r.ensure_success())
            .map_err(|e| self.scrub_err_with_token(e, tok))
    }

    pub(super) async fn token(
        &self,
        scope: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Zeroizing<String>> {
        let c = &self.config;
        let creds = (
            c.tenant_id.as_str(),
            c.client_id.as_str(),
            c.client_secret.as_str(),
        );
        acquire_entra_token(&c.auth_base_url, creds, scope, tx).await
    }

    pub(super) fn bearer(m: HttpMethod, url: String, tok: &str) -> TransportRequest {
        TransportRequest::new(m, url)
            .header("Authorization", format!("Bearer {tok}"))
            .header("Accept", "application/json")
    }

    async fn graph_incidents_raw(
        &self,
        top: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<(String, Value)> {
        let base = self.config.resolved_graph_base_url();
        validate_outbound_url(&base)?;
        let tok = self.token(GRAPH_OAUTH_SCOPE, tx).await?;
        let url = format!("{base}/v1.0/security/incidents");
        let mut req = Self::bearer(HttpMethod::Get, url, &tok);
        req.query
            .push(("$top".into(), top.clamp(1, 200).to_string()));
        req.query.push(("$expand".into(), "alerts".into()));
        let json = self
            .send_ok_with_token(req, &tok, tx)
            .await?
            .json()
            .map_err(|e| self.scrub_err_with_token(e, &tok))?;
        Ok((base, json))
    }

    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.tx()).await
    }

    pub async fn check_connection_with_transport(&self, tx: &dyn HttpJsonTransport) -> Res<String> {
        let (base, _) = self.graph_incidents_raw(1, tx).await?;
        Ok(format!("Microsoft Defender XDR connected ({base})"))
    }

    pub async fn list_incidents(&self, limit: usize) -> Res<Vec<Value>> {
        self.list_incidents_with_transport(limit, &self.tx()).await
    }

    pub async fn list_incidents_with_transport(
        &self,
        limit: usize,
        tx: &dyn HttpJsonTransport,
    ) -> Res<Vec<Value>> {
        let (_, json) = self.graph_incidents_raw(limit, tx).await?;
        let arr = json.get("value").and_then(Value::as_array);
        Ok(arr
            .map(|a| a.iter().map(redact_json_value).collect())
            .unwrap_or_default())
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
        let rows = self.list_incidents_with_transport(limit, tx).await?;
        let tid = &self.config.tenant_id;
        Ok(rows
            .iter()
            .map(|r| parse_defender_incident_row(r, ws_id, tid))
            .collect())
    }

    pub async fn update_incident(
        &self,
        id: &str,
        status: &str,
        cls: Option<&str>,
        det: Option<&str>,
        comment: Option<&str>,
    ) -> Res<CloseoutWritebackResult> {
        self.update_incident_with_transport(id, status, cls, det, comment, &self.tx())
            .await
    }

    pub async fn update_incident_with_transport(
        &self,
        id: &str,
        status: &str,
        cls: Option<&str>,
        det: Option<&str>,
        comment: Option<&str>,
        tx: &dyn HttpJsonTransport,
    ) -> Res<CloseoutWritebackResult> {
        let enc_id = validate_and_encode_path_segment(id)?;
        let g_status = match status.trim().to_ascii_lowercase().as_str() {
            "active" | "in_progress" | "new" => "active",
            "resolved" | "closed" => "resolved",
            "redirected" => "redirected",
            other => return Err(guard(format!("Unsupported Defender XDR status '{other}'."))),
        };
        let mut body =
            serde_json::Map::from_iter([("status".into(), Value::String(g_status.into()))]);
        if let Some(c) = cls.map(str::trim).filter(|s| !s.is_empty()) {
            body.insert(
                "classification".into(),
                Value::String(parser::map_classification(c)?.into()),
            );
        }
        if let Some(d) = det.map(str::trim).filter(|s| !s.is_empty()) {
            body.insert(
                "determination".into(),
                Value::String(parser::map_determination(d)?.into()),
            );
        }
        if let Some(c) = comment.map(str::trim).filter(|s| !s.is_empty()) {
            let note = scrub_secret_text(c, &self.config.client_secret);
            body.insert("resolvingComment".into(), Value::String(note));
        }
        let base = self.config.resolved_graph_base_url();
        validate_outbound_url(&base)?;
        let tok = self.token(GRAPH_OAUTH_SCOPE, tx).await?;
        let url = format!("{base}/v1.0/security/incidents/{enc_id}");
        let mut req = Self::bearer(HttpMethod::Patch, url, &tok);
        req.body = Some(TransportBody::Json(Value::Object(body)));
        let _ = self.send_ok_with_token(req, &tok, tx).await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Defender XDR incident '{enc_id}' updated to '{g_status}'."),
            upstream_action: format!("incident:{g_status}"),
        })
    }

    pub async fn isolate_machine(
        &self,
        id: &str,
        isolate: bool,
        comment: &str,
    ) -> Res<CloseoutWritebackResult> {
        self.isolate_machine_with_transport(id, isolate, comment, &self.tx())
            .await
    }

    pub async fn isolate_machine_with_transport(
        &self,
        id: &str,
        isolate: bool,
        comment: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Res<CloseoutWritebackResult> {
        let enc_id = validate_and_encode_path_segment(id)?;
        let clean = scrub_secret_text(comment.trim(), &self.config.client_secret);
        if clean.is_empty() {
            return Err(guard(
                "Defender MDE isolation/unisolation requires a non-empty comment.",
            ));
        }
        let mde_base = self.config.resolved_mde_base_url();
        validate_outbound_url(&mde_base)?;
        let tok = self.token(&self.config.resolved_mde_scope(), tx).await?;
        let (action, payload) = if isolate {
            (
                "isolate",
                json!({ "Comment": clean, "IsolationType": "Full" }),
            )
        } else {
            ("unisolate", json!({ "Comment": clean }))
        };
        let url = format!("{mde_base}/api/machines/{enc_id}/{action}");
        let mut req = Self::bearer(HttpMethod::Post, url, &tok);
        req.body = Some(TransportBody::Json(payload));
        let res = self.send_ok_with_token(req, &tok, tx).await?;
        let aid = res
            .json()
            .ok()
            .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string));
        let msg = match aid.filter(|s| !s.is_empty()) {
            Some(a) => format!("Defender MDE '{action}' queued for '{enc_id}' ({a})."),
            None => format!("Defender MDE '{action}' queued for '{enc_id}'."),
        };
        Ok(CloseoutWritebackResult {
            synced: true,
            message: msg,
            upstream_action: action.into(),
        })
    }
}
