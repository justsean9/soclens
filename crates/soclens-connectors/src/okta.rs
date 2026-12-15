//! Okta Management API v1 connector (SSWS/Bearer auth, System Log, Users, Sessions, Suspend).

use crate::email_util::{json_rfc3339_at, json_str_at, redact_json_value};
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::transport::{
    HttpJsonTransport, HttpMethod as M, ReqwestTransport, TransportRequest, TransportResponse,
};
use crate::user_directory::{normalize_and_dedup_users, IntegrationUserOption};
use crate::ConnectorError::{self, GuardBlocked as Guard, NotConfigured};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EvidenceFact, NetworkEvidence, NormalizedAlertEvidence,
    NormalizedObservable,
};
use std::fmt;
use uuid::Uuid;
use zeroize::Zeroize;

type Res<T> = Result<T, ConnectorError>;
type Tx<'a> = &'a dyn HttpJsonTransport;

fn d_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OktaConfig {
    #[serde(default)]
    pub domain_url: String,
    #[serde(default)]
    pub api_token: String,
    #[serde(default = "d_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for OktaConfig {
    fn default() -> Self {
        Self {
            domain_url: String::new(),
            api_token: String::new(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for OktaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tok = if self.api_token.is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        f.debug_struct("OktaConfig")
            .field("domain_url", &self.domain_url)
            .field("api_token", &tok)
            .field("verify_ssl", &self.verify_ssl)
            .finish()
    }
}

impl Drop for OktaConfig {
    fn drop(&mut self) {
        self.api_token.zeroize();
    }
}

impl OktaConfig {
    pub fn has_credentials(&self) -> bool {
        !self.domain_url.trim().is_empty() && !self.api_token.trim().is_empty()
    }
    pub fn resolved_base_url(&self) -> Res<String> {
        let trimmed = self.domain_url.trim().trim_end_matches('/');
        let parsed = validate_outbound_url(trimmed)?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(Guard("Okta URL embeds credentials.".into()));
        }
        Ok(trimmed.into())
    }
    pub fn auth_header(&self) -> Res<String> {
        if !self.has_credentials() {
            return Err(NotConfigured("Okta credentials missing.".into()));
        }
        let tok = self.api_token.trim();
        let low = tok.to_ascii_lowercase();
        Ok(if low.starts_with("bearer ") || low.starts_with("ssws ") {
            tok.into()
        } else {
            format!("SSWS {tok}")
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct OktaConnector {
    pub config: OktaConfig,
}

impl OktaConnector {
    pub fn new(config: OktaConfig) -> Self {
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
    async fn send(
        &self,
        m: M,
        p: &str,
        q: Vec<(String, String)>,
        tx: Tx<'_>,
    ) -> Res<TransportResponse> {
        let (auth, base) = (self.config.auth_header()?, self.config.resolved_base_url()?);
        let mut req = TransportRequest::new(m, format!("{base}{p}"))
            .header("Authorization", auth)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        req.query = q;
        tx.execute(req)
            .await
            .and_then(TransportResponse::ensure_success)
            .map_err(|e| self.scrub(e))
    }
    async fn send_json(&self, m: M, p: &str, q: Vec<(String, String)>, tx: Tx<'_>) -> Res<Value> {
        self.send(m, p, q, tx)
            .await?
            .json()
            .map_err(|e| self.scrub(e))
    }
    fn scrub(&self, err: ConnectorError) -> ConnectorError {
        let tok = self.config.api_token.trim();
        let cln = |s: String| {
            let m = (tok.len() >= 4).then(|| s.replace(tok, "[REDACTED]"));
            redact_secrets(&m.unwrap_or(s))
        };
        match err {
            ConnectorError::Http(m) => ConnectorError::Http(cln(m)),
            ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
                status,
                detail: cln(detail),
            },
            other => other,
        }
    }
    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.transport())
            .await
    }
    pub async fn check_connection_with_transport(&self, tx: Tx<'_>) -> Res<String> {
        let q = vec![("limit".into(), "1".into())];
        if !self
            .send_json(M::Get, "/api/v1/users", q, tx)
            .await?
            .is_array()
        {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "Okta users payload invalid.".into(),
            });
        }
        Ok(format!(
            "Okta connected ({})",
            redact_secrets(&self.config.resolved_base_url()?)
        ))
    }
    pub async fn search_logs(&self, filter_or_q: &str, limit: usize) -> Res<Value> {
        self.search_logs_with_transport(filter_or_q, limit, &self.transport())
            .await
    }
    pub async fn search_logs_with_transport(
        &self,
        filter_or_q: &str,
        limit: usize,
        tx: Tx<'_>,
    ) -> Res<Value> {
        let mut q = vec![
            ("limit".into(), limit.clamp(1, 1000).to_string()),
            ("sortOrder".into(), "DESCENDING".into()),
        ];
        let term = filter_or_q.trim();
        if !term.is_empty() {
            let k = if is_scim_filter(term) { "filter" } else { "q" };
            q.push((k.into(), term.into()));
        }
        let resp = self.send(M::Get, "/api/v1/logs", q, tx).await?;
        let next = resp
            .headers
            .get("link")
            .and_then(|h| extract_next_link(h))
            .map(|u| redact_secrets(&u));
        let body = resp.json().map_err(|e| self.scrub(e))?;
        let events: Vec<Value> = body
            .as_array()
            .map(|a| a.iter().map(redact_json_value).collect())
            .unwrap_or_default();
        Ok(json!({ "events": events, "count": events.len(), "next_link": next }))
    }
    pub async fn fetch_security_logs(&self, ws: &str, limit: usize) -> Res<Vec<AlertQueueItem>> {
        self.fetch_security_logs_with_transport(ws, limit, &self.transport())
            .await
    }
    pub async fn fetch_security_logs_with_transport(
        &self,
        ws: &str,
        limit: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<AlertQueueItem>> {
        let q = vec![
            ("limit".into(), limit.clamp(1, 1000).to_string()),
            ("sortOrder".into(), "DESCENDING".into()),
        ];
        let body = self.send_json(M::Get, "/api/v1/logs", q, tx).await?;
        let rows = body.as_array().cloned().unwrap_or_default();
        Ok(rows
            .iter()
            .filter(|r| is_security_relevant_log(r))
            .map(|r| parse_okta_log_to_alert(r, ws))
            .collect())
    }
    pub async fn get_user(&self, id: &str) -> Res<Value> {
        self.get_user_with_transport(id, &self.transport()).await
    }
    pub async fn get_user_with_transport(&self, id: &str, tx: Tx<'_>) -> Res<Value> {
        let path = format!("/api/v1/users/{}", validate_and_encode_path_segment(id)?);
        Ok(redact_json_value(
            &self.send_json(M::Get, &path, vec![], tx).await?,
        ))
    }
    pub async fn revoke_user_sessions(&self, uid: &str) -> Res<CloseoutWritebackResult> {
        self.revoke_user_sessions_with_transport(uid, &self.transport())
            .await
    }
    pub async fn revoke_user_sessions_with_transport(
        &self,
        uid: &str,
        tx: Tx<'_>,
    ) -> Res<CloseoutWritebackResult> {
        let path = format!(
            "/api/v1/users/{}/sessions",
            validate_and_encode_path_segment(uid)?
        );
        let q = vec![("oauthTokens".into(), "true".into())];
        // Okta returns 204 No Content with an empty body — do NOT parse JSON.
        self.send(M::Delete, &path, q, tx).await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Revoked Okta sessions and OAuth tokens for {}.", uid.trim()),
            upstream_action: "revoke_sessions".into(),
        })
    }
    pub async fn suspend_user(&self, uid: &str) -> Res<CloseoutWritebackResult> {
        self.suspend_user_with_transport(uid, &self.transport())
            .await
    }
    pub async fn suspend_user_with_transport(
        &self,
        uid: &str,
        tx: Tx<'_>,
    ) -> Res<CloseoutWritebackResult> {
        let path = format!(
            "/api/v1/users/{}/lifecycle/suspend",
            validate_and_encode_path_segment(uid)?
        );
        self.send(M::Post, &path, vec![], tx).await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Suspended Okta user {}.", uid.trim()),
            upstream_action: "suspend_user".into(),
        })
    }
    pub async fn writeback_closeout(
        &self,
        act: &str,
        uid: Option<&str>,
        note: &str,
    ) -> Res<CloseoutWritebackResult> {
        self.writeback_closeout_with_transport(act, uid, note, &self.transport())
            .await
    }
    pub async fn writeback_closeout_with_transport(
        &self,
        act: &str,
        uid: Option<&str>,
        note: &str,
        tx: Tx<'_>,
    ) -> Res<CloseoutWritebackResult> {
        let norm = act.trim().to_ascii_lowercase();
        let need_uid = || {
            uid.map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Guard(format!("Okta {norm} requires user_id.")))
        };
        match norm.as_str() {
            "revoke_sessions" => {
                self.revoke_user_sessions_with_transport(need_uid()?, tx)
                    .await
            }
            "suspend_user" => self.suspend_user_with_transport(need_uid()?, tx).await,
            "close_true_positive" | "close_false_positive" => {
                let tail = if note.trim().is_empty() {
                    String::new()
                } else {
                    format!(" ({})", redact_secrets(note.trim()))
                };
                Ok(CloseoutWritebackResult {
                    synced: false,
                    message: format!("Okta log closed locally via '{norm}'{tail}."),
                    upstream_action: "local_closeout".into(),
                })
            }
            other => Err(Guard(format!("Unsupported Okta action '{other}'."))),
        }
    }
    pub async fn list_users(&self) -> Res<Vec<IntegrationUserOption>> {
        self.list_users_with_transport(&self.transport()).await
    }
    pub async fn list_users_with_transport(&self, tx: Tx<'_>) -> Res<Vec<IntegrationUserOption>> {
        let q = vec![
            ("limit".into(), "200".into()),
            ("filter".into(), "status eq \"ACTIVE\"".into()),
        ];
        let body = self.send_json(M::Get, "/api/v1/users", q, tx).await?;
        let users = body
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                let uid = json_str_at(r, &["/id"]);
                let login = json_str_at(r, &["/profile/login"]);
                let email = json_str_at(r, &["/profile/email"]);
                let full = format!(
                    "{} {}",
                    json_str_at(r, &["/profile/firstName"]),
                    json_str_at(r, &["/profile/lastName"])
                )
                .trim()
                .to_string();
                let id = if !login.is_empty() {
                    login.clone()
                } else {
                    uid
                };
                let username = if !login.is_empty() { login } else { id.clone() };
                let display_name = if !full.is_empty() {
                    full
                } else {
                    username.clone()
                };
                IntegrationUserOption {
                    id,
                    username,
                    display_name,
                    email: (!email.is_empty()).then_some(email),
                    source: "okta".into(),
                }
            })
            .collect();
        Ok(normalize_and_dedup_users(users, 500))
    }
}

fn is_scim_filter(term: &str) -> bool {
    let low = term.to_ascii_lowercase();
    [" eq ", " ne ", " sw ", " co ", " gt ", " lt "]
        .iter()
        .any(|op| low.contains(op))
        || low.ends_with(" pr")
}
fn extract_next_link(link: &str) -> Option<String> {
    link.split(',').find_map(|p| {
        if !p.contains("rel=\"next\"") {
            return None;
        }
        let (l, r) = (p.find('<')?, p.find('>')?);
        (r > l + 1).then(|| p[l + 1..r].trim().into())
    })
}

/// Filter Okta System Log entries to security-relevant failure, warning, threat, or admin events.
pub fn is_security_relevant_log(row: &Value) -> bool {
    const PFX: &[&str] = &[
        "security.",
        "policy.",
        "system.api_token.",
        "user.lifecycle.",
        "user.mfa.",
        "user.account.",
        "group.privilege.",
        "application.lifecycle.",
    ];
    let out = json_str_at(row, &["/outcome/result"]).to_ascii_uppercase();
    let sev = json_str_at(row, &["/severity"]).to_ascii_uppercase();
    let et = json_str_at(row, &["/eventType"]).to_ascii_lowercase();
    matches!(out.as_str(), "FAILURE" | "DENY" | "CHALLENGE" | "UNKNOWN")
        || matches!(sev.as_str(), "WARN" | "ERROR")
        || PFX.iter().any(|p| et.starts_with(p))
}

pub fn parse_okta_log_to_alert(row: &Value, workspace_id: &str) -> AlertQueueItem {
    let raw_id = json_str_at(row, &["/uuid", "/transaction/id"]);
    let ext_id = if raw_id.is_empty() {
        format!("okta_{}", Uuid::new_v4().simple())
    } else {
        raw_id
    };
    let et = json_str_at(row, &["/eventType"]);
    let msg = redact_secrets(&json_str_at(row, &["/displayMessage"]));
    let out = json_str_at(row, &["/outcome/result"]);
    let reason = redact_secrets(&json_str_at(row, &["/outcome/reason"]));
    let actor = json_str_at(row, &["/actor/alternateId", "/actor/displayName"]);
    let actor_id = json_str_at(row, &["/actor/id"]);
    let ip = json_str_at(row, &["/client/ipAddress"]);
    let rsev = json_str_at(row, &["/severity"]).to_ascii_uppercase();
    let sev = if rsev == "ERROR" || et.starts_with("security.threat") {
        "critical"
    } else if rsev == "WARN" || matches!(out.as_str(), "FAILURE" | "DENY") {
        "high"
    } else if et.starts_with("user.lifecycle.") || et.starts_with("policy.") {
        "medium"
    } else {
        "low"
    };
    let title = if msg.is_empty() {
        format!("Okta Event: {et}")
    } else {
        format!("Okta: {msg}")
    };
    let rp = if reason.is_empty() {
        String::new()
    } else {
        format!(": {reason}")
    };
    let who = if actor.is_empty() { "unknown" } else { &actor };
    let sip = if ip.is_empty() { "n/a" } else { &ip };
    let summary = redact_secrets(&format!("{et} ({out}{rp}) actor={who} ip={sip}"));
    let (mut entities, mut observables) = (Vec::new(), Vec::new());
    for (k, role, v) in [
        ("email", "actor", &actor),
        ("user_id", "actor", &actor_id),
        ("ip", "client", &ip),
    ] {
        if !v.is_empty() && !entities.contains(v) {
            entities.push(v.clone());
            observables.push(NormalizedObservable {
                kind: k.into(),
                value: v.clone(),
                role: role.into(),
                reputation: "unknown".into(),
                detail: et.clone(),
            });
        }
    }
    let network = (!ip.is_empty()).then(|| NetworkEvidence {
        src_ip: ip,
        rule_name: et.clone(),
        ..Default::default()
    });
    let mk = |l: &str, v: String| EvidenceFact {
        label: l.into(),
        value: v,
        group: "identity".into(),
    };
    let facts = vec![
        mk("Event Type", et.clone()),
        mk("Outcome", out),
        mk("Actor", actor),
    ];
    let fp = compute_alert_fingerprint(&AlertSource::Okta, "global", &[&ext_id, &et]);
    let mut item = AlertQueueItem {
        id: format!("okta_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::Okta,
        external_id: ext_id,
        title: redact_secrets(&title),
        severity: sev.into(),
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at: json_rfc3339_at(row, &["/published"]),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "generic_kv".into(),
            network,
            facts,
            observables,
            ..Default::default()
        }),
        fingerprint: fp,
        ..AlertQueueItem::default()
    };
    item.ensure_defaults();
    item
}
