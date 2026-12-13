//! Cloudflare API v4 & GraphQL Analytics connector (`firewallEventsAdaptive`, IP Access Rules).

mod parser;

pub use parser::parse_cloudflare_event_to_alert;

use crate::containment_guard::{is_forbidden_invisible_unicode, validate_containment_ip};
use crate::email_util::json_str_at;
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::CloseoutWritebackResult;
use crate::transport::{
    HttpJsonTransport, HttpMethod as M, ReqwestTransport, TransportBody, TransportRequest,
};
use crate::ConnectorError::{self, GuardBlocked as Guard, NotConfigured};
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertQueueItem;
use std::fmt;
use zeroize::Zeroize;

type Res<T> = Result<T, ConnectorError>;
type Tx<'a> = &'a dyn HttpJsonTransport;

const DEFAULT_CF_BASE: &str = "https://api.cloudflare.com/client/v4";
const VALID_MODES: &str = "block,challenge,whitelist,js_challenge,managed_challenge";
const Q_FW_EVENTS: &str = "query ListFirewallEvents($zoneTag: String, $filter: FirewallEventsAdaptiveFilter_InputObject, $limit: Int!) { viewer { zones(filter: { zoneTag: $zoneTag }) { firewallEventsAdaptive(filter: $filter, limit: $limit, orderBy: [datetime_DESC]) { rayName datetime action source ruleId rulesetId description clientIP clientAsn clientASNDescription clientCountryName clientRequestHTTPHost clientRequestHTTPMethodName clientRequestPath clientRequestQuery clientRequestHTTPProtocol userAgent edgeResponseStatus originResponseStatus edgeColoName } } } }";

fn d_true() -> bool {
    true
}
fn d_base() -> String {
    DEFAULT_CF_BASE.into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareIpAccessRuleResult {
    pub rule_id: String,
    pub ip: String,
    pub mode: String,
    pub writeback: CloseoutWritebackResult,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CloudflareConfig {
    #[serde(default)]
    pub api_token: String,
    #[serde(default)]
    pub zone_id: String,
    #[serde(default)]
    pub account_id: String,
    #[serde(default = "d_base")]
    pub api_base_url: String,
    #[serde(default = "d_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for CloudflareConfig {
    fn default() -> Self {
        Self {
            api_token: String::new(),
            zone_id: String::new(),
            account_id: String::new(),
            api_base_url: DEFAULT_CF_BASE.into(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for CloudflareConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tok = if self.api_token.is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        f.debug_struct("CloudflareConfig")
            .field("api_token", &tok)
            .field("zone_id", &self.zone_id)
            .field("account_id", &self.account_id)
            .field("api_base_url", &self.api_base_url)
            .field("verify_ssl", &self.verify_ssl)
            .finish()
    }
}

impl Drop for CloudflareConfig {
    fn drop(&mut self) {
        self.api_token.zeroize();
    }
}

impl CloudflareConfig {
    pub fn has_credentials(&self) -> bool {
        !self.api_token.trim().is_empty()
    }
    pub fn resolved_base_url(&self) -> Res<String> {
        let raw = self.api_base_url.trim();
        let trimmed = if raw.is_empty() { DEFAULT_CF_BASE } else { raw }.trim_end_matches('/');
        let parsed = validate_outbound_url(trimmed)?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(Guard("Cloudflare URL embeds credentials.".into()));
        }
        Ok(trimmed.into())
    }
}

#[derive(Debug, Clone, Default)]
pub struct CloudflareConnector {
    pub config: CloudflareConfig,
}

impl CloudflareConnector {
    pub fn new(config: CloudflareConfig) -> Self {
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
    async fn cf_json(&self, m: M, path: &str, body: Option<Value>, tx: Tx<'_>) -> Res<Value> {
        if !self.config.has_credentials() {
            return Err(NotConfigured("Cloudflare api_token required.".into()));
        }
        let base = self.config.resolved_base_url()?;
        let mut r = TransportRequest::new(m, format!("{base}{path}"))
            .header(
                "Authorization",
                format!("Bearer {}", self.config.api_token.trim()),
            )
            .header("Accept", "application/json");
        if let Some(p) = body {
            r = r.header("Content-Type", "application/json");
            r.body = Some(TransportBody::Json(p));
        }
        let resp = tx
            .execute(r)
            .await
            .and_then(|x| x.ensure_success())
            .map_err(|e| self.scrub(e))?;
        let val = resp.json().map_err(|e| self.scrub(e))?;
        check_cf_errors(&val)?;
        Ok(val)
    }
    fn access_rules_base_path(&self) -> Res<String> {
        if !self.config.zone_id.trim().is_empty() {
            Ok(format!(
                "/zones/{}/firewall/access_rules/rules",
                validate_and_encode_path_segment(&self.config.zone_id)?
            ))
        } else if !self.config.account_id.trim().is_empty() {
            Ok(format!(
                "/accounts/{}/firewall/access_rules/rules",
                validate_and_encode_path_segment(&self.config.account_id)?
            ))
        } else {
            Err(NotConfigured(
                "Cloudflare zone_id or account_id required.".into(),
            ))
        }
    }
    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.transport())
            .await
    }
    pub async fn check_connection_with_transport(&self, tx: Tx<'_>) -> Res<String> {
        let body = self
            .cf_json(M::Get, "/user/tokens/verify", None, tx)
            .await?;
        let st = json_str_at(&body, &["/result/status"]);
        if !st.eq_ignore_ascii_case("active") {
            let lbl = if st.is_empty() { "unknown" } else { &st };
            let detail = redact_secrets(&format!("Cloudflare token inactive (status: '{lbl}')."));
            return Err(ConnectorError::Upstream {
                status: 401,
                detail,
            });
        }
        Ok(format!("Cloudflare token verified (status: {st})"))
    }
    pub async fn list_security_events(&self, limit: usize) -> Res<Value> {
        self.list_security_events_with_transport(limit, &self.transport())
            .await
    }
    pub async fn list_security_events_with_transport(
        &self,
        limit: usize,
        tx: Tx<'_>,
    ) -> Res<Value> {
        let zone = self.config.zone_id.trim();
        if zone.is_empty() {
            return Err(NotConfigured("Cloudflare zone_id required.".into()));
        }
        validate_and_encode_path_segment(zone)?;
        let now = Utc::now();
        let filter = json!({
            "datetime_geq": (now - ChronoDuration::hours(24)).to_rfc3339(),
            "datetime_leq": now.to_rfc3339(),
        });
        let payload = json!({
            "query": Q_FW_EVENTS,
            "variables": { "zoneTag": zone, "limit": limit.clamp(1, 1000), "filter": filter }
        });
        let body = self.cf_json(M::Post, "/graphql", Some(payload), tx).await?;
        let events: Vec<Value> = body
            .pointer("/data/viewer/zones/0/firewallEventsAdaptive")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(crate::email_util::redact_json_value).collect())
            .unwrap_or_default();
        Ok(json!({ "zone_id": zone, "events": events, "count": events.len() }))
    }
    pub async fn fetch_security_events(&self, ws: &str, limit: usize) -> Res<Vec<AlertQueueItem>> {
        self.fetch_security_events_with_transport(ws, limit, &self.transport())
            .await
    }
    pub async fn fetch_security_events_with_transport(
        &self,
        ws: &str,
        limit: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<AlertQueueItem>> {
        let data = self.list_security_events_with_transport(limit, tx).await?;
        let rows = data["events"].as_array().cloned().unwrap_or_default();
        Ok(rows
            .iter()
            .map(|r| parse_cloudflare_event_to_alert(r, ws, &self.config.zone_id))
            .collect())
    }
    pub async fn create_ip_access_rule(
        &self,
        ip: &str,
        mode: &str,
        notes: &str,
    ) -> Res<CloseoutWritebackResult> {
        self.create_ip_access_rule_with_transport(ip, mode, notes, &self.transport())
            .await
    }
    pub async fn create_ip_access_rule_with_transport(
        &self,
        ip: &str,
        mode: &str,
        notes: &str,
        tx: Tx<'_>,
    ) -> Res<CloseoutWritebackResult> {
        self.create_ip_access_rule_with_guard_and_transport(ip, mode, notes, &[], tx)
            .await
            .map(|r| r.writeback)
    }
    pub async fn create_ip_access_rule_with_guard(
        &self,
        ip: &str,
        mode: &str,
        notes: &str,
        protected_cidrs: &[String],
    ) -> Res<CloudflareIpAccessRuleResult> {
        self.create_ip_access_rule_with_guard_and_transport(
            ip,
            mode,
            notes,
            protected_cidrs,
            &self.transport(),
        )
        .await
    }
    pub async fn create_ip_access_rule_with_guard_and_transport(
        &self,
        ip: &str,
        mode: &str,
        notes: &str,
        protected_cidrs: &[String],
        tx: Tx<'_>,
    ) -> Res<CloudflareIpAccessRuleResult> {
        let mode_s = validate_ip_access_mode(mode)?;
        let clean_ip = validate_containment_ip(ip, protected_cidrs)?;
        let path = self.access_rules_base_path()?;
        let n = redact_secrets(notes.trim());
        let body = json!({
            "mode": mode_s,
            "configuration": { "target": "ip", "value": clean_ip },
            "notes": if n.is_empty() { "SOCLens IP Access Rule".into() } else { n },
        });
        let resp = self.cf_json(M::Post, &path, Some(body), tx).await?;
        let rule_id = json_str_at(&resp, &["/result/id"]);
        let tail = if rule_id.is_empty() {
            String::new()
        } else {
            format!(" (rule_id={rule_id})")
        };
        let writeback = CloseoutWritebackResult {
            synced: true,
            message: format!("Cloudflare IP Access Rule ({mode_s}) created for {clean_ip}{tail}."),
            upstream_action: format!("ip_access_rule:{mode_s}"),
        };
        Ok(CloudflareIpAccessRuleResult {
            rule_id,
            ip: clean_ip,
            mode: mode_s.to_string(),
            writeback,
        })
    }
    pub async fn delete_ip_access_rule(&self, rule_id: &str) -> Res<CloseoutWritebackResult> {
        self.delete_ip_access_rule_with_transport(rule_id, &self.transport())
            .await
    }
    pub async fn delete_ip_access_rule_with_transport(
        &self,
        rule_id: &str,
        tx: Tx<'_>,
    ) -> Res<CloseoutWritebackResult> {
        if rule_id.chars().any(is_forbidden_invisible_unicode) {
            return Err(Guard(
                "Cloudflare rule_id contains forbidden Unicode characters.".into(),
            ));
        }
        let enc_id = validate_and_encode_path_segment(rule_id)?;
        let base_path = self.access_rules_base_path()?;
        let path = format!("{base_path}/{enc_id}");
        let resp = self.cf_json(M::Delete, &path, None, tx).await?;
        let deleted_id = {
            let r = json_str_at(&resp, &["/result/id"]);
            if r.is_empty() {
                enc_id
            } else {
                redact_secrets(&r)
            }
        };
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Cloudflare IP Access Rule '{deleted_id}' deleted."),
            upstream_action: "ip_access_rule:delete".into(),
        })
    }
    pub async fn writeback_closeout(
        &self,
        act: &str,
        ip: Option<&str>,
        note: &str,
    ) -> Res<CloseoutWritebackResult> {
        self.writeback_closeout_with_transport(act, ip, note, &self.transport())
            .await
    }
    pub async fn writeback_closeout_with_transport(
        &self,
        act: &str,
        ip: Option<&str>,
        note: &str,
        tx: Tx<'_>,
    ) -> Res<CloseoutWritebackResult> {
        let norm = act.trim().to_ascii_lowercase();
        match norm.as_str() {
            "block_ip" => {
                let t = ip
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Guard("Cloudflare block_ip requires IP.".into()))?;
                self.create_ip_access_rule_with_transport(t, "block", note, tx)
                    .await
            }
            "close_true_positive" | "close_false_positive" => Ok(CloseoutWritebackResult {
                synced: false,
                message: format!("Cloudflare event closed locally via '{norm}'."),
                upstream_action: "local_closeout".into(),
            }),
            other => Err(Guard(format!("Unsupported Cloudflare action '{other}'."))),
        }
    }
}

fn check_cf_errors(body: &Value) -> Res<()> {
    let failed = body.get("success").and_then(Value::as_bool) == Some(false);
    let errs = body.get("errors").and_then(Value::as_array);
    if failed || errs.is_some_and(|a| !a.is_empty()) {
        let parts: Vec<String> = errs
            .into_iter()
            .flatten()
            .map(|e| {
                e["message"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| e.to_string())
            })
            .collect();
        let detail = if parts.is_empty() {
            "Cloudflare API error.".into()
        } else {
            redact_secrets(&parts.join("; "))
        };
        return Err(ConnectorError::Upstream {
            status: 422,
            detail,
        });
    }
    Ok(())
}

/// Strictly validate Cloudflare IP Access Rule `mode` against the verified API v4 enum.
pub fn validate_ip_access_mode(mode: &str) -> Res<&'static str> {
    let norm = mode.trim().to_ascii_lowercase();
    VALID_MODES
        .split(',')
        .find(|&m| m == norm)
        .ok_or_else(|| Guard(format!("Unsupported Cloudflare mode '{norm}'.")))
}

/// Validate that a blocklist/access-rule target IP is a canonical, globally routable public IP.
pub fn validate_public_blocklist_ip(ip: &str) -> Res<String> {
    validate_containment_ip(ip, &[])
}
