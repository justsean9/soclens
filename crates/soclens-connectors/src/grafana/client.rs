//! Strictly read-only Grafana, Loki, and Prometheus/Mimir connector client.
//!
//! SECURITY INVARIANT: This module performs EXCLUSIVELY HTTP `GET` requests.
//! All mutating operations (annotations, Alertmanager silences) live in the
//! separate analyst-only `crate::grafana::writeback::GrafanaQueueWriteback`.

use super::dashboard::{build_grafana_dashboard_url, extract_dashboard_detail_with_scrubber};
use super::models::{
    GrafanaActiveAlert, GrafanaAlertRule, GrafanaAnnotation, GrafanaAuthMode, GrafanaConfig,
    GrafanaDashboardDetail, GrafanaDashboardSummary, GrafanaDatasource, GrafanaSilence,
};
use super::normalize::{
    alert_to_queue_item, parse_active_alert, parse_alert_rules, parse_annotations,
    parse_datasources, parse_silences,
};
use super::query_guard::validate_org_id;
use crate::email_util::redact_json_value;
use crate::http_client::validate_and_encode_path_segment;
use crate::transport::{HttpJsonTransport, HttpMethod, ReqwestTransport, TransportRequest};
use crate::user_directory::{normalize_and_dedup_users, IntegrationUserOption};
use crate::ConnectorError;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertQueueItem;

type Res<T> = Result<T, ConnectorError>;
type Tx<'a> = &'a dyn HttpJsonTransport;

pub(super) fn build_auth_header(cfg: &GrafanaConfig) -> Res<String> {
    match cfg.auth_mode {
        GrafanaAuthMode::Bearer => {
            let tok = cfg.api_token.trim();
            if tok.is_empty() {
                return Err(ConnectorError::NotConfigured(
                    "Grafana Bearer API token is not configured.".into(),
                ));
            }
            if tok.chars().any(char::is_control) {
                return Err(ConnectorError::GuardBlocked(
                    "Grafana API token contains invalid control characters.".into(),
                ));
            }
            Ok(format!("Bearer {tok}"))
        }
        GrafanaAuthMode::Basic => {
            let u = cfg.username.trim();
            let p = cfg.password.trim();
            if u.is_empty() || p.is_empty() {
                return Err(ConnectorError::NotConfigured(
                    "Grafana Basic auth username and password are required.".into(),
                ));
            }
            if u.chars().any(char::is_control) || p.chars().any(char::is_control) {
                return Err(ConnectorError::GuardBlocked(
                    "Grafana Basic credentials contain invalid control characters.".into(),
                ));
            }
            Ok(format!("Basic {}", BASE64.encode(format!("{u}:{p}"))))
        }
    }
}

pub(super) fn scrub_with_config(cfg: &GrafanaConfig, text: &str) -> String {
    let mut out = redact_secrets(text);
    for secret in [cfg.api_token.trim(), cfg.password.trim()] {
        if secret.len() >= 4 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    if !cfg.username.trim().is_empty() && !cfg.password.trim().is_empty() {
        let b64 = BASE64.encode(format!("{}:{}", cfg.username.trim(), cfg.password.trim()));
        if b64.len() >= 4 {
            out = out.replace(&b64, "[REDACTED]");
        }
    }
    out
}

pub(super) fn scrub_json_value(val: &Value, scrub: &dyn Fn(&str) -> String) -> Value {
    fn walk(v: &Value, scrub: &dyn Fn(&str) -> String, depth: usize) -> Value {
        if depth >= 32 {
            return Value::String(scrub(&v.to_string()));
        }
        match v {
            Value::String(s) => Value::String(scrub(s)),
            Value::Array(arr) => Value::Array(
                arr.iter()
                    .map(|item| walk(item, scrub, depth + 1))
                    .collect(),
            ),
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, val)| (k.clone(), walk(val, scrub, depth + 1)))
                    .collect(),
            ),
            _ => v.clone(),
        }
    }
    let redacted = redact_json_value(val);
    walk(&redacted, scrub, 0)
}

pub(super) fn map_scrubbed_err(cfg: &GrafanaConfig, err: ConnectorError) -> ConnectorError {
    match err {
        ConnectorError::Http(m) => ConnectorError::Http(scrub_with_config(cfg, &m)),
        ConnectorError::Upstream { status, detail } => ConnectorError::Upstream {
            status,
            detail: scrub_with_config(cfg, &detail),
        },
        ConnectorError::GuardBlocked(m) => ConnectorError::GuardBlocked(scrub_with_config(cfg, &m)),
        ConnectorError::NotConfigured(m) => {
            ConnectorError::NotConfigured(scrub_with_config(cfg, &m))
        }
    }
}

fn is_graceful_empty_status(err: &ConnectorError) -> bool {
    matches!(
        err,
        ConnectorError::Upstream {
            status: 403 | 404 | 405 | 501,
            ..
        }
    )
}

/// Strictly read-only Grafana/Loki/Prometheus client (HTTP `GET` only).
#[derive(Debug, Clone, Default)]
pub struct GrafanaClient {
    pub config: GrafanaConfig,
}

impl GrafanaClient {
    pub fn new(config: GrafanaConfig) -> Self {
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

    pub(super) fn scrub(&self, text: &str) -> String {
        scrub_with_config(&self.config, text)
    }

    pub(super) async fn get_json(
        &self,
        tx: Tx<'_>,
        url: String,
        query: Vec<(String, String)>,
        attach_grafana_auth: bool,
    ) -> Res<Value> {
        let mut req =
            TransportRequest::new(HttpMethod::Get, url).header("Accept", "application/json");
        if attach_grafana_auth {
            req = req.header("Authorization", build_auth_header(&self.config)?);
            if let Some(org) = validate_org_id(&self.config.org_id)? {
                req = req.header("X-Grafana-Org-Id", org);
            }
        } else if let Some(org) = validate_org_id(&self.config.org_id)? {
            req = req.header("X-Scope-OrgID", org);
        }
        req.query = query;
        let res = tx.execute(req).await.and_then(|r| r.ensure_success());
        res.and_then(|r| r.json())
            .map_err(|e| map_scrubbed_err(&self.config, e))
    }

    pub async fn check_connection(&self) -> Res<String> {
        self.check_connection_with_transport(&self.transport())
            .await
    }

    pub async fn check_connection_with_transport(&self, tx: Tx<'_>) -> Res<String> {
        let base = self.config.normalized_base_url()?;
        match self
            .get_json(tx, format!("{base}/api/org"), vec![], true)
            .await
        {
            Ok(val) => {
                let name = val
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("Grafana Org");
                let id = val
                    .get("id")
                    .and_then(Value::as_u64)
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "1".into());
                Ok(self.scrub(&format!("Grafana connected (org={name}, id={id})")))
            }
            Err(ConnectorError::Upstream { status: 404, .. }) => {
                let val = self
                    .get_json(tx, format!("{base}/api/user"), vec![], true)
                    .await?;
                let login = val
                    .get("login")
                    .or_else(|| val.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("user");
                Ok(self.scrub(&format!("Grafana connected (user={login})")))
            }
            Err(e) => Err(e),
        }
    }

    pub async fn get_org_name(&self) -> Res<String> {
        self.get_org_name_with_transport(&self.transport()).await
    }

    pub async fn get_org_name_with_transport(&self, tx: Tx<'_>) -> Res<String> {
        let base = self.config.normalized_base_url()?;
        let val = self
            .get_json(tx, format!("{base}/api/org"), vec![], true)
            .await?;
        let name = val
            .get("name")
            .and_then(Value::as_str)
            .map(|s| self.scrub(s.trim()))
            .unwrap_or_default();
        Ok(name)
    }

    pub async fn list_datasources(&self) -> Res<Vec<GrafanaDatasource>> {
        self.list_datasources_with_transport(&self.transport())
            .await
    }

    pub async fn list_datasources_with_transport(&self, tx: Tx<'_>) -> Res<Vec<GrafanaDatasource>> {
        let base = self.config.normalized_base_url()?;
        let val = self
            .get_json(tx, format!("{base}/api/datasources"), vec![], true)
            .await?;
        let scrub = |s: &str| self.scrub(s);
        Ok(parse_datasources(&val, &scrub))
    }

    pub async fn list_alerts_raw(&self, limit: usize) -> Res<Vec<GrafanaActiveAlert>> {
        self.list_alerts_raw_with_transport(limit, &self.transport())
            .await
    }

    pub async fn list_alerts_raw_with_transport(
        &self,
        limit: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<GrafanaActiveAlert>> {
        let base = self.config.normalized_base_url()?;
        let url = format!("{base}/api/alertmanager/grafana/api/v2/alerts");
        let val = match self.get_json(tx, url, vec![], true).await {
            Ok(v) => v,
            Err(e) if is_graceful_empty_status(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let cap = limit.clamp(1, 500);
        let scrub = |s: &str| self.scrub(s);
        Ok(val
            .as_array()
            .into_iter()
            .flatten()
            .take(cap)
            .map(|item| parse_active_alert(item, &self.config.instance_id, &scrub))
            .collect())
    }

    pub async fn list_active_alerts(
        &self,
        workspace_id: &str,
        tenant_fields: &[String],
        limit: usize,
    ) -> Res<Vec<AlertQueueItem>> {
        self.list_active_alerts_with_transport(
            workspace_id,
            tenant_fields,
            limit,
            &self.transport(),
        )
        .await
    }

    pub async fn list_active_alerts_with_transport(
        &self,
        workspace_id: &str,
        tenant_fields: &[String],
        limit: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<AlertQueueItem>> {
        let base = self.config.normalized_base_url()?;
        let url = format!("{base}/api/alertmanager/grafana/api/v2/alerts");
        let val = match self.get_json(tx, url, vec![], true).await {
            Ok(v) => v,
            Err(e) if is_graceful_empty_status(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let cap = limit.clamp(1, 500);
        let scrub = |s: &str| self.scrub(s);
        let mut out = Vec::new();
        for item in val.as_array().into_iter().flatten() {
            let parsed = parse_active_alert(item, &self.config.instance_id, &scrub);
            if matches!(
                parsed.state.as_str(),
                "suppressed" | "resolved" | "normal" | "ok"
            ) {
                continue;
            }
            out.push(alert_to_queue_item(
                item,
                &parsed,
                &self.config,
                workspace_id,
                tenant_fields,
                &scrub,
            ));
            if out.len() >= cap {
                break;
            }
        }
        Ok(out)
    }

    pub async fn list_alert_rules(&self) -> Res<Vec<GrafanaAlertRule>> {
        self.list_alert_rules_with_transport(&self.transport())
            .await
    }

    pub async fn list_alert_rules_with_transport(&self, tx: Tx<'_>) -> Res<Vec<GrafanaAlertRule>> {
        let base = self.config.normalized_base_url()?;
        let url = format!("{base}/api/prometheus/grafana/api/v1/rules");
        let val = match self.get_json(tx, url, vec![], true).await {
            Ok(v) => v,
            Err(e) if is_graceful_empty_status(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let scrub = |s: &str| self.scrub(s);
        Ok(parse_alert_rules(&val, &scrub))
    }

    pub async fn get_alert_rule(&self, uid_or_name: &str) -> Res<Value> {
        self.get_alert_rule_with_transport(uid_or_name, &self.transport())
            .await
    }

    pub async fn get_alert_rule_with_transport(&self, uid_or_name: &str, tx: Tx<'_>) -> Res<Value> {
        let needle = uid_or_name.trim();
        if needle.is_empty() || needle.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "Alert rule UID or name cannot be empty or contain control characters.".into(),
            ));
        }
        let scrub = |s: &str| self.scrub(s);
        let base = self.config.normalized_base_url()?;
        if let Ok(encoded) = validate_and_encode_path_segment(needle) {
            let url = format!("{base}/api/v1/provisioning/alert-rules/{encoded}");
            match self.get_json(tx, url, vec![], true).await {
                Ok(val) => return Ok(scrub_json_value(&val, &scrub)),
                Err(e) if is_graceful_empty_status(&e) => {}
                Err(e) => return Err(e),
            }
        }
        let rules = self.list_alert_rules_with_transport(tx).await?;
        let found = rules.into_iter().find(|r| {
            (!r.uid.is_empty() && r.uid.eq_ignore_ascii_case(needle))
                || r.name.eq_ignore_ascii_case(needle)
        });
        match found {
            Some(rule) => serde_json::to_value(rule)
                .map(|v| scrub_json_value(&v, &scrub))
                .map_err(|e| ConnectorError::Http(self.scrub(&e.to_string()))),
            None => Err(ConnectorError::Upstream {
                status: 404,
                detail: self.scrub(&format!("Grafana alert rule '{needle}' not found.")),
            }),
        }
    }

    pub async fn list_silences(&self) -> Res<Vec<GrafanaSilence>> {
        self.list_silences_with_transport(&self.transport()).await
    }

    pub async fn list_silences_with_transport(&self, tx: Tx<'_>) -> Res<Vec<GrafanaSilence>> {
        let base = self.config.normalized_base_url()?;
        let url = format!("{base}/api/alertmanager/grafana/api/v2/silences");
        let val = match self.get_json(tx, url, vec![], true).await {
            Ok(v) => v,
            Err(e) if is_graceful_empty_status(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let scrub = |s: &str| self.scrub(s);
        Ok(parse_silences(&val, &scrub))
    }

    pub async fn list_annotations(
        &self,
        from_ms: Option<i64>,
        to_ms: Option<i64>,
        tags: &[String],
        limit: usize,
    ) -> Res<Vec<GrafanaAnnotation>> {
        self.list_annotations_with_transport(from_ms, to_ms, tags, limit, &self.transport())
            .await
    }

    pub async fn list_annotations_with_transport(
        &self,
        from_ms: Option<i64>,
        to_ms: Option<i64>,
        tags: &[String],
        limit: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<GrafanaAnnotation>> {
        let base = self.config.normalized_base_url()?;
        let mut query = vec![("limit".into(), limit.clamp(1, 500).to_string())];
        if let Some(f) = from_ms {
            query.push(("from".into(), f.to_string()));
        }
        if let Some(t) = to_ms {
            query.push(("to".into(), t.to_string()));
        }
        for tag in tags.iter().take(16) {
            let clean = tag.trim();
            if !clean.is_empty() && !clean.chars().any(char::is_control) {
                query.push(("tags".into(), clean.to_string()));
            }
        }
        let val = match self
            .get_json(tx, format!("{base}/api/annotations"), query, true)
            .await
        {
            Ok(v) => v,
            Err(e) if is_graceful_empty_status(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let scrub = |s: &str| self.scrub(s);
        Ok(parse_annotations(&val, &scrub))
    }

    pub async fn search_dashboards(
        &self,
        query: Option<&str>,
        tag: Option<&str>,
        folder_uid: Option<&str>,
        limit: usize,
    ) -> Res<Vec<GrafanaDashboardSummary>> {
        self.search_dashboards_with_transport(query, tag, folder_uid, limit, &self.transport())
            .await
    }

    pub async fn search_dashboards_with_transport(
        &self,
        query: Option<&str>,
        tag: Option<&str>,
        folder_uid: Option<&str>,
        limit: usize,
        tx: Tx<'_>,
    ) -> Res<Vec<GrafanaDashboardSummary>> {
        let base = self.config.normalized_base_url()?;
        let mut params = vec![
            ("type".into(), "dash-db".into()),
            ("limit".into(), limit.clamp(1, 200).to_string()),
        ];
        if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(("query".into(), q.to_string()));
        }
        if let Some(t) = tag.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(("tag".into(), t.to_string()));
        }
        if let Some(f) = folder_uid.map(str::trim).filter(|s| !s.is_empty()) {
            validate_and_encode_path_segment(f)?;
            params.push(("folderUIDs".into(), f.to_string()));
        }
        let val = self
            .get_json(tx, format!("{base}/api/search"), params, true)
            .await?;
        let str_of = |item: &Value, k: &str| {
            item.get(k)
                .and_then(Value::as_str)
                .map(|s| self.scrub(s.trim()))
                .unwrap_or_default()
        };
        let mut out = Vec::new();
        for item in val.as_array().into_iter().flatten() {
            let uid = str_of(item, "uid");
            let tags = item
                .get("tags")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| self.scrub(s.trim()))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let dashboard_url = if !uid.is_empty() {
                build_grafana_dashboard_url(&base, &uid, self.config.org_id_opt(), None, None, &[])
                    .unwrap_or_default()
            } else {
                String::new()
            };
            out.push(GrafanaDashboardSummary {
                uid,
                title: str_of(item, "title"),
                folder_uid: str_of(item, "folderUid"),
                folder_title: str_of(item, "folderTitle"),
                tags,
                dashboard_url,
            });
        }
        Ok(out)
    }

    pub async fn get_dashboard(&self, uid: &str) -> Res<GrafanaDashboardDetail> {
        self.get_dashboard_with_transport(uid, &self.transport())
            .await
    }

    pub async fn get_dashboard_with_transport(
        &self,
        uid: &str,
        tx: Tx<'_>,
    ) -> Res<GrafanaDashboardDetail> {
        let base = self.config.normalized_base_url()?;
        let encoded = validate_and_encode_path_segment(uid)?;
        let val = self
            .get_json(
                tx,
                format!("{base}/api/dashboards/uid/{encoded}"),
                vec![],
                true,
            )
            .await?;
        let scrub = |s: &str| self.scrub(s);
        Ok(extract_dashboard_detail_with_scrubber(
            &val,
            &base,
            self.config.org_id_opt(),
            &scrub,
        ))
    }

    pub async fn list_org_users(&self) -> Res<Vec<IntegrationUserOption>> {
        self.list_org_users_with_transport(&self.transport()).await
    }

    pub async fn list_org_users_with_transport(
        &self,
        tx: Tx<'_>,
    ) -> Res<Vec<IntegrationUserOption>> {
        let base = self.config.normalized_base_url()?;
        let val = self
            .get_json(tx, format!("{base}/api/org/users"), vec![], true)
            .await?;
        let users = val
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                let g = |k: &str| {
                    r.get(k)
                        .and_then(Value::as_str)
                        .map(|s| self.scrub(s.trim()))
                        .unwrap_or_default()
                };
                let login = g("login");
                let email = g("email");
                let name = g("name");
                let id = if !login.is_empty() {
                    login.clone()
                } else {
                    email.clone()
                };
                let username = if !login.is_empty() { login } else { id.clone() };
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
                    source: "grafana".into(),
                }
            })
            .collect();
        Ok(normalize_and_dedup_users(users, 500))
    }
}
