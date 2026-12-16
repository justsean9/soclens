//! Wiz CNAPP connector (OAuth2 client_credentials + GraphQL issuesV2 / updateIssue).

use crate::email_util::{json_rfc3339_at, json_str_at, redact_json_value};
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::transport::{HttpJsonTransport, ReqwestTransport, TransportBody, TransportRequest};
use crate::ConnectorError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence, NormalizedObservable,
};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DEFAULT_WIZ_AUTH_URL: &str = "https://auth.app.wiz.io/oauth/token";
pub const DEFAULT_WIZ_AUDIENCE: &str = "wiz-api";

const WIZ_CHECK_QUERY: &str = "query IssuesCheck { issuesV2(first: 1) { totalCount } }";
const WIZ_ISSUES_V2_QUERY: &str = concat!(
    "query IssuesTable($filterBy: IssueFilters, $first: Int, $after: String) { ",
    "issuesV2(filterBy: $filterBy, first: $first, after: $after) { ",
    "totalCount nodes { id type severity status description createdAt updatedAt statusChangedAt dueAt resolvedAt resolutionReason ",
    "sourceRule { id name description resolutionRecommendation } projects { id name slug } ",
    "entitySnapshot { id name type nativeType cloudPlatform region subscriptionExternalId subscriptionName status tags } ",
    "notes { id text createdAt user { name email } } ",
    "serviceTickets { id externalId name url } } ",
    "pageInfo { hasNextPage endCursor } } }"
);
const WIZ_UPDATE_ISSUE_MUTATION: &str =
    "mutation UpdateWizIssue($input: UpdateIssueInput!) { updateIssue(input: $input) { issue { id status } } }";

fn default_auth_url() -> String {
    DEFAULT_WIZ_AUTH_URL.into()
}
fn default_audience() -> String {
    DEFAULT_WIZ_AUDIENCE.into()
}
fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct WizConfig {
    #[serde(default = "default_auth_url")]
    pub auth_url: String,
    #[serde(default)]
    pub api_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "default_audience")]
    pub audience: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for WizConfig {
    fn default() -> Self {
        Self {
            auth_url: default_auth_url(),
            api_url: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            audience: default_audience(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for WizConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WizConfig")
            .field("auth_url", &self.auth_url)
            .field("api_url", &self.api_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("audience", &self.audience)
            .field("verify_ssl", &self.verify_ssl)
            .finish()
    }
}

impl WizConfig {
    pub fn has_credentials(&self) -> bool {
        !self.api_url.trim().is_empty()
            && !self.client_id.trim().is_empty()
            && !self.client_secret.trim().is_empty()
    }

    pub fn resolved_auth_url(&self) -> String {
        let u = self.auth_url.trim();
        if u.is_empty() {
            DEFAULT_WIZ_AUTH_URL.into()
        } else {
            u.into()
        }
    }

    pub fn resolved_audience(&self) -> String {
        let a = self.audience.trim();
        if a.is_empty() {
            DEFAULT_WIZ_AUDIENCE.into()
        } else {
            a.into()
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct WizConnector {
    pub config: WizConfig,
}

impl WizConnector {
    pub fn new(config: WizConfig) -> Self {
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
        let mut out = redact_secrets(text);
        let secret = self.config.client_secret.trim();
        if !secret.is_empty() {
            out = out.replace(secret, "[REDACTED]");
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

    async fn send_json(
        &self,
        req: TransportRequest,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Value, ConnectorError> {
        transport
            .execute(req)
            .await
            .map_err(|e| self.scrub_err(e))?
            .ensure_success()
            .map_err(|e| self.scrub_err(e))?
            .json()
            .map_err(|e| self.scrub_err(e))
    }

    async fn authenticate_with_transport(
        &self,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Zeroizing<String>, ConnectorError> {
        if !self.config.has_credentials() {
            return Err(ConnectorError::NotConfigured(
                "Wiz api_url, client_id, and client_secret are required.".into(),
            ));
        }
        let auth_url = self.config.resolved_auth_url();
        validate_outbound_url(&auth_url)?;
        validate_outbound_url(self.config.api_url.trim())?;
        let mut req = TransportRequest::post(auth_url).header("Accept", "application/json");
        req.body = Some(TransportBody::Form(vec![
            ("grant_type".into(), "client_credentials".into()),
            ("audience".into(), self.config.resolved_audience()),
            ("client_id".into(), self.config.client_id.trim().into()),
            (
                "client_secret".into(),
                self.config.client_secret.trim().into(),
            ),
        ]));
        let json = self.send_json(req, transport).await?;
        let tok = json
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ConnectorError::Upstream {
                status: 502,
                detail: "Wiz OAuth2 response missing access_token.".into(),
            })?;
        Ok(Zeroizing::new(tok.to_string()))
    }

    async fn graphql_with_transport(
        &self,
        query: &str,
        variables: Value,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Value, ConnectorError> {
        let tok = self.authenticate_with_transport(transport).await?;
        let mut req = TransportRequest::post(self.config.api_url.trim())
            .header("Authorization", format!("Bearer {}", tok.as_str()))
            .header("Accept", "application/json");
        req.body = Some(TransportBody::Json(
            json!({ "query": query, "variables": variables }),
        ));
        let json = self.send_json(req, transport).await?;
        if let Some(errs) = json.get("errors").and_then(Value::as_array) {
            if !errs.is_empty() {
                return Err(ConnectorError::Upstream {
                    status: 400,
                    detail: self.scrub(&format!("Wiz GraphQL error: {errs:?}")),
                });
            }
        }
        json.get("data")
            .cloned()
            .ok_or_else(|| ConnectorError::Upstream {
                status: 502,
                detail: "Wiz GraphQL response missing 'data' field.".into(),
            })
    }

    pub async fn check_connection(&self) -> Result<String, ConnectorError> {
        self.check_connection_with_transport(&self.transport())
            .await
    }

    pub async fn check_connection_with_transport(
        &self,
        transport: &dyn HttpJsonTransport,
    ) -> Result<String, ConnectorError> {
        let _ = self
            .graphql_with_transport(WIZ_CHECK_QUERY, json!({}), transport)
            .await?;
        Ok(format!("Wiz connected ({})", self.config.api_url.trim()))
    }

    pub async fn search_issues(&self, limit: usize) -> Result<Vec<Value>, ConnectorError> {
        self.search_issues_with_transport(limit, &self.transport())
            .await
    }

    pub async fn search_issues_with_transport(
        &self,
        limit: usize,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Vec<Value>, ConnectorError> {
        let data = self
            .graphql_with_transport(
                WIZ_ISSUES_V2_QUERY,
                json!({ "first": limit.clamp(1, 500), "filterBy": null, "after": null }),
                transport,
            )
            .await?;
        Ok(data
            .pointer("/issuesV2/nodes")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(redact_json_value).collect())
            .unwrap_or_default())
    }

    pub async fn fetch_issues(
        &self,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_issues_with_transport(workspace_id, limit, &self.transport())
            .await
    }

    pub async fn fetch_issues_with_transport(
        &self,
        workspace_id: &str,
        limit: usize,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let rows = self.search_issues_with_transport(limit, transport).await?;
        Ok(rows
            .iter()
            .map(|r| parse_wiz_issue_row(r, workspace_id))
            .collect())
    }

    pub async fn update_issue(
        &self,
        issue_id: &str,
        status: &str,
        note: Option<&str>,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        self.update_issue_with_transport(issue_id, status, note, &self.transport())
            .await
    }

    pub async fn update_issue_with_transport(
        &self,
        issue_id: &str,
        status: &str,
        note: Option<&str>,
        transport: &dyn HttpJsonTransport,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let clean_id = issue_id.trim();
        let _ = validate_and_encode_path_segment(clean_id)?;
        let wiz_status = match status.trim().to_ascii_uppercase().as_str() {
            "OPEN" => "OPEN",
            "IN_PROGRESS" => "IN_PROGRESS",
            "REJECTED" => "REJECTED",
            "RESOLVED" => {
                return Err(ConnectorError::GuardBlocked(
                    "Wiz RESOLVED status is scan-managed and cannot be set manually via updateIssue."
                        .into(),
                ));
            }
            other => {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Unsupported Wiz issue status '{other}'; allowed: OPEN, IN_PROGRESS, REJECTED."
                )));
            }
        };
        let clean_note = note.map(|n| self.scrub(n.trim())).unwrap_or_default();
        if wiz_status == "REJECTED" && clean_note.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "Wiz updateIssue transition to REJECTED requires a non-empty justification note."
                    .into(),
            ));
        }
        let mut patch = serde_json::Map::new();
        patch.insert("status".into(), Value::String(wiz_status.into()));
        if !clean_note.is_empty() {
            patch.insert("note".into(), Value::String(clean_note));
        }
        let _ = self
            .graphql_with_transport(
                WIZ_UPDATE_ISSUE_MUTATION,
                json!({ "input": { "id": clean_id, "patch": Value::Object(patch) } }),
                transport,
            )
            .await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Wiz issue '{clean_id}' updated to '{wiz_status}'."),
            upstream_action: format!("updateIssue:{wiz_status}"),
        })
    }
}

pub fn parse_wiz_issue_row(row: &Value, workspace_id: &str) -> AlertQueueItem {
    let ext_id = {
        let id = json_str_at(row, &["/id"]);
        if id.is_empty() {
            "unknown".into()
        } else {
            id
        }
    };
    let rule_name = json_str_at(row, &["/sourceRule/name"]);
    let resource_name = json_str_at(row, &["/entitySnapshot/name"]);
    let resource_type = json_str_at(row, &["/entitySnapshot/type"]);
    let cloud = json_str_at(row, &["/entitySnapshot/cloudPlatform"]);
    let project = json_str_at(row, &["/projects/0/slug", "/projects/0/name"]);
    let tenant_id = if project.is_empty() {
        "global".into()
    } else {
        project
    };
    let title = redact_secrets(&if !rule_name.is_empty() {
        rule_name
    } else if !resource_name.is_empty() {
        format!("Wiz Cloud Issue on {resource_name}")
    } else {
        format!("Wiz Cloud Issue {ext_id}")
    });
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
    let status = {
        let s = json_str_at(row, &["/status"]).to_ascii_lowercase();
        if s.is_empty() {
            "open".into()
        } else {
            s
        }
    };
    let (mut entities, mut observables) = (Vec::new(), Vec::new());
    if !resource_name.is_empty() {
        entities.push(resource_name.clone());
        observables.push(NormalizedObservable {
            kind: "cloud_resource".into(),
            value: resource_name.clone(),
            role: resource_type.clone(),
            reputation: "unknown".into(),
            detail: cloud.clone(),
        });
    }
    let summary = redact_secrets(&format!(
        "Wiz {severity} issue on {cloud} {resource_type} '{resource_name}' (project: {tenant_id})"
    ));
    let fingerprint = compute_alert_fingerprint(&AlertSource::Wiz, &tenant_id, &[&ext_id, &title]);
    let fact = |l: &str, v: String, g: &str| EvidenceFact {
        label: l.into(),
        value: v,
        group: g.into(),
    };
    AlertQueueItem {
        id: format!("wiz_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::Wiz,
        external_id: ext_id,
        title,
        severity,
        status,
        tenant_id: tenant_id.clone(),
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at: json_rfc3339_at(row, &["/createdAt", "/updatedAt"]),
        updated_at: Utc::now(),
        source_label: "Wiz".into(),
        source_category: "cloud".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "generic_kv".into(),
            facts: vec![
                fact("Cloud Platform", cloud, "cloud"),
                fact("Resource Type", resource_type, "cloud"),
                fact("Resource", resource_name, "cloud"),
                fact("Project", tenant_id, "overview"),
            ],
            observables,
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint,
        ..AlertQueueItem::default()
    }
}
