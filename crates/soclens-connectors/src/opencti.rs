//! OpenCTI 6.x GraphQL connector (POST-only `/graphql`, Relay cursors, FilterGroup).

use crate::email_util::{json_rfc3339_at, json_str_at, redact_json_value};
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::{compute_alert_fingerprint, CloseoutWritebackResult};
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
};
use crate::ConnectorError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soclens_core::ioc::extract_iocs;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence, NormalizedObservable,
};
use std::fmt;
use uuid::Uuid;
use zeroize::Zeroize;

const Q_ABOUT: &str = "query GetOpenCTIVersion { about { version } }";
const Q_OBSERVABLES: &str = "query ObservablesQuery($first: Int, $after: ID, $search: String, $filters: FilterGroup) { stixCyberObservables(first: $first, after: $after, search: $search, filters: $filters) { edges { node { id standard_id entity_type observable_value created_at } } pageInfo { hasNextPage endCursor } } }";
const Q_INCIDENTS: &str = "query IncidentsQuery($first: Int, $after: ID) { incidents(first: $first, after: $after, orderBy: created_at, orderMode: desc) { edges { node { id standard_id name description severity incident_type source confidence first_seen last_seen created_at updated_at objective objectLabel { value color } objectMarking { definition definition_type x_opencti_color } createdBy { name } objectAssignee { id name } notes(first: 20) { edges { node { id attribute_abstract content created createdBy { id name } } } } status { template { name } } externalReferences { edges { node { source_name url external_id } } } } } pageInfo { hasNextPage endCursor } } }";
const M_NOTE_ADD: &str =
    "mutation AddNote($input: NoteAddInput!) { noteAdd(input: $input) { id standard_id content } }";

fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OpenCtiConfig {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub api_token: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
}

impl Default for OpenCtiConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            api_token: String::new(),
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
        }
    }
}

impl fmt::Debug for OpenCtiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tok = if self.api_token.is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        f.debug_struct("OpenCtiConfig")
            .field("base_url", &self.base_url)
            .field("api_token", &tok)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field("https_proxy", &self.https_proxy.as_ref().map(|_| "[SET]"))
            .finish()
    }
}

impl Drop for OpenCtiConfig {
    fn drop(&mut self) {
        self.api_token.zeroize();
    }
}

impl OpenCtiConfig {
    pub fn has_credentials(&self) -> bool {
        !self.base_url.trim().is_empty() && !self.api_token.trim().is_empty()
    }

    pub fn graphql_url(&self) -> Result<String, ConnectorError> {
        let trimmed = self.base_url.trim().trim_end_matches('/');
        let parsed = validate_outbound_url(trimmed)?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ConnectorError::GuardBlocked(
                "OpenCTI base_url must not embed credentials.".into(),
            ));
        }
        if trimmed.ends_with("/graphql") {
            Ok(trimmed.to_string())
        } else {
            Ok(format!("{trimmed}/graphql"))
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct OpenCtiConnector {
    pub config: OpenCtiConfig,
}

impl OpenCtiConnector {
    pub fn new(config: OpenCtiConfig) -> Self {
        Self { config }
    }

    pub fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: self.config.verify_ssl,
            ca_bundle: self.config.ca_bundle.clone(),
            https_proxy: self.config.https_proxy.clone(),
            timeout_secs: 30,
            allow_loopback_http: true,
        }
    }

    pub(crate) async fn graphql_post(
        &self,
        query: &str,
        variables: Value,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Value, ConnectorError> {
        if !self.config.has_credentials() {
            return Err(ConnectorError::NotConfigured(
                "OpenCTI base_url and api_token are required.".into(),
            ));
        }
        let url = self.config.graphql_url()?;
        let mut req = TransportRequest::new(HttpMethod::Post, url)
            .header(
                "Authorization",
                format!("Bearer {}", self.config.api_token.trim()),
            )
            .header("Content-Type", "application/json")
            .header("Accept", "application/json");
        req.body = Some(TransportBody::Json(
            json!({ "query": query, "variables": variables }),
        ));
        let body = transport.execute(req).await?.ensure_success()?.json()?;
        if let Some(errs) = body.get("errors").and_then(Value::as_array) {
            if !errs.is_empty() {
                let msg = errs
                    .iter()
                    .map(|e| {
                        e.get("message")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .unwrap_or_else(|| e.to_string())
                    })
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
        self.check_connection_with_transport(&self.transport())
            .await
    }

    pub async fn check_connection_with_transport(
        &self,
        transport: &dyn HttpJsonTransport,
    ) -> Result<String, ConnectorError> {
        let body = self.graphql_post(Q_ABOUT, json!({}), transport).await?;
        let version = body
            .pointer("/data/about/version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ConnectorError::Upstream {
                status: 502,
                detail: "OpenCTI response missing data.about.version.".into(),
            })?;
        Ok(format!("OpenCTI connected (v{})", redact_secrets(version)))
    }

    pub async fn search_observables(
        &self,
        search: &str,
        first: usize,
    ) -> Result<Value, ConnectorError> {
        self.search_observables_with_transport(search, first, &self.transport())
            .await
    }

    pub async fn search_observables_with_transport(
        &self,
        search: &str,
        first: usize,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Value, ConnectorError> {
        let trimmed = search.trim();
        let filters = (!trimmed.is_empty()).then(|| build_filter_group("value", &[trimmed], "eq"));
        self.search_observables_filtered_with_transport(
            (!trimmed.is_empty()).then_some(trimmed),
            filters,
            first,
            None,
            transport,
        )
        .await
    }

    pub async fn search_observables_filtered_with_transport(
        &self,
        search: Option<&str>,
        filters: Option<Value>,
        first: usize,
        after: Option<&str>,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Value, ConnectorError> {
        let vars = json!({
            "first": first.clamp(1, 100),
            "after": after.map(str::trim).filter(|s| !s.is_empty()),
            "search": search.map(str::trim).filter(|s| !s.is_empty()),
            "filters": filters,
        });
        let body = self.graphql_post(Q_OBSERVABLES, vars, transport).await?;
        let conn = body
            .pointer("/data/stixCyberObservables")
            .cloned()
            .unwrap_or(Value::Null);
        let observables: Vec<Value> = conn
            .get("edges")
            .and_then(Value::as_array)
            .map(|edges| {
                edges
                    .iter()
                    .filter_map(|e| e.get("node"))
                    .map(redact_json_value)
                    .collect()
            })
            .unwrap_or_default();
        let page_info = conn
            .get("pageInfo")
            .map(redact_json_value)
            .unwrap_or_else(|| json!({ "hasNextPage": false, "endCursor": null }));
        Ok(json!({ "observables": observables, "count": observables.len(), "pageInfo": page_info }))
    }

    pub async fn fetch_incidents(
        &self,
        workspace_id: &str,
        first: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        self.fetch_incidents_with_transport(workspace_id, first, &self.transport())
            .await
    }

    pub async fn fetch_incidents_with_transport(
        &self,
        workspace_id: &str,
        first: usize,
        transport: &dyn HttpJsonTransport,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let vars = json!({ "first": first.clamp(1, 100), "after": Value::Null });
        let body = self.graphql_post(Q_INCIDENTS, vars, transport).await?;
        let edges = body
            .pointer("/data/incidents/edges")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(edges
            .iter()
            .filter_map(|e| e.get("node"))
            .map(|n| parse_opencti_incident_to_alert(n, workspace_id))
            .collect())
    }

    pub async fn add_note(
        &self,
        object_id: &str,
        content: &str,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        self.add_note_with_transport(object_id, content, &self.transport())
            .await
    }

    pub async fn add_note_with_transport(
        &self,
        object_id: &str,
        content: &str,
        transport: &dyn HttpJsonTransport,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let clean_id = object_id.trim();
        validate_and_encode_path_segment(clean_id)?;
        let clean_content = redact_secrets(content.trim());
        if clean_content.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "OpenCTI note content cannot be empty.".into(),
            ));
        }
        let vars = json!({
            "input": { "attribute_abstract": "SOCLens Triage Note", "content": clean_content, "objects": [clean_id] }
        });
        let body = self.graphql_post(M_NOTE_ADD, vars, transport).await?;
        let note_id = body
            .pointer("/data/noteAdd/id")
            .and_then(Value::as_str)
            .unwrap_or("created");
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!(
                "OpenCTI note attached ({}) to object {clean_id}.",
                redact_secrets(note_id)
            ),
            upstream_action: "noteAdd".into(),
        })
    }

    pub async fn writeback_closeout_with_transport(
        &self,
        object_id: &str,
        action_id: &str,
        comment: &str,
        transport: &dyn HttpJsonTransport,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let label = match action_id.trim().to_ascii_lowercase().as_str() {
            "close_true_positive" => "Confirmed True Positive",
            "close_false_positive" => "Dismissed as False Positive",
            other => {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Unsupported OpenCTI closeout action '{other}'."
                )));
            }
        };
        let note = if comment.trim().is_empty() {
            format!("[SOCLens] {label}")
        } else {
            format!("[SOCLens] {label}: {}", redact_secrets(comment.trim()))
        };
        self.add_note_with_transport(object_id, &note, transport)
            .await
    }
}

/// Construct a verified OpenCTI 6.x `FilterGroup` payload (`mode`, `filters`, `filterGroups`).
pub fn build_filter_group(key: &str, values: &[&str], operator: &str) -> Value {
    json!({
        "mode": "and",
        "filters": [{ "key": key.trim(), "values": values, "operator": operator.trim(), "mode": "or" }],
        "filterGroups": []
    })
}

pub fn parse_opencti_incident_to_alert(node: &Value, workspace_id: &str) -> AlertQueueItem {
    let raw_id = json_str_at(node, &["/id", "/standard_id"]);
    let ext_id = if raw_id.is_empty() {
        format!("octi_{}", Uuid::new_v4().simple())
    } else {
        raw_id
    };
    let standard_id = json_str_at(node, &["/standard_id"]);
    let raw_name = json_str_at(node, &["/name", "/title"]);
    let title = redact_secrets(if raw_name.is_empty() {
        "OpenCTI Incident"
    } else {
        &raw_name
    });
    let desc = redact_secrets(&json_str_at(node, &["/description"]));
    let summary = if desc.is_empty() {
        title.clone()
    } else {
        desc.chars().take(600).collect()
    };
    let severity = match json_str_at(node, &["/severity", "/priority"])
        .to_ascii_lowercase()
        .as_str()
    {
        "critical" | "p1" => "critical",
        "high" | "p2" => "high",
        "medium" | "moderate" | "p3" => "medium",
        "low" | "p4" => "low",
        "info" | "informational" => "info",
        _ => "high",
    };
    let extracted = extract_iocs(&format!("{title} {summary}"));
    let mut entities: Vec<String> = extracted.iter().map(|i| i.value.clone()).collect();
    if !standard_id.is_empty() && !entities.contains(&standard_id) {
        entities.push(standard_id.clone());
    }
    let observables = extracted
        .into_iter()
        .map(|ioc| NormalizedObservable {
            kind: format!("{:?}", ioc.kind).to_ascii_lowercase(),
            value: ioc.value,
            role: "indicator".into(),
            reputation: "suspicious".into(),
            detail: "OpenCTI Incident".into(),
        })
        .collect();
    let mut facts = vec![EvidenceFact {
        label: "OpenCTI ID".into(),
        value: ext_id.clone(),
        group: "overview".into(),
    }];
    if !standard_id.is_empty() {
        facts.push(EvidenceFact {
            label: "STIX ID".into(),
            value: standard_id,
            group: "threat_intel".into(),
        });
    }
    let fingerprint =
        compute_alert_fingerprint(&AlertSource::OpenCti, "global", &[&ext_id, &title]);
    AlertQueueItem {
        id: format!("opencti_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::OpenCti,
        external_id: ext_id,
        title,
        severity: severity.into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        assignee: crate::opencti_notes::parse_opencti_assignee(node),
        tenant_id: "global".into(),
        entities,
        summary,
        notes: crate::opencti_notes::parse_opencti_notes_from_object(node),
        raw_json: redact_json_value(node),
        occurred_at: json_rfc3339_at(node, &["/created_at", "/created", "/updated_at"]),
        updated_at: Utc::now(),
        unread: true,
        source_label: "OpenCTI".into(),
        source_category: "threat_intel".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "threat_intel".into(),
            facts,
            observables,
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint,
        ..AlertQueueItem::default()
    }
}
