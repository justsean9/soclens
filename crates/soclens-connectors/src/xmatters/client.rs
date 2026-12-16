use super::models::{
    jstr, normalize_xm_event_status, normalize_xm_incident_status, parse_event, parse_group,
    parse_group_member, parse_incident, parse_on_call_shift, parse_person_with_devices,
    same_origin, validate_xm_id, XMattersAuthMode, XMattersConfig, XMattersCreateIncidentRequest,
    XMattersEvent, XMattersFlowTriggerRequest, XMattersFlowTriggerResult, XMattersGroup,
    XMattersGroupMember, XMattersIncident, XMattersOnCallShift, XMattersPerson,
    XMattersTimelineEntry,
};
use super::{
    build_create_incident_payload, build_flow_payload, parse_next_page_link,
    parse_xmatters_incident_to_alert,
};
use crate::tenable::scrub_secrets_err;
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
};
use crate::ConnectorError;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertQueueItem;
use url::Url;
use zeroize::Zeroizing;

const MAX_PAGES: usize = 5;

#[derive(Debug, Clone, Default)]
pub struct XMattersConnector {
    pub config: XMattersConfig,
}

impl XMattersConnector {
    pub fn new(config: XMattersConfig) -> Self {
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

    fn scrub_err(&self, err: ConnectorError, extra: Option<&str>) -> ConnectorError {
        let c = &self.config;
        scrub_secrets_err(
            err,
            &[
                c.flow_trigger_url.as_str(),
                c.api_key.as_str(),
                c.api_secret.as_str(),
                c.password.as_str(),
                extra.unwrap_or(""),
            ],
        )
    }

    async fn resolve_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
    ) -> Result<Zeroizing<String>, ConnectorError> {
        let miss = |m: &str| Err(ConnectorError::NotConfigured(m.into()));
        match self.config.auth_mode {
            XMattersAuthMode::ApiKey => {
                let (k, s) = (self.config.api_key.trim(), self.config.api_secret.trim());
                if k.is_empty() || s.is_empty() {
                    return miss("xMatters API Key auth requires api_key and api_secret.");
                }
                let user = if k.starts_with("x-api-key-") {
                    k.to_string()
                } else {
                    format!("x-api-key-{k}")
                };
                let raw = Zeroizing::new(format!("{user}:{s}"));
                let b64 = Zeroizing::new(BASE64.encode(raw.as_bytes()));
                Ok(Zeroizing::new(format!("Basic {}", b64.as_str())))
            }
            XMattersAuthMode::Basic => {
                let (u, p) = (self.config.username.trim(), self.config.password.trim());
                if u.is_empty() || p.is_empty() {
                    return miss("xMatters Basic auth requires username and password.");
                }
                let raw = Zeroizing::new(format!("{u}:{p}"));
                let b64 = Zeroizing::new(BASE64.encode(raw.as_bytes()));
                Ok(Zeroizing::new(format!("Basic {}", b64.as_str())))
            }
            XMattersAuthMode::OAuth2 => {
                let cid = self.config.client_id.trim();
                let (u, p) = (self.config.username.trim(), self.config.password.trim());
                if cid.is_empty() || u.is_empty() || p.is_empty() {
                    return miss("xMatters OAuth2 requires client_id, username, and password.");
                }
                let mut req = TransportRequest::post(format!("{base}/api/xm/1/oauth2/token"))
                    .header("Accept", "application/json");
                req.body = Some(TransportBody::Form(vec![
                    ("grant_type".into(), "password".into()),
                    ("client_id".into(), cid.into()),
                    ("username".into(), u.into()),
                    ("password".into(), p.into()),
                ]));
                let body = tx
                    .execute(req)
                    .await
                    .and_then(|r| r.ensure_success())
                    .and_then(|r| r.json())
                    .map_err(|e| self.scrub_err(e, None))?;
                let tok = body
                    .get("access_token")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let Some(tok) = tok else {
                    return Err(ConnectorError::Upstream {
                        status: 502,
                        detail: "xMatters /oauth2/token response missing access_token.".into(),
                    });
                };
                Ok(Zeroizing::new(format!("Bearer {tok}")))
            }
        }
    }

    async fn base_auth(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<(String, Zeroizing<String>), ConnectorError> {
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        Ok((base, auth))
    }

    async fn send_json(
        &self,
        tx: &dyn HttpJsonTransport,
        req: TransportRequest,
        auth: &str,
    ) -> Result<Value, ConnectorError> {
        let r = req
            .header("Accept", "application/json")
            .header("Authorization", auth);
        tx.execute(r)
            .await
            .and_then(|r| r.ensure_success())
            .and_then(|r| r.json())
            .map_err(|e| self.scrub_err(e, None))
    }

    async fn paginated_get(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        path: &str,
        auth: &str,
        initial_query: Vec<(String, String)>,
        limit: usize,
    ) -> Result<Vec<Value>, ConnectorError> {
        let cap = limit.clamp(1, 200);
        let mut items = Vec::new();
        let mut next_url = format!("{base}/api/xm/1/{path}");
        let mut next_query = initial_query;
        for _ in 0..MAX_PAGES {
            let mut req = TransportRequest::get(next_url);
            req.query = next_query;
            let body = self.send_json(tx, req, auth).await?;
            if let Some(arr) = body.get("data").and_then(Value::as_array) {
                for row in arr {
                    items.push(row.clone());
                    if items.len() >= cap {
                        return Ok(items);
                    }
                }
            }
            match parse_next_page_link(base, &body)? {
                Some((u, q)) => {
                    next_url = u;
                    next_query = q;
                }
                None => break,
            }
        }
        Ok(items)
    }

    pub async fn check_connection_with(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<String, ConnectorError> {
        let (base, auth) = self.base_auth(tx).await?;
        let mut req = TransportRequest::get(format!("{base}/api/xm/1/people"));
        req.query = vec![("limit".into(), "1".into())];
        let body = self.send_json(tx, req, &auth).await?;
        if body.get("data").and_then(Value::as_array).is_none() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "xMatters /people response missing 'data' pagination array.".into(),
            });
        }
        Ok(format!("xMatters connected ({base})"))
    }

    pub async fn list_on_call_with(
        &self,
        tx: &dyn HttpJsonTransport,
        groups: &[String],
        members_per_shift: Option<u32>,
    ) -> Result<Vec<XMattersOnCallShift>, ConnectorError> {
        let (base, auth) = self.base_auth(tx).await?;
        let mut target_groups: Vec<String> = groups
            .iter()
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
            .take(30)
            .collect();
        if target_groups.is_empty() && !self.config.default_group.trim().is_empty() {
            target_groups.push(self.config.default_group.trim().to_string());
        }
        if target_groups
            .iter()
            .any(|g| g.chars().any(char::is_control))
        {
            return Err(ConnectorError::GuardBlocked(
                "xMatters group filter contains control characters.".into(),
            ));
        }
        let mps = members_per_shift.unwrap_or(3).clamp(1, 100).to_string();
        let mut query = vec![
            ("embed".into(), "shift,members,members.owner".into()),
            ("membersPerShift".into(), mps),
        ];
        if !target_groups.is_empty() {
            query.push(("groups".into(), target_groups.join(",")));
        }
        let rows = self
            .paginated_get(tx, &base, "on-call", &auth, query, 100)
            .await?;
        Ok(rows.iter().map(parse_on_call_shift).collect())
    }

    pub async fn list_incidents_with(
        &self,
        tx: &dyn HttpJsonTransport,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<XMattersIncident>, ConnectorError> {
        let (base, auth) = self.base_auth(tx).await?;
        let mut query = vec![("limit".into(), limit.clamp(1, 100).to_string())];
        if let Some(st) = status.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("status".into(), normalize_xm_incident_status(st)?.into()));
        }
        let rows = self
            .paginated_get(tx, &base, "incidents", &auth, query, limit)
            .await?;
        Ok(rows.iter().map(parse_incident).collect())
    }

    pub async fn fetch_incidents_with(
        &self,
        tx: &dyn HttpJsonTransport,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let incidents = self.list_incidents_with(tx, None, limit).await?;
        Ok(incidents
            .iter()
            .map(|i| parse_xmatters_incident_to_alert(i, workspace_id))
            .collect())
    }

    pub async fn list_events_with(
        &self,
        tx: &dyn HttpJsonTransport,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<XMattersEvent>, ConnectorError> {
        let (base, auth) = self.base_auth(tx).await?;
        let mut query = vec![
            ("embed".into(), "properties,recipients".into()),
            ("limit".into(), limit.clamp(1, 100).to_string()),
        ];
        if let Some(st) = status.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("status".into(), normalize_xm_event_status(st)?.into()));
        }
        let rows = self
            .paginated_get(tx, &base, "events", &auth, query, limit)
            .await?;
        Ok(rows.iter().map(parse_event).collect())
    }

    pub async fn search_groups_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query_term: &str,
        limit: usize,
    ) -> Result<Vec<XMattersGroup>, ConnectorError> {
        let (base, auth) = self.base_auth(tx).await?;
        let clean = sanitize_search(query_term)?;
        let mut query = vec![
            ("embed".into(), "supervisors,observers".into()),
            ("limit".into(), limit.clamp(1, 100).to_string()),
        ];
        if !clean.is_empty() {
            query.push(("search".into(), clean));
        }
        let rows = self
            .paginated_get(tx, &base, "groups", &auth, query, limit)
            .await?;
        Ok(rows.iter().map(parse_group).collect())
    }

    pub async fn get_group_members_with(
        &self,
        tx: &dyn HttpJsonTransport,
        group_id: &str,
        limit: usize,
    ) -> Result<Vec<XMattersGroupMember>, ConnectorError> {
        let encoded = validate_xm_id(group_id)?;
        let (base, auth) = self.base_auth(tx).await?;
        let q = vec![("limit".into(), limit.clamp(1, 100).to_string())];
        let p = format!("groups/{encoded}/members");
        let rows = self.paginated_get(tx, &base, &p, &auth, q, limit).await?;
        Ok(rows.iter().map(parse_group_member).collect())
    }

    pub async fn search_people_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query_term: &str,
        limit: usize,
    ) -> Result<Vec<XMattersPerson>, ConnectorError> {
        let (base, auth) = self.base_auth(tx).await?;
        let clean = sanitize_search(query_term)?;
        let mut query = vec![
            ("embed".into(), "devices".into()),
            ("limit".into(), limit.clamp(1, 100).to_string()),
        ];
        if !clean.is_empty() {
            query.push(("search".into(), clean));
        }
        let rows = self
            .paginated_get(tx, &base, "people", &auth, query, limit)
            .await?;
        Ok(rows.iter().map(parse_person_with_devices).collect())
    }

    pub async fn create_incident_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &XMattersCreateIncidentRequest,
    ) -> Result<XMattersIncident, ConnectorError> {
        if req.summary.trim().is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "xMatters incident summary cannot be empty.".into(),
            ));
        }
        let (base, auth) = self.base_auth(tx).await?;
        let mut http = TransportRequest::post(format!("{base}/api/xm/1/incidents"));
        http.body = Some(TransportBody::Json(build_create_incident_payload(req)));
        Ok(parse_incident(&self.send_json(tx, http, &auth).await?))
    }

    pub async fn add_timeline_entry_with(
        &self,
        tx: &dyn HttpJsonTransport,
        incident_id: &str,
        text: &str,
    ) -> Result<XMattersTimelineEntry, ConnectorError> {
        let encoded = validate_xm_id(incident_id)?;
        let note = text.trim();
        if note.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "xMatters timeline entry text cannot be empty.".into(),
            ));
        }
        let (base, auth) = self.base_auth(tx).await?;
        let url = format!("{base}/api/xm/1/incidents/{encoded}/timeline-entries");
        let mut http = TransportRequest::post(url);
        http.body = Some(TransportBody::Json(json!({ "text": redact_secrets(note) })));
        let body = self.send_json(tx, http, &auth).await?;
        let author = body
            .pointer("/author/targetName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        Ok(XMattersTimelineEntry {
            id: jstr(&body, "id"),
            text: redact_secrets(&jstr(&body, "text")),
            author,
            created_at: jstr(&body, "at"),
        })
    }

    pub async fn update_incident_status_with(
        &self,
        tx: &dyn HttpJsonTransport,
        incident_id: &str,
        status: &str,
        rationale: Option<&str>,
    ) -> Result<XMattersIncident, ConnectorError> {
        let encoded = validate_xm_id(incident_id)?;
        let norm_status = normalize_xm_incident_status(status)?;
        let (base, auth) = self.base_auth(tx).await?;
        let mut map = serde_json::Map::from_iter([("status".into(), json!(norm_status))]);
        if let Some(r) = rationale.map(str::trim).filter(|s| !s.is_empty()) {
            map.insert("rationale".into(), json!(redact_secrets(r)));
        }
        let url = format!("{base}/api/xm/1/incidents/{encoded}");
        let mut http = TransportRequest::new(HttpMethod::Patch, url);
        http.body = Some(TransportBody::Json(Value::Object(map)));
        Ok(parse_incident(&self.send_json(tx, http, &auth).await?))
    }

    pub async fn update_event_status_with(
        &self,
        tx: &dyn HttpJsonTransport,
        event_id: &str,
        status: &str,
    ) -> Result<XMattersEvent, ConnectorError> {
        let clean_id = validate_xm_id(event_id)?;
        let norm_status = normalize_xm_event_status(status)?;
        let (base, auth) = self.base_auth(tx).await?;
        let mut http = TransportRequest::post(format!("{base}/api/xm/1/events"));
        http.body = Some(TransportBody::Json(
            json!({ "id": clean_id, "status": norm_status }),
        ));
        Ok(parse_event(&self.send_json(tx, http, &auth).await?))
    }

    pub async fn trigger_flow_alert_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &XMattersFlowTriggerRequest,
    ) -> Result<XMattersFlowTriggerResult, ConnectorError> {
        let extra = req.trigger_url_override.as_deref();
        let url = self
            .config
            .validated_flow_trigger_url(extra)
            .map_err(|e| self.scrub_err(e, extra))?;
        if req.summary.trim().is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "xMatters flow trigger summary cannot be empty.".into(),
            ));
        }
        let trigger_parsed = Url::parse(&url).map_err(|_| {
            ConnectorError::GuardBlocked("Invalid xMatters flow trigger URL.".into())
        })?;
        let mut http = TransportRequest::post(url).header("Accept", "application/json");
        if self.config.has_credentials() {
            if let Ok(base) = self.config.validated_base_url() {
                if Url::parse(&base).is_ok_and(|bp| same_origin(&trigger_parsed, &bp)) {
                    let auth = self.resolve_auth(tx, &base).await?;
                    http = http.header("Authorization", auth.as_str());
                }
            }
        }
        http.body = Some(TransportBody::Json(build_flow_payload(
            req,
            &self.config.default_group,
        )));
        let res = tx
            .execute(http)
            .await
            .and_then(|r| r.ensure_success())
            .map_err(|e| self.scrub_err(e, extra))?;
        let status_code = res.status;
        let request_id = res
            .json()
            .ok()
            .map(|v| {
                let r = jstr(&v, "requestId");
                if r.is_empty() {
                    jstr(&v, "id")
                } else {
                    r
                }
            })
            .unwrap_or_default();
        Ok(XMattersFlowTriggerResult {
            accepted: (200..300).contains(&status_code),
            request_id,
            status_code,
        })
    }
}

fn sanitize_search(raw: &str) -> Result<String, ConnectorError> {
    let t = raw.trim();
    if t.chars().any(char::is_control) {
        return Err(ConnectorError::GuardBlocked(
            "xMatters search query cannot contain control characters.".into(),
        ));
    }
    Ok(t.chars().take(200).collect())
}
