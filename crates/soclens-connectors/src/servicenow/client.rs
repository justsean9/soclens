use super::models::{
    parse_ci, parse_group, parse_journal_entry, parse_servicenow_incident, parse_user,
    sanitize_attachment_filename, sanitize_snow_query_term, snow_disp, snow_val,
    validate_servicenow_table, validate_snow_sys_id, ServiceNowAttachment, ServiceNowAuthMode,
    ServiceNowCi, ServiceNowCloseoutRequest, ServiceNowConfig, ServiceNowCreateIncidentRequest,
    ServiceNowCreatedIncident, ServiceNowIncident, ServiceNowIncidentDetail,
    ServiceNowJournalEntry, ServiceNowUserLookupResult,
};
use super::{
    build_closeout_payload, build_create_payload, map_servicenow_closeout_state, parse_attachment,
    parse_servicenow_incident_to_alert, require_term, resolve_opt_table, result_array,
};
use crate::provider::CloseoutWritebackResult;
use crate::tenable::scrub_secrets_err;
use crate::transport::{
    HttpJsonTransport, HttpMethod, ReqwestTransport, TransportBody, TransportRequest,
};
use crate::ConnectorError;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertQueueItem;
use zeroize::Zeroizing;

const INC_FIELDS: &str = "sys_id,number,short_description,description,state,priority,impact,urgency,category,assignment_group,assigned_to,caller_id,cmdb_ci,company,close_code,close_notes,sys_created_on,sys_updated_on";
const CI_FIELDS: &str = "sys_id,name,sys_class_name,ip_address,fqdn,host_name,os,install_status,operational_status,environment,owned_by,support_group";
const USER_FIELDS: &str =
    "sys_id,user_name,name,first_name,last_name,email,active,title,department";
const GROUP_FIELDS: &str = "sys_id,name,description,email,manager,active";
const JOURNAL_FIELDS: &str = "sys_id,element,value,sys_created_by,sys_created_on";

#[derive(Debug, Clone, Default)]
pub struct ServiceNowConnector {
    pub config: ServiceNowConfig,
}

impl ServiceNowConnector {
    pub fn new(config: ServiceNowConfig) -> Self {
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

    fn scrub_err(&self, err: ConnectorError) -> ConnectorError {
        scrub_secrets_err(
            err,
            &[
                self.config.password.as_str(),
                self.config.client_secret.as_str(),
            ],
        )
    }

    async fn resolve_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
    ) -> Result<Zeroizing<String>, ConnectorError> {
        let (u, p) = (self.config.username.trim(), self.config.password.trim());
        let (cid, cs) = (
            self.config.client_id.trim(),
            self.config.client_secret.trim(),
        );
        let miss = |m: &str| Err(ConnectorError::NotConfigured(m.into()));
        let form = match self.config.auth_mode {
            ServiceNowAuthMode::Basic => {
                if u.is_empty() || p.is_empty() {
                    return miss("ServiceNow Basic auth requires username and password.");
                }
                let raw = Zeroizing::new(format!("{u}:{p}"));
                let b64 = Zeroizing::new(BASE64.encode(raw.as_bytes()));
                return Ok(Zeroizing::new(format!("Basic {}", b64.as_str())));
            }
            ServiceNowAuthMode::OAuth2ClientCredentials => {
                if cid.is_empty() || cs.is_empty() {
                    return miss("ServiceNow OAuth2 requires client_id and client_secret.");
                }
                kv(&[
                    ("grant_type", "client_credentials"),
                    ("client_id", cid),
                    ("client_secret", cs),
                ])
            }
            ServiceNowAuthMode::OAuth2Password => {
                if cid.is_empty() || cs.is_empty() || u.is_empty() || p.is_empty() {
                    return miss("ServiceNow OAuth2 password grant requires client_id, client_secret, username, and password.");
                }
                kv(&[
                    ("grant_type", "password"),
                    ("client_id", cid),
                    ("client_secret", cs),
                    ("username", u),
                    ("password", p),
                ])
            }
        };
        let mut req = TransportRequest::post(format!("{base}/oauth_token.do"))
            .header("Accept", "application/json");
        req.body = Some(TransportBody::Form(form));
        let body = tx
            .execute(req)
            .await
            .and_then(|r| r.ensure_success())
            .and_then(|r| r.json())
            .map_err(|e| self.scrub_err(e))?;
        let tok = body
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(tok) = tok else {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "ServiceNow /oauth_token.do response missing access_token.".into(),
            });
        };
        Ok(Zeroizing::new(format!("Bearer {tok}")))
    }

    async fn prepare(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<(String, &'static str, Zeroizing<String>), ConnectorError> {
        let base = self.config.validated_base_url()?;
        let table = self.config.resolved_table()?;
        let auth = self.resolve_auth(tx, &base).await?;
        Ok((base, table, auth))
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
            .map_err(|e| self.scrub_err(e))
    }

    async fn table_get(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        path: &str,
        auth: &str,
        query: &[(&str, &str)],
    ) -> Result<Value, ConnectorError> {
        let mut req = TransportRequest::get(format!("{base}/api/now/table/{path}"));
        req.query = kv(query);
        self.send_json(tx, req, auth).await
    }

    async fn table_list(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        table: &str,
        auth: &str,
        params: (&str, &str, &str),
    ) -> Result<Value, ConnectorError> {
        let q = [
            ("sysparm_query", params.0),
            ("sysparm_fields", params.1),
            ("sysparm_limit", params.2),
            ("sysparm_exclude_reference_link", "true"),
        ];
        self.table_get(tx, base, table, auth, &q).await
    }

    pub async fn check_connection_with(
        &self,
        tx: &dyn HttpJsonTransport,
    ) -> Result<String, ConnectorError> {
        let (base, table, auth) = self.prepare(tx).await?;
        let q = [
            ("sysparm_limit", "1"),
            ("sysparm_fields", "sys_id,number"),
            ("sysparm_exclude_reference_link", "true"),
        ];
        let body = self.table_get(tx, &base, table, &auth, &q).await?;
        if body.get("result").is_none() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "ServiceNow Table API response missing 'result' envelope.".into(),
            });
        }
        Ok(format!("ServiceNow connected ({base}, table={table})"))
    }

    pub async fn fetch_incidents_with(
        &self,
        tx: &dyn HttpJsonTransport,
        workspace_id: &str,
        limit: usize,
    ) -> Result<Vec<AlertQueueItem>, ConnectorError> {
        let (base, table, auth) = self.prepare(tx).await?;
        let lim = limit.clamp(1, 100).to_string();
        let body = self
            .table_list(
                tx,
                &base,
                table,
                &auth,
                ("active=true^ORDERBYDESCsys_updated_on", INC_FIELDS, &lim),
            )
            .await?;
        Ok(result_array(&body)
            .iter()
            .map(|r| parse_servicenow_incident_to_alert(r, table, &base, workspace_id))
            .collect())
    }

    pub async fn fetch_journal_entries_with(
        &self,
        tx: &dyn HttpJsonTransport,
        sys_id: &str,
    ) -> Result<Vec<ServiceNowJournalEntry>, ConnectorError> {
        let base = self.config.validated_base_url()?;
        let clean = validate_snow_sys_id(sys_id)?;
        let auth = self.resolve_auth(tx, &base).await?;
        let fq = format!("element_id={clean}^elementINwork_notes,comments^ORDERBYsys_created_on");
        let q = [
            ("sysparm_query", fq.as_str()),
            ("sysparm_fields", JOURNAL_FIELDS),
            ("sysparm_limit", "100"),
        ];
        let body = self
            .table_get(tx, &base, "sys_journal_field", &auth, &q)
            .await?;
        Ok(result_array(&body)
            .iter()
            .map(parse_journal_entry)
            .collect())
    }

    pub async fn get_incident_with(
        &self,
        tx: &dyn HttpJsonTransport,
        sys_id_or_number: &str,
    ) -> Result<ServiceNowIncidentDetail, ConnectorError> {
        let encoded = validate_snow_sys_id(sys_id_or_number)?;
        let (base, table, auth) = self.prepare(tx).await?;
        let t = sys_id_or_number.trim();
        let is_hex = t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit());
        let row = if is_hex {
            let p = format!("{table}/{encoded}");
            let q = [
                ("sysparm_fields", INC_FIELDS),
                ("sysparm_exclude_reference_link", "true"),
            ];
            self.table_get(tx, &base, &p, &auth, &q)
                .await?
                .get("result")
                .cloned()
        } else {
            let fq = format!("number={t}");
            let q = [
                ("sysparm_query", fq.as_str()),
                ("sysparm_limit", "1"),
                ("sysparm_fields", INC_FIELDS),
                ("sysparm_exclude_reference_link", "true"),
            ];
            let body = self.table_get(tx, &base, table, &auth, &q).await?;
            result_array(&body).first().cloned()
        };
        let Some(row) = row else {
            return Err(ConnectorError::Upstream {
                status: 404,
                detail: format!("ServiceNow incident '{t}' not found."),
            });
        };
        let incident = parse_servicenow_incident(&row, table, &base);
        let journal_entries = if !incident.sys_id.is_empty() {
            self.fetch_journal_entries_with(tx, &incident.sys_id)
                .await?
        } else {
            Vec::new()
        };
        Ok(ServiceNowIncidentDetail {
            incident,
            journal_entries,
        })
    }

    pub async fn search_incidents_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowIncident>, ConnectorError> {
        let term = sanitize_snow_query_term(query)?;
        let (base, table, auth) = self.prepare(tx).await?;
        let fq = if term.is_empty() {
            "ORDERBYDESCsys_updated_on".into()
        } else {
            format!("short_descriptionLIKE{term}^ORdescriptionLIKE{term}^ORnumberLIKE{term}^ORDERBYDESCsys_updated_on")
        };
        let lim = limit.clamp(1, 50).to_string();
        let body = self
            .table_list(tx, &base, table, &auth, (&fq, INC_FIELDS, &lim))
            .await?;
        Ok(result_array(&body)
            .iter()
            .map(|r| parse_servicenow_incident(r, table, &base))
            .collect())
    }

    pub async fn lookup_ci_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowCi>, ConnectorError> {
        let term = require_term(query, "ServiceNow CMDB CI lookup query cannot be empty.")?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        let fq =
            format!("nameLIKE{term}^ORip_addressLIKE{term}^ORfqdnLIKE{term}^ORhost_nameLIKE{term}");
        let lim = limit.clamp(1, 50).to_string();
        let body = self
            .table_list(tx, &base, "cmdb_ci", &auth, (&fq, CI_FIELDS, &lim))
            .await?;
        Ok(result_array(&body).iter().map(parse_ci).collect())
    }

    pub async fn lookup_user_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        limit: usize,
    ) -> Result<ServiceNowUserLookupResult, ConnectorError> {
        let term = require_term(query, "ServiceNow user lookup query cannot be empty.")?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        let lim = limit.clamp(1, 50).to_string();
        let uq = format!("user_nameLIKE{term}^ORnameLIKE{term}^ORemailLIKE{term}");
        let u_body = self
            .table_list(tx, &base, "sys_user", &auth, (&uq, USER_FIELDS, &lim))
            .await?;
        let gq = format!("nameLIKE{term}^ORemailLIKE{term}");
        let g_body = self
            .table_list(
                tx,
                &base,
                "sys_user_group",
                &auth,
                (&gq, GROUP_FIELDS, &lim),
            )
            .await?;
        Ok(ServiceNowUserLookupResult {
            users: result_array(&u_body).iter().map(parse_user).collect(),
            groups: result_array(&g_body).iter().map(parse_group).collect(),
        })
    }

    pub async fn create_incident_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &ServiceNowCreateIncidentRequest,
    ) -> Result<ServiceNowCreatedIncident, ConnectorError> {
        let base = self.config.validated_base_url()?;
        let table = resolve_opt_table(&self.config, req.table.as_deref())?;
        if req.short_description.trim().is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "ServiceNow short_description cannot be empty.".into(),
            ));
        }
        let auth = self.resolve_auth(tx, &base).await?;
        let mut http = TransportRequest::post(format!("{base}/api/now/table/{table}"));
        http.body = Some(TransportBody::Json(build_create_payload(req)));
        let body = self.send_json(tx, http, &auth).await?;
        let res = body.get("result").unwrap_or(&Value::Null);
        let sys_id = snow_val(res, "sys_id");
        if sys_id.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "ServiceNow create_incident response missing result.sys_id.".into(),
            });
        }
        Ok(ServiceNowCreatedIncident {
            url: format!("{base}/nav_to.do?uri={table}.do?sys_id={sys_id}"),
            sys_id,
            number: snow_disp(res, "number"),
            table: table.into(),
        })
    }

    pub async fn update_closeout_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &ServiceNowCloseoutRequest,
    ) -> Result<CloseoutWritebackResult, ConnectorError> {
        let base = self.config.validated_base_url()?;
        let table = resolve_opt_table(&self.config, req.table.as_deref())?;
        let encoded_id = validate_snow_sys_id(&req.sys_id)?;
        let state_code = map_servicenow_closeout_state(table, &req.status, &req.disposition)?;
        let auth = self.resolve_auth(tx, &base).await?;
        let mut http = TransportRequest::new(
            HttpMethod::Patch,
            format!("{base}/api/now/table/{table}/{encoded_id}"),
        );
        http.body = Some(TransportBody::Json(build_closeout_payload(
            table, state_code, req,
        )));
        self.send_json(tx, http, &auth).await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("ServiceNow {table} record updated to state {state_code}."),
            upstream_action: format!("{table}:state={state_code}"),
        })
    }

    pub async fn upload_attachment_text_with(
        &self,
        tx: &dyn HttpJsonTransport,
        table_name: &str,
        table_sys_id: &str,
        file_name: &str,
        content_type: &str,
        text_body: &str,
    ) -> Result<ServiceNowAttachment, ConnectorError> {
        let base = self.config.validated_base_url()?;
        let table = validate_servicenow_table(table_name)?;
        let clean_id = validate_snow_sys_id(table_sys_id)?;
        let safe_file = sanitize_attachment_filename(file_name)?;
        let mime = if content_type.trim().is_empty() {
            "text/plain"
        } else {
            content_type.trim()
        };
        if mime.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "ServiceNow attachment content_type contains control characters.".into(),
            ));
        }
        let auth = self.resolve_auth(tx, &base).await?;
        let mut req = TransportRequest::post(format!("{base}/api/now/attachment/file"))
            .header("Accept", "application/json")
            .header("Content-Type", mime)
            .header("Authorization", auth.as_str());
        req.query = kv(&[
            ("table_name", table),
            ("table_sys_id", &clean_id),
            ("file_name", &safe_file),
        ]);
        req.body = Some(TransportBody::Text(redact_secrets(text_body)));
        let body = tx
            .execute(req)
            .await
            .and_then(|r| r.ensure_success())
            .and_then(|r| r.json())
            .map_err(|e| self.scrub_err(e))?;
        Ok(parse_attachment(&body, table, clean_id, safe_file, mime))
    }
}

fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).into(), (*v).into()))
        .collect()
}
