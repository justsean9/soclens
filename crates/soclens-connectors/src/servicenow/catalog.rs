//! ServiceNow Service Catalog REST API (`/api/sn_sc/servicecatalog/*`) and
//! RITM (`sc_req_item`) orchestration with direct `sc_request` + `sc_req_item` fallback.

use super::auth::ServiceNowConnector;
use super::catalog_parse::{
    build_ritm_enrichment_patch, insert_opt_redacted, parse_catalog_item, resolve_requested_for,
};
use super::client::RITM_FIELDS;
use super::models_extended::{
    ServiceNowCatalogItem, ServiceNowCreateRecordRequest, ServiceNowCreatedRecord,
};
use super::payloads::validate_opt_scale_digit;
use super::query::{
    build_snow_record_url, is_optional_table_error, kv, result_array, sanitize_snow_query_term,
    snow_disp, snow_val, validate_catalog_var_name, validate_extra_field_name,
    validate_snow_hex_sys_id,
};
use crate::transport::{HttpJsonTransport, TransportBody, TransportRequest};
use crate::ConnectorError;
use serde_json::{json, Map, Value};
use soclens_core::redaction::redact_secrets;
use std::time::Duration;

const SC_CAT_ITEM_FIELDS: &str = "sys_id,name,short_description,category,active,sys_class_name";

impl ServiceNowConnector {
    pub(crate) async fn list_catalog_items_with_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        auth: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowCatalogItem>, ConnectorError> {
        let term = sanitize_snow_query_term(query)?;
        let lim = limit.clamp(1, 50).to_string();
        let mut req = TransportRequest::get(format!("{base}/api/sn_sc/servicecatalog/items"));
        let mut pairs = vec![("sysparm_limit", lim.as_str())];
        if !term.is_empty() {
            pairs.push(("sysparm_text", term.as_str()));
        }
        req.query = kv(&pairs);
        match self.send_json(tx, req, auth).await {
            Ok(body) => Ok(result_array(&body).iter().map(parse_catalog_item).collect()),
            Err(err) if is_optional_table_error(&err) => {
                let fq = if term.is_empty() {
                    "active=true^sys_class_name!=sc_cat_item_content^ORDERBYname".into()
                } else {
                    format!(
                        "active=true^sys_class_name!=sc_cat_item_content^nameLIKE{term}^ORshort_descriptionLIKE{term}^ORDERBYname"
                    )
                };
                let body = self
                    .table_list(
                        tx,
                        base,
                        "sc_cat_item",
                        auth,
                        (&fq, SC_CAT_ITEM_FIELDS, &lim),
                    )
                    .await?;
                Ok(result_array(&body).iter().map(parse_catalog_item).collect())
            }
            Err(err) => Err(err),
        }
    }

    pub async fn list_catalog_items_with(
        &self,
        tx: &dyn HttpJsonTransport,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ServiceNowCatalogItem>, ConnectorError> {
        let _ = sanitize_snow_query_term(query)?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        self.list_catalog_items_with_auth(tx, &base, &auth, query, limit)
            .await
    }

    pub async fn get_catalog_item_with(
        &self,
        tx: &dyn HttpJsonTransport,
        cat_item_sys_id: &str,
    ) -> Result<ServiceNowCatalogItem, ConnectorError> {
        let hex_id = validate_snow_hex_sys_id(cat_item_sys_id)?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        let req = TransportRequest::get(format!("{base}/api/sn_sc/servicecatalog/items/{hex_id}"));
        let body = self.send_json(tx, req, &auth).await?;
        let res = body.get("result").unwrap_or(&Value::Null);
        let item = parse_catalog_item(res);
        if item.sys_id.is_empty() && item.name.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 404,
                detail: format!("ServiceNow catalog item '{hex_id}' not found."),
            });
        }
        Ok(item)
    }

    pub async fn create_ritm_with(
        &self,
        tx: &dyn HttpJsonTransport,
        req: &ServiceNowCreateRecordRequest,
    ) -> Result<ServiceNowCreatedRecord, ConnectorError> {
        if req.short_description.trim().is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "ServiceNow short_description cannot be empty.".into(),
            ));
        }
        validate_opt_scale_digit(req.impact.as_deref(), "impact")?;
        validate_opt_scale_digit(req.urgency.as_deref(), "urgency")?;
        validate_opt_scale_digit(req.priority.as_deref(), "priority")?;
        for k in req.extra_fields.keys() {
            validate_extra_field_name(k)?;
        }
        let mut vars_obj = Map::new();
        for (k, v) in &req.catalog_variables {
            let vk = validate_catalog_var_name(k)?;
            vars_obj.insert(vk.into(), json!(redact_secrets(v.trim())));
        }
        let requested_for = resolve_requested_for(req)?;
        let cat_item_hex = match req
            .cat_item
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(validate_snow_hex_sys_id(raw)?),
            None => None,
        };
        let base = self.config.validated_base_url()?;
        let portal_base = self.config.validated_portal_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        let qty = req.quantity.unwrap_or(1).clamp(1, 100).to_string();

        if let Some(ref cat_hex) = cat_item_hex {
            let mut order_body = Map::new();
            order_body.insert("sysparm_quantity".into(), json!(qty));
            if let Some(ref rf) = requested_for {
                order_body.insert("sysparm_requested_for".into(), json!(rf));
            }
            if !vars_obj.is_empty() {
                order_body.insert("variables".into(), Value::Object(vars_obj));
            }
            let mut order_req = TransportRequest::post(format!(
                "{base}/api/sn_sc/servicecatalog/items/{cat_hex}/order_now"
            ));
            order_req.body = Some(TransportBody::Json(Value::Object(order_body)));
            match self.send_json(tx, order_req, &auth).await {
                Ok(order_resp) => {
                    return self
                        .finish_order_now_ritm(
                            tx,
                            &base,
                            &portal_base,
                            &auth,
                            req,
                            cat_hex,
                            requested_for.as_deref(),
                            &order_resp,
                        )
                        .await;
                }
                Err(ConnectorError::Upstream {
                    status: 403 | 404, ..
                }) => {
                    let mut created = self
                        .create_ritm_direct_with_auth(
                            tx,
                            &base,
                            &portal_base,
                            &auth,
                            req,
                            Some(cat_hex.as_str()),
                            requested_for.as_deref(),
                            &qty,
                        )
                        .await?;
                    created.warnings.push(
                        "Service Catalog API unavailable (403/404); created RITM via Table API fallback."
                            .into(),
                    );
                    return Ok(created);
                }
                Err(err) => return Err(err),
            }
        }
        self.create_ritm_direct_with_auth(
            tx,
            &base,
            &portal_base,
            &auth,
            req,
            None,
            requested_for.as_deref(),
            &qty,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_order_now_ritm(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        portal_base: &str,
        auth: &str,
        req: &ServiceNowCreateRecordRequest,
        cat_hex: &str,
        requested_for: Option<&str>,
        order_resp: &Value,
    ) -> Result<ServiceNowCreatedRecord, ConnectorError> {
        let res = order_resp.get("result").unwrap_or(&Value::Null);
        let raw_req_id = {
            let rid = snow_val(res, "request_id");
            if !rid.is_empty() {
                rid
            } else {
                snow_val(res, "sys_id")
            }
        };
        let request_id = validate_snow_hex_sys_id(&raw_req_id)?;
        let request_number = {
            let rn = snow_disp(res, "request_number");
            if !rn.is_empty() {
                rn
            } else {
                snow_disp(res, "number")
            }
        };

        let fq = format!("request={request_id}");
        let mut found_ritm: Option<Value> = None;
        for attempt in 0..3u64 {
            let body = self
                .table_list(tx, base, "sc_req_item", auth, (&fq, RITM_FIELDS, "10"))
                .await?;
            let rows = result_array(&body);
            if !rows.is_empty() {
                found_ritm = rows
                    .iter()
                    .find(|r| snow_val(r, "cat_item").eq_ignore_ascii_case(cat_hex))
                    .or_else(|| rows.first())
                    .cloned();
                break;
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_millis(50 * (attempt + 1))).await;
            }
        }
        let Some(ritm_row) = found_ritm else {
            return Ok(ServiceNowCreatedRecord {
                url: build_snow_record_url(portal_base, "sc_request", &request_id),
                sys_id: request_id.clone(),
                number: request_number.clone(),
                table: "sc_request".into(),
                request_id,
                request_number,
                used_fallback: false,
                warnings: vec![
                    "Catalog order succeeded, but child sc_req_item lookup returned no rows yet."
                        .into(),
                ],
            });
        };
        let ritm_sys_id = validate_snow_hex_sys_id(&snow_val(&ritm_row, "sys_id"))?;
        let mut ritm_number = snow_disp(&ritm_row, "number");
        let patch = build_ritm_enrichment_patch(req, requested_for)?;
        if patch.as_object().is_some_and(|o| !o.is_empty()) {
            let patched = self
                .table_patch(tx, base, "sc_req_item", &ritm_sys_id, auth, patch)
                .await?;
            let p_num = snow_disp(patched.get("result").unwrap_or(&Value::Null), "number");
            if !p_num.is_empty() {
                ritm_number = p_num;
            }
        }
        Ok(ServiceNowCreatedRecord {
            url: build_snow_record_url(portal_base, "sc_req_item", &ritm_sys_id),
            sys_id: ritm_sys_id,
            number: ritm_number,
            table: "sc_req_item".into(),
            request_id,
            request_number,
            used_fallback: false,
            warnings: Vec::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_ritm_direct_with_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        portal_base: &str,
        auth: &str,
        req: &ServiceNowCreateRecordRequest,
        cat_hex: Option<&str>,
        requested_for: Option<&str>,
        qty: &str,
    ) -> Result<ServiceNowCreatedRecord, ConnectorError> {
        let mut req_map = Map::new();
        insert_opt_redacted(
            &mut req_map,
            "short_description",
            Some(&req.short_description),
        );
        insert_opt_redacted(&mut req_map, "description", Some(&req.description));
        insert_opt_redacted(&mut req_map, "requested_for", requested_for);
        insert_opt_redacted(&mut req_map, "company", req.account.as_deref());
        insert_opt_redacted(
            &mut req_map,
            "assignment_group",
            req.assignment_group.as_deref(),
        );
        insert_opt_redacted(&mut req_map, "assigned_to", req.assigned_to.as_deref());
        insert_opt_redacted(&mut req_map, "impact", req.impact.as_deref());
        insert_opt_redacted(&mut req_map, "urgency", req.urgency.as_deref());
        insert_opt_redacted(&mut req_map, "priority", req.priority.as_deref());
        insert_opt_redacted(&mut req_map, "work_notes", req.work_notes.as_deref());
        insert_opt_redacted(
            &mut req_map,
            "correlation_id",
            req.correlation_id.as_deref(),
        );
        let parent_body = self
            .table_post(tx, base, "sc_request", auth, Value::Object(req_map))
            .await?;
        let p_res = parent_body.get("result").unwrap_or(&Value::Null);
        let request_id = validate_snow_hex_sys_id(&snow_val(p_res, "sys_id"))?;
        let request_number = snow_disp(p_res, "number");

        let mut ritm_val = build_ritm_enrichment_patch(req, requested_for)?;
        let ritm_map = ritm_val.as_object_mut().expect("object patch");
        ritm_map.insert("request".into(), json!(request_id));
        ritm_map.insert("quantity".into(), json!(qty));
        if let Some(ch) = cat_hex {
            ritm_map.insert("cat_item".into(), json!(ch));
        }
        if !req.catalog_variables.is_empty() {
            let lines: Vec<String> = req
                .catalog_variables
                .iter()
                .map(|(k, v)| format!("{k}: {}", redact_secrets(v.trim())))
                .collect();
            let existing = ritm_map
                .get("work_notes")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let note = if existing.is_empty() {
                format!("Catalog Variables:\n{}", lines.join("\n"))
            } else {
                format!("{existing}\n\nCatalog Variables:\n{}", lines.join("\n"))
            };
            ritm_map.insert("work_notes".into(), json!(redact_secrets(&note)));
        }
        let ritm_body = self
            .table_post(tx, base, "sc_req_item", auth, ritm_val)
            .await?;
        let r_res = ritm_body.get("result").unwrap_or(&Value::Null);
        let ritm_sys_id = snow_val(r_res, "sys_id");
        if ritm_sys_id.is_empty() {
            return Err(ConnectorError::Upstream {
                status: 502,
                detail: "ServiceNow fallback sc_req_item response missing result.sys_id.".into(),
            });
        }
        Ok(ServiceNowCreatedRecord {
            url: build_snow_record_url(portal_base, "sc_req_item", &ritm_sys_id),
            sys_id: ritm_sys_id,
            number: snow_disp(r_res, "number"),
            table: "sc_req_item".into(),
            request_id,
            request_number,
            used_fallback: true,
            warnings: Vec::new(),
        })
    }
}
