//! ServiceNow Service Catalog JSON parsing, recursive container variable flattening,
//! and RITM enrichment payload builders.

use super::models_extended::{
    ServiceNowCatalogChoice, ServiceNowCatalogItem, ServiceNowCatalogVariable,
    ServiceNowCreateRecordRequest,
};
use super::query::{snow_disp, snow_val, validate_extra_field_name, validate_snow_hex_sys_id};
use crate::ConnectorError;
use serde_json::{json, Map, Value};
use soclens_core::redaction::redact_secrets;

const MAX_VAR_DEPTH: usize = 8;

fn friendly_type_from_code(code: i32) -> &'static str {
    match code {
        1 => "yes_no",
        2 => "multi_line_text",
        3 => "multiple_choice",
        5 => "select_box",
        6 => "single_line_text",
        7 => "check_box",
        8 => "reference",
        9 => "date",
        10 => "date_time",
        16 => "wide_single_line_text",
        18 => "lookup_select_box",
        19 => "container_start",
        20 => "container_end",
        21 => "list_collector",
        22 => "lookup_multiple_choice",
        24 => "container_split",
        25 => "masked",
        26 => "email",
        27 => "url",
        28 => "ip_address",
        31 => "requested_for",
        _ => "single_line_text",
    }
}

fn is_layout_only_variable(var_type: i32, field_type: &str) -> bool {
    matches!(var_type, 19 | 20 | 24)
        || matches!(
            field_type,
            "container_start"
                | "container_end"
                | "container_split"
                | "label"
                | "break"
                | "rich_text_label"
                | "ui_page"
                | "macro"
                | "macro_with_label"
                | "custom"
                | "custom_with_label"
        )
}

fn parse_category_label(row: &Value) -> String {
    match row.get("category") {
        Some(Value::Object(obj)) => obj
            .get("title")
            .or_else(|| obj.get("display_value"))
            .or_else(|| obj.get("name"))
            .or_else(|| obj.get("sys_id"))
            .or_else(|| obj.get("value"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
        _ => snow_disp(row, "category"),
    }
}

fn parse_var_choices(v: &Value) -> Vec<ServiceNowCatalogChoice> {
    v.get("choices")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|c| {
                    let value = snow_val(c, "value");
                    let label = snow_disp(c, "label");
                    let lbl = if label.is_empty() {
                        value.clone()
                    } else {
                        label
                    };
                    (!value.is_empty() || !lbl.is_empty())
                        .then_some(ServiceNowCatalogChoice { value, label: lbl })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Recursively flatten catalog item `variables[]` including nested container `children[]`.
pub(crate) fn flatten_catalog_variables(
    nodes: &[Value],
    depth: usize,
    out: &mut Vec<ServiceNowCatalogVariable>,
) {
    if depth > MAX_VAR_DEPTH {
        return;
    }
    for node in nodes {
        let var_type = node
            .get("type")
            .and_then(|t| t.as_i64().or_else(|| t.as_str()?.parse::<i64>().ok()))
            .unwrap_or(6) as i32;
        let raw_friendly = snow_val(node, "friendly_type").to_ascii_lowercase();
        let field_type = if raw_friendly.is_empty() {
            friendly_type_from_code(var_type).to_string()
        } else {
            raw_friendly
        };
        let name = snow_val(node, "name");
        if !is_layout_only_variable(var_type, &field_type) && !name.is_empty() {
            let label = snow_disp(node, "label");
            let bool_flag = |k: &str| {
                node.get(k)
                    .and_then(|m| {
                        m.as_bool()
                            .or_else(|| m.as_str().map(|s| s.eq_ignore_ascii_case("true")))
                    })
                    .unwrap_or(false)
            };
            let def_val = snow_val(node, "value");
            out.push(ServiceNowCatalogVariable {
                sys_id: snow_val(node, "sys_id"),
                name: name.clone(),
                label: if label.is_empty() { name } else { label },
                var_type,
                field_type,
                mandatory: bool_flag("mandatory"),
                read_only: bool_flag("read_only"),
                default_value: redact_secrets(&def_val),
                reference: snow_val(node, "reference"),
                help_text: redact_secrets(&snow_val(node, "help_text")),
                choices: parse_var_choices(node),
            });
        }
        if let Some(children) = node.get("children").and_then(Value::as_array) {
            flatten_catalog_variables(children, depth + 1, out);
        }
    }
}

pub(crate) fn parse_catalog_item(row: &Value) -> ServiceNowCatalogItem {
    let mut variables = Vec::new();
    if let Some(vars) = row.get("variables").and_then(Value::as_array) {
        flatten_catalog_variables(vars, 0, &mut variables);
    }
    ServiceNowCatalogItem {
        sys_id: snow_val(row, "sys_id"),
        name: redact_secrets(&snow_disp(row, "name")),
        short_description: redact_secrets(&snow_disp(row, "short_description")),
        category: parse_category_label(row),
        price: snow_disp(row, "price"),
        item_type: snow_disp(row, "type"),
        variables,
    }
}

pub(crate) fn resolve_requested_for(
    req: &ServiceNowCreateRecordRequest,
) -> Result<Option<String>, ConnectorError> {
    let raw = req
        .requested_for
        .as_deref()
        .or(req.caller_id.as_deref())
        .or(req.contact.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match raw {
        Some(id) => Ok(Some(validate_snow_hex_sys_id(id)?)),
        None => Ok(None),
    }
}

pub(crate) fn insert_opt_redacted(map: &mut Map<String, Value>, key: &str, opt: Option<&str>) {
    if let Some(val) = opt.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert(key.into(), json!(redact_secrets(val)));
    }
}

pub(crate) fn build_ritm_enrichment_patch(
    req: &ServiceNowCreateRecordRequest,
    requested_for: Option<&str>,
) -> Result<Value, ConnectorError> {
    let mut map = Map::new();
    insert_opt_redacted(&mut map, "short_description", Some(&req.short_description));
    insert_opt_redacted(&mut map, "description", Some(&req.description));
    insert_opt_redacted(&mut map, "work_notes", req.work_notes.as_deref());
    insert_opt_redacted(&mut map, "comments", req.comments.as_deref());
    insert_opt_redacted(
        &mut map,
        "assignment_group",
        req.assignment_group.as_deref(),
    );
    insert_opt_redacted(&mut map, "assigned_to", req.assigned_to.as_deref());
    insert_opt_redacted(&mut map, "cmdb_ci", req.cmdb_ci.as_deref());
    insert_opt_redacted(&mut map, "urgency", req.urgency.as_deref());
    insert_opt_redacted(&mut map, "impact", req.impact.as_deref());
    insert_opt_redacted(&mut map, "priority", req.priority.as_deref());
    insert_opt_redacted(&mut map, "requested_for", requested_for);
    insert_opt_redacted(&mut map, "company", req.account.as_deref());
    insert_opt_redacted(&mut map, "correlation_id", req.correlation_id.as_deref());
    if req
        .correlation_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        let disp = req
            .correlation_display
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("SOCLens");
        map.insert("correlation_display".into(), json!(redact_secrets(disp)));
    }
    for (k, v) in &req.extra_fields {
        let valid_k = validate_extra_field_name(k)?;
        let val = v.trim();
        if !val.is_empty() && !map.contains_key(valid_k) {
            map.insert(valid_k.into(), json!(redact_secrets(val)));
        }
    }
    Ok(Value::Object(map))
}
