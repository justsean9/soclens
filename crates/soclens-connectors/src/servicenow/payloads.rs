//! ServiceNow closeout state mappings and redacted create/closeout payload builders
//! covering `incident`, `sn_customerservice_case`, `sc_req_item`, `sn_si_incident`, and `change_request`.

use super::models::{
    ChangeType, ServiceNowCloseoutRequest, ServiceNowConfig, ServiceNowCreateChangeRequest,
    ServiceNowCreateIncidentRequest,
};
use super::models_extended::{ServiceNowCreateRecordRequest, ServiceNowUpdateRecordRequest};
use super::query::{validate_extra_field_name, validate_servicenow_table};
use crate::ConnectorError;
use serde_json::{json, Map, Value};
use soclens_core::redaction::redact_secrets;

pub fn map_servicenow_closeout_state(
    table: &str,
    status: &str,
    disposition: &str,
) -> Result<&'static str, ConnectorError> {
    let st = status.trim().to_ascii_lowercase();
    let disp = disposition.trim().to_ascii_lowercase();
    match table {
        "sn_si_incident" => match st.as_str() {
            "draft" | "new" | "10" => Ok("10"),
            "analysis" | "in_progress" | "investigating" | "16" => Ok("16"),
            "contain" | "18" => Ok("18"),
            "eradicate" | "19" => Ok("19"),
            "recover" | "20" => Ok("20"),
            "review" | "resolved" | "100" => Ok("100"),
            "closed" | "3" if disp == "false_positive" => Ok("7"),
            "closed" | "3" => Ok("3"),
            "cancelled" | "canceled" | "7" => Ok("7"),
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported ServiceNow sn_si_incident state '{other}'."
            ))),
        },
        "sn_customerservice_case" => match st.as_str() {
            "new" | "1" => Ok("1"),
            "open" | "in_progress" | "investigating" | "10" => Ok("10"),
            "awaiting_info" | "on_hold" | "hold" | "18" => Ok("18"),
            "resolved" | "6" => Ok("6"),
            "closed" | "3" => Ok("3"),
            "cancelled" | "canceled" | "7" => Ok("7"),
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported ServiceNow sn_customerservice_case state '{other}'."
            ))),
        },
        "sc_req_item" => match st.as_str() {
            "pending" | "on_hold" | "hold" | "-5" => Ok("-5"),
            "open" | "new" | "1" => Ok("1"),
            "work_in_progress" | "wip" | "in_progress" | "investigating" | "2" => Ok("2"),
            "closed_complete" | "resolved" | "closed" | "3" => Ok("3"),
            "closed_incomplete" | "4" => Ok("4"),
            "closed_skipped" | "cancelled" | "canceled" | "7" => Ok("7"),
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported ServiceNow sc_req_item state '{other}'."
            ))),
        },
        "change_request" => match st.as_str() {
            "new" | "draft" | "-5" => Ok("-5"),
            "assess" | "in_progress" | "investigating" | "-4" => Ok("-4"),
            "authorize" | "on_hold" | "hold" | "-3" => Ok("-3"),
            "scheduled" | "-2" => Ok("-2"),
            "implement" | "-1" => Ok("-1"),
            "review" | "resolved" | "0" => Ok("0"),
            "closed" | "3" => Ok("3"),
            "cancelled" | "canceled" | "4" => Ok("4"),
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported ServiceNow change_request state '{other}'."
            ))),
        },
        _ => match st.as_str() {
            "new" | "1" => Ok("1"),
            "in_progress" | "investigating" | "2" => Ok("2"),
            "on_hold" | "hold" | "3" => Ok("3"),
            "resolved" | "6" => Ok("6"),
            "closed" | "7" => Ok("7"),
            "cancelled" | "canceled" | "8" => Ok("8"),
            other => Err(ConnectorError::GuardBlocked(format!(
                "Unsupported ServiceNow incident state '{other}'."
            ))),
        },
    }
}

pub(crate) fn build_create_payload(req: &ServiceNowCreateIncidentRequest) -> Value {
    let mut map = Map::new();
    map.insert(
        "short_description".into(),
        json!(redact_secrets(req.short_description.trim())),
    );
    if !req.description.trim().is_empty() {
        map.insert(
            "description".into(),
            json!(redact_secrets(req.description.trim())),
        );
    }
    let opts = [
        ("impact", &req.impact),
        ("urgency", &req.urgency),
        ("priority", &req.priority),
        ("category", &req.category),
        ("assignment_group", &req.assignment_group),
        ("assigned_to", &req.assigned_to),
        ("caller_id", &req.caller_id),
        ("cmdb_ci", &req.cmdb_ci),
        ("work_notes", &req.work_notes),
    ];
    for (k, v) in opts {
        if let Some(s) = v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            map.insert(k.into(), json!(redact_secrets(s)));
        }
    }
    Value::Object(map)
}

fn push_opt(map: &mut Map<String, Value>, k: &str, opt: Option<&str>) {
    if let Some(s) = opt.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert(k.into(), json!(redact_secrets(s)));
    }
}

pub(crate) fn build_create_record_payload(
    table: &str,
    req: &ServiceNowCreateRecordRequest,
) -> Result<Value, ConnectorError> {
    if req.short_description.trim().is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow short_description cannot be empty.".into(),
        ));
    }
    validate_opt_scale_digit(req.impact.as_deref(), "impact")?;
    validate_opt_scale_digit(req.urgency.as_deref(), "urgency")?;
    validate_opt_scale_digit(req.priority.as_deref(), "priority")?;
    let mut map = Map::new();
    map.insert(
        "short_description".into(),
        json!(redact_secrets(req.short_description.trim())),
    );
    if !req.description.trim().is_empty() {
        map.insert(
            "description".into(),
            json!(redact_secrets(req.description.trim())),
        );
    }
    let common = [
        ("impact", req.impact.as_deref()),
        ("urgency", req.urgency.as_deref()),
        ("priority", req.priority.as_deref()),
        ("category", req.category.as_deref()),
        ("subcategory", req.subcategory.as_deref()),
        ("contact_type", req.contact_type.as_deref()),
        ("assignment_group", req.assignment_group.as_deref()),
        ("assigned_to", req.assigned_to.as_deref()),
        ("cmdb_ci", req.cmdb_ci.as_deref()),
        ("work_notes", req.work_notes.as_deref()),
        ("comments", req.comments.as_deref()),
        ("correlation_id", req.correlation_id.as_deref()),
    ];
    for (k, v) in common {
        push_opt(&mut map, k, v);
    }
    if map.contains_key("correlation_id") {
        let disp = req
            .correlation_display
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("SOCLens");
        map.insert("correlation_display".into(), json!(redact_secrets(disp)));
    }
    if table == "sn_customerservice_case" {
        push_opt(&mut map, "account", req.account.as_deref());
        push_opt(&mut map, "contact", req.contact.as_deref());
        push_opt(&mut map, "consumer", req.consumer.as_deref());
        push_opt(&mut map, "product", req.product.as_deref());
        push_opt(&mut map, "asset", req.asset.as_deref());
    } else if table == "change_request" {
        let ct = match req.change_type.as_deref() {
            Some(raw) => ChangeType::parse_strict(raw)?,
            None => ChangeType::Normal,
        };
        map.insert("type".into(), json!(ct.as_str()));
        let req_by = req
            .caller_id
            .as_deref()
            .or(req.requested_for.as_deref())
            .or(req.contact.as_deref());
        push_opt(&mut map, "requested_by", req_by);
        push_opt(&mut map, "company", req.account.as_deref());
        push_opt(&mut map, "justification", req.justification.as_deref());
        push_opt(&mut map, "backout_plan", req.backout_plan.as_deref());
        push_opt(
            &mut map,
            "implementation_plan",
            req.implementation_plan.as_deref(),
        );
        push_opt(&mut map, "test_plan", req.test_plan.as_deref());
        push_opt(
            &mut map,
            "risk_impact_analysis",
            req.risk_impact_analysis.as_deref(),
        );
    } else {
        let caller = req
            .caller_id
            .as_deref()
            .or(req.contact.as_deref())
            .or(req.requested_for.as_deref());
        push_opt(&mut map, "caller_id", caller);
        push_opt(&mut map, "company", req.account.as_deref());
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

pub(crate) fn validate_opt_scale_digit(
    opt: Option<&str>,
    field: &str,
) -> Result<(), ConnectorError> {
    let Some(v) = opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if matches!(v, "1" | "2" | "3" | "4" | "5") {
        Ok(())
    } else {
        Err(ConnectorError::GuardBlocked(format!(
            "Invalid ServiceNow {field} '{v}'; expected 1..=5."
        )))
    }
}

pub(crate) fn build_create_change_payload(
    req: &ServiceNowCreateChangeRequest,
) -> Result<Value, ConnectorError> {
    if req.short_description.trim().is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow change_request short_description cannot be empty.".into(),
        ));
    }
    validate_opt_scale_digit(req.impact.as_deref(), "impact")?;
    validate_opt_scale_digit(req.urgency.as_deref(), "urgency")?;
    validate_opt_scale_digit(req.priority.as_deref(), "priority")?;
    let mut map = Map::new();
    map.insert(
        "short_description".into(),
        json!(redact_secrets(req.short_description.trim())),
    );
    map.insert("type".into(), json!(req.change_type.as_str()));
    if let Some(st) = req
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let code = map_servicenow_closeout_state("change_request", st, "")?;
        map.insert("state".into(), json!(code));
    }
    if !req.description.trim().is_empty() {
        map.insert(
            "description".into(),
            json!(redact_secrets(req.description.trim())),
        );
    }
    for (k, v) in [
        ("category", req.category.as_deref()),
        ("impact", req.impact.as_deref()),
        ("urgency", req.urgency.as_deref()),
        ("priority", req.priority.as_deref()),
        ("risk", req.risk.as_deref()),
        ("assignment_group", req.assignment_group.as_deref()),
        ("assigned_to", req.assigned_to.as_deref()),
        ("cmdb_ci", req.cmdb_ci.as_deref()),
        ("requested_by", req.requested_by.as_deref()),
        ("company", req.company.as_deref()),
        ("justification", req.justification.as_deref()),
        ("backout_plan", req.backout_plan.as_deref()),
        ("implementation_plan", req.implementation_plan.as_deref()),
        ("test_plan", req.test_plan.as_deref()),
        ("risk_impact_analysis", req.risk_impact_analysis.as_deref()),
        ("work_notes", req.work_notes.as_deref()),
        ("correlation_id", req.correlation_id.as_deref()),
    ] {
        push_opt(&mut map, k, v);
    }
    if map.contains_key("correlation_id") {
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

pub(crate) fn build_closeout_payload(
    table: &str,
    state_code: &str,
    req: &ServiceNowCloseoutRequest,
) -> Value {
    let mut map = Map::new();
    map.insert("state".into(), json!(state_code));
    let wn = req.work_notes.trim();
    if !wn.is_empty() {
        map.insert("work_notes".into(), json!(redact_secrets(wn)));
    }
    let closing = matches!(
        (table, state_code),
        ("incident", "6" | "7")
            | ("sn_si_incident", "3" | "7" | "100")
            | ("sn_customerservice_case", "6" | "3" | "7")
            | ("sc_req_item", "3" | "4" | "7")
            | ("change_request", "0" | "3" | "4")
    );
    let disp = req.disposition.trim().to_ascii_lowercase();
    let code = req
        .close_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            closing.then(|| {
                if table == "change_request" {
                    if state_code == "4" || disp == "false_positive" {
                        "unsuccessful".into()
                    } else {
                        "successful".into()
                    }
                } else {
                    match disp.as_str() {
                        "false_positive" => "False Positive".into(),
                        "benign_positive" => "Not Solved (Not Reproducible)".into(),
                        _ => "Solved (Permanently)".into(),
                    }
                }
            })
        });
    match table {
        "sn_customerservice_case" => {
            if let Some(c) = code {
                map.insert("resolution_code".into(), json!(redact_secrets(&c)));
            }
        }
        "sc_req_item" => {}
        _ => {
            if let Some(c) = code {
                map.insert("close_code".into(), json!(redact_secrets(&c)));
            }
        }
    }
    let notes = req
        .close_notes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| (closing && !wn.is_empty()).then_some(wn));
    if let Some(n) = notes {
        map.insert("close_notes".into(), json!(redact_secrets(n)));
    }
    Value::Object(map)
}

pub(crate) fn build_update_record_payload(
    table: &str,
    req: &ServiceNowUpdateRecordRequest,
) -> Result<Value, ConnectorError> {
    let mut map = Map::new();
    let disp = req.disposition.as_deref().map(str::trim).unwrap_or("");
    let mut closing_code: Option<&'static str> = None;
    if let Some(raw_state) = req
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let code = map_servicenow_closeout_state(table, raw_state, disp)?;
        map.insert("state".into(), json!(code));
        let is_closing = matches!(
            (table, code),
            ("incident", "6" | "7")
                | ("sn_si_incident", "3" | "7" | "100")
                | ("sn_customerservice_case", "6" | "3" | "7")
                | ("sc_req_item", "3" | "4" | "7")
                | ("change_request", "0" | "3" | "4")
        );
        if is_closing {
            closing_code = Some(code);
        }
    }
    push_opt(&mut map, "assigned_to", req.assigned_to.as_deref());
    push_opt(
        &mut map,
        "assignment_group",
        req.assignment_group.as_deref(),
    );
    push_opt(&mut map, "work_notes", req.work_notes.as_deref());
    push_opt(&mut map, "comments", req.comments.as_deref());

    let code = req
        .close_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            closing_code.map(|state_code| {
                if table == "change_request" {
                    if state_code == "4" || disp.eq_ignore_ascii_case("false_positive") {
                        "unsuccessful".into()
                    } else {
                        "successful".into()
                    }
                } else {
                    match disp.to_ascii_lowercase().as_str() {
                        "false_positive" => "False Positive".into(),
                        "benign_positive" => "Not Solved (Not Reproducible)".into(),
                        _ => "Solved (Permanently)".into(),
                    }
                }
            })
        });
    match table {
        "sn_customerservice_case" => {
            if let Some(c) = code {
                map.insert("resolution_code".into(), json!(redact_secrets(&c)));
            }
        }
        "sc_req_item" => {}
        _ => {
            if let Some(c) = code {
                map.insert("close_code".into(), json!(redact_secrets(&c)));
            }
        }
    }
    push_opt(&mut map, "close_notes", req.close_notes.as_deref());
    for (k, v) in &req.extra_fields {
        let valid_k = validate_extra_field_name(k)?;
        let val = v.trim();
        if !val.is_empty() && !map.contains_key(valid_k) {
            map.insert(valid_k.into(), json!(redact_secrets(val)));
        }
    }
    if map.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow update requires at least one field (state, assignment, work_notes, comments, or u_* extra field).".into(),
        ));
    }
    Ok(Value::Object(map))
}

pub(crate) fn resolve_opt_table(
    cfg: &ServiceNowConfig,
    opt: Option<&str>,
) -> Result<&'static str, ConnectorError> {
    match opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => validate_servicenow_table(t),
        None => cfg.resolved_table(),
    }
}
