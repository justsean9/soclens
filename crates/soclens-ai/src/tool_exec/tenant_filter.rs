use super::handlers_external::filter_threats_for_tenant;
use super::helpers::{blocked_out, ok_out};
use super::{tenant_matches_scope, ToolExecutionOutput};
use serde_json::{json, Value};
use soclens_connectors::dfir_iris::IrisCase;
use soclens_connectors::servicenow::{
    ServiceNowContact, ServiceNowIncident, ServiceNowIncidentDetail,
};
use soclens_core::AlertQueueItem;

/// Fail-closed multi-candidate tenant scope check delegating to `tenant_matches_scope`.
/// - If all candidates are empty, treats the record as unscoped (`"global"`).
/// - If any candidate identifies a specific tenant, `"global"` / empty active scope is rejected,
///   and a specific active tenant must match at least one non-global candidate.
fn candidates_match_tenant(candidates: &[&str], active_tenant: &str) -> bool {
    let non_empty: Vec<&str> = candidates
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty.is_empty() {
        return tenant_matches_scope("", active_tenant);
    }
    if non_empty.iter().all(|c| c.eq_ignore_ascii_case("global")) {
        return tenant_matches_scope("global", active_tenant);
    }
    let active = active_tenant.trim();
    if active.is_empty() || active.eq_ignore_ascii_case("global") {
        return false;
    }
    non_empty
        .iter()
        .filter(|c| !c.eq_ignore_ascii_case("global"))
        .any(|c| tenant_matches_scope(c, active))
}

fn json_field_str<'a>(row: &'a Value, key: &str) -> &'a str {
    row.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
}

pub fn check_snow_incident_tenant(inc: &ServiceNowIncident, active_tenant: &str) -> bool {
    candidates_match_tenant(&[inc.company.as_str(), inc.account.as_str()], active_tenant)
}

pub fn filter_snow_incidents_for_tenant(
    incidents: Vec<ServiceNowIncident>,
    active_tenant: &str,
) -> Vec<ServiceNowIncident> {
    incidents
        .into_iter()
        .filter(|inc| check_snow_incident_tenant(inc, active_tenant))
        .collect()
}

pub fn check_snow_contact_tenant(contact: &ServiceNowContact, active_tenant: &str) -> bool {
    candidates_match_tenant(
        &[
            contact.account_name.as_str(),
            contact.account_sys_id.as_str(),
        ],
        active_tenant,
    )
}

pub fn filter_snow_contacts_for_tenant(
    contacts: Vec<ServiceNowContact>,
    active_tenant: &str,
) -> Vec<ServiceNowContact> {
    contacts
        .into_iter()
        .filter(|c| check_snow_contact_tenant(c, active_tenant))
        .collect()
}

/// Fail-closed tenant guard for `snow_get_incident`.
pub fn guard_snow_incident_detail(
    detail: ServiceNowIncidentDetail,
    active_tenant: &str,
) -> ToolExecutionOutput {
    if !check_snow_incident_tenant(&detail.incident, active_tenant) {
        return blocked_out(
            "Blocked cross-tenant ServiceNow incident access",
            format!(
                "Incident {} is outside the active tenant scope.",
                detail.incident.number
            ),
        );
    }
    ok_out(
        format!("Fetched ServiceNow incident {}", detail.incident.number),
        json!(detail),
    )
}

pub fn check_iris_case_tenant(case: &IrisCase, active_tenant: &str) -> bool {
    let cid = case.customer_id.trim();
    let prefixed = if cid.is_empty() || cid.to_ascii_lowercase().starts_with("customer_") {
        String::new()
    } else {
        format!("customer_{cid}")
    };
    candidates_match_tenant(
        &[case.customer_name.as_str(), cid, prefixed.as_str()],
        active_tenant,
    )
}

pub fn filter_iris_cases_for_tenant(cases: Vec<IrisCase>, active_tenant: &str) -> Vec<IrisCase> {
    cases
        .into_iter()
        .filter(|c| check_iris_case_tenant(c, active_tenant))
        .collect()
}

pub fn filter_crowdstrike_alerts_for_tenant(alerts: Vec<Value>, active_tenant: &str) -> Vec<Value> {
    alerts
        .into_iter()
        .filter(|row| {
            let dev_cid = row
                .pointer("/device/cid")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            candidates_match_tenant(
                &[
                    json_field_str(row, "tenant_id"),
                    json_field_str(row, "cid"),
                    dev_cid,
                ],
                active_tenant,
            )
        })
        .collect()
}

pub fn filter_defender_incidents_for_tenant(
    incidents: Vec<Value>,
    active_tenant: &str,
) -> Vec<Value> {
    incidents
        .into_iter()
        .filter(|row| {
            candidates_match_tenant(
                &[
                    json_field_str(row, "tenantId"),
                    json_field_str(row, "tenant_id"),
                ],
                active_tenant,
            )
        })
        .collect()
}

fn collect_project_candidates<'a>(val: &'a Value, out: &mut Vec<&'a str>) {
    match val {
        Value::String(s) => {
            let t = s.trim();
            if !t.is_empty() {
                out.push(t);
            }
        }
        Value::Object(map) => {
            for k in ["slug", "name", "id"] {
                if let Some(s) = map.get(k).and_then(Value::as_str).map(str::trim) {
                    if !s.is_empty() {
                        out.push(s);
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_project_candidates(item, out);
            }
        }
        _ => {}
    }
}

pub fn filter_wiz_issues_for_tenant(issues: Vec<Value>, active_tenant: &str) -> Vec<Value> {
    issues
        .into_iter()
        .filter(|row| {
            let mut candidates = Vec::new();
            let tid = json_field_str(row, "tenant_id");
            if !tid.is_empty() {
                candidates.push(tid);
            }
            if let Some(projs) = row.get("projects") {
                collect_project_candidates(projs, &mut candidates);
            }
            if let Some(proj) = row.get("project") {
                collect_project_candidates(proj, &mut candidates);
            }
            candidates_match_tenant(&candidates, active_tenant)
        })
        .collect()
}

pub fn filter_rf_alerts_for_tenant(
    items: Vec<AlertQueueItem>,
    active_tenant: &str,
    query: &str,
) -> Vec<AlertQueueItem> {
    let q = query.trim().to_ascii_lowercase();
    filter_threats_for_tenant(items, active_tenant)
        .into_iter()
        .filter(|a| {
            q.is_empty()
                || a.title.to_ascii_lowercase().contains(&q)
                || a.summary.to_ascii_lowercase().contains(&q)
        })
        .collect()
}
