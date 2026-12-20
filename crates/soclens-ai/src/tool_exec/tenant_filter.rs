use super::handlers_external::filter_threats_for_tenant;
use super::helpers::{blocked_out, ok_out};
use super::{tenant_matches_scope, ToolExecutionOutput};
use crate::learning::extract_tenant_from_json;
use serde_json::{json, Map, Value};
use soclens_connectors::dfir_iris::IrisCase;
use soclens_connectors::servicenow::{
    ServiceNowContact, ServiceNowIncident, ServiceNowIncidentDetail,
};
use soclens_core::AlertQueueItem;

/// Explicit tenant-isolation mode for tool execution across Hunt, Queue, and Swarm turns.
///
/// - `UnscopedHunt`: Hunt channels (`scope_type == "channel"`) and standalone/Hunt-launched
///   Swarms may query across all configured sources and tenant Splunk catalogs.
/// - `Scoped(tenant_id)`: Queue alert triage threads (`scope_type == "queue"`) and
///   alert-launched Swarms are strictly isolated to `tenant_id` (+ `"global"` where allowed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolTenantScope {
    UnscopedHunt,
    Scoped(String),
}

impl ToolTenantScope {
    /// Derive a fail-closed `ToolTenantScope` from `(scope_type, tenant_id)`.
    ///
    /// Queue/alert-launched scopes MUST resolve a non-empty, non-`"global"` `tenant_id`.
    /// Unknown scope types fail closed with an error.
    ///
    /// IPC entry points (`chat_core.rs`, `swarm.rs`) MUST use `from_canonical_scope_and_tenant`
    /// so caller-supplied aliases are never accepted and `"queue"` tenant scope comes solely
    /// from storage. Backend-internal aliases (`"hunt"`, `"standalone_swarm"`, `"hunt_swarm"`,
    /// `"alert"`, `"alert_swarm"`) remain accepted here strictly for trusted internal callers.
    pub fn from_scope_and_tenant(scope_type: &str, tenant_id: &str) -> Result<Self, String> {
        match scope_type.trim().to_ascii_lowercase().as_str() {
            "channel" | "hunt" | "standalone_swarm" | "hunt_swarm" => Ok(Self::UnscopedHunt),
            "queue" | "alert" | "alert_swarm" => {
                let tid = tenant_id.trim();
                if tid.is_empty() || tid.eq_ignore_ascii_case("global") {
                    return Err(
                        "Queue and alert-launched Swarm scopes require an explicit non-global tenant_id."
                            .to_string(),
                    );
                }
                Ok(Self::Scoped(tid.to_string()))
            }
            other => Err(format!("Unsupported tool tenant scope_type `{other}`.")),
        }
    }

    /// Derive a fail-closed `ToolTenantScope` strictly from canonical `"channel"` or `"queue"`.
    /// Rejects all scope aliases and fails closed on empty, `"global"`, or `"unscoped_hunt"`
    /// queue tenant IDs. On `"channel"`, empty/`"global"`/`"unscoped_hunt"` resolves to
    /// `UnscopedHunt`, while an explicit tenant ID stays strictly `Scoped(tenant_id)`.
    pub fn from_canonical_scope_and_tenant(
        scope_type: &str,
        tenant_id: &str,
    ) -> Result<Self, String> {
        let tid = tenant_id.trim();
        let is_unscoped_marker = tid.is_empty()
            || tid.eq_ignore_ascii_case("global")
            || tid.eq_ignore_ascii_case("unscoped_hunt");
        match scope_type.trim().to_ascii_lowercase().as_str() {
            "channel" => {
                if is_unscoped_marker {
                    Ok(Self::UnscopedHunt)
                } else {
                    Ok(Self::Scoped(tid.to_string()))
                }
            }
            "queue" => {
                if is_unscoped_marker {
                    return Err(
                        "Queue scope requires an explicit non-global tenant_id.".to_string()
                    );
                }
                Ok(Self::Scoped(tid.to_string()))
            }
            other => Err(format!("Unsupported canonical scope_type `{other}`.")),
        }
    }

    pub fn is_unscoped_hunt(&self) -> bool {
        matches!(self, Self::UnscopedHunt)
    }

    pub fn scoped_tenant(&self) -> Option<&str> {
        match self {
            Self::UnscopedHunt => None,
            Self::Scoped(tid) => Some(tid.as_str()),
        }
    }
}

/// Evaluate tenant visibility under an explicit `ToolTenantScope`.
pub fn tenant_matches_tool_scope(item_tenant: &str, scope: &ToolTenantScope) -> bool {
    match scope {
        ToolTenantScope::UnscopedHunt => true,
        ToolTenantScope::Scoped(tid) => tenant_matches_scope(item_tenant, tid),
    }
}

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

fn insert_non_empty_strings(dst: &mut Map<String, Value>, src: &Map<String, Value>) {
    for (k, v) in src {
        if dst.contains_key(k) {
            continue;
        }
        if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            dst.insert(k.clone(), Value::String(s.to_string()));
        }
    }
}

fn insert_kv_token(dst: &mut Map<String, Value>, raw_token: &str, configured_fields: &[String]) {
    let tok =
        raw_token.trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ')' | '(' | ']' | '['));
    let Some((raw_k, raw_v)) = tok.split_once('=').or_else(|| tok.split_once(':')) else {
        return;
    };
    let k = raw_k.trim();
    let v = raw_v.trim().trim_matches(|c: char| matches!(c, '"' | '\''));
    if k.is_empty() || v.is_empty() {
        return;
    }
    if let Some(matched) = configured_fields.iter().find(|f| f.eq_ignore_ascii_case(k)) {
        dst.entry(matched.clone())
            .or_insert_with(|| Value::String(v.to_string()));
    } else if k.eq_ignore_ascii_case("tenant_id") {
        dst.entry("tenant_id".to_string())
            .or_insert_with(|| Value::String(v.to_string()));
    }
}

fn extract_grafana_effective_tenant(
    merged: &Map<String, Value>,
    configured_fields: &[String],
) -> String {
    let mut non_global = Map::new();
    for (k, v) in merged {
        if let Some(s) = v.as_str().map(str::trim) {
            if !s.is_empty() && !s.eq_ignore_ascii_case("global") {
                non_global.insert(k.clone(), Value::String(s.to_string()));
            }
        }
    }
    let (extracted, _, _) =
        extract_tenant_from_json(&Value::Object(non_global.clone()), configured_fields);
    if extracted != "global" {
        return extracted;
    }
    for field in configured_fields {
        if let Some((_, val)) = non_global
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(field))
        {
            if let Some(s) = val.as_str() {
                return s.to_string();
            }
        }
    }
    non_global
        .get("tenant_id")
        .and_then(Value::as_str)
        .unwrap_or("global")
        .to_string()
}

/// Filter serialized Grafana active alerts strictly to the active tenant scope.
pub fn filter_grafana_alerts_for_tenant(
    alerts: Vec<Value>,
    active_tenant: &str,
    configured_fields: &[String],
) -> Vec<Value> {
    alerts
        .into_iter()
        .filter(|alert| {
            let mut merged = Map::new();
            if let Some(labels) = alert.get("labels").and_then(Value::as_object) {
                insert_non_empty_strings(&mut merged, labels);
            }
            if let Some(obj) = alert.as_object() {
                insert_non_empty_strings(&mut merged, obj);
            }
            if let Some(annotations) = alert.get("annotations").and_then(Value::as_object) {
                insert_non_empty_strings(&mut merged, annotations);
            }
            let tenant = extract_grafana_effective_tenant(&merged, configured_fields);
            tenant_matches_scope(&tenant, active_tenant)
        })
        .collect()
}

/// Filter serialized Grafana annotations strictly to the active tenant scope.
pub fn filter_grafana_annotations_for_tenant(
    annotations: Vec<Value>,
    active_tenant: &str,
    configured_fields: &[String],
) -> Vec<Value> {
    annotations
        .into_iter()
        .filter(|ann| {
            let mut merged = Map::new();
            if let Some(tags) = ann.get("tags").and_then(Value::as_array) {
                for tag in tags.iter().filter_map(Value::as_str) {
                    insert_kv_token(&mut merged, tag, configured_fields);
                }
            }
            if let Some(data) = ann.get("data").and_then(Value::as_object) {
                if let Some(labels) = data.get("labels").and_then(Value::as_object) {
                    insert_non_empty_strings(&mut merged, labels);
                }
                insert_non_empty_strings(&mut merged, data);
            }
            if let Some(obj) = ann.as_object() {
                insert_non_empty_strings(&mut merged, obj);
            }
            if let Some(text) = ann.get("text").and_then(Value::as_str) {
                for tok in text.split_whitespace() {
                    insert_kv_token(&mut merged, tok, configured_fields);
                }
            }
            let tenant = extract_grafana_effective_tenant(&merged, configured_fields);
            tenant_matches_scope(&tenant, active_tenant)
        })
        .collect()
}

/// Check whether a Grafana alert rule JSON belongs to `active_tenant` (or `"global"`),
/// inspecting `labels`, `annotations`, `folder`/`folderUID`/`ruleGroup`/`group`, and
/// top-level fields against `configured_fields` (`env_tenant_fields`).
pub fn check_grafana_alert_rule_tenant(
    rule: &Value,
    active_tenant: &str,
    configured_fields: &[String],
) -> bool {
    let mut merged = Map::new();
    if let Some(labels) = rule.get("labels").and_then(Value::as_object) {
        insert_non_empty_strings(&mut merged, labels);
    }
    if let Some(obj) = rule.as_object() {
        insert_non_empty_strings(&mut merged, obj);
        for (src_key, aliases) in [
            ("folderUID", &["folder", "folder_uid"][..]),
            ("folderTitle", &["folder", "folder_title"][..]),
            ("ruleGroup", &["group", "rule_group"][..]),
            ("orgName", &["org", "org_name"][..]),
        ] {
            if let Some(val) = obj
                .get(src_key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                for &alias in aliases {
                    merged
                        .entry(alias.to_string())
                        .or_insert_with(|| Value::String(val.to_string()));
                }
            }
        }
    }
    if let Some(annotations) = rule.get("annotations").and_then(Value::as_object) {
        insert_non_empty_strings(&mut merged, annotations);
        for val in annotations.values().filter_map(Value::as_str) {
            for tok in val.split_whitespace() {
                insert_kv_token(&mut merged, tok, configured_fields);
            }
        }
    }
    let tenant = extract_grafana_effective_tenant(&merged, configured_fields);
    tenant_matches_scope(&tenant, active_tenant)
}

/// Fail-closed cross-tenant guard for `grafana_get_alert_rule`.
pub fn guard_grafana_alert_rule(
    rule: Value,
    uid_or_name: &str,
    instance_id: &str,
    active_tenant: &str,
    configured_fields: &[String],
) -> ToolExecutionOutput {
    if !check_grafana_alert_rule_tenant(&rule, active_tenant, configured_fields) {
        return blocked_out(
            "Blocked cross-tenant Grafana alert rule access",
            format!("Grafana alert rule `{uid_or_name}` is outside the active tenant scope."),
        );
    }
    ok_out(
        format!("Fetched Grafana alert rule `{uid_or_name}` on `{instance_id}`"),
        json!({ "instance_id": instance_id, "rule": rule }),
    )
}

pub fn filter_snow_incidents_for_scope(
    incidents: Vec<ServiceNowIncident>,
    scope: &ToolTenantScope,
) -> Vec<ServiceNowIncident> {
    match scope {
        ToolTenantScope::UnscopedHunt => incidents,
        ToolTenantScope::Scoped(tid) => filter_snow_incidents_for_tenant(incidents, tid),
    }
}

pub fn filter_snow_contacts_for_scope(
    contacts: Vec<ServiceNowContact>,
    scope: &ToolTenantScope,
) -> Vec<ServiceNowContact> {
    match scope {
        ToolTenantScope::UnscopedHunt => contacts,
        ToolTenantScope::Scoped(tid) => filter_snow_contacts_for_tenant(contacts, tid),
    }
}

pub fn guard_snow_incident_detail_for_scope(
    detail: ServiceNowIncidentDetail,
    scope: &ToolTenantScope,
) -> ToolExecutionOutput {
    match scope {
        ToolTenantScope::UnscopedHunt => ok_out(
            format!("Fetched ServiceNow incident {}", detail.incident.number),
            json!(detail),
        ),
        ToolTenantScope::Scoped(tid) => guard_snow_incident_detail(detail, tid),
    }
}

pub fn filter_iris_cases_for_scope(cases: Vec<IrisCase>, scope: &ToolTenantScope) -> Vec<IrisCase> {
    match scope {
        ToolTenantScope::UnscopedHunt => cases,
        ToolTenantScope::Scoped(tid) => filter_iris_cases_for_tenant(cases, tid),
    }
}

pub fn filter_crowdstrike_alerts_for_scope(
    alerts: Vec<Value>,
    scope: &ToolTenantScope,
) -> Vec<Value> {
    match scope {
        ToolTenantScope::UnscopedHunt => alerts,
        ToolTenantScope::Scoped(tid) => filter_crowdstrike_alerts_for_tenant(alerts, tid),
    }
}

pub fn filter_defender_incidents_for_scope(
    incidents: Vec<Value>,
    scope: &ToolTenantScope,
) -> Vec<Value> {
    match scope {
        ToolTenantScope::UnscopedHunt => incidents,
        ToolTenantScope::Scoped(tid) => filter_defender_incidents_for_tenant(incidents, tid),
    }
}

pub fn filter_wiz_issues_for_scope(issues: Vec<Value>, scope: &ToolTenantScope) -> Vec<Value> {
    match scope {
        ToolTenantScope::UnscopedHunt => issues,
        ToolTenantScope::Scoped(tid) => filter_wiz_issues_for_tenant(issues, tid),
    }
}

pub fn filter_rf_alerts_for_scope(
    items: Vec<AlertQueueItem>,
    scope: &ToolTenantScope,
    query: &str,
) -> Vec<AlertQueueItem> {
    match scope {
        ToolTenantScope::UnscopedHunt => {
            let q = query.trim().to_ascii_lowercase();
            items
                .into_iter()
                .filter(|a| {
                    q.is_empty()
                        || a.title.to_ascii_lowercase().contains(&q)
                        || a.summary.to_ascii_lowercase().contains(&q)
                })
                .collect()
        }
        ToolTenantScope::Scoped(tid) => filter_rf_alerts_for_tenant(items, tid, query),
    }
}

pub fn filter_grafana_alerts_for_scope(
    alerts: Vec<Value>,
    scope: &ToolTenantScope,
    configured_fields: &[String],
) -> Vec<Value> {
    match scope {
        ToolTenantScope::UnscopedHunt => alerts,
        ToolTenantScope::Scoped(tid) => {
            filter_grafana_alerts_for_tenant(alerts, tid, configured_fields)
        }
    }
}

pub fn filter_grafana_annotations_for_scope(
    annotations: Vec<Value>,
    scope: &ToolTenantScope,
    configured_fields: &[String],
) -> Vec<Value> {
    match scope {
        ToolTenantScope::UnscopedHunt => annotations,
        ToolTenantScope::Scoped(tid) => {
            filter_grafana_annotations_for_tenant(annotations, tid, configured_fields)
        }
    }
}

pub fn guard_grafana_alert_rule_for_scope(
    rule: Value,
    uid_or_name: &str,
    instance_id: &str,
    scope: &ToolTenantScope,
    configured_fields: &[String],
) -> ToolExecutionOutput {
    match scope {
        ToolTenantScope::UnscopedHunt => ok_out(
            format!("Fetched Grafana alert rule `{uid_or_name}` on `{instance_id}`"),
            json!({ "instance_id": instance_id, "rule": rule }),
        ),
        ToolTenantScope::Scoped(tid) => {
            guard_grafana_alert_rule(rule, uid_or_name, instance_id, tid, configured_fields)
        }
    }
}
