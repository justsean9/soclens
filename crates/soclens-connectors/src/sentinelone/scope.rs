//! SentinelOne tenant-to-site resolution, defense-in-depth scope filtering, cloud-alert matching, and timeline assembly.

use super::client::Res;
use super::models::{
    S1Activity, S1Agent, S1AgentPackage, S1UnifiedExclusion, SentinelOneConnector,
};
use crate::transport::HttpJsonTransport;
use serde_json::{json, Value};
use soclens_core::{AlertNote, AlertQueueItem};
use std::collections::HashMap;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct S1TenantScope {
    pub site_ids: Vec<String>,
    pub site_tenant_map: HashMap<String, String>,
    pub no_matching_sites: bool,
}

fn lookup_tenant_ci<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return None;
    }
    map.get(trimmed)
        .or_else(|| {
            map.iter()
                .find(|(k, _)| k.trim().eq_ignore_ascii_case(trimmed))
                .map(|(_, v)| v)
        })
        .map(String::as_str)
}

fn s1_tenant_matches(item_tenant: &str, active_tenant: &str) -> bool {
    let active = active_tenant.trim();
    let item_t = item_tenant.trim();
    let item_is_global = item_t.is_empty() || item_t.eq_ignore_ascii_case("global");
    if active.is_empty() || active.eq_ignore_ascii_case("global") {
        return item_is_global;
    }
    item_t.eq_ignore_ascii_case(active) || item_is_global
}

impl SentinelOneConnector {
    /// Resolve matching SentinelOne site IDs for a specific tenant without DB mappings.
    pub async fn resolve_tenant_site_scope(
        &self,
        active_tenant: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Res<S1TenantScope> {
        self.resolve_tenant_site_scope_with_map(active_tenant, &HashMap::new(), tx)
            .await
    }

    /// Resolve matching SentinelOne site IDs for a specific tenant, prioritizing authoritative
    /// `public.s1_site_mappings` (`db_site_tenant_map`) over upstream site names or `/tenant_id`.
    /// Fails closed (`no_matching_sites = true`) when a non-global tenant matches zero sites.
    pub async fn resolve_tenant_site_scope_with_map(
        &self,
        active_tenant: &str,
        db_site_tenant_map: &HashMap<String, String>,
        tx: &dyn HttpJsonTransport,
    ) -> Res<S1TenantScope> {
        let active = active_tenant.trim();
        if active.is_empty() || active.eq_ignore_ascii_case("global") {
            return Ok(S1TenantScope {
                site_ids: Vec::new(),
                site_tenant_map: db_site_tenant_map.clone(),
                no_matching_sites: false,
            });
        }
        let sites = self.fetch_sites_with_transport(200, tx).await?;
        let has_db_mappings = !db_site_tenant_map.is_empty();
        let mut site_ids = Vec::new();
        let mut site_tenant_map = db_site_tenant_map.clone();

        for s in sites {
            let (sid, sname, acct, upstream_tid) = (
                s.site_id.trim(),
                s.site_name.trim(),
                s.account_name.trim(),
                s.tenant_id.trim(),
            );
            let db_mapped = lookup_tenant_ci(db_site_tenant_map, sid)
                .or_else(|| lookup_tenant_ci(db_site_tenant_map, sname));

            let (matches, mapped) = if let Some(db_tenant) = db_mapped {
                let t = db_tenant.trim();
                (t.eq_ignore_ascii_case(active), t.to_string())
            } else if has_db_mappings {
                // Authoritative DB site mappings exist; never trust unverified upstream
                // `/tenant_id` or site names to grant access to `active` or `"global"`.
                let sentinel = if !sid.is_empty() {
                    format!("__unmapped_site__:{sid}")
                } else {
                    "__unmapped_site__".to_string()
                };
                (false, sentinel)
            } else {
                let m = upstream_tid.eq_ignore_ascii_case(active)
                    || sname.eq_ignore_ascii_case(active)
                    || acct.eq_ignore_ascii_case(active)
                    || sid.eq_ignore_ascii_case(active);
                let owner = if m {
                    active.to_string()
                } else if !upstream_tid.is_empty() {
                    upstream_tid.to_string()
                } else if !acct.is_empty() {
                    acct.to_string()
                } else if !sname.is_empty() {
                    sname.to_string()
                } else {
                    "global".to_string()
                };
                (m, owner)
            };

            if db_mapped.is_some() {
                if !sid.is_empty() {
                    site_tenant_map.insert(sid.to_string(), mapped.clone());
                }
                if !sname.is_empty() && lookup_tenant_ci(db_site_tenant_map, sname).is_none() {
                    site_tenant_map.insert(sname.to_string(), mapped.clone());
                }
            } else {
                if !sid.is_empty() {
                    site_tenant_map
                        .entry(sid.to_string())
                        .or_insert_with(|| mapped.clone());
                }
                if !sname.is_empty() && !has_db_mappings {
                    site_tenant_map
                        .entry(sname.to_string())
                        .or_insert_with(|| mapped.clone());
                }
            }

            if matches && !sid.is_empty() && !site_ids.iter().any(|x| x == sid) {
                site_ids.push(sid.to_string());
            }
        }
        let no_matching_sites = site_ids.is_empty();
        Ok(S1TenantScope {
            site_ids,
            site_tenant_map,
            no_matching_sites,
        })
    }
}

impl S1TenantScope {
    pub fn row_matches(
        &self,
        site_id: &str,
        site_name: &str,
        account_name: &str,
        explicit_tenant: &str,
        active_tenant: &str,
    ) -> bool {
        if self.no_matching_sites {
            return false;
        }
        let active = active_tenant.trim();
        let is_global = active.is_empty() || active.eq_ignore_ascii_case("global");
        let (sid, sname, acct, etid) = (
            site_id.trim(),
            site_name.trim(),
            account_name.trim(),
            explicit_tenant.trim(),
        );
        if !sid.is_empty() {
            if let Some(mapped) = lookup_tenant_ci(&self.site_tenant_map, sid) {
                if !s1_tenant_matches(mapped, active) {
                    return false;
                }
                if !is_global && !self.site_ids.is_empty() {
                    return self.site_ids.iter().any(|allowed| allowed == sid);
                }
                return true;
            }
            if !etid.is_empty() && !s1_tenant_matches(etid, active) {
                return false;
            }
            if !is_global && !self.site_ids.is_empty() {
                return self.site_ids.iter().any(|allowed| allowed == sid);
            }
            if is_global
                && ((!sname.is_empty() && !sname.eq_ignore_ascii_case("global"))
                    || (!acct.is_empty() && !acct.eq_ignore_ascii_case("global")))
            {
                return false;
            }
            return true;
        }
        if !sname.is_empty() {
            if let Some(mapped) = lookup_tenant_ci(&self.site_tenant_map, sname) {
                return s1_tenant_matches(mapped, active);
            }
            if !s1_tenant_matches(sname, active) {
                return false;
            }
        }
        if !etid.is_empty() && !s1_tenant_matches(etid, active) {
            return false;
        }
        acct.is_empty() || s1_tenant_matches(acct, active)
    }

    pub fn filter_agents(&self, active_tenant: &str, agents: Vec<S1Agent>) -> Vec<S1Agent> {
        agents
            .into_iter()
            .filter(|a| {
                let et = raw_tenant(&a.raw);
                self.row_matches(&a.site_id, &a.site_name, &a.account_name, et, active_tenant)
            })
            .collect()
    }

    pub fn filter_activities(
        &self,
        active_tenant: &str,
        activities: Vec<S1Activity>,
    ) -> Vec<S1Activity> {
        activities
            .into_iter()
            .filter(|a| {
                let et = raw_tenant(&a.raw);
                self.row_matches(&a.site_id, &a.site_name, &a.account_name, et, active_tenant)
            })
            .collect()
    }

    pub fn filter_dv_events(&self, active_tenant: &str, events: Vec<Value>) -> Vec<Value> {
        let pstr = |ev: &Value, ptrs: &[&str]| -> String {
            ptrs.iter()
                .find_map(|p| ev.pointer(p).and_then(Value::as_str))
                .unwrap_or("")
                .to_string()
        };
        events
            .into_iter()
            .filter(|ev| {
                self.row_matches(
                    &pstr(ev, &["/siteId", "/agent/siteId", "/site/id"]),
                    &pstr(ev, &["/siteName", "/agent/siteName", "/site/name"]),
                    &pstr(ev, &["/accountName", "/agent/accountName"]),
                    &pstr(ev, &["/tenant_id", "/tenantId"]),
                    active_tenant,
                )
            })
            .collect()
    }

    pub fn filter_agent_packages(
        &self,
        active_tenant: &str,
        packages: Vec<S1AgentPackage>,
    ) -> Vec<S1AgentPackage> {
        packages
            .into_iter()
            .filter(|p| {
                if self.no_matching_sites {
                    return false;
                }
                let sname = p.raw.get("siteName").and_then(Value::as_str).unwrap_or("");
                let acct_raw = p
                    .raw
                    .get("accountName")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let et = raw_tenant(&p.raw);
                let sid = p.site_id.trim();
                let scope_lvl = p.scope_level.trim();
                if sid.is_empty() && scope_lvl.eq_ignore_ascii_case("site") {
                    return false;
                }
                let acct = if !acct_raw.is_empty() {
                    acct_raw
                } else if !scope_lvl.eq_ignore_ascii_case("global") {
                    p.account_id.trim()
                } else {
                    ""
                };
                self.row_matches(sid, sname, acct, et, active_tenant)
            })
            .collect()
    }

    pub fn filter_unified_exclusions(
        &self,
        active_tenant: &str,
        exclusions: Vec<S1UnifiedExclusion>,
    ) -> Vec<S1UnifiedExclusion> {
        exclusions
            .into_iter()
            .filter(|e| {
                if self.no_matching_sites {
                    return false;
                }
                let acct_raw = e
                    .raw
                    .pointer("/accountName")
                    .or_else(|| e.raw.pointer("/scope/accountName"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let et = raw_tenant(&e.raw);
                if !e.site_ids.is_empty() {
                    return e.site_ids.iter().all(|sid| {
                        self.row_matches(sid, &e.site_name, acct_raw, et, active_tenant)
                    });
                }
                if !e.site_id.trim().is_empty() {
                    return self.row_matches(&e.site_id, &e.site_name, acct_raw, et, active_tenant);
                }
                let scope_lvl = e
                    .raw
                    .pointer("/scope/scopeLevel")
                    .or_else(|| e.raw.get("scopeLevel"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let acct = if !acct_raw.is_empty() {
                    acct_raw
                } else if !scope_lvl.eq_ignore_ascii_case("global") {
                    e.account_id.trim()
                } else {
                    ""
                };
                self.row_matches("", &e.site_name, acct, et, active_tenant)
            })
            .collect()
    }
}

fn raw_tenant(raw: &Value) -> &str {
    raw.get("tenant_id")
        .or_else(|| raw.get("tenantId"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn has_non_empty_json_content(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Object(map)) => map.values().any(|v| match v {
            Value::String(s) => !s.trim().is_empty(),
            Value::Array(a) => !a.is_empty(),
            Value::Object(o) => !o.is_empty(),
            Value::Bool(b) => *b,
            Value::Number(_) => true,
            Value::Null => false,
        }),
        Some(Value::Array(arr)) => !arr.is_empty(),
        Some(Value::String(s)) => !s.trim().is_empty(),
        _ => false,
    }
}

fn contains_cloud_marker(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    [
        "cwpp",
        "cws",
        "kubernetes",
        "k8s",
        "container",
        "docker",
        "cloud workload",
        "cloud alert",
        "cloud detection",
        "cloud_detection",
        "cloud_workload",
        "cloud funnel",
        "eks",
        "aks",
        "gke",
        "ecs",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

/// Explicitly classify whether a SentinelOne threat item is a Cloud / CWPP / Kubernetes / Container alert.
pub fn is_s1_cloud_alert(item: &AlertQueueItem) -> bool {
    let raw = &item.raw_json;
    if has_non_empty_json_content(raw.pointer("/kubernetesInfo"))
        || has_non_empty_json_content(raw.pointer("/containerInfo"))
        || has_non_empty_json_content(raw.pointer("/agentDetectionInfo/cloudProviders"))
        || has_non_empty_json_content(raw.pointer("/agentRealtimeInfo/cloudProviders"))
    {
        return true;
    }
    for ptr in [
        "/agentRealtimeInfo/agentMachineType",
        "/agentDetectionInfo/agentMachineType",
        "/threatInfo/detectionType",
        "/threatInfo/classificationSource",
        "/threatInfo/cloudVerdict",
        "/alertInfo/source",
        "/source",
    ] {
        if let Some(s) = raw.pointer(ptr).and_then(Value::as_str) {
            let low = s.trim().to_ascii_lowercase();
            if low == "cloud"
                || low == "pod"
                || low.contains("cloud")
                || contains_cloud_marker(&low)
            {
                return true;
            }
        }
    }
    if let Some(engines) = raw.pointer("/threatInfo/engines").and_then(Value::as_array) {
        if engines.iter().filter_map(Value::as_str).any(|e| {
            let low = e.to_ascii_lowercase();
            low.contains("cloud") || contains_cloud_marker(&low)
        }) {
            return true;
        }
    }
    if contains_cloud_marker(&item.title) {
        return true;
    }
    item.evidence
        .as_ref()
        .and_then(|ev| ev.endpoint.as_ref())
        .is_some_and(|ep| contains_cloud_marker(&ep.classification))
}

pub fn build_s1_threat_timeline_payload(
    threats: &[AlertQueueItem],
    activities: &[S1Activity],
    notes: &[AlertNote],
    threat_id: &str,
) -> Value {
    let mut timeline: Vec<Value> = threats
        .iter()
        .map(|t| json!({ "kind": "threat", "timestamp": t.occurred_at.to_rfc3339(), "threat_id": t.external_id, "title": t.title, "severity": t.severity, "status": t.status, "tenant_id": t.tenant_id }))
        .chain(activities.iter().map(|a| json!({ "kind": "activity", "timestamp": a.created_at, "id": a.id, "activity_type": a.activity_type, "description": a.description, "threat_id": a.threat_id, "site_id": a.site_id })))
        .chain(notes.iter().map(|n| json!({ "kind": "note", "timestamp": n.created_at, "id": n.id, "author": n.author, "text": n.text, "threat_id": threat_id })))
        .collect();
    fn ts(v: &Value) -> &str {
        v.get("timestamp").and_then(Value::as_str).unwrap_or("")
    }
    timeline.sort_by(|a, b| ts(a).cmp(ts(b)));
    let threat_rows: Vec<_> = threats
        .iter()
        .map(|t| json!({ "id": t.external_id, "title": t.title, "severity": t.severity, "status": t.status, "tenant_id": t.tenant_id, "entities": t.entities }))
        .collect();
    json!({
        "count": timeline.len(),
        "threats": threat_rows,
        "activities": activities,
        "notes": notes,
        "timeline": timeline
    })
}
