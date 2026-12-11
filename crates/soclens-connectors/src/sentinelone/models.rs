//! SentinelOne Singularity v2.1 connector models, zeroizing wrapper, and DTO parsers.

use crate::email_util::{json_str_at, redact_json_value};
use crate::splunk::normalize_and_dedupe_notes;
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::AlertNote;
use std::fmt;
use zeroize::Zeroize;

pub(crate) fn join_clean_csv(
    values: &[String],
    label: &str,
) -> Result<Option<String>, ConnectorError> {
    let mut cleaned = Vec::new();
    for raw in values {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if t.chars().any(char::is_control) || t.contains(',') {
            return Err(ConnectorError::GuardBlocked(format!(
                "SentinelOne {label} filter contains invalid characters."
            )));
        }
        cleaned.push(t.to_string());
    }
    Ok((!cleaned.is_empty()).then(|| cleaned.join(",")))
}

pub(crate) fn clean_opt_text(
    opt: Option<&str>,
    label: &str,
) -> Result<Option<String>, ConnectorError> {
    let Some(raw) = opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.chars().any(char::is_control) {
        return Err(ConnectorError::GuardBlocked(format!(
            "SentinelOne {label} contains control characters."
        )));
    }
    Ok(Some(raw.to_string()))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct S1SiteInfo {
    pub site_id: String,
    pub site_name: String,
    pub account_name: String,
    pub tenant_id: String,
}

#[derive(Clone)]
pub struct SentinelOneConnector {
    pub base_url: String,
    pub api_token: String,
    pub verify_ssl: bool,
}

impl Default for SentinelOneConnector {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            api_token: String::new(),
            verify_ssl: true,
        }
    }
}

impl Drop for SentinelOneConnector {
    fn drop(&mut self) {
        self.api_token.zeroize();
    }
}

impl fmt::Debug for SentinelOneConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentinelOneConnector")
            .field("base_url", &self.base_url)
            .field("api_token", &"[REDACTED]")
            .field("verify_ssl", &self.verify_ssl)
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct S1AgentFilter {
    pub ids: Vec<String>,
    pub computer_name_contains: Option<String>,
    pub site_ids: Vec<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct S1Agent {
    pub id: String,
    pub computer_name: String,
    pub site_id: String,
    pub site_name: String,
    pub account_name: String,
    pub group_name: String,
    pub os_name: String,
    pub os_type: String,
    pub os_revision: String,
    pub agent_version: String,
    pub network_status: String,
    pub is_active: bool,
    pub is_infected: bool,
    pub is_isolated: bool,
    pub last_logged_in_user: String,
    pub external_ip: String,
    pub last_ip_to_mgmt: String,
    pub ip_addresses: Vec<String>,
    pub last_active_date: String,
    pub registered_at: String,
    pub raw: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct S1ActivityFilter {
    pub threat_ids: Vec<String>,
    pub site_ids: Vec<String>,
    pub activity_types: Vec<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct S1Activity {
    pub id: String,
    pub activity_type: i64,
    pub description: String,
    pub secondary_description: String,
    pub comments: String,
    pub threat_id: String,
    pub agent_id: String,
    pub site_id: String,
    pub site_name: String,
    pub account_name: String,
    pub user_id: String,
    pub computer_name: String,
    pub created_at: String,
    pub raw: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct S1AgentPackage {
    pub id: String,
    pub file_name: String,
    pub version: String,
    pub os_type: String,
    pub os_arch: String,
    pub package_type: String,
    pub status: String,
    pub scope_level: String,
    pub site_id: String,
    pub account_id: String,
    pub sha1: String,
    pub file_size: u64,
    pub created_at: String,
    pub raw: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct S1UnifiedExclusion {
    pub id: String,
    pub exclusion_type: String,
    pub value: String,
    pub os_type: String,
    pub mode: String,
    pub description: String,
    pub site_id: String,
    pub site_name: String,
    pub account_id: String,
    pub scope_path: String,
    pub site_ids: Vec<String>,
    pub actions: Vec<String>,
    pub user_name: String,
    pub created_at: String,
    pub updated_at: String,
    pub raw: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct S1DvOptions {
    pub from_date: Option<String>,
    pub to_date: Option<String>,
    pub limit: usize,
    pub site_ids: Vec<String>,
    pub account_ids: Vec<String>,
    pub query_type: Option<Vec<String>>,
    pub max_polls: usize,
    pub poll_interval_ms: u64,
    pub timeout_ms: u64,
}

impl Default for S1DvOptions {
    fn default() -> Self {
        Self {
            from_date: None,
            to_date: None,
            limit: 50,
            site_ids: Vec::new(),
            account_ids: Vec::new(),
            query_type: None,
            max_polls: 15,
            poll_interval_ms: 1_000,
            timeout_ms: 30_000,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct S1DeepVisibilityResult {
    pub query_id: String,
    pub query: String,
    pub status: String,
    pub progress: u8,
    pub total_events: usize,
    pub events: Vec<Value>,
}

pub(crate) fn scrub_s1_text(text: &str, api_token: &str) -> String {
    let mut out = redact_secrets(text);
    let tok = api_token.trim();
    if tok.len() >= 4 {
        out = out.replace(tok, "[REDACTED]");
    }
    out
}

pub(crate) fn scrub_s1_json_value(val: &Value, api_token: &str) -> Value {
    fn walk(v: &Value, tok: &str, depth: usize) -> Value {
        if depth >= 32 {
            return Value::String(scrub_s1_text(&v.to_string(), tok));
        }
        match v {
            Value::String(s) => Value::String(scrub_s1_text(s, tok)),
            Value::Array(arr) => {
                Value::Array(arr.iter().map(|i| walk(i, tok, depth + 1)).collect())
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, i)| (k.clone(), walk(i, tok, depth + 1)))
                    .collect(),
            ),
            _ => v.clone(),
        }
    }
    let redacted = redact_json_value(val);
    let tok = api_token.trim();
    if tok.len() >= 4 {
        walk(&redacted, tok, 0)
    } else {
        redacted
    }
}

pub(crate) fn rstr(row: &Value, ptrs: &[&str]) -> String {
    redact_secrets(&json_str_at(row, ptrs))
}

fn push_unique(dst: &mut Vec<String>, candidate: String) {
    let clean = redact_secrets(candidate.trim());
    if !clean.is_empty() && !dst.iter().any(|x| x == &clean) {
        dst.push(clean);
    }
}

pub(crate) fn parse_s1_site_rows(rows: &[Value]) -> Vec<S1SiteInfo> {
    let mut out = Vec::new();
    for s in rows {
        let site_id = rstr(s, &["/id"]);
        let site_name = rstr(s, &["/name"]);
        if site_id.is_empty() && site_name.is_empty() {
            continue;
        }
        let account_name = rstr(s, &["/accountName"]);
        let raw_tenant = rstr(s, &["/tenant_id"]);
        let tenant_id = if raw_tenant.is_empty() {
            site_name.clone()
        } else {
            raw_tenant
        };
        out.push(S1SiteInfo {
            site_id,
            site_name,
            account_name,
            tenant_id,
        });
    }
    out
}

pub fn parse_s1_agent_row(row: &Value) -> S1Agent {
    let network_status = rstr(row, &["/networkStatus"]);
    let is_isolated = network_status.eq_ignore_ascii_case("disconnected")
        || network_status.eq_ignore_ascii_case("isolated");
    let external_ip = rstr(row, &["/externalIp"]);
    let last_ip_to_mgmt = rstr(row, &["/lastIpToMgmt"]);
    let mut ip_addresses = Vec::new();
    push_unique(&mut ip_addresses, last_ip_to_mgmt.clone());
    push_unique(&mut ip_addresses, external_ip.clone());
    if let Some(ifaces) = row.get("networkInterfaces").and_then(Value::as_array) {
        for iface in ifaces {
            for key in ["inet", "inet6"] {
                if let Some(arr) = iface.get(key).and_then(Value::as_array) {
                    for ip in arr.iter().filter_map(Value::as_str) {
                        push_unique(&mut ip_addresses, ip.to_string());
                    }
                }
            }
        }
    }
    S1Agent {
        id: rstr(row, &["/id"]),
        computer_name: rstr(row, &["/computerName", "/hostname"]),
        site_id: rstr(row, &["/siteId"]),
        site_name: rstr(row, &["/siteName"]),
        account_name: rstr(row, &["/accountName"]),
        group_name: rstr(row, &["/groupName"]),
        os_name: rstr(row, &["/osName"]),
        os_type: rstr(row, &["/osType"]),
        os_revision: rstr(row, &["/osRevision"]),
        agent_version: rstr(row, &["/agentVersion"]),
        network_status,
        is_active: row
            .get("isActive")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        is_infected: row
            .get("isInfected")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        is_isolated,
        last_logged_in_user: rstr(row, &["/lastLoggedInUserName"]),
        external_ip,
        last_ip_to_mgmt,
        ip_addresses,
        last_active_date: rstr(row, &["/lastActiveDate"]),
        registered_at: rstr(row, &["/registeredAt"]),
        raw: redact_json_value(row),
    }
}

pub fn parse_s1_activity_row(row: &Value) -> S1Activity {
    let activity_type = row
        .get("activityType")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
        })
        .unwrap_or(0);
    S1Activity {
        id: rstr(row, &["/id"]),
        activity_type,
        description: rstr(row, &["/primaryDescription", "/description"]),
        secondary_description: rstr(row, &["/secondaryDescription"]),
        comments: rstr(row, &["/comments"]),
        threat_id: rstr(row, &["/threatId", "/data/threatId"]),
        agent_id: rstr(row, &["/agentId", "/data/agentId"]),
        site_id: rstr(row, &["/siteId", "/data/siteId"]),
        site_name: rstr(row, &["/siteName", "/data/siteName"]),
        account_name: rstr(row, &["/accountName", "/data/accountName"]),
        user_id: rstr(row, &["/userId"]),
        computer_name: rstr(row, &["/computerName", "/data/computerName"]),
        created_at: rstr(row, &["/createdAt", "/updatedAt"]),
        raw: redact_json_value(row),
    }
}

pub fn parse_s1_agent_package_row(row: &Value) -> S1AgentPackage {
    S1AgentPackage {
        id: rstr(row, &["/id"]),
        file_name: rstr(row, &["/fileName"]),
        version: rstr(row, &["/version"]),
        os_type: rstr(row, &["/osType", "/platformType"]),
        os_arch: rstr(row, &["/osArch"]),
        package_type: rstr(row, &["/packageType"]),
        status: rstr(row, &["/status"]),
        scope_level: rstr(row, &["/scopeLevel"]),
        site_id: rstr(row, &["/siteId"]),
        account_id: rstr(row, &["/accountId"]),
        sha1: rstr(row, &["/sha1"]),
        file_size: row.get("fileSize").and_then(Value::as_u64).unwrap_or(0),
        created_at: rstr(row, &["/createdAt", "/updatedAt"]),
        raw: redact_json_value(row),
    }
}

pub fn parse_s1_unified_exclusion_row(row: &Value) -> S1UnifiedExclusion {
    let mut site_ids = Vec::new();
    let direct_site_id = rstr(row, &["/siteId", "/scope/siteIds/0"]);
    push_unique(&mut site_ids, direct_site_id.clone());
    if let Some(arr) = row.pointer("/scope/siteIds").and_then(Value::as_array) {
        for item in arr.iter().filter_map(Value::as_str) {
            push_unique(&mut site_ids, item.to_string());
        }
    }
    let actions = row
        .get("actions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| redact_secrets(s.trim()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    S1UnifiedExclusion {
        id: rstr(row, &["/id"]),
        exclusion_type: rstr(row, &["/type", "/exclusionType"]),
        value: rstr(row, &["/value", "/path", "/hash"]),
        os_type: rstr(row, &["/osType"]),
        mode: rstr(row, &["/mode"]),
        description: rstr(row, &["/description"]),
        site_id: direct_site_id,
        site_name: rstr(row, &["/siteName", "/scopeName", "/scope/siteName"]),
        account_id: rstr(row, &["/accountId", "/scope/accountIds/0"]),
        scope_path: rstr(row, &["/scopePath", "/scopeName"]),
        site_ids,
        actions,
        user_name: rstr(row, &["/userName", "/creator"]),
        created_at: rstr(row, &["/createdAt"]),
        updated_at: rstr(row, &["/updatedAt"]),
        raw: redact_json_value(row),
    }
}

pub fn parse_s1_threat_notes(json: &Value) -> Vec<AlertNote> {
    let items = json
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let notes = items
        .iter()
        .filter_map(|row| {
            let text = rstr(row, &["/text"]);
            if text.is_empty() {
                return None;
            }
            Some(AlertNote {
                id: rstr(row, &["/id"]),
                text,
                title: String::new(),
                author: rstr(row, &["/creator", "/creatorName", "/creatorId"]),
                created_at: rstr(row, &["/createdAt", "/updatedAt"]),
                source: "sentinel_one".into(),
                kind: "note".into(),
            })
        })
        .collect();
    normalize_and_dedupe_notes(notes)
}
