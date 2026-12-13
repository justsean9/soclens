//! Policy loading, workspace/tenant scope normalization, strict non-coercing
//! target extraction, and canonical lookup normalization for containment actions.

use crate::commands::closeout_top25::extra_str;
use crate::state::AppState;
use serde_json::{json, Value};
use soclens_connectors::containment_guard::{
    parse_protected_list, resolve_block_duration_days, validate_email_or_domain_block_target,
    DEFAULT_BLOCK_DURATION_DAYS,
};
use soclens_connectors::wazuh::WAZUH_ALERT_IP_POINTERS;
use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use std::collections::HashSet;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub(crate) struct ContainmentPolicies {
    pub protected_cidrs: Vec<String>,
    pub protected_email_domains: Vec<String>,
    pub wazuh_allowed_commands: Vec<String>,
    pub max_duration_days: u32,
}

pub(crate) fn normalize_scope(workspace_id: &str, tenant_id: &str) -> (String, String) {
    let ws = workspace_id.trim();
    let tid = tenant_id.trim();
    (
        if ws.is_empty() {
            "ws_default".to_string()
        } else {
            ws.to_string()
        },
        if tid.is_empty() {
            "global".to_string()
        } else {
            tid.to_string()
        },
    )
}

pub(crate) fn source_provider(src: &AlertSource) -> (&'static str, &'static str) {
    match src {
        AlertSource::Cloudflare => ("cloudflare", "Cloudflare"),
        AlertSource::Wazuh => ("wazuh", "Wazuh"),
        AlertSource::MicrosoftDefenderXdr => ("ms_defender_xdr", "Defender XDR"),
        _ => ("unknown", "Unknown"),
    }
}

fn for_each_setting(
    s: &ConnectorSettings,
    db: &[AdminControlledSettingRow],
    key: &str,
    mut f: impl FnMut(&str) -> Result<(), String>,
) -> Result<(), String> {
    for (k, v) in &s.custom_fields {
        if k.trim().eq_ignore_ascii_case(key) {
            f(v)?;
        }
    }
    for r in db {
        if r.key.trim().eq_ignore_ascii_case(key) {
            f(&r.value_text)?;
        }
    }
    Ok(())
}

fn collect_list_union(
    s: &ConnectorSettings,
    db: &[AdminControlledSettingRow],
    key: &str,
) -> Vec<String> {
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    let _ = for_each_setting(s, db, key, |raw| {
        for item in parse_protected_list(raw) {
            if seen.insert(item.clone()) {
                out.push(item);
            }
        }
        Ok(())
    });
    out
}

fn resolve_wazuh_allowed_commands(
    s: &ConnectorSettings,
    db: &[AdminControlledSettingRow],
) -> Vec<String> {
    const KEY: &str = "wazuh_allowed_active_response_commands";
    let db_matches: Vec<&AdminControlledSettingRow> = db
        .iter()
        .filter(|r| r.key.trim().eq_ignore_ascii_case(KEY))
        .collect();
    if let Some(locked) = db_matches.iter().find(|r| r.locked_for_analysts) {
        return parse_protected_list(&locked.value_text);
    }
    if let Some(db_row) = db_matches.iter().find(|r| !r.value_text.trim().is_empty()) {
        return parse_protected_list(&db_row.value_text);
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (k, v) in &s.custom_fields {
        if k.trim().eq_ignore_ascii_case(KEY) {
            for item in parse_protected_list(v) {
                if seen.insert(item.clone()) {
                    out.push(item);
                }
            }
        }
    }
    out
}

pub(crate) fn load_containment_policies(
    state: &AppState,
    settings: &ConnectorSettings,
) -> Result<ContainmentPolicies, String> {
    let db = state
        .snapshot()
        .map_err(|_| "Permission denied: administrator allowlist state unavailable.".to_string())?
        .db_admin_rows
        .clone();
    let protected_cidrs = collect_list_union(settings, &db, "protected_blocklist_cidrs");
    let protected_email_domains = collect_list_union(settings, &db, "protected_email_domains");
    let wazuh_allowed_commands = resolve_wazuh_allowed_commands(settings, &db);
    let mut min_days: Option<u32> = None;
    for_each_setting(settings, &db, "max_ip_block_duration_days", |raw| {
        let t = raw.trim();
        if !t.is_empty() {
            let v = resolve_block_duration_days(t.parse::<u32>().ok(), Some(t))
                .map_err(|e| e.to_string())?;
            min_days = Some(min_days.map_or(v, |cur| cur.min(v)));
        }
        Ok(())
    })?;
    Ok(ContainmentPolicies {
        protected_cidrs,
        protected_email_domains,
        wazuh_allowed_commands,
        max_duration_days: min_days.unwrap_or(DEFAULT_BLOCK_DURATION_DAYS),
    })
}

pub(crate) fn extract_requested_duration_days(
    extra: Option<&Value>,
) -> Result<Option<u32>, String> {
    let Some(val) = extra.and_then(|e| e.get("duration_days").or_else(|| e.get("ttl_days"))) else {
        return Ok(None);
    };
    let err = || "Validation error: invalid block duration_days.".to_string();
    match val {
        Value::Null => Ok(None),
        Value::Number(n) => n
            .as_u64()
            .and_then(|u| u32::try_from(u).ok())
            .map(Some)
            .ok_or_else(err),
        Value::String(s) if s.trim().is_empty() => Ok(None),
        Value::String(s) => s.trim().parse::<u32>().map(Some).map_err(|_| err()),
        _ => Err(err()),
    }
}

fn network_src_ip(alert: &AlertQueueItem) -> Option<String> {
    let ip = alert.evidence.as_ref()?.network.as_ref()?.src_ip.trim();
    (!ip.is_empty()).then(|| ip.to_string())
}

fn strict_json_ptr_str(v: &Value, ptr: &str) -> Result<Option<String>, String> {
    match v.pointer(ptr) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(_) => Err(format!(
            "Validation error: containment target field `{ptr}` must be a string."
        )),
    }
}

fn strict_extra_str(extra: Option<&Value>, key: &str) -> Result<Option<String>, String> {
    match extra.and_then(|v| v.get(key)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(_) => Err(format!(
            "Validation error: containment parameter `{key}` must be a string."
        )),
    }
}

pub(crate) fn cf_target_ip(
    alert: &AlertQueueItem,
    extra: Option<&Value>,
) -> Result<Option<String>, String> {
    if let Some(ip) = strict_extra_str(extra, "ip")? {
        return Ok(Some(ip));
    }
    if let Some(ip) = network_src_ip(alert) {
        return Ok(Some(ip));
    }
    strict_json_ptr_str(&alert.raw_json, "/clientIP")
}

pub(crate) fn email_block_target(alert: &AlertQueueItem, extra: Option<&Value>) -> Option<String> {
    ["target", "sender", "domain"]
        .into_iter()
        .find_map(|k| extra_str(extra, k))
        .or_else(|| {
            let em = alert.evidence.as_ref()?.email.as_ref()?;
            let s = em.sender_email.trim();
            let d = em.sender_domain.trim();
            (!s.is_empty())
                .then(|| s.to_string())
                .or_else(|| (!d.is_empty()).then(|| d.to_string()))
        })
        .or_else(|| {
            alert
                .raw_json
                .pointer("/sender")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
}

pub(crate) fn normalize_ip_for_lookup(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let norm = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        return norm.to_string();
    }
    trimmed.to_ascii_lowercase()
}

pub(crate) fn normalize_email_or_domain_for_lookup(raw: &str) -> String {
    validate_email_or_domain_block_target(raw, &[])
        .unwrap_or_else(|_| raw.trim().trim_end_matches('.').to_ascii_lowercase())
}

pub(crate) fn build_wazuh_alert_payload(
    alert: &AlertQueueItem,
    extra: Option<&Value>,
) -> Result<Value, String> {
    let mut base = if alert.raw_json.is_object() {
        alert.raw_json.clone()
    } else {
        json!({})
    };
    let mut has_str_ip = false;
    for ptr in WAZUH_ALERT_IP_POINTERS {
        if strict_json_ptr_str(&base, ptr)?.is_some() {
            has_str_ip = true;
        }
    }
    let extra_target_ip = strict_extra_str(extra, "target_ip")?;
    let extra_ip = strict_extra_str(extra, "ip")?;
    if !has_str_ip {
        let fallback_ip = extra_target_ip
            .or(extra_ip)
            .or_else(|| network_src_ip(alert));
        if let (Some(ip), Some(obj)) = (fallback_ip, base.as_object_mut()) {
            obj.insert("target_ip".into(), json!(ip));
        }
    }
    Ok(base)
}
