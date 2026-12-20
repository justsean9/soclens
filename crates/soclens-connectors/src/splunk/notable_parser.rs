use super::notable_sanitize::{
    extract_non_placeholder_hash_from_value, is_placeholder_sha256,
    is_rejected_display_user_or_machine, sanitize_ad_user, sanitize_entity_text,
    strip_invisible_and_control,
};
use crate::provider::compute_alert_fingerprint;
use crate::splunk::es_schema::{
    builtin_disposition_value_for_id, builtin_status_label_for_code, builtin_status_value_for_code,
};
use crate::splunk::es_workflow::{
    build_token_field_map, expand_finding_text, normalize_status_slug, ALLOWED_RAW_TELEMETRY_KEYS,
    RAW_RULE_DESCRIPTION_KEY, RAW_RULE_TITLE_KEY,
};
use chrono::{DateTime, NaiveDateTime, Utc};
use soclens_core::entity_map::{
    classify_entity_value, extract_alert_display_entity_names, EntityKind,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertNote, AlertQueueItem, AlertSource, EndpointEvidence, EvidenceFact, NetworkEvidence,
    NormalizedAlertEvidence, NormalizedObservable,
};
use std::net::IpAddr;

fn first_str_val(val: &serde_json::Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    } else if let Some(arr) = val.as_array() {
        for item in arr {
            if let Some(s) = first_str_val(item) {
                return Some(s);
            }
        }
    } else if let Some(n) = val.as_i64() {
        return Some(n.to_string());
    } else if let Some(n) = val.as_u64() {
        return Some(n.to_string());
    } else if let Some(f) = val.as_f64().filter(|f| f.is_finite()) {
        return Some(f.to_string());
    } else if let Some(b) = val.as_bool() {
        return Some(b.to_string());
    }
    None
}

fn get_in_obj_ci(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<String> {
    if let Some(v) = obj.get(key).and_then(first_str_val) {
        return Some(v);
    }
    for (k, v) in obj {
        if k.eq_ignore_ascii_case(key) {
            if let Some(s) = first_str_val(v) {
                return Some(s);
            }
        }
    }
    None
}

/// Lookup strictly on top-level finding attributes (never reads nested containers or `_raw`).
fn get_top_field_ci(row: &serde_json::Value, key: &str) -> Option<String> {
    let obj = row.as_object()?;
    get_in_obj_ci(obj, key)
}

/// Lookup raw JSON value across top-level finding attributes, then nested `fields`, then `additional_fields`.
fn get_raw_value_ci<'a>(row: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    let obj = row.as_object()?;
    let find_in = |map: &'a serde_json::Map<String, serde_json::Value>| {
        map.get(key).or_else(|| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v)
        })
    };
    find_in(obj)
        .or_else(|| {
            obj.get("fields")
                .and_then(serde_json::Value::as_object)
                .and_then(find_in)
        })
        .or_else(|| {
            obj.get("additional_fields")
                .and_then(serde_json::Value::as_object)
                .and_then(find_in)
        })
}

/// Lookup across top-level finding attributes, then nested `fields`, then nested `additional_fields`.
fn get_field_ci(row: &serde_json::Value, key: &str) -> Option<String> {
    let obj = row.as_object()?;
    if let Some(v) = get_in_obj_ci(obj, key) {
        return Some(v);
    }
    if let Some(nested) = obj.get("fields").and_then(serde_json::Value::as_object) {
        if let Some(v) = get_in_obj_ci(nested, key) {
            return Some(v);
        }
    }
    if let Some(nested) = obj
        .get("additional_fields")
        .and_then(serde_json::Value::as_object)
    {
        if let Some(v) = get_in_obj_ci(nested, key) {
            return Some(v);
        }
    }
    None
}

/// Parse Splunk timestamps across RFC3339, Splunk non-colon ISO offsets, naive UTC,
/// integer/fractional Unix epoch seconds, 13-digit epoch milliseconds (`> 1e11`),
/// and 16-digit epoch microseconds (`>= 1e14`).
pub fn parse_splunk_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%d %H:%M:%S%.f%z"] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(naive.and_utc());
        }
    }
    if let Ok(epoch) = s.parse::<f64>() {
        if epoch.is_finite() && epoch > 0.0 {
            let secs_f = if epoch >= 1e14 {
                epoch / 1_000_000.0
            } else if epoch > 1e11 {
                epoch / 1_000.0
            } else {
                epoch
            };
            let mut secs = secs_f.trunc() as i64;
            let mut nanos = (secs_f.fract().abs() * 1_000_000_000.0).round() as u32;
            if nanos >= 1_000_000_000 {
                secs += 1;
                nanos -= 1_000_000_000;
            }
            return DateTime::<Utc>::from_timestamp(secs, nanos);
        }
    }
    None
}

fn parse_splunk_time(raw: Option<String>) -> DateTime<Utc> {
    raw.as_deref()
        .and_then(parse_splunk_timestamp)
        .unwrap_or_else(Utc::now)
}

fn is_disallowed_bracket_tenant_tag(cand: &str) -> bool {
    if cand.contains('$') || cand.contains('{') || cand.contains('}') {
        return true;
    }
    matches!(
        cand.to_ascii_lowercase().as_str(),
        "critical"
            | "high"
            | "medium"
            | "med"
            | "low"
            | "info"
            | "informational"
            | "warn"
            | "warning"
            | "alert"
            | "error"
            | "unknown"
            | "unassigned"
    )
}

fn normalize_notable_status(row: &serde_json::Value) -> (String, String) {
    let raw_code = get_top_field_ci(row, "status");
    let raw_label = get_top_field_ci(row, "status_label")
        .or_else(|| get_top_field_ci(row, "status_description"))
        .or_else(|| get_top_field_ci(row, "status_name"));

    if let Some(code) = raw_code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if code.bytes().all(|b| b.is_ascii_digit()) {
            let value = builtin_status_value_for_code(code);
            let label = raw_label
                .or_else(|| builtin_status_label_for_code(code).map(str::to_string))
                .unwrap_or_else(|| code.to_string());
            return (value, label);
        }
    }

    if let Some(lbl) = raw_label {
        let slug = normalize_status_slug(&lbl);
        return (slug, lbl);
    }
    if let Some(raw) = raw_code {
        let slug = normalize_status_slug(&raw);
        return (slug, raw);
    }
    if let Some(grp) = get_top_field_ci(row, "status_group") {
        let slug = normalize_status_slug(&grp);
        return (slug, grp);
    }
    ("new".into(), "New".into())
}

fn normalize_notable_disposition(row: &serde_json::Value) -> (String, String) {
    let raw_disp = get_top_field_ci(row, "disposition");
    let raw_label = get_top_field_ci(row, "disposition_label")
        .or_else(|| get_top_field_ci(row, "disposition_name"));

    let canonical = match raw_disp.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => {
            let low = d.to_ascii_lowercase();
            if low.starts_with("disposition:") {
                builtin_disposition_value_for_id(&low)
            } else if matches!(
                low.as_str(),
                "true_positive" | "benign_positive" | "false_positive" | "other" | "undetermined"
            ) {
                low
            } else if low.starts_with("true positive") {
                "true_positive".into()
            } else if low.starts_with("benign positive") {
                "benign_positive".into()
            } else if low.starts_with("false positive - inaccurate") {
                "disposition:4".into()
            } else if low.starts_with("false positive") {
                "false_positive".into()
            } else if low == "other" {
                "other".into()
            } else if low == "undetermined" || low == "unassigned" {
                "undetermined".into()
            } else {
                low
            }
        }
        None => match raw_label.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
            Some(l) if l.starts_with("true positive") => "true_positive".into(),
            Some(l) if l.starts_with("benign positive") => "benign_positive".into(),
            Some(l) if l.starts_with("false positive - inaccurate") => "disposition:4".into(),
            Some(l) if l.starts_with("false positive") => "false_positive".into(),
            Some(l) if l == "other" => "other".into(),
            _ => "undetermined".into(),
        },
    };

    let label = raw_label
        .or_else(|| {
            raw_disp
                .filter(|d| !d.to_ascii_lowercase().starts_with("disposition:") && !d.contains('_'))
        })
        .unwrap_or_else(|| match canonical.as_str() {
            "true_positive" => "True Positive".into(),
            "benign_positive" => "Benign Positive".into(),
            "false_positive" => "False Positive".into(),
            "disposition:4" => "False Positive - Inaccurate Data".into(),
            "other" => "Other".into(),
            "undetermined" => "Undetermined".into(),
            other => other.to_string(),
        });

    (canonical, label)
}

fn merge_raw_json_fields(row: &serde_json::Value) -> std::borrow::Cow<'_, serde_json::Value> {
    let Some(raw_str) = row.get("_raw").and_then(|v| v.as_str()) else {
        return std::borrow::Cow::Borrowed(row);
    };
    let trimmed = raw_str.trim();
    if !trimmed.starts_with('{') || trimmed.len() > 262_144 {
        return std::borrow::Cow::Borrowed(row);
    }
    let Ok(serde_json::Value::Object(raw_map)) = serde_json::from_str::<serde_json::Value>(trimmed)
    else {
        return std::borrow::Cow::Borrowed(row);
    };
    let mut merged = match row.as_object() {
        Some(obj) => obj.clone(),
        None => return std::borrow::Cow::Borrowed(row),
    };
    for (k, v) in raw_map.into_iter().take(128) {
        if !ALLOWED_RAW_TELEMETRY_KEYS
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&k))
        {
            continue;
        }
        if get_field_ci(row, &k).is_some() {
            continue;
        }
        let existing_ci = merged
            .iter()
            .find(|(mk, _)| mk.eq_ignore_ascii_case(&k))
            .map(|(_, mv)| mv);
        let missing_or_empty = match existing_ci {
            None | Some(serde_json::Value::Null) => true,
            Some(serde_json::Value::String(s)) => s.trim().is_empty(),
            _ => false,
        };
        if missing_or_empty {
            merged.insert(k, v);
        }
    }
    std::borrow::Cow::Owned(serde_json::Value::Object(merged))
}

const SPLUNK_INFRA_HOST_PREFIXES: &[&str] = &[
    "splunk-", "splunk_", "sh-", "idx-", "cm-", "hf-", "uf-", "ds-",
];

fn normalize_host_token(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for scheme in ["https://", "http://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            s = rest.to_string();
        }
    }
    if let Some((before_path, _)) = s.split_once('/') {
        s = before_path.to_string();
    }
    if let Some((before_q, _)) = s.split_once('?') {
        s = before_q.to_string();
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((ipv6, _)) = rest.split_once(']') {
            return ipv6.trim_end_matches('.').to_string();
        }
    }
    if s.matches(':').count() == 1 {
        if let Some((host, _)) = s.split_once(':') {
            s = host.to_string();
        }
    }
    s.trim_end_matches('.').to_string()
}

fn is_splunk_infra_host(candidate: &str, server_hosts: &[String]) -> bool {
    let norm = normalize_host_token(candidate);
    if norm.is_empty() {
        return false;
    }
    if server_hosts.iter().any(|srv| srv == &norm) {
        return true;
    }
    let first_label = norm.split('.').next().unwrap_or("");
    first_label == "splunk"
        || SPLUNK_INFRA_HOST_PREFIXES
            .iter()
            .any(|prefix| first_label.starts_with(prefix))
}

pub fn parse_es_notable_row(
    raw_row: &serde_json::Value,
    workspace_id: &str,
    tenant_fields: &[String],
) -> AlertQueueItem {
    parse_es_notable_row_with_server_host(raw_row, workspace_id, tenant_fields, None)
}

pub fn parse_es_notable_row_with_server_host(
    raw_row: &serde_json::Value,
    workspace_id: &str,
    tenant_fields: &[String],
    splunk_server_host: Option<&str>,
) -> AlertQueueItem {
    let merged_row = merge_raw_json_fields(raw_row);
    let row = merged_row.as_ref();
    let token_fields = build_token_field_map(row);

    let ext_id = get_top_field_ci(row, "event_id")
        .or_else(|| get_top_field_ci(row, "finding_id"))
        .or_else(|| get_top_field_ci(row, "id"))
        .or_else(|| get_top_field_ci(row, "_cd"))
        .unwrap_or_else(|| "unknown".into());

    let raw_title = get_top_field_ci(row, "rule_title")
        .or_else(|| get_top_field_ci(row, "title"))
        .or_else(|| get_top_field_ci(row, "name"))
        .or_else(|| get_top_field_ci(row, "rule_name"))
        .or_else(|| get_top_field_ci(row, "search_name"))
        .unwrap_or_else(|| "Splunk ES Notable".into());
    let title_hydrated = expand_finding_text(&raw_title, &token_fields);
    let title = title_hydrated.text;

    let raw_desc = get_top_field_ci(row, "rule_description")
        .or_else(|| get_top_field_ci(row, "description"))
        .or_else(|| get_top_field_ci(row, "rule_name"))
        .unwrap_or_else(|| "Synced from Splunk Enterprise Security Incident Review".into());
    let desc_hydrated = expand_finding_text(&raw_desc, &token_fields);
    let summary = desc_hydrated.text;

    let severity = get_field_ci(row, "urgency")
        .or_else(|| get_field_ci(row, "severity"))
        .unwrap_or_else(|| "medium".into())
        .to_lowercase();
    let (status, status_label) = normalize_notable_status(row);
    let (disposition, disposition_label) = normalize_notable_disposition(row);
    let assignee = get_top_field_ci(row, "owner")
        .filter(|o| !o.eq_ignore_ascii_case("unassigned"))
        .unwrap_or_default();
    let occurred_at = parse_splunk_time(
        get_top_field_ci(row, "_time")
            .or_else(|| get_top_field_ci(row, "event_time"))
            .or_else(|| get_top_field_ci(row, "create_time"))
            .or_else(|| get_top_field_ci(row, "time")),
    );
    let inline_notes = get_top_field_ci(row, "comment")
        .map(|c| redact_secrets(&c))
        .filter(|c| !c.is_empty())
        .map(|text| {
            vec![AlertNote {
                id: format!("es_inline_{ext_id}"),
                text,
                title: String::new(),
                author: assignee.clone(),
                created_at: occurred_at.to_rfc3339(),
                source: "splunk_es".into(),
                kind: "comment".into(),
            }]
        })
        .unwrap_or_default();

    // Threat T-03: extract tenant strictly from pre-merge `raw_row` (top-level + nested
    // `fields`/`additional_fields`) and pre-hydration `raw_desc`/`raw_title` so attacker-controlled
    // `_raw` telemetry can never spoof `tenant_id` directly or via hydrated tokens.
    let mut tenant_id = String::new();
    for field in tenant_fields {
        if let Some(v) = get_field_ci(raw_row, field) {
            tenant_id = v;
            break;
        }
    }
    if tenant_id.is_empty() {
        for fallback in ["tenant_id", "tenant", "customer", "client", "org", "bunit"] {
            if let Some(v) = get_field_ci(raw_row, fallback) {
                tenant_id = v;
                break;
            }
        }
    }
    if tenant_id.is_empty() {
        for field in tenant_fields.iter().map(String::as_str) {
            let marker = format!("{field}=");
            if let Some(idx) = raw_desc.find(&marker) {
                let tok: String = raw_desc[idx + marker.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                if !tok.is_empty() {
                    tenant_id = tok;
                    break;
                }
            }
        }
    }
    if tenant_id.is_empty() {
        if let Some(rest) = raw_title.strip_prefix('[') {
            if let Some(end) = rest.find(']') {
                let cand = rest[..end].trim();
                if !cand.is_empty() && cand.len() <= 32 && !is_disallowed_bracket_tenant_tag(cand) {
                    tenant_id = cand.to_string();
                }
            }
        }
    }
    if tenant_id.is_empty() {
        tenant_id = "global".into();
    }

    let mut server_hosts: Vec<String> = Vec::new();
    for candidate in [
        splunk_server_host.map(str::to_string),
        get_field_ci(row, "splunk_server"),
        get_field_ci(row, "_splunk_server_host"),
    ]
    .into_iter()
    .flatten()
    {
        let norm = normalize_host_token(&candidate);
        if !norm.is_empty() && !server_hosts.iter().any(|h| h == &norm) {
            server_hosts.push(norm);
        }
    }

    let preserved_endpoint_hosts: Vec<String> = ["dest", "src", "dvc", "asset"]
        .into_iter()
        .filter_map(|k| get_field_ci(row, k))
        .map(|v| normalize_host_token(&v))
        .filter(|v| !v.is_empty())
        .collect();
    let raw_host = get_field_ci(row, "host");
    let filtered_host = raw_host.as_ref().and_then(|h| {
        let norm = normalize_host_token(h);
        if is_splunk_infra_host(h, &server_hosts)
            && !preserved_endpoint_hosts.iter().any(|p| p == &norm)
        {
            None
        } else {
            Some(h.clone())
        }
    });
    let mut excluded_infra_hosts: Vec<String> = server_hosts
        .iter()
        .filter(|srv| !preserved_endpoint_hosts.iter().any(|p| p == *srv))
        .cloned()
        .collect();
    if let (Some(rh), None) = (&raw_host, &filtered_host) {
        let norm = normalize_host_token(rh);
        if !norm.is_empty() && !excluded_infra_hosts.iter().any(|e| e == &norm) {
            excluded_infra_hosts.push(norm);
        }
    }

    let risk_is_user = get_field_ci(row, "risk_object_type").is_some_and(|t| {
        strip_invisible_and_control(&t)
            .trim()
            .eq_ignore_ascii_case("user")
    });
    let sanitized_users: Vec<(&str, &str, String)> = [
        ("user", "Splunk ES user"),
        ("target_user", "Splunk ES target_user"),
        ("target_users", "Splunk ES target_users"),
        ("dest_user", "Splunk ES dest_user"),
        ("TargetUserName", "Splunk ES TargetUserName"),
        ("src_user", "Splunk ES src_user"),
        ("SubjectUserName", "Splunk ES SubjectUserName"),
        ("username", "Splunk ES username"),
        ("user_name", "Splunk ES user_name"),
    ]
    .into_iter()
    .filter_map(|(k, detail)| {
        let raw = get_field_ci(row, k)?;
        sanitize_ad_user(&raw).map(|clean| (k, detail, clean))
    })
    .chain(if risk_is_user {
        get_field_ci(row, "risk_object")
            .and_then(|raw| sanitize_ad_user(&raw))
            .map(|clean| ("risk_object", "Splunk ES risk_object", clean))
    } else {
        None
    })
    .collect();
    let lookup_user = |key: &str| -> Option<String> {
        sanitized_users
            .iter()
            .find(|(k, _, _)| *k == key)
            .map(|(_, _, v)| v.clone())
    };

    let mut entities: Vec<String> = Vec::new();
    for key in [
        "src",
        "dest",
        "host",
        "asset",
        "dvc",
        "user",
        "target_user",
        "dest_user",
        "TargetUserName",
        "src_user",
        "SubjectUserName",
        "orig_host",
        "risk_object",
        "entity",
        "target_users",
    ] {
        let is_user_key = matches!(
            key,
            "user"
                | "target_user"
                | "target_users"
                | "dest_user"
                | "TargetUserName"
                | "src_user"
                | "SubjectUserName"
        ) || (key == "risk_object" && risk_is_user);
        let val_opt = if is_user_key {
            lookup_user(key)
        } else {
            let raw_opt = if key == "host" {
                filtered_host.as_deref().and_then(sanitize_entity_text)
            } else {
                get_field_ci(row, key).and_then(|v| sanitize_entity_text(&v))
            };
            raw_opt.filter(|v| {
                !is_placeholder_sha256(v)
                    && (key != "entity" || !is_rejected_display_user_or_machine(v))
            })
        };
        if let Some(val) = val_opt {
            if !entities.iter().any(|e| e.eq_ignore_ascii_case(&val)) {
                entities.push(val);
            }
        }
    }

    let src_ip = get_field_ci(row, "src_ip")
        .or_else(|| get_field_ci(row, "src"))
        .unwrap_or_default();
    let dest_ip = get_field_ci(row, "dest_ip")
        .or_else(|| get_field_ci(row, "dest"))
        .unwrap_or_default();
    let rule_name = get_field_ci(row, "rule_name")
        .map(|s| redact_secrets(&s))
        .unwrap_or_else(|| title.clone());
    let search_name = get_field_ci(row, "search_name").unwrap_or_default();
    let mut mitre_techniques: Vec<String> = row
        .get("annotations.mitre_attack.mitre_technique_id")
        .or_else(|| row.pointer("/annotations/mitre_attack/mitre_technique_id"))
        .or_else(|| row.get("mitre_technique_id"))
        .and_then(|v| {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .or_else(|| v.as_str().map(|s| vec![s.to_string()]))
        })
        .unwrap_or_default();
    if let Some(m) = get_field_ci(row, "mitre_technique_id") {
        if !mitre_techniques.iter().any(|x| x.eq_ignore_ascii_case(&m)) {
            mitre_techniques.push(m);
        }
    }
    let network_ev = NetworkEvidence {
        src_ip: src_ip.clone(),
        src_port: get_field_ci(row, "src_port").and_then(|s| s.parse().ok()),
        src_host: get_field_ci(row, "orig_host")
            .or_else(|| filtered_host.clone())
            .unwrap_or_default(),
        dest_ip: dest_ip.clone(),
        dest_port: get_field_ci(row, "dest_port").and_then(|s| s.parse().ok()),
        dest_host: get_field_ci(row, "dvc").unwrap_or_default(),
        protocol: get_field_ci(row, "transport")
            .or_else(|| get_field_ci(row, "protocol"))
            .unwrap_or_default(),
        direction: get_field_ci(row, "direction").unwrap_or_default(),
        rule_name: rule_name.clone(),
        search_name,
        mitre_techniques: mitre_techniques.clone(),
        event_count: get_field_ci(row, "count").and_then(|s| s.parse().ok()),
        bytes_out: get_field_ci(row, "bytes_out").and_then(|s| s.parse().ok()),
    };
    let proc_name = get_field_ci(row, "process_name")
        .or_else(|| get_field_ci(row, "process"))
        .or_else(|| get_field_ci(row, "Image"))
        .unwrap_or_default();
    let parent_proc = get_field_ci(row, "parent_process_name")
        .or_else(|| get_field_ci(row, "parent_process"))
        .or_else(|| get_field_ci(row, "ParentImage"))
        .unwrap_or_default();
    let cmd_line = get_field_ci(row, "command_line")
        .or_else(|| get_field_ci(row, "CommandLine"))
        .or_else(|| get_field_ci(row, "commands"))
        .unwrap_or_default();
    let file_hash = get_raw_value_ci(row, "sha256")
        .and_then(extract_non_placeholder_hash_from_value)
        .or_else(|| {
            get_raw_value_ci(row, "hashes").and_then(extract_non_placeholder_hash_from_value)
        })
        .unwrap_or_default();
    let endpoint_ev = (!proc_name.is_empty()
        || !cmd_line.is_empty()
        || !parent_proc.is_empty()
        || !file_hash.is_empty())
    .then(|| EndpointEvidence {
        hostname: get_field_ci(row, "asset")
            .or_else(|| get_field_ci(row, "orig_host"))
            .or_else(|| filtered_host.clone())
            .unwrap_or_else(|| dest_ip.clone()),
        username: lookup_user("user").unwrap_or_default(),
        process_name: proc_name.clone(),
        parent_process: parent_proc,
        command_line: redact_secrets(&cmd_line),
        sha256: file_hash.clone(),
        ..EndpointEvidence::default()
    });
    let mut observables = Vec::new();
    let push_obs = |obs: &mut Vec<NormalizedObservable>, raw: &str, role: &str, detail: &str| {
        if raw.trim().is_empty() {
            return;
        }
        let kind = if raw.trim().parse::<IpAddr>().is_ok() {
            "ip"
        } else if let Some((k, _, _)) = classify_entity_value(raw, Some("host")) {
            k.as_str()
        } else {
            "host"
        };
        obs.push(NormalizedObservable {
            kind: kind.to_string(),
            value: raw.trim().to_string(),
            role: role.to_string(),
            reputation: "unknown".into(),
            detail: detail.to_string(),
        });
    };
    push_obs(&mut observables, &src_ip, "source", "Splunk ES src");
    push_obs(&mut observables, &dest_ip, "destination", "Splunk ES dest");
    for (_, detail, clean) in &sanitized_users {
        if observables
            .iter()
            .any(|o| o.kind == "user" && o.value.eq_ignore_ascii_case(clean))
        {
            continue;
        }
        observables.push(NormalizedObservable {
            kind: "user".into(),
            value: clean.clone(),
            role: "actor".into(),
            reputation: "unknown".into(),
            detail: (*detail).into(),
        });
    }
    if !proc_name.is_empty() {
        observables.push(NormalizedObservable {
            kind: EntityKind::Process.as_str().into(),
            value: proc_name,
            role: "process".into(),
            reputation: "unknown".into(),
            detail: "Splunk ES process".into(),
        });
    }
    for tech in &mitre_techniques {
        observables.push(NormalizedObservable {
            kind: EntityKind::MitreTechnique.as_str().into(),
            value: tech.clone(),
            role: "technique".into(),
            reputation: "unknown".into(),
            detail: "MITRE ATT&CK".into(),
        });
    }
    let mut facts = vec![
        EvidenceFact {
            label: "Rule".into(),
            value: rule_name.clone(),
            group: "siem".into(),
        },
        EvidenceFact {
            label: "Urgency".into(),
            value: severity.clone(),
            group: "siem".into(),
        },
    ];
    if let Some(sec_dom) = get_field_ci(row, "security_domain") {
        facts.push(EvidenceFact {
            label: "Security Domain".into(),
            value: sec_dom,
            group: "siem".into(),
        });
    }
    if let Some(risk_score) = get_field_ci(row, "risk_score") {
        facts.push(EvidenceFact {
            label: "Risk Score".into(),
            value: risk_score,
            group: "siem".into(),
        });
    }
    if let Some(asset_name) = get_field_ci(row, "asset") {
        facts.push(EvidenceFact {
            label: "Asset".into(),
            value: asset_name,
            group: "siem".into(),
        });
    }
    let fingerprint = compute_alert_fingerprint(
        &AlertSource::SplunkEs,
        &tenant_id,
        &[&rule_name, &src_ip, &dest_ip],
    );

    let mut raw_json = crate::email_util::redact_json_value(row);
    if let Some(obj) = raw_json.as_object_mut() {
        if let Some(raw_t) = title_hydrated.raw_template {
            obj.insert(RAW_RULE_TITLE_KEY.into(), serde_json::Value::String(raw_t));
        }
        if let Some(raw_d) = desc_hydrated.raw_template {
            obj.insert(
                RAW_RULE_DESCRIPTION_KEY.into(),
                serde_json::Value::String(raw_d),
            );
        }
    }

    let mut item = AlertQueueItem {
        id: format!("splunk_{ext_id}"),
        workspace_id: workspace_id.to_string(),
        source: AlertSource::SplunkEs,
        external_id: ext_id,
        title,
        severity,
        status,
        disposition,
        assignee,
        tenant_id,
        entities,
        summary,
        raw_json,
        occurred_at,
        updated_at: Utc::now(),
        unread: true,
        source_label: "Splunk ES".into(),
        source_category: "siem".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "siem_notable".into(),
            email: None,
            endpoint: endpoint_ev,
            network: Some(network_ev),
            facts,
            observables,
        }),
        fingerprint,
        status_label,
        disposition_label,
        notes: inline_notes,
        ..AlertQueueItem::default()
    };
    for raw_name in extract_alert_display_entity_names(&item) {
        let Some(name) = sanitize_entity_text(&raw_name) else {
            continue;
        };
        if is_placeholder_sha256(&name) || is_rejected_display_user_or_machine(&name) {
            continue;
        }
        let norm = normalize_host_token(&name);
        if excluded_infra_hosts.iter().any(|ex| ex == &norm) {
            continue;
        }
        if !item.entities.iter().any(|e| e.eq_ignore_ascii_case(&name)) {
            item.entities.push(name);
        }
    }
    item
}

#[cfg(test)]
#[path = "notable_parser_tests.rs"]
mod extra_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_es_notable_with_custom_tenant_field_and_entities() {
        let row = serde_json::json!({
            "event_id": "abc@@notable@@1",
            "rule_title": "[1042] Suspicious Encoded PowerShell",
            "rule_name": "CORP - Encoded PowerShell",
            "rule_description": "Tenant org_fi=1042 detected PowerShell",
            "urgency": "high",
            "status": "1",
            "status_label": "New",
            "owner": "unassigned",
            "disposition": "Undetermined",
            "org_fi": "1042",
            "src": "192.0.2.10",
            "dest": "198.51.100.77",
            "user": "alex.rivera",
            "_time": "2026-12-06T12:00:00Z"
        });
        let item = parse_es_notable_row(&row, "ws_default", &["org_fi".into()]);
        assert_eq!(item.id, "splunk_abc@@notable@@1");
        assert_eq!(item.tenant_id, "1042");
        assert_eq!(item.status, "new");
        assert_eq!(item.assignee, "");
        assert_eq!(
            item.entities,
            vec!["192.0.2.10", "198.51.100.77", "alex.rivera"]
        );
        assert_eq!(item.status_label, "New");
        assert_eq!(item.disposition, "undetermined");
        assert!(item.raw_json.get(RAW_RULE_TITLE_KEY).is_none());
    }

    #[test]
    fn preserves_custom_es_status_codes_and_disposition_ids_with_labels() {
        let row = serde_json::json!({
            "event_id": "bb537d01@@notable@@time1796564170",
            "rule_title": "[3490] Suspicious MFA Failure",
            "urgency": "medium",
            "status": "6",
            "status_label": "CUSTOM - Escalated to Client (Malicious)",
            "status_group": "Open",
            "status_end": "false",
            "disposition": "disposition:7",
            "disposition_label": "CUSTOM - True Positive (Confirmed Malicious)",
            "owner": "analyst1",
            "comment": "Reviewed MFA failure with Bearer super_secret_tok_1234567890",
            "_time": "2026-12-06T12:00:00Z"
        });
        let item = parse_es_notable_row(&row, "ws_default", &[]);
        assert_eq!(item.status, "6");
        assert_eq!(
            item.status_label,
            "CUSTOM - Escalated to Client (Malicious)"
        );
        assert_eq!(item.disposition, "disposition:7");
        assert_eq!(
            item.disposition_label,
            "CUSTOM - True Positive (Confirmed Malicious)"
        );
        assert_eq!(item.notes.len(), 1);
        assert!(!item.notes[0].text.contains("super_secret_tok_1234567890"));
    }

    #[test]
    fn extracts_process_ticket_mitre_and_typed_observables_from_notable() {
        let row = serde_json::json!({
            "event_id": "pt-notable-01",
            "rule_title": "SOCLens Purple-Team: Encoded PowerShell",
            "rule_description": "Authorized? No: powershell.exe -Enc from ws-01.corp.example to 192.0.2.55",
            "urgency": "high",
            "status": "1",
            "tenant": "purple-team-lab",
            "src": "ws-01.corp.example",
            "dest": "192.0.2.55",
            "user": "CONTOSO\\jdoe",
            "process_name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "mitre_technique_id": "T1059.001"
        });
        let item = parse_es_notable_row(&row, "ws_default", &["tenant".into()]);
        assert!(item.entities.iter().any(|e| e == "powershell.exe"));
        assert!(item.entities.iter().any(|e| e == "T1059.001"));
        assert!(item.entities.iter().any(|e| e == "jdoe"));
        let ev = item.evidence.as_ref().expect("evidence");
        assert!(ev.endpoint.is_some());
        assert!(ev
            .observables
            .iter()
            .any(|o| o.kind == "host" && o.value == "ws-01.corp.example"));
        assert!(ev
            .observables
            .iter()
            .any(|o| o.kind == "ip" && o.value == "192.0.2.55"));
        assert!(ev.observables.iter().any(|o| o.kind == "process"));
        assert!(ev
            .observables
            .iter()
            .any(|o| o.kind == "mitre_technique" && o.value == "T1059.001"));
    }

    #[test]
    fn raw_json_cannot_overwrite_event_id_tenant_or_closure_state() {
        let row = serde_json::json!({
            "_cd": "outer-notable-id-42",
            "rule_title": "Outer Notable Title",
            "urgency": "high",
            "status": "1",
            "status_label": "New",
            "tenant": "tenant-alpha",
            "_raw": serde_json::json!({
                "event_id": "victim-notable-id-99",
                "tenant": "tenant-victim",
                "status_end": "true",
                "status_group": "Closed",
                "disposition": "false_positive",
                "process_name": "cmd.exe"
            }).to_string()
        });
        let item = parse_es_notable_row(&row, "ws_default", &["tenant".into()]);
        assert_eq!(item.external_id, "outer-notable-id-42");
        assert_eq!(item.tenant_id, "tenant-alpha");
        assert_eq!(item.status, "new");
        assert_ne!(item.disposition, "false_positive");
        assert!(item.entities.iter().any(|e| e == "cmd.exe"));
    }

    #[test]
    fn redacts_secrets_in_notable_title_summary_and_raw_json() {
        let row = serde_json::json!({
            "event_id": "sec-notable-1",
            "rule_title": "Leaked Bearer super_secret_tok_9999999999",
            "rule_description": "Saw Authorization: Bearer canary_secret_val_1234567890 in command",
            "urgency": "high",
            "status": "1",
            "commands": format!("curl -H '{}: {}' https://example.com", "Authorization", "Bearer secret_cmd_tok_8888888888")
        });
        let item = parse_es_notable_row(&row, "ws_default", &[]);
        assert!(!item.title.contains("super_secret_tok_9999999999"));
        assert!(!item.summary.contains("canary_secret_val_1234567890"));
        let raw_s = item.raw_json.to_string();
        assert!(!raw_s.contains("super_secret_tok_9999999999"));
        assert!(!raw_s.contains("canary_secret_val_1234567890"));
        assert!(!raw_s.contains("secret_cmd_tok_8888888888"));
    }
}
