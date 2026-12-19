use crate::splunk::es_workflow::policy::{normalize_status_slug, parse_transitioners_payload};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::{ProviderDispositionOption, ProviderOption};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct EsCommentPolicy {
    #[serde(default)]
    pub is_required: bool,
    #[serde(default)]
    pub minimum_length: usize,
    #[serde(default)]
    pub require_disposition: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct EsStatusMeta {
    pub code: String,
    pub value: String,
    pub label: String,
    pub is_closed: bool,
    pub is_custom: bool,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub rank: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct EsDispositionMeta {
    pub id: String,
    pub value: String,
    pub label: String,
    pub tone: String,
    pub is_custom: bool,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub rank: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct EsClosingSchema {
    pub statuses: Vec<ProviderOption>,
    pub dispositions: Vec<ProviderDispositionOption>,
    pub status_entries: Vec<EsStatusMeta>,
    pub disposition_entries: Vec<EsDispositionMeta>,
    pub comment_policy: EsCommentPolicy,
    pub app: String,
    #[serde(default)]
    pub transitions_by_role: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    #[serde(default)]
    pub caller_roles: Vec<String>,
    #[serde(default)]
    pub default_disposition: Option<String>,
    #[serde(default)]
    pub default_status: Option<String>,
    #[serde(default)]
    pub has_status_catalog: bool,
    #[serde(default)]
    pub has_disposition_catalog: bool,
}

pub fn builtin_status_value_for_code(code: &str) -> String {
    match code.trim() {
        "0" => "unassigned".into(),
        "1" => "new".into(),
        "2" => "in_progress".into(),
        "3" => "pending".into(),
        "4" => "resolved".into(),
        "5" => "closed".into(),
        other => other.to_string(),
    }
}

pub fn builtin_status_label_for_code(code: &str) -> Option<&'static str> {
    match code.trim() {
        "0" => Some("Unassigned"),
        "1" => Some("New"),
        "2" => Some("In Progress"),
        "3" => Some("Pending"),
        "4" => Some("Resolved"),
        "5" => Some("Closed"),
        _ => None,
    }
}

pub fn builtin_disposition_value_for_id(id: &str) -> String {
    match id.trim().to_ascii_lowercase().as_str() {
        "disposition:1" => "true_positive".into(),
        "disposition:2" => "benign_positive".into(),
        "disposition:3" => "false_positive".into(),
        "disposition:5" => "other".into(),
        "disposition:6" => "undetermined".into(),
        other => other.to_string(),
    }
}

pub fn infer_disposition_tone(id: &str, label: &str) -> String {
    let (low_id, low) = (
        id.trim().to_ascii_lowercase(),
        label.trim().to_ascii_lowercase(),
    );
    if low.contains("true positive")
        || low.contains("malicious")
        || low.contains("confirmed")
        || low.contains("escalat")
        || low_id == "disposition:1"
    {
        "danger".into()
    } else if low.contains("false positive")
        || low.contains("pentest")
        || low.contains("red team")
        || low.contains("authorized")
        || low.contains("noise")
        || low.contains("tuning")
        || matches!(low_id.as_str(), "disposition:3" | "disposition:4")
    {
        "ok".into()
    } else if low.contains("benign")
        || low.contains("expected")
        || low.contains("suspicious")
        || low_id == "disposition:2"
    {
        "warn".into()
    } else {
        "neutral".into()
    }
}

pub(crate) fn truthy_flag(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(Value::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        _ => false,
    }
}

pub(crate) fn falsy_flag(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(b)) => !*b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(1) == 0,
        Some(Value::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        _ => false,
    }
}

fn has_explicit_flag(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(_)) | Some(Value::Number(_)) => true,
        Some(Value::String(s)) => !s.trim().is_empty(),
        _ => false,
    }
}

fn parse_rank(content: &Value) -> Option<i64> {
    let v = content.get("rank")?;
    v.as_i64()
        .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

fn content_str(content: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|k| {
            content
                .get(*k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
        .to_string()
}

pub(crate) fn cmp_numeric_code(a: &str, b: &str) -> std::cmp::Ordering {
    match (a.parse::<u32>(), b.parse::<u32>()) {
        (Ok(na), Ok(nb)) => na.cmp(&nb),
        (Ok(_), Err(_)) => std::cmp::Ordering::Less,
        (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

fn cmp_rank_then_code(ra: Option<i64>, ca: &str, rb: Option<i64>, cb: &str) -> std::cmp::Ordering {
    match (ra, rb) {
        (Some(a), Some(b)) => a.cmp(&b).then_with(|| cmp_numeric_code(ca, cb)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => cmp_numeric_code(ca, cb),
    }
}

/// Parse a Splunk ES `conf-reviewstatuses` JSON payload into a full `EsClosingSchema`,
/// including `description`, `default`, `rank`, strict `end`-flag closed classification,
/// conflict-safe exclusion of disabled/hidden entries, and `[transitioner:<role>]` rules.
pub fn parse_reviewstatuses_payload(json: &Value, app: &str) -> EsClosingSchema {
    let entries = json
        .get("entry")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut status_map: HashMap<String, EsStatusMeta> = HashMap::new();
    let mut disp_map: HashMap<String, EsDispositionMeta> = HashMap::new();
    let mut sa_ti_statuses: HashSet<String> = HashSet::new();
    let mut sa_ti_disabled_statuses: HashSet<String> = HashSet::new();
    let mut other_disabled_statuses: HashSet<String> = HashSet::new();
    let mut sa_ti_dispositions: HashSet<String> = HashSet::new();
    let mut sa_ti_disabled_dispositions: HashSet<String> = HashSet::new();
    let mut other_disabled_dispositions: HashSet<String> = HashSet::new();
    let mut has_status_catalog = false;
    let mut has_disposition_catalog = false;

    for entry in &entries {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let low = name.to_ascii_lowercase();
        if name.is_empty()
            || low.starts_with("transitioner:")
            || low.starts_with("transitioner=")
            || low.starts_with("investigation:")
            || low.starts_with("investigation=")
            || matches!(
                low.as_str(),
                "default" | "general" | "settings" | "disposition"
            )
        {
            continue;
        }
        let Some(content) = entry.get("content") else {
            continue;
        };
        let st_type = content_str(content, &["status_type"]).to_ascii_lowercase();
        if matches!(st_type.as_str(), "investigation" | "transitioner") {
            continue;
        }
        let from_sa_ti = entry
            .pointer("/acl/app")
            .and_then(Value::as_str)
            .is_some_and(|a| a.eq_ignore_ascii_case("SA-ThreatIntelligence"));
        let disabled = truthy_flag(content.get("disabled"))
            || truthy_flag(content.get("hidden"))
            || falsy_flag(content.get("enabled"));

        if low.starts_with("disposition:")
            || low.starts_with("disposition=")
            || st_type.contains("disposition")
        {
            let suffix = low
                .strip_prefix("disposition:")
                .or_else(|| low.strip_prefix("disposition="))
                .unwrap_or(&low)
                .trim();
            if suffix.is_empty() {
                continue;
            }
            let id = format!("disposition:{suffix}");
            has_disposition_catalog = true;
            if !from_sa_ti {
                if sa_ti_dispositions.contains(&id) {
                    continue;
                }
                if disabled {
                    other_disabled_dispositions.insert(id.clone());
                    disp_map.remove(&id);
                    continue;
                }
                if other_disabled_dispositions.contains(&id) {
                    continue;
                }
            } else {
                if sa_ti_dispositions.insert(id.clone()) {
                    other_disabled_dispositions.remove(&id);
                    disp_map.remove(&id);
                }
                if disabled {
                    sa_ti_disabled_dispositions.insert(id.clone());
                    disp_map.remove(&id);
                    continue;
                }
                if sa_ti_disabled_dispositions.contains(&id) {
                    continue;
                }
            }
            let raw_lbl = content_str(content, &["label", "status_name", "name"]);
            let label = if raw_lbl.is_empty() {
                id.clone()
            } else {
                redact_secrets(&raw_lbl)
            };
            disp_map.insert(
                id.clone(),
                EsDispositionMeta {
                    value: builtin_disposition_value_for_id(&id),
                    tone: infer_disposition_tone(&id, &label),
                    is_custom: !matches!(suffix, "0" | "1" | "2" | "3" | "4" | "5" | "6"),
                    is_default: truthy_flag(content.get("default")),
                    description: redact_secrets(&content_str(content, &["description"])),
                    rank: parse_rank(content),
                    id,
                    label,
                },
            );
            continue;
        }

        let is_notable = low.starts_with("status=")
            || low.starts_with("status:")
            || st_type.contains("notable")
            || st_type.contains("finding")
            || (st_type.is_empty() && name.bytes().all(|b| b.is_ascii_digit()));
        if !is_notable {
            continue;
        }
        let code = low
            .strip_prefix("status=")
            .or_else(|| low.strip_prefix("status:"))
            .unwrap_or(name)
            .trim()
            .to_string();
        if code.is_empty() {
            continue;
        }
        has_status_catalog = true;
        if !from_sa_ti {
            if sa_ti_statuses.contains(&code) {
                continue;
            }
            if disabled {
                other_disabled_statuses.insert(code.clone());
                status_map.remove(&code);
                continue;
            }
            if other_disabled_statuses.contains(&code) {
                continue;
            }
        } else {
            if sa_ti_statuses.insert(code.clone()) {
                other_disabled_statuses.remove(&code);
                status_map.remove(&code);
            }
            if disabled {
                sa_ti_disabled_statuses.insert(code.clone());
                status_map.remove(&code);
                continue;
            }
            if sa_ti_disabled_statuses.contains(&code) {
                continue;
            }
        }
        let raw_lbl = content_str(content, &["label", "status_name", "name"]);
        let label = if !raw_lbl.is_empty() {
            redact_secrets(&raw_lbl)
        } else {
            builtin_status_label_for_code(&code)
                .unwrap_or(code.as_str())
                .to_string()
        };
        let is_closed = if has_explicit_flag(content.get("end")) {
            truthy_flag(content.get("end"))
        } else if has_explicit_flag(content.get("is_closed")) {
            truthy_flag(content.get("is_closed"))
        } else {
            matches!(code.as_str(), "4" | "5")
        };
        status_map.insert(
            code.clone(),
            EsStatusMeta {
                value: builtin_status_value_for_code(&code),
                is_closed,
                is_custom: !matches!(code.as_str(), "0" | "1" | "2" | "3" | "4" | "5"),
                is_default: truthy_flag(content.get("default")),
                description: redact_secrets(&content_str(content, &["description"])),
                rank: parse_rank(content),
                code,
                label,
            },
        );
    }

    let mut status_entries: Vec<EsStatusMeta> = status_map.into_values().collect();
    status_entries.sort_by(|a, b| cmp_rank_then_code(a.rank, &a.code, b.rank, &b.code));

    let mut disposition_entries: Vec<EsDispositionMeta> = disp_map.into_values().collect();
    disposition_entries.sort_by(|a, b| {
        let ca = a.id.strip_prefix("disposition:").unwrap_or(&a.id);
        let cb = b.id.strip_prefix("disposition:").unwrap_or(&b.id);
        cmp_rank_then_code(a.rank, ca, b.rank, cb)
    });

    let default_status = status_entries
        .iter()
        .find(|s| s.is_default)
        .map(|s| s.code.clone());
    let default_disposition = disposition_entries
        .iter()
        .find(|d| d.is_default)
        .map(|d| d.id.clone());

    EsClosingSchema {
        statuses: status_entries
            .iter()
            .map(|s| ProviderOption {
                value: s.value.clone(),
                label: s.label.clone(),
                is_closed: s.is_closed,
                is_custom: s.is_custom,
                is_default: s.is_default,
                description: s.description.clone(),
            })
            .collect(),
        dispositions: disposition_entries
            .iter()
            .map(|d| ProviderDispositionOption {
                value: d.value.clone(),
                label: d.label.clone(),
                tone: d.tone.clone(),
                is_default: d.is_default,
                description: d.description.clone(),
            })
            .collect(),
        status_entries,
        disposition_entries,
        comment_policy: EsCommentPolicy::default(),
        app: app.to_string(),
        transitions_by_role: parse_transitioners_payload(json),
        caller_roles: Vec::new(),
        default_disposition,
        default_status,
        has_status_catalog,
        has_disposition_catalog,
    }
}

pub fn parse_comment_policy_payload(json: &Value) -> EsCommentPolicy {
    let mut policy = EsCommentPolicy::default();
    let Some(entries) = json.get("entry").and_then(Value::as_array) else {
        return policy;
    };
    for entry in entries {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let Some(content) = entry.get("content") else {
            continue;
        };
        if truthy_flag(content.get("disabled")) {
            continue;
        }
        if name == "comment" {
            policy.is_required = truthy_flag(content.get("is_required"));
            policy.minimum_length = content
                .get("minimum_length")
                .or_else(|| content.get("comment_minimum_length"))
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                })
                .unwrap_or(0) as usize;
        } else if name == "disposition" {
            policy.require_disposition = truthy_flag(content.get("is_required"))
                || truthy_flag(content.get("require_disposition"));
        }
    }
    policy
}

impl EsClosingSchema {
    pub fn workflow_enforced(&self) -> bool {
        !self.transitions_by_role.is_empty()
    }

    pub fn find_status(&self, input: &str) -> Option<&EsStatusMeta> {
        let t = input.trim();
        if t.is_empty() {
            return None;
        }
        let norm = normalize_status_slug(t);
        self.status_entries.iter().find(|e| {
            e.code == t
                || e.value.eq_ignore_ascii_case(t)
                || e.label.eq_ignore_ascii_case(t)
                || (!norm.is_empty()
                    && (normalize_status_slug(&e.value) == norm
                        || normalize_status_slug(&e.label) == norm))
        })
    }

    pub fn find_disposition(&self, input: &str) -> Option<&EsDispositionMeta> {
        let t = input.trim();
        if t.is_empty() {
            return None;
        }
        let norm = normalize_status_slug(t);
        self.disposition_entries.iter().find(|e| {
            e.id.eq_ignore_ascii_case(t)
                || e.value.eq_ignore_ascii_case(t)
                || e.label.eq_ignore_ascii_case(t)
                || (!norm.is_empty() && normalize_status_slug(&e.label) == norm)
        })
    }

    pub fn effective_default_disposition(&self) -> Option<String> {
        self.default_disposition
            .clone()
            .or_else(|| {
                self.disposition_entries
                    .iter()
                    .find(|d| d.is_default)
                    .map(|d| d.id.clone())
            })
            .or_else(|| Some("disposition:6".into()))
    }

    pub fn is_default_disposition(&self, input: &str) -> bool {
        let t = input.trim();
        if t.is_empty() {
            return false;
        }
        if let Some(found) = self.find_disposition(t) {
            if found.is_default {
                return true;
            }
            if let Some(ref def_id) = self.default_disposition {
                return found.id.eq_ignore_ascii_case(def_id);
            }
            return found.id.eq_ignore_ascii_case("disposition:6")
                || found.value.eq_ignore_ascii_case("undetermined");
        }
        if let Some(ref def_id) = self.default_disposition {
            return t.eq_ignore_ascii_case(def_id);
        }
        t.eq_ignore_ascii_case("disposition:6") || t.eq_ignore_ascii_case("undetermined")
    }

    pub fn resolve_status(&self, input: &str) -> (String, String) {
        let t = input.trim();
        if t.is_empty() {
            return (String::new(), String::new());
        }
        if let Some(e) = self.find_status(t) {
            return (e.label.clone(), e.code.clone());
        }
        if self.has_status_catalog {
            return (String::new(), String::new());
        }
        resolve_builtin_status(t)
    }

    pub fn resolve_disposition(&self, input: &str) -> (String, String) {
        let t = input.trim();
        if t.is_empty() {
            return (String::new(), String::new());
        }
        self.find_disposition(t)
            .map(|e| (e.label.clone(), e.id.clone()))
            .unwrap_or_else(|| resolve_builtin_disposition(t))
    }

    pub fn is_status_closed(&self, input: &str) -> bool {
        let t = input.trim();
        if let Some(e) = self.find_status(t) {
            return e.is_closed;
        }
        matches!(
            t.to_ascii_lowercase().as_str(),
            "closed" | "resolved" | "dismissed" | "4" | "5"
        )
    }
}

pub fn resolve_builtin_status(input: &str) -> (String, String) {
    let t = input.trim();
    match t.to_ascii_lowercase().as_str() {
        "0" | "unassigned" => ("Unassigned".into(), "0".into()),
        "1" | "new" => ("New".into(), "1".into()),
        "2" | "in_progress" | "in progress" | "in-progress" => ("In Progress".into(), "2".into()),
        "3" | "pending" => ("Pending".into(), "3".into()),
        "4" | "resolved" => ("Resolved".into(), "4".into()),
        "5" | "closed" => ("Closed".into(), "5".into()),
        _ => (t.to_string(), t.to_string()),
    }
}

pub fn resolve_builtin_disposition(input: &str) -> (String, String) {
    let (t, low) = (input.trim(), input.trim().to_ascii_lowercase());
    if low.starts_with("disposition:") {
        let lbl = match low.as_str() {
            "disposition:1" => "True Positive - Suspicious Activity",
            "disposition:2" => "Benign Positive - Suspicious But Expected",
            "disposition:3" => "False Positive - Incorrect Analytic Logic",
            "disposition:4" => "False Positive - Inaccurate Data",
            "disposition:5" => "Other",
            "disposition:6" => "Undetermined",
            _ => t,
        };
        return (lbl.to_string(), low);
    }
    match low.as_str() {
        "true_positive" | "true positive" => (
            "True Positive - Suspicious Activity".into(),
            "disposition:1".into(),
        ),
        "benign_positive" | "benign positive" => (
            "Benign Positive - Suspicious But Expected".into(),
            "disposition:2".into(),
        ),
        "false_positive" | "false positive" => (
            "False Positive - Incorrect Analytic Logic".into(),
            "disposition:3".into(),
        ),
        "other" => ("Other".into(), "disposition:5".into()),
        "undetermined" => ("Undetermined".into(), "disposition:6".into()),
        _ if low.starts_with("true positive") => (t.into(), "disposition:1".into()),
        _ if low.starts_with("benign positive") => (t.into(), "disposition:2".into()),
        _ if low.starts_with("false positive - inaccurate") => (t.into(), "disposition:4".into()),
        _ if low.starts_with("false positive") => (t.into(), "disposition:3".into()),
        _ => (t.into(), String::new()),
    }
}
