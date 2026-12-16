use crate::http_client::{
    build_http_client_with_options, encode_path_segment, read_bounded_json, validate_outbound_url,
    HttpClientOptions, MAX_PAYLOAD_BYTES,
};
use crate::splunk::SplunkConnector;
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::{ProviderDispositionOption, ProviderOption};
use std::collections::HashMap;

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
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct EsDispositionMeta {
    pub id: String,
    pub value: String,
    pub label: String,
    pub tone: String,
    pub is_custom: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct EsClosingSchema {
    pub statuses: Vec<ProviderOption>,
    pub dispositions: Vec<ProviderDispositionOption>,
    pub status_entries: Vec<EsStatusMeta>,
    pub disposition_entries: Vec<EsDispositionMeta>,
    pub comment_policy: EsCommentPolicy,
    pub app: String,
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

fn truthy_flag(val: Option<&Value>) -> bool {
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

fn falsy_flag(val: Option<&Value>) -> bool {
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

pub fn parse_reviewstatuses_payload(json: &Value, app: &str) -> EsClosingSchema {
    let entries = json
        .get("entry")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut status_map: HashMap<String, EsStatusMeta> = HashMap::new();
    let mut disp_map: HashMap<String, EsDispositionMeta> = HashMap::new();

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
        if matches!(st_type.as_str(), "investigation" | "transitioner")
            || truthy_flag(content.get("disabled"))
            || truthy_flag(content.get("hidden"))
            || falsy_flag(content.get("enabled"))
        {
            continue;
        }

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
            let raw_lbl = content_str(content, &["label", "status_name", "name"]);
            let label = if raw_lbl.is_empty() {
                id.clone()
            } else {
                redact_secrets(&raw_lbl)
            };
            let tone = infer_disposition_tone(&id, &label);
            let is_custom = !matches!(suffix, "0" | "1" | "2" | "3" | "4" | "5" | "6");
            disp_map.insert(
                id.clone(),
                EsDispositionMeta {
                    value: builtin_disposition_value_for_id(&id),
                    id,
                    label,
                    tone,
                    is_custom,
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
        let raw_lbl = content_str(content, &["label", "status_name", "name"]);
        let label = if !raw_lbl.is_empty() {
            redact_secrets(&raw_lbl)
        } else {
            builtin_status_label_for_code(&code)
                .unwrap_or(code.as_str())
                .to_string()
        };
        let is_closed = truthy_flag(content.get("end"))
            || truthy_flag(content.get("is_closed"))
            || matches!(code.as_str(), "4" | "5")
            || matches!(
                label.to_ascii_lowercase().as_str(),
                "resolved" | "closed" | "dismissed"
            );
        let is_custom = !matches!(code.as_str(), "0" | "1" | "2" | "3" | "4" | "5");
        status_map.insert(
            code.clone(),
            EsStatusMeta {
                value: builtin_status_value_for_code(&code),
                code,
                label,
                is_closed,
                is_custom,
            },
        );
    }

    let mut status_entries: Vec<EsStatusMeta> = status_map.into_values().collect();
    status_entries.sort_by(
        |a, b| match (a.code.parse::<u32>(), b.code.parse::<u32>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            (Ok(_), Err(_)) => std::cmp::Ordering::Less,
            (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
            (Err(_), Err(_)) => a.code.cmp(&b.code),
        },
    );

    let mut disposition_entries: Vec<EsDispositionMeta> = disp_map.into_values().collect();
    disposition_entries.sort_by(|a, b| {
        let num = |id: &str| {
            id.strip_prefix("disposition:")
                .and_then(|s| s.parse::<u32>().ok())
        };
        match (num(&a.id), num(&b.id)) {
            (Some(na), Some(nb)) => na.cmp(&nb),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.id.cmp(&b.id),
        }
    });

    EsClosingSchema {
        statuses: status_entries
            .iter()
            .map(|s| ProviderOption {
                value: s.value.clone(),
                label: s.label.clone(),
                is_closed: s.is_closed,
                is_custom: s.is_custom,
            })
            .collect(),
        dispositions: disposition_entries
            .iter()
            .map(|d| ProviderDispositionOption {
                value: d.value.clone(),
                label: d.label.clone(),
                tone: d.tone.clone(),
            })
            .collect(),
        status_entries,
        disposition_entries,
        comment_policy: EsCommentPolicy::default(),
        app: app.to_string(),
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
    pub fn resolve_status(&self, input: &str) -> (String, String) {
        let t = input.trim();
        if t.is_empty() {
            return (String::new(), String::new());
        }
        let low = t.to_ascii_lowercase();
        for e in &self.status_entries {
            if e.code == t
                || e.value.eq_ignore_ascii_case(t)
                || e.label.eq_ignore_ascii_case(t)
                || e.label.to_ascii_lowercase().replace(' ', "_") == low
            {
                return (e.label.clone(), e.code.clone());
            }
        }
        resolve_builtin_status(t)
    }

    pub fn resolve_disposition(&self, input: &str) -> (String, String) {
        let t = input.trim();
        if t.is_empty() {
            return (String::new(), String::new());
        }
        for e in &self.disposition_entries {
            if e.id.eq_ignore_ascii_case(t)
                || e.value.eq_ignore_ascii_case(t)
                || e.label.eq_ignore_ascii_case(t)
            {
                return (e.label.clone(), e.id.clone());
            }
        }
        resolve_builtin_disposition(t)
    }

    pub fn is_status_closed(&self, input: &str) -> bool {
        let t = input.trim();
        for e in &self.status_entries {
            if e.code == t || e.value.eq_ignore_ascii_case(t) || e.label.eq_ignore_ascii_case(t) {
                return e.is_closed;
            }
        }
        matches!(
            t.to_ascii_lowercase().as_str(),
            "closed" | "resolved" | "dismissed" | "4" | "5" | "9"
        )
    }
}

pub fn resolve_builtin_status(input: &str) -> (String, String) {
    let t = input.trim();
    match t.to_ascii_lowercase().as_str() {
        "0" | "unassigned" => ("Unassigned".into(), "0".into()),
        "1" | "new" => ("New".into(), "1".into()),
        "2" | "in_progress" | "in progress" => ("In Progress".into(), "2".into()),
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

impl SplunkConnector {
    pub async fn fetch_es_closing_schema_with_http_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<EsClosingSchema, ConnectorError> {
        if self.base_url.trim().is_empty() || !self.has_auth() {
            return Err(ConnectorError::NotConfigured(
                "Splunk URL or credentials not configured.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle.or(self.ca_bundle.as_deref()),
            https_proxy,
            timeout_secs: 10,
            connect_timeout_secs: 6,
        })?;
        let base = self.base_url.trim_end_matches('/');
        let app_pref = self.effective_app().unwrap_or("SA-ThreatIntelligence");
        let mut paths: Vec<(String, String)> = vec![
            ("all".into(), format!("{base}/servicesNS/-/-/configs/conf-reviewstatuses?output_mode=json&count=0")),
            ("SA-ThreatIntelligence".into(), format!("{base}/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses?output_mode=json&count=0")),
            ("SplunkEnterpriseSecuritySuite".into(), format!("{base}/servicesNS/nobody/SplunkEnterpriseSecuritySuite/configs/conf-reviewstatuses?output_mode=json&count=0")),
            ("missioncontrol".into(), format!("{base}/servicesNS/nobody/missioncontrol/configs/conf-reviewstatuses?output_mode=json&count=0")),
            ("global".into(), format!("{base}/services/configs/conf-reviewstatuses?output_mode=json&count=0")),
        ];
        if !matches!(
            app_pref,
            "SA-ThreatIntelligence" | "SplunkEnterpriseSecuritySuite" | "missioncontrol"
        ) {
            let enc = encode_path_segment(app_pref);
            paths.insert(1, (app_pref.into(), format!("{base}/servicesNS/nobody/{enc}/configs/conf-reviewstatuses?output_mode=json&count=0")));
        }

        let (mut schema, mut last_err) = (None, None);
        for (app_label, url) in paths {
            match self.apply_auth(client.get(&url)).send().await {
                Err(e) => last_err = Some(ConnectorError::Http(redact_secrets(&e.to_string()))),
                Ok(res) if res.status().as_u16() >= 400 => {
                    let code = res.status().as_u16();
                    last_err = Some(ConnectorError::Upstream {
                        status: code,
                        detail: format!("conf-reviewstatuses HTTP {code}"),
                    });
                }
                Ok(res) => {
                    if let Ok(json) = read_bounded_json(res, MAX_PAYLOAD_BYTES).await {
                        let parsed = parse_reviewstatuses_payload(&json, &app_label);
                        if !parsed.statuses.is_empty() || !parsed.dispositions.is_empty() {
                            schema = Some(parsed);
                            break;
                        }
                    }
                }
            }
        }
        let mut out = schema.ok_or_else(|| {
            last_err.unwrap_or_else(|| ConnectorError::Upstream {
                status: 404,
                detail: "No Splunk ES reviewstatuses entries found.".into(),
            })
        })?;
        for path in [
            format!("{base}/servicesNS/-/-/configs/conf-incident_review?output_mode=json&count=0"),
            format!("{base}/servicesNS/-/-/configs/conf-log_review?output_mode=json&count=0"),
        ] {
            if let Ok(res) = self.apply_auth(client.get(&path)).send().await {
                if res.status().is_success() {
                    if let Ok(json) = read_bounded_json(res, MAX_PAYLOAD_BYTES).await {
                        if json
                            .get("entry")
                            .and_then(Value::as_array)
                            .is_some_and(|a| !a.is_empty())
                        {
                            out.comment_policy = parse_comment_policy_payload(&json);
                            break;
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}
