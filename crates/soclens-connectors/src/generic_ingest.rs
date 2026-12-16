use crate::checkpoint_email::parse_checkpoint_event_to_alert;
use crate::email_util::{
    extract_domain_from_email, json_rfc3339_at, json_str_at, redact_json_value,
};
use crate::eml_parser::{
    looks_like_eml, parse_cef_payload, parse_eml_to_alert, parse_syslog_payload,
};
use crate::http_client::{
    build_ssrf_pinned_client, read_bounded_text, validate_public_https_url, MAX_ERROR_BODY_BYTES,
    MAX_PAYLOAD_BYTES,
};
use crate::knowbe4::parse_knowbe4_message_to_alert;
use crate::provider::compute_alert_fingerprint;
use crate::ConnectorError;
use chrono::Utc;
use reqwest::header::HeaderName;
use serde_json::Value;
use soclens_core::ioc::extract_iocs;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, CustomProviderConfig, EmailEvidence, EvidenceFact,
    NetworkEvidence, NormalizedAlertEvidence, NormalizedObservable,
};
use uuid::Uuid;

pub use crate::eml_parser::strip_html_safely;
pub use crate::http_client::HttpClientConfig;

const FORBIDDEN_CUSTOM_AUTH_HEADERS: &[&str] = &[
    "host",
    "cookie",
    "content-length",
    "transfer-encoding",
    "proxy-authorization",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "x-forwarded-for",
    "forwarded",
];

/// Validate a custom HTTP provider auth header name, rejecting hop-by-hop and sensitive headers.
pub fn validate_custom_auth_header(header: &str) -> Result<(), ConnectorError> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_CUSTOM_AUTH_HEADERS.contains(&lower.as_str()) {
        return Err(ConnectorError::GuardBlocked(format!(
            "Custom provider auth_header '{trimmed}' is forbidden."
        )));
    }
    HeaderName::from_bytes(trimmed.as_bytes()).map_err(|_| {
        ConnectorError::GuardBlocked(format!(
            "Custom provider auth_header '{trimmed}' is not a valid HTTP header name."
        ))
    })?;
    Ok(())
}

/// Defense-in-depth validation ensuring custom provider secret keys are strictly namespaced.
pub fn validate_custom_auth_secret_key(
    provider_id: &str,
    auth_secret_key: &str,
) -> Result<(), ConnectorError> {
    let key = auth_secret_key.trim();
    if key.is_empty() {
        return Ok(());
    }
    let norm_id = AlertSource::from_str_lossy(provider_id)
        .as_str()
        .to_string();
    let expected_prefix = format!("custom_provider_{norm_id}_");
    if !key.starts_with(&expected_prefix) || key.len() <= expected_prefix.len() {
        return Err(ConnectorError::GuardBlocked(format!(
            "Custom provider auth_secret_key must be namespaced with '{expected_prefix}'."
        )));
    }
    Ok(())
}

/// Traverse dot-separated JSON path including numeric array indices (e.g. `"threatsInfoMap.0.threat"`).
pub fn extract_dot_path<'a>(val: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = val;
    for seg in path.trim().split('.').filter(|s| !s.is_empty()) {
        cur = match cur {
            Value::Object(map) => map.get(seg)?,
            Value::Array(arr) => arr.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn dot_string(val: &Value, path: &str) -> String {
    if path.trim().is_empty() {
        return String::new();
    }
    match extract_dot_path(val, path) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        _ => String::new(),
    }
}

/// Zero-webserver plug-and-play alert importer auto-detecting Check Point JSON, KnowBe4 JSON,
/// OCSF Class 2004, custom-mapped JSON, CEF, raw RFC-5322 `.eml`, and Syslog.
pub fn import_alert_payload(
    payload: &str,
    format_hint: Option<&str>,
    provider_id: Option<&str>,
    tenant_id: Option<&str>,
    custom_providers: &[CustomProviderConfig],
) -> Result<Vec<AlertQueueItem>, ConnectorError> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(ConnectorError::GuardBlocked(
            "Alert payload exceeds 5 MiB size cap.".into(),
        ));
    }
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "Alert payload is empty.".into(),
        ));
    }
    let hint = format_hint.unwrap_or("auto").trim().to_ascii_lowercase();
    let prov = provider_id.map(str::trim).filter(|s| !s.is_empty());
    let custom_cfg = prov.and_then(|pid| {
        let norm = AlertSource::from_str_lossy(pid);
        custom_providers
            .iter()
            .find(|c| AlertSource::from_str_lossy(&c.id) == norm)
    });

    let mut items = match hint.as_str() {
        "eml" | "rfc5322" | "email" => vec![parse_eml_to_alert(trimmed, prov, "ws_default")],
        "cef" => parse_cef_payload(trimmed, prov, "ws_default")?,
        "syslog" => parse_syslog_payload(trimmed, prov, "ws_default"),
        "json" | "checkpoint" | "knowbe4" | "ocsf" | "custom_json" => {
            parse_json_payload(trimmed, &hint, prov, custom_cfg, "ws_default")?
        }
        _ => {
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                parse_json_payload(trimmed, "auto", prov, custom_cfg, "ws_default")?
            } else if trimmed.lines().any(|l| l.contains("CEF:")) {
                parse_cef_payload(trimmed, prov, "ws_default")?
            } else if looks_like_eml(trimmed) {
                vec![parse_eml_to_alert(trimmed, prov, "ws_default")]
            } else {
                parse_syslog_payload(trimmed, prov, "ws_default")
            }
        }
    };

    let tenant_override = tenant_id.map(str::trim).filter(|s| !s.is_empty());
    for item in &mut items {
        if let Some(tid) = tenant_override {
            item.tenant_id = tid.to_string();
            item.fingerprint = compute_alert_fingerprint(
                &item.source,
                &item.tenant_id,
                &[&item.title, &item.external_id],
            );
        }
        item.ensure_defaults();
        if item.fingerprint.is_empty() {
            item.fingerprint = compute_alert_fingerprint(
                &item.source,
                &item.tenant_id,
                &[&item.title, &item.external_id],
            );
        }
    }
    Ok(items)
}

/// Outbound REST poller for declarative `CustomProviderConfig` sources using SSRF-pinned TLS.
pub async fn poll_custom_http_provider(
    cfg: &CustomProviderConfig,
    secret_value: Option<&str>,
    http_cfg: &HttpClientConfig,
) -> Result<Vec<AlertQueueItem>, ConnectorError> {
    validate_public_https_url(&cfg.poll_url)?;
    validate_custom_auth_header(&cfg.auth_header)?;
    validate_custom_auth_secret_key(&cfg.id, &cfg.auth_secret_key)?;
    let (client, url) = build_ssrf_pinned_client(&cfg.poll_url, http_cfg).await?;
    let mut req = client.get(url);
    if let Some(sec) = secret_value.map(str::trim).filter(|s| !s.is_empty()) {
        let hdr = cfg.auth_header.trim();
        if !hdr.is_empty() {
            let val = if hdr.eq_ignore_ascii_case("authorization") && !sec.contains(' ') {
                format!("Bearer {sec}")
            } else {
                sec.to_string()
            };
            req = req.header(hdr, val);
        }
    }
    let res = req
        .send()
        .await
        .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
    let status = res.status().as_u16();
    crate::http_client::ensure_no_redirect_status(status, "Generic ingest")?;
    if status >= 400 {
        let detail = read_bounded_text(res, MAX_ERROR_BODY_BYTES)
            .await
            .unwrap_or_else(|_| "(error body exceeded 64 KiB cap)".into());
        return Err(ConnectorError::Upstream {
            status,
            detail: redact_secrets(&detail),
        });
    }
    let body = read_bounded_text(res, MAX_PAYLOAD_BYTES).await?;
    let json_val: Value = serde_json::from_str(&body).map_err(|e| {
        ConnectorError::Http(redact_secrets(&format!("Invalid JSON response: {e}")))
    })?;
    Ok(parse_custom_provider_value(&json_val, cfg, "ws_default"))
}

fn parse_json_payload(
    raw: &str,
    hint: &str,
    provider_id: Option<&str>,
    custom_cfg: Option<&CustomProviderConfig>,
    workspace_id: &str,
) -> Result<Vec<AlertQueueItem>, ConnectorError> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| ConnectorError::GuardBlocked(format!("Invalid JSON alert payload: {e}")))?;
    if let Some(cfg) = custom_cfg {
        return Ok(parse_custom_provider_value(&val, cfg, workspace_id));
    }
    if hint == "checkpoint"
        || provider_id
            .is_some_and(|p| AlertSource::from_str_lossy(p) == AlertSource::CheckpointHarmonyEmail)
        || val.get("responseData").is_some()
        || val.get("entityPayload").is_some()
        || (val.get("quarantineStatus").is_some() && val.get("senderEmail").is_some())
    {
        let arr = extract_rows(&val, &["responseData", "events", "data", "items"]);
        return Ok(arr
            .iter()
            .map(|r| parse_checkpoint_event_to_alert(r, workspace_id))
            .collect());
    }
    if hint == "knowbe4"
        || provider_id
            .is_some_and(|p| AlertSource::from_str_lossy(p) == AlertSource::KnowBe4Phisher)
        || val.pointer("/data/phisherMessages").is_some()
        || val.get("phisherMessages").is_some()
        || val.get("phishmlReport").is_some()
        || (val.get("reportedBy").is_some() && val.get("actionStatus").is_some())
    {
        let arr = val
            .pointer("/data/phisherMessages/nodes")
            .or_else(|| val.pointer("/phisherMessages/nodes"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_else(|| extract_rows(&val, &["nodes", "items", "data"]));
        return Ok(arr
            .iter()
            .map(|r| parse_knowbe4_message_to_alert(r, workspace_id))
            .collect());
    }
    let rows = extract_rows(&val, &["findings", "events", "alerts", "items", "data"]);
    if hint == "ocsf"
        || rows.iter().any(|r| {
            r.get("class_uid").and_then(Value::as_u64) == Some(2004)
                || r.get("finding_info").is_some()
        })
    {
        return Ok(rows
            .iter()
            .map(|r| parse_ocsf_finding(r, provider_id, workspace_id))
            .collect());
    }
    Ok(rows
        .iter()
        .map(|r| parse_generic_json_item(r, provider_id, workspace_id))
        .collect())
}

fn extract_rows(val: &Value, array_keys: &[&str]) -> Vec<Value> {
    if let Some(arr) = val.as_array() {
        return arr.clone();
    }
    for k in array_keys {
        if let Some(arr) = val.get(*k).and_then(Value::as_array) {
            return arr.clone();
        }
    }
    vec![val.clone()]
}

fn parse_custom_provider_value(
    root: &Value,
    cfg: &CustomProviderConfig,
    workspace_id: &str,
) -> Vec<AlertQueueItem> {
    let rows: Vec<&Value> = if !cfg.items_path.trim().is_empty() {
        match extract_dot_path(root, &cfg.items_path) {
            Some(Value::Array(arr)) => arr.iter().collect(),
            Some(single) => vec![single],
            None => Vec::new(),
        }
    } else if let Some(arr) = root.as_array() {
        arr.iter().collect()
    } else {
        vec![root]
    };
    let src = AlertSource::from_str_lossy(&cfg.id);
    let label = if cfg.display_name.trim().is_empty() {
        src.default_display_label()
    } else {
        cfg.display_name.trim().into()
    };
    let category = if cfg.category.trim().is_empty() {
        "custom".into()
    } else {
        cfg.category.trim().to_ascii_lowercase()
    };
    let card_type = if !cfg.ui_card_type.trim().is_empty() {
        cfg.ui_card_type.trim().to_ascii_lowercase()
    } else if category == "email_security" {
        "email_security".into()
    } else {
        "generic".into()
    };
    let fm = &cfg.field_map;

    rows.into_iter()
        .map(|row| {
            let ext_id = {
                let s = dot_string(row, &fm.external_id);
                if s.is_empty() {
                    format!("cust_{}", Uuid::new_v4().simple())
                } else {
                    s
                }
            };
            let title = {
                let s = dot_string(row, &fm.title);
                if s.is_empty() {
                    format!("{label} Alert")
                } else {
                    s
                }
            };
            let tenant_id = {
                let s = dot_string(row, &fm.tenant_id);
                if s.is_empty() {
                    "global".into()
                } else {
                    s
                }
            };
            let sender = dot_string(row, &fm.sender);
            let subject = dot_string(row, &fm.subject);
            let recips: Vec<String> = dot_string(row, &fm.recipients)
                .split([',', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            let mut entities: Vec<String> = dot_string(row, &fm.entities)
                .split([',', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if !sender.is_empty() && !entities.contains(&sender) {
                entities.push(sender.clone());
            }
            for r in &recips {
                if !entities.contains(r) {
                    entities.push(r.clone());
                }
            }
            let email = (!sender.is_empty()
                || !subject.is_empty()
                || card_type == "email_security")
                .then(|| EmailEvidence {
                    sender_email: sender.clone(),
                    sender_domain: extract_domain_from_email(&sender),
                    recipients: recips,
                    subject: if subject.is_empty() {
                        title.clone()
                    } else {
                        subject
                    },
                    detecting_engine: label.clone(),
                    ..Default::default()
                });
            let fp = compute_alert_fingerprint(&src, &tenant_id, &[&title, &sender, &ext_id]);
            AlertQueueItem {
                id: format!("{}_{ext_id}", src.as_str()),
                workspace_id: workspace_id.into(),
                source: src.clone(),
                external_id: ext_id,
                title: redact_secrets(&title),
                severity: normalize_severity(&dot_string(row, &fm.severity)),
                status: {
                    let s = dot_string(row, &fm.status).to_ascii_lowercase();
                    if s.is_empty() {
                        "new".into()
                    } else {
                        s
                    }
                },
                disposition: if cfg.default_disposition.trim().is_empty() {
                    "undetermined".into()
                } else {
                    cfg.default_disposition.clone()
                },
                tenant_id,
                entities,
                summary: redact_secrets(&dot_string(row, &fm.summary)),
                raw_json: redact_json_value(row),
                occurred_at: {
                    let ts_raw = dot_string(row, &fm.occurred_at);
                    chrono::DateTime::parse_from_rfc3339(&ts_raw)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now())
                },
                updated_at: Utc::now(),
                unread: true,
                source_label: label.clone(),
                source_category: category.clone(),
                evidence: Some(NormalizedAlertEvidence {
                    ui_card_type: card_type.clone(),
                    email,
                    endpoint: None,
                    network: None,
                    facts: vec![EvidenceFact {
                        label: "Provider".into(),
                        value: label.clone(),
                        group: "overview".into(),
                    }],
                    observables: Vec::new(),
                }),
                fingerprint: fp,
                ..AlertQueueItem::default()
            }
        })
        .collect()
}

fn parse_ocsf_finding(
    row: &Value,
    provider_id: Option<&str>,
    workspace_id: &str,
) -> AlertQueueItem {
    let prod = json_str_at(
        row,
        &["/metadata/product/name", "/metadata/product/vendor_name"],
    );
    let src = provider_id
        .map(AlertSource::from_str_lossy)
        .unwrap_or_else(|| {
            if prod.is_empty() {
                AlertSource::custom("ocsf_finding")
            } else {
                AlertSource::from_str_lossy(&prod)
            }
        });
    let ext_id = {
        let s = json_str_at(row, &["/finding_info/uid", "/metadata/uid", "/id"]);
        if s.is_empty() {
            format!("ocsf_{}", Uuid::new_v4().simple())
        } else {
            s
        }
    };
    let title = {
        let s = json_str_at(row, &["/finding_info/title", "/message", "/title"]);
        if s.is_empty() {
            "OCSF Detection Finding".into()
        } else {
            s
        }
    };
    let severity = match row.get("severity_id").and_then(Value::as_u64) {
        Some(5 | 6) => "critical".into(),
        Some(4) => "high".into(),
        Some(3) => "medium".into(),
        Some(2) => "low".into(),
        Some(1) => "info".into(),
        _ => normalize_severity(&json_str_at(row, &["/severity"])),
    };
    let tenant_id = {
        let t = json_str_at(
            row,
            &["/metadata/tenant_uid", "/cloud/account/uid", "/tenant_id"],
        );
        if t.is_empty() {
            "global".into()
        } else {
            t
        }
    };
    let (mut entities, mut observables) = (Vec::new(), Vec::new());
    if let Some(obs) = row.get("observables").and_then(Value::as_array) {
        for o in obs {
            let v = json_str_at(o, &["/value", "/name"]);
            let k = json_str_at(o, &["/type", "/name"]).to_ascii_lowercase();
            if !v.is_empty() {
                if !entities.contains(&v) {
                    entities.push(v.clone());
                }
                observables.push(NormalizedObservable {
                    kind: if k.is_empty() { "observable".into() } else { k },
                    value: v,
                    role: "ocsf".into(),
                    reputation: "suspicious".into(),
                    detail: String::new(),
                });
            }
        }
    }
    let network = Some(NetworkEvidence {
        src_ip: json_str_at(row, &["/src_endpoint/ip"]),
        dest_ip: json_str_at(row, &["/dst_endpoint/ip"]),
        src_host: json_str_at(row, &["/src_endpoint/hostname"]),
        dest_host: json_str_at(row, &["/dst_endpoint/hostname"]),
        rule_name: json_str_at(row, &["/finding_info/analytic/name", "/finding_info/title"]),
        ..Default::default()
    })
    .filter(|n| !n.src_ip.is_empty() || !n.dest_ip.is_empty() || !n.src_host.is_empty());
    let fp = compute_alert_fingerprint(&src, &tenant_id, &[&title, &ext_id]);
    AlertQueueItem {
        id: format!("ocsf_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: src.clone(),
        external_id: ext_id,
        title: redact_secrets(&title),
        severity,
        status: match json_str_at(row, &["/status"]).to_ascii_lowercase().as_str() {
            "closed" | "resolved" => "closed",
            "in_progress" => "in_progress",
            _ => "new",
        }
        .into(),
        tenant_id,
        entities,
        summary: redact_secrets(&json_str_at(row, &["/finding_info/desc", "/message"])),
        raw_json: redact_json_value(row),
        occurred_at: json_rfc3339_at(row, &["/time_dt", "/finding_info/created_time_dt"]),
        updated_at: Utc::now(),
        unread: true,
        source_label: if prod.is_empty() {
            src.default_display_label()
        } else {
            prod
        },
        source_category: "ocsf".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: if network.is_some() {
                "siem_notable"
            } else {
                "generic"
            }
            .into(),
            email: None,
            endpoint: None,
            network,
            facts: vec![EvidenceFact {
                label: "OCSF Class".into(),
                value: "2004 (Detection Finding)".into(),
                group: "overview".into(),
            }],
            observables,
        }),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}

fn parse_generic_json_item(
    row: &Value,
    provider_id: Option<&str>,
    workspace_id: &str,
) -> AlertQueueItem {
    let src = AlertSource::from_str_lossy(provider_id.unwrap_or("custom_json"));
    let ext_id = {
        let s = json_str_at(row, &["/id", "/external_id", "/alert_id", "/event_id"]);
        if s.is_empty() {
            format!("imp_{}", Uuid::new_v4().simple())
        } else {
            s
        }
    };
    let title = {
        let s = json_str_at(row, &["/title", "/name", "/subject", "/rule_name"]);
        if s.is_empty() {
            format!("{} Alert", src.default_display_label())
        } else {
            s
        }
    };
    let summary = redact_secrets(&json_str_at(row, &["/summary", "/description", "/message"]));
    let tenant_id = {
        let t = json_str_at(row, &["/tenant_id", "/tenant", "/customer"]);
        if t.is_empty() {
            "global".into()
        } else {
            t
        }
    };
    let entities: Vec<String> = extract_iocs(&format!("{title} {summary}"))
        .into_iter()
        .map(|i| i.value)
        .collect();
    let fp = compute_alert_fingerprint(&src, &tenant_id, &[&title, &ext_id]);
    AlertQueueItem {
        id: format!("{}_{ext_id}", src.as_str()),
        workspace_id: workspace_id.into(),
        source: src.clone(),
        external_id: ext_id,
        title: redact_secrets(&title),
        severity: normalize_severity(&json_str_at(row, &["/severity", "/priority"])),
        status: "new".into(),
        tenant_id,
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at: json_rfc3339_at(row, &["/occurred_at", "/timestamp", "/created_at"]),
        updated_at: Utc::now(),
        unread: true,
        source_label: src.default_display_label(),
        source_category: src.default_category().into(),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}

fn normalize_severity(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "very_high" | "5" => "critical",
        "high" | "4" => "high",
        "medium" | "moderate" | "3" => "medium",
        "low" | "2" => "low",
        "info" | "informational" | "1" => "info",
        _ => "medium",
    }
    .into()
}
