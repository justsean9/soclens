use crate::provider::compute_alert_fingerprint;
use crate::splunk::es_schema::{
    builtin_disposition_value_for_id, builtin_status_label_for_code, builtin_status_value_for_code,
};
use chrono::{DateTime, Utc};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertNote, AlertQueueItem, AlertSource, EvidenceFact, NetworkEvidence, NormalizedAlertEvidence,
    NormalizedObservable,
};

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
    }
    None
}

fn get_field_ci(row: &serde_json::Value, key: &str) -> Option<String> {
    let obj = row.as_object()?;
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

fn parse_splunk_time(raw: Option<String>) -> DateTime<Utc> {
    let Some(s) = raw else {
        return Utc::now();
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(&s) {
        return dt.with_timezone(&Utc);
    }
    if let Ok(epoch) = s.parse::<f64>() {
        if epoch.is_finite() && epoch > 0.0 {
            let secs = epoch.trunc() as i64;
            let nanos = ((epoch.fract().abs()) * 1_000_000_000.0) as u32;
            if let Some(dt) = DateTime::<Utc>::from_timestamp(secs, nanos) {
                return dt;
            }
        }
    }
    Utc::now()
}

fn normalize_notable_status(row: &serde_json::Value) -> (String, String) {
    let raw_code = get_field_ci(row, "status");
    let raw_label =
        get_field_ci(row, "status_label").or_else(|| get_field_ci(row, "status_description"));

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
        let slug = lbl.to_lowercase().replace(' ', "_");
        return (slug, lbl);
    }
    if let Some(raw) = raw_code {
        let slug = raw.to_lowercase().replace(' ', "_");
        return (slug, raw);
    }
    if let Some(grp) = get_field_ci(row, "status_group") {
        let slug = grp.to_lowercase().replace(' ', "_");
        return (slug, grp);
    }
    ("new".into(), "New".into())
}

fn normalize_notable_disposition(row: &serde_json::Value) -> (String, String) {
    let raw_disp = get_field_ci(row, "disposition");
    let raw_label = get_field_ci(row, "disposition_label");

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

pub fn parse_es_notable_row(
    row: &serde_json::Value,
    workspace_id: &str,
    tenant_fields: &[String],
) -> AlertQueueItem {
    let ext_id = get_field_ci(row, "event_id")
        .or_else(|| get_field_ci(row, "finding_id"))
        .or_else(|| get_field_ci(row, "_cd"))
        .unwrap_or_else(|| "unknown".into());
    let title = get_field_ci(row, "rule_title")
        .or_else(|| get_field_ci(row, "title"))
        .or_else(|| get_field_ci(row, "rule_name"))
        .or_else(|| get_field_ci(row, "search_name"))
        .unwrap_or_else(|| "Splunk ES Notable".into());
    let severity = get_field_ci(row, "urgency")
        .or_else(|| get_field_ci(row, "severity"))
        .unwrap_or_else(|| "medium".into())
        .to_lowercase();
    let (status, status_label) = normalize_notable_status(row);
    let (disposition, disposition_label) = normalize_notable_disposition(row);
    let assignee = get_field_ci(row, "owner")
        .filter(|o| !o.eq_ignore_ascii_case("unassigned"))
        .unwrap_or_default();
    let inline_notes = get_field_ci(row, "comment")
        .map(|c| redact_secrets(&c))
        .filter(|c| !c.is_empty())
        .map(|text| {
            vec![AlertNote {
                id: format!("es_inline_{ext_id}"),
                text,
                title: String::new(),
                author: assignee.clone(),
                created_at: parse_splunk_time(get_field_ci(row, "_time")).to_rfc3339(),
                source: "splunk_es".into(),
                kind: "comment".into(),
            }]
        })
        .unwrap_or_default();

    let mut tenant_id = String::new();
    for field in tenant_fields {
        if let Some(v) = get_field_ci(row, field) {
            tenant_id = v;
            break;
        }
    }
    if tenant_id.is_empty() {
        for fallback in ["tenant_id", "tenant", "customer", "client", "org", "bunit"] {
            if let Some(v) = get_field_ci(row, fallback) {
                tenant_id = v;
                break;
            }
        }
    }
    if tenant_id.is_empty() {
        if let Some(desc) = get_field_ci(row, "rule_description") {
            for field in tenant_fields.iter().map(String::as_str) {
                let marker = format!("{field}=");
                if let Some(idx) = desc.find(&marker) {
                    let tok: String = desc[idx + marker.len()..]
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
    }
    if tenant_id.is_empty() {
        if let Some(rest) = title.strip_prefix('[') {
            if let Some(end) = rest.find(']') {
                let cand = rest[..end].trim();
                if !cand.is_empty() && cand.len() <= 32 {
                    tenant_id = cand.to_string();
                }
            }
        }
    }
    if tenant_id.is_empty() {
        tenant_id = "global".into();
    }

    let mut entities = Vec::new();
    for key in [
        "src",
        "dest",
        "host",
        "dvc",
        "user",
        "orig_host",
        "risk_object",
        "entity",
    ] {
        if let Some(val) = get_field_ci(row, key) {
            if !entities.iter().any(|e| e == &val) {
                entities.push(val);
            }
        }
    }

    let summary = get_field_ci(row, "rule_description")
        .or_else(|| get_field_ci(row, "rule_name"))
        .unwrap_or_else(|| "Synced from Splunk Enterprise Security Incident Review".into());
    let occurred_at = parse_splunk_time(get_field_ci(row, "_time"));

    let src_ip = get_field_ci(row, "src_ip")
        .or_else(|| get_field_ci(row, "src"))
        .unwrap_or_default();
    let dest_ip = get_field_ci(row, "dest_ip")
        .or_else(|| get_field_ci(row, "dest"))
        .unwrap_or_default();
    let rule_name = get_field_ci(row, "rule_name").unwrap_or_else(|| title.clone());
    let search_name = get_field_ci(row, "search_name").unwrap_or_default();
    let mitre_techniques: Vec<String> = row
        .get("annotations.mitre_attack.mitre_technique_id")
        .or_else(|| row.pointer("/annotations/mitre_attack/mitre_technique_id"))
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
    let network_ev = NetworkEvidence {
        src_ip: src_ip.clone(),
        src_port: get_field_ci(row, "src_port").and_then(|s| s.parse().ok()),
        src_host: get_field_ci(row, "orig_host")
            .or_else(|| get_field_ci(row, "host"))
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
        mitre_techniques,
        event_count: get_field_ci(row, "count").and_then(|s| s.parse().ok()),
        bytes_out: get_field_ci(row, "bytes_out").and_then(|s| s.parse().ok()),
    };
    let mut observables = Vec::new();
    if !src_ip.is_empty() {
        observables.push(NormalizedObservable {
            kind: "ip".into(),
            value: src_ip.clone(),
            role: "source".into(),
            reputation: "unknown".into(),
            detail: "Splunk ES src".into(),
        });
    }
    if !dest_ip.is_empty() {
        observables.push(NormalizedObservable {
            kind: "ip".into(),
            value: dest_ip.clone(),
            role: "destination".into(),
            reputation: "unknown".into(),
            detail: "Splunk ES dest".into(),
        });
    }
    let facts = vec![
        EvidenceFact {
            label: "Tenant".into(),
            value: tenant_id.clone(),
            group: "overview".into(),
        },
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
    let fingerprint = compute_alert_fingerprint(
        &AlertSource::SplunkEs,
        &tenant_id,
        &[&rule_name, &src_ip, &dest_ip],
    );

    AlertQueueItem {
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
        raw_json: row.clone(),
        occurred_at,
        updated_at: Utc::now(),
        unread: true,
        source_label: "Splunk ES".into(),
        source_category: "siem".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "siem_notable".into(),
            email: None,
            endpoint: None,
            network: Some(network_ev),
            facts,
            observables,
        }),
        fingerprint,
        status_label,
        disposition_label,
        notes: inline_notes,
        ..AlertQueueItem::default()
    }
}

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
}
