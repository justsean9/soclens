//! Cloudflare firewall event parser into normalized `AlertQueueItem`s.

use crate::email_util::{json_rfc3339_at, json_str_at, redact_json_value};
use crate::provider::compute_alert_fingerprint;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EvidenceFact, NetworkEvidence, NormalizedAlertEvidence,
    NormalizedObservable,
};
use uuid::Uuid;

pub fn parse_cloudflare_event_to_alert(row: &Value, ws: &str, zone_id: &str) -> AlertQueueItem {
    let ray = json_str_at(row, &["/rayName"]);
    let ext_id = if ray.is_empty() {
        format!("cf_{}", Uuid::new_v4().simple())
    } else {
        ray
    };
    let action = json_str_at(row, &["/action"]);
    let src = json_str_at(row, &["/source"]);
    let rule = json_str_at(row, &["/ruleId"]);
    let ip = json_str_at(row, &["/clientIP"]);
    let host = json_str_at(row, &["/clientRequestHTTPHost"]);
    let path = redact_secrets(&json_str_at(row, &["/clientRequestPath"]));
    let country = json_str_at(row, &["/clientCountryName"]);
    let asn = redact_secrets(&json_str_at(row, &["/clientASNDescription"]));
    let sev = match action.to_ascii_lowercase().as_str() {
        "block" | "drop" | "connectionclose" => "high",
        "log" | "simulate" => "low",
        _ => "medium",
    };
    let title = redact_secrets(&format!("Cloudflare WAF {action} on {host} ({ip})"));
    let summary = redact_secrets(&format!(
        "action={action} source={src} rule={rule} ip={ip} ({country}/{asn}) req={host}{path}"
    ));
    let rep = if sev == "high" {
        "suspicious"
    } else {
        "unknown"
    };
    let (mut entities, mut observables) = (Vec::new(), Vec::new());
    for (k, role, v) in [
        ("ip", "client", &ip),
        ("domain", "target_host", &host),
        ("rule_id", "waf_rule", &rule),
    ] {
        if !v.is_empty() && !entities.contains(v) {
            entities.push(v.clone());
            observables.push(NormalizedObservable {
                kind: k.into(),
                value: v.clone(),
                role: role.into(),
                reputation: rep.into(),
                detail: src.clone(),
            });
        }
    }
    let mk = |l: &str, v: String, g: &str| EvidenceFact {
        label: l.into(),
        value: v,
        group: g.into(),
    };
    let facts = vec![
        mk("Zone ID", zone_id.trim().into(), "overview"),
        mk("WAF Action", action, "network"),
        mk("WAF Service", src, "network"),
        mk("ASN", asn, "network"),
    ];
    let fp = compute_alert_fingerprint(&AlertSource::Cloudflare, "global", &[&ext_id, &ip, &rule]);
    let net = NetworkEvidence {
        src_ip: ip,
        dest_host: host,
        protocol: "https".into(),
        direction: "inbound".into(),
        rule_name: rule,
        ..Default::default()
    };
    let ev = NormalizedAlertEvidence {
        ui_card_type: "siem_notable".into(),
        network: Some(net),
        facts,
        observables,
        ..Default::default()
    };
    let mut item = AlertQueueItem {
        id: format!("cf_{ext_id}"),
        workspace_id: ws.into(),
        source: AlertSource::Cloudflare,
        external_id: ext_id,
        title,
        severity: sev.into(),
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at: json_rfc3339_at(row, &["/datetime"]),
        evidence: Some(ev),
        fingerprint: fp,
        ..AlertQueueItem::default()
    };
    item.ensure_defaults();
    item
}
