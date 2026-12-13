//! Wazuh alert, agent, and vulnerability parsers.

use crate::email_util::redact_json_value;
use crate::provider::compute_alert_fingerprint;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EndpointEvidence, EvidenceFact, NetworkEvidence,
    NormalizedAlertEvidence, NormalizedObservable,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WazuhAgent {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub status: String,
    pub version: String,
    pub os_name: String,
    pub os_platform: String,
    pub os_version: String,
    pub last_keep_alive: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WazuhVulnerability {
    pub cve: String,
    pub severity: String,
    pub status: String,
    pub score: Option<f64>,
    pub package_name: String,
    pub package_version: String,
    pub agent_id: String,
    pub agent_name: String,
    pub os_name: String,
}

pub(super) fn arr<'a>(v: &'a Value, p: &str) -> &'a [Value] {
    v.pointer(p)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

pub(super) fn ptr(val: &Value, p: &str) -> String {
    match val.pointer(p) {
        Some(Value::String(s)) => s.trim().into(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub(super) fn or_def(s: String, d: &str) -> String {
    if s.is_empty() {
        d.into()
    } else {
        s
    }
}

pub(super) fn parse_agent(a: &Value) -> WazuhAgent {
    let g = |p| ptr(a, p);
    WazuhAgent {
        id: g("/id"),
        name: redact_secrets(&g("/name")),
        ip: g("/ip"),
        status: g("/status"),
        version: g("/version"),
        os_name: g("/os/name"),
        os_platform: g("/os/platform"),
        os_version: g("/os/version"),
        last_keep_alive: g("/lastKeepAlive"),
    }
}

pub(super) fn parse_vuln(h: &Value) -> WazuhVulnerability {
    let s = h.get("_source").unwrap_or(h);
    let g = |p| ptr(s, p);
    WazuhVulnerability {
        cve: g("/vulnerability/id"),
        severity: g("/vulnerability/severity"),
        status: g("/vulnerability/status"),
        score: g("/vulnerability/score/base").parse().ok(),
        package_name: g("/package/name"),
        package_version: g("/package/version"),
        agent_id: g("/agent/id"),
        agent_name: redact_secrets(&g("/agent/name")),
        os_name: g("/host/os/name"),
    }
}

pub fn parse_wazuh_alert_hit(hit: &Value, workspace_id: &str) -> AlertQueueItem {
    const LVLS: &str = "info,info,info,low,low,medium,medium,medium,high,high,high,high,critical";
    let s = hit.get("_source").unwrap_or(hit);
    let (g, rg) = (|p| ptr(s, p), |p| redact_secrets(&ptr(s, p)));
    let ext = or_def(or_def(ptr(hit, "/_id"), &g("/id")), "wazuh-unknown");
    let rid = g("/rule/id");
    let lvl: u64 = g("/rule/level").parse().unwrap_or(5);
    let sev = LVLS
        .split(',')
        .nth(lvl.min(12) as usize)
        .unwrap_or("medium");
    let title = redact_secrets(&or_def(g("/rule/description"), "Wazuh Security Alert"));
    let (aid, aname, aip) = (g("/agent/id"), rg("/agent/name"), g("/agent/ip"));
    let (sip, dip, usr) = (g("/data/srcip"), g("/data/dstip"), rg("/data/srcuser"));
    let (fpth, sha) = (rg("/syscheck/path"), g("/syscheck/sha256_after"));
    let ms = arr(s, "/rule/mitre/id");
    let mitre: Vec<String> = ms
        .iter()
        .filter_map(Value::as_str)
        .map(|x| x.trim().into())
        .collect();
    let fb = redact_secrets(&format!("Rule {rid} (level {lvl}) on {aname} ({aip})"));
    let summary = or_def(rg("/full_log"), &fb);
    let ts_s = g("/timestamp");
    let ts = DateTime::parse_from_rfc3339(&ts_s)
        .or_else(|_| DateTime::parse_from_str(&ts_s, "%Y-%m-%dT%H:%M:%S%.f%z"))
        .map_or_else(|_| Utc::now(), |d| d.with_timezone(&Utc));
    let mut entities = Vec::new();
    for v in [&aname, &aip, &sip, &dip, &usr, &sha] {
        if !v.is_empty() && !entities.contains(v) {
            entities.push(v.clone());
        }
    }
    let observables: Vec<_> = [
        ("host", aname.as_str(), "agent", aip.as_str()),
        ("ip", sip.as_str(), "source", "wazuh"),
    ]
    .into_iter()
    .filter(|(_, v, _, _)| !v.is_empty())
    .map(|(k, v, r, d)| NormalizedObservable {
        kind: k.into(),
        value: v.into(),
        role: r.into(),
        reputation: "unknown".into(),
        detail: d.into(),
    })
    .collect();
    let fp = compute_alert_fingerprint(&AlertSource::Wazuh, "global", &[&aid, &rid, &ext]);
    let f = |l: &str, v: String| EvidenceFact {
        label: l.into(),
        value: v,
        group: "siem".into(),
    };
    let facts = vec![
        f("Rule ID", rid.clone()),
        f("Rule Level", lvl.to_string()),
        f("MITRE", mitre.join(", ")),
    ];
    let ep = EndpointEvidence {
        hostname: aname,
        agent_id: aid,
        username: usr,
        file_path: fpth,
        sha256: sha,
        ..Default::default()
    };
    let net = NetworkEvidence {
        src_ip: or_def(sip, &aip),
        dest_ip: dip,
        rule_name: title.clone(),
        mitre_techniques: mitre,
        ..Default::default()
    };
    let ev = NormalizedAlertEvidence {
        ui_card_type: "siem_notable".into(),
        endpoint: Some(ep),
        network: Some(net),
        facts,
        observables,
        ..Default::default()
    };
    let mut merged_raw = s.clone();
    if let (Some(dst), Some(src_obj)) = (merged_raw.as_object_mut(), hit.as_object()) {
        for meta_key in ["_index", "_id", "_score"] {
            if !dst.contains_key(meta_key) {
                if let Some(v) = src_obj.get(meta_key) {
                    dst.insert(meta_key.to_string(), v.clone());
                }
            }
        }
    }
    AlertQueueItem {
        id: format!("wazuh_{ext}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::Wazuh,
        external_id: ext,
        title,
        severity: sev.into(),
        entities,
        summary,
        raw_json: redact_json_value(&merged_raw),
        occurred_at: ts,
        source_label: "Wazuh".into(),
        source_category: "siem".into(),
        evidence: Some(ev),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}
