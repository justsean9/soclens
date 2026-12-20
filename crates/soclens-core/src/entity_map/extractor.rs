use super::classifier::{
    GraphBuilder, IpAddrExt, MITRE_RE, PROC_TOKEN_RE, SVC_ACCT_RE, TICKET_RE, TIME_WINDOW_RE,
};
use super::types::{EntityKind, ExtractedEntityGraph, RelationKind};
use crate::ioc::{extract_iocs, IocKind};
use crate::models::{AlertQueueItem, SocLearningEntry};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::IpAddr;

fn risk_from_alert(alert: &AlertQueueItem) -> String {
    let disp = alert.disposition.to_ascii_lowercase();
    if disp.contains("false_positive") || disp == "clean" || disp.contains("benign") {
        return "benign".into();
    }
    if disp.contains("true_positive") || disp == "threat" {
        return "malicious".into();
    }
    match alert.severity.to_ascii_lowercase().as_str() {
        "critical" | "high" => "suspicious".into(),
        _ => "neutral".into(),
    }
}

fn collect_json_str(val: &Value, key: &str) -> Option<String> {
    let obj = val.as_object()?;
    if let Some(v) = obj.get(key) {
        if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(s.to_string());
        }
    }
    for (k, v) in obj {
        if k.eq_ignore_ascii_case(key) {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn ingest_json_object_into_graph(
    gb: &mut GraphBuilder,
    obj: &Value,
    context_label: &str,
    fallback_hosts: &[String],
) {
    let mut hosts: Vec<String> = fallback_hosts.to_vec();
    let mut users = Vec::new();
    let mut ips = Vec::new();
    let mut procs = Vec::new();

    for hk in [
        "host",
        "orig_host",
        "dest_host",
        "src_host",
        "dvc",
        "asset",
        "computerName",
        "hostname",
        "agent",
        "device_name",
    ] {
        if let Some(v) = collect_json_str(obj, hk) {
            if let Some((_, id)) = gb.add_classified(&v, Some("host")) {
                hosts.push(id);
            }
        }
    }
    for uk in ["user", "User", "actor", "target_user"] {
        if let Some(v) = collect_json_str(obj, uk) {
            if let Some((_, id)) = gb.add_classified(&v, Some("user")) {
                users.push(id);
            }
        }
    }
    for sk in ["service_account", "svc_account"] {
        if let Some(v) = collect_json_str(obj, sk) {
            if let Some((_, id)) = gb.add_classified(&v, Some("service_account")) {
                users.push(id);
            }
        }
    }
    for ik in ["src", "src_ip", "SourceIp", "dest", "dest_ip"] {
        if let Some(v) = collect_json_str(obj, ik) {
            if IpAddr::from_str_ok(&v) {
                if let Some((_, id)) = gb.add_classified(&v, None) {
                    ips.push(id);
                }
            } else if ik.starts_with("dest") || ik.starts_with("src") {
                if let Some((kind, id)) = gb.add_classified(&v, Some("host")) {
                    if kind == EntityKind::Host {
                        hosts.push(id);
                    }
                }
            }
        }
    }
    let parent_id = ["ParentImage", "parent_process"]
        .iter()
        .find_map(|k| collect_json_str(obj, k))
        .and_then(|v| gb.add_classified(&v, None))
        .map(|(_, id)| id);
    let child_id = ["Image", "process_name", "process", "SourceImage"]
        .iter()
        .find_map(|k| collect_json_str(obj, k))
        .and_then(|v| gb.add_classified(&v, None))
        .map(|(_, id)| id);
    let target_proc_id = collect_json_str(obj, "TargetImage")
        .and_then(|v| gb.add_classified(&v, None))
        .map(|(_, id)| id);

    if let Some(p) = &parent_id {
        procs.push(p.clone());
    }
    if let Some(c) = &child_id {
        procs.push(c.clone());
    }
    if let (Some(p), Some(c)) = (&parent_id, &child_id) {
        gb.add_edge(p, RelationKind::SpawnedProcess, c, context_label);
    }
    if let (Some(src_p), Some(tgt_p)) = (&child_id, &target_proc_id) {
        gb.add_edge(src_p, RelationKind::AccessedProcess, tgt_p, context_label);
    }
    if let Some(cmd) =
        collect_json_str(obj, "CommandLine").or_else(|| collect_json_str(obj, "command_line"))
    {
        for m in PROC_TOKEN_RE.find_iter(&cmd) {
            if let Some((_, id)) = gb.add_classified(m.as_str(), None) {
                procs.push(id);
            }
        }
        for ioc in extract_iocs(&cmd) {
            if let Some((_, id)) = gb.add_classified(&ioc.value, None) {
                if ioc.kind == IocKind::Ipv4 {
                    ips.push(id);
                }
            }
        }
    }
    if let Some(fwd) = collect_json_str(obj, "forward_to") {
        if let Some((_, fid)) = gb.add_classified(&fwd, None) {
            for u in &users {
                gb.add_edge(u, RelationKind::ForwardsMailTo, &fid, context_label);
            }
        }
    }
    if let Some(chg) = collect_json_str(obj, "change_ticket") {
        if let Some((_, tid)) = gb.add_classified(&chg, None) {
            for u in &users {
                gb.add_edge(u, RelationKind::AuthorizedBy, &tid, context_label);
            }
            for h in &hosts {
                gb.add_edge(h, RelationKind::AuthorizedBy, &tid, context_label);
            }
            for ip in &ips {
                gb.add_edge(ip, RelationKind::AuthorizedBy, &tid, context_label);
            }
        }
    }
    if let Some(rule) = collect_json_str(obj, "rule_name") {
        if let Some((_, rid)) = gb.add_classified(&rule, Some("rule")) {
            for h in &hosts {
                gb.add_edge(h, RelationKind::TriggeredRule, &rid, context_label);
            }
        }
    }
    if let Some(idx) = collect_json_str(obj, "index") {
        if let Some((_, idx_id)) = gb.add_classified(&idx, Some("splunk_index")) {
            for h in &hosts {
                gb.add_edge(h, RelationKind::LogsToIndex, &idx_id, context_label);
            }
        }
    }
    for h in &hosts {
        for p in &procs {
            gb.add_edge(h, RelationKind::RunsProcess, p, context_label);
        }
        for u in &users {
            gb.add_edge(u, RelationKind::LoggedOnHost, h, context_label);
        }
        for ip in &ips {
            gb.add_edge(h, RelationKind::UsesIp, ip, context_label);
        }
    }
    for u in &users {
        for p in &procs {
            gb.add_edge(u, RelationKind::ExecutedProcess, p, context_label);
        }
    }
}

pub fn try_extract_entities_and_edges_from_alert(
    alert: &AlertQueueItem,
) -> Result<ExtractedEntityGraph, String> {
    let mut gb = GraphBuilder::try_new(
        &alert.tenant_id,
        alert.source.as_str(),
        &risk_from_alert(alert),
        alert.occurred_at,
    )?;
    let ctx = alert.title.as_str();

    for ent in &alert.entities {
        gb.add_classified(ent, None);
    }
    ingest_json_object_into_graph(&mut gb, &alert.raw_json, ctx, &[]);
    if let Some(events) = alert.raw_json.get("events").and_then(Value::as_array) {
        for ev in events {
            let mut ev_hosts = Vec::new();
            for hk in [
                "host",
                "orig_host",
                "dest_host",
                "src_host",
                "dvc",
                "asset",
                "computerName",
                "hostname",
                "agent",
                "device_name",
            ] {
                if let Some(v) = collect_json_str(ev, hk) {
                    if let Some((_, id)) = gb.add_classified(&v, Some("host")) {
                        if !ev_hosts.contains(&id) {
                            ev_hosts.push(id);
                        }
                    }
                }
            }
            ingest_json_object_into_graph(&mut gb, ev, ctx, &[]);
            if let Some(payload) = ev.get("payload") {
                if payload.is_object() {
                    ingest_json_object_into_graph(&mut gb, payload, ctx, &ev_hosts);
                } else if let Some(s) = payload.as_str() {
                    for ioc in extract_iocs(s) {
                        gb.add_classified(&ioc.value, None);
                    }
                    for m in PROC_TOKEN_RE.find_iter(s) {
                        if let Some((_, pid)) = gb.add_classified(m.as_str(), None) {
                            for h in &ev_hosts {
                                gb.add_edge(h, RelationKind::RunsProcess, &pid, ctx);
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(ev) = &alert.evidence {
        if let Some(ep) = &ev.endpoint {
            let h = (!ep.hostname.trim().is_empty())
                .then(|| gb.add_classified(&ep.hostname, Some("host")))
                .flatten()
                .map(|x| x.1);
            let p = (!ep.process_name.trim().is_empty())
                .then(|| gb.add_classified(&ep.process_name, None))
                .flatten()
                .map(|x| x.1);
            let pp = (!ep.parent_process.trim().is_empty())
                .then(|| gb.add_classified(&ep.parent_process, None))
                .flatten()
                .map(|x| x.1);
            let u = (!ep.username.trim().is_empty())
                .then(|| gb.add_classified(&ep.username, Some("user")))
                .flatten()
                .map(|x| x.1);
            if let (Some(hi), Some(pi)) = (&h, &p) {
                gb.add_edge(hi, RelationKind::RunsProcess, pi, ctx);
            }
            if let (Some(ppi), Some(pi)) = (&pp, &p) {
                gb.add_edge(ppi, RelationKind::SpawnedProcess, pi, ctx);
            }
            if let (Some(ui), Some(hi)) = (&u, &h) {
                gb.add_edge(ui, RelationKind::LoggedOnHost, hi, ctx);
            }
        }
        if let Some(net) = &ev.network {
            let s_ip = (!net.src_ip.trim().is_empty())
                .then(|| gb.add_classified(&net.src_ip, None))
                .flatten()
                .map(|x| x.1);
            let d_ip = (!net.dest_ip.trim().is_empty())
                .then(|| gb.add_classified(&net.dest_ip, None))
                .flatten()
                .map(|x| x.1);
            if let (Some(s), Some(d)) = (&s_ip, &d_ip) {
                gb.add_edge(s, RelationKind::CommunicatesWith, d, &net.rule_name);
            }
            for tech in &net.mitre_techniques {
                if let Some((_, tid)) = gb.add_classified(tech, None) {
                    if !net.rule_name.trim().is_empty() {
                        if let Some((_, rid)) = gb.add_classified(&net.rule_name, Some("rule")) {
                            gb.add_edge(&rid, RelationKind::MapsToTechnique, &tid, ctx);
                        }
                    }
                }
            }
        }
    }
    let combined_text = format!("{} {}", alert.title, alert.summary);
    for ioc in extract_iocs(&combined_text) {
        gb.add_classified(&ioc.value, None);
    }
    for m in MITRE_RE.find_iter(&format!("{combined_text} {}", alert.raw_json)) {
        gb.add_classified(m.as_str(), None);
    }
    for m in TICKET_RE.find_iter(&format!("{combined_text} {}", alert.raw_json)) {
        gb.add_classified(m.as_str(), None);
    }
    for m in PROC_TOKEN_RE.find_iter(&combined_text) {
        gb.add_classified(m.as_str(), None);
    }
    for m in SVC_ACCT_RE.find_iter(&combined_text) {
        gb.add_classified(m.as_str(), Some("service_account"));
    }

    Ok(gb.finish())
}

pub fn extract_entities_and_edges_from_alert(alert: &AlertQueueItem) -> ExtractedEntityGraph {
    try_extract_entities_and_edges_from_alert(alert).unwrap_or_default()
}

/// Extract display-only canonical entity/observable names from an alert without
/// creating persisted `SocEntity`/`SocEntityEdge` rows (preserving the strict
/// zero-`"global"` invariant on persisted entity graphs).
pub fn extract_alert_display_entity_names(alert: &AlertQueueItem) -> Vec<String> {
    let mut scoped = alert.clone();
    if crate::entity_map::require_explicit_entity_tenant(&scoped.tenant_id).is_err() {
        scoped.tenant_id = "__display_only__".to_string();
    }
    try_extract_entities_and_edges_from_alert(&scoped)
        .map(|graph| {
            graph
                .entities
                .into_iter()
                .filter(|ent| {
                    !matches!(ent.entity_type, EntityKind::Rule | EntityKind::SplunkIndex)
                })
                .map(|ent| ent.canonical_name)
                .collect()
        })
        .unwrap_or_default()
}

pub fn extract_predicates_from_text(text: &str) -> Vec<String> {
    let mut preds = BTreeSet::new();
    for ioc in extract_iocs(text) {
        let key = match ioc.kind {
            IocKind::Ipv4 => "ip",
            IocKind::Domain => "domain",
            IocKind::Email => "email",
            IocKind::Sha256 | IocKind::Sha1 | IocKind::Md5 => "hash",
            IocKind::Url => "url",
            IocKind::Cve => "cve",
        };
        preds.insert(format!("{key}={}", ioc.value.to_ascii_lowercase()));
    }
    for m in PROC_TOKEN_RE.find_iter(text) {
        preds.insert(format!("process={}", m.as_str().to_ascii_lowercase()));
    }
    for m in SVC_ACCT_RE.find_iter(text) {
        preds.insert(format!(
            "service_account={}",
            m.as_str().to_ascii_lowercase()
        ));
    }
    for m in TICKET_RE.find_iter(text) {
        preds.insert(format!("change_ticket={}", m.as_str().to_ascii_lowercase()));
    }
    for m in TIME_WINDOW_RE.find_iter(text) {
        preds.insert(format!(
            "window={}",
            m.as_str().replace(' ', "").to_ascii_lowercase()
        ));
    }
    preds.into_iter().collect()
}

pub fn try_extract_entities_from_knowledge(
    entry: &SocLearningEntry,
) -> Result<ExtractedEntityGraph, String> {
    let risk = if entry.category.contains("false_positive") || entry.category == "benign_tool" {
        "benign"
    } else if entry.category.contains("ttp") || entry.category.contains("incident") {
        "suspicious"
    } else {
        "neutral"
    };
    let mut gb = GraphBuilder::try_new(&entry.tenant_id, &entry.source, risk, entry.created_at)?;
    let text = format!("{} {}", entry.title, entry.lesson);
    for ent in &entry.linked_entities {
        gb.add_classified(ent, None);
    }
    for ioc in extract_iocs(&text) {
        gb.add_classified(&ioc.value, None);
    }
    for m in PROC_TOKEN_RE.find_iter(&text) {
        gb.add_classified(m.as_str(), None);
    }
    for m in SVC_ACCT_RE.find_iter(&text) {
        gb.add_classified(m.as_str(), Some("service_account"));
    }
    for m in TICKET_RE.find_iter(&text) {
        gb.add_classified(m.as_str(), None);
    }
    for m in MITRE_RE.find_iter(&text) {
        gb.add_classified(m.as_str(), None);
    }
    Ok(gb.finish())
}

pub fn extract_entities_from_knowledge(entry: &SocLearningEntry) -> ExtractedEntityGraph {
    try_extract_entities_from_knowledge(entry).unwrap_or_default()
}
