//! Internal parsers and normalizers for Grafana Alertmanager alerts, rules,
//! silences, annotations, Loki log streams, and Prometheus series/baselines.

use super::client::scrub_json_value;
use super::models::{
    GrafanaActiveAlert, GrafanaAlertRule, GrafanaAnnotation, GrafanaConfig, GrafanaDatasource,
    GrafanaSilence, LokiLogEntry, PromBaselineComparison, PromSeries,
};
use crate::provider::compute_alert_fingerprint;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use soclens_core::{
    AlertQueueItem, AlertSource, EndpointEvidence, EvidenceFact, NetworkEvidence,
    NormalizedAlertEvidence, NormalizedObservable,
};
use std::collections::HashMap;

pub(crate) const MAX_PROM_SERIES: usize = 50;
const MAX_LOG_LINE_CHARS: usize = 4096;
const MAX_PROM_SAMPLES_PER_SERIES: usize = 1000;

fn map_str_dict(val: Option<&Value>, scrub: &dyn Fn(&str) -> String) -> HashMap<String, String> {
    let Some(obj) = val.and_then(Value::as_object) else {
        return HashMap::new();
    };
    obj.iter()
        .filter_map(|(k, v)| {
            let s = match v {
                Value::String(st) => st.trim().to_string(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => return None,
            };
            Some((scrub(k.trim()), scrub(&s)))
        })
        .collect()
}

fn str_at(val: &Value, key: &str, scrub: &dyn Fn(&str) -> String) -> String {
    val.get(key)
        .and_then(Value::as_str)
        .map(|s| scrub(s.trim()))
        .unwrap_or_default()
}

fn str_list(val: Option<&Value>, scrub: &dyn Fn(&str) -> String) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| scrub(s.trim()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn parse_datasources(
    val: &Value,
    scrub: &dyn Fn(&str) -> String,
) -> Vec<GrafanaDatasource> {
    val.as_array()
        .into_iter()
        .flatten()
        .map(|item| GrafanaDatasource {
            id: item.get("id").and_then(Value::as_u64).unwrap_or(0),
            uid: str_at(item, "uid", scrub),
            name: str_at(item, "name", scrub),
            ds_type: str_at(item, "type", scrub),
            is_default: item
                .get("isDefault")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            access: str_at(item, "access", scrub),
            read_only: item
                .get("readOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
        .collect()
}

pub(crate) fn normalize_grafana_severity(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" | "p1" | "sev1" => "critical".into(),
        "high" | "error" | "err" | "page" | "p2" | "sev2" => "high".into(),
        "medium" | "med" | "warning" | "warn" | "p3" | "sev3" => "medium".into(),
        "low" | "info" | "informational" | "p4" | "sev4" => "low".into(),
        _ => "medium".into(),
    }
}

pub(crate) fn parse_active_alert(
    raw: &Value,
    instance_id: &str,
    scrub: &dyn Fn(&str) -> String,
) -> GrafanaActiveAlert {
    let labels = map_str_dict(raw.get("labels"), scrub);
    let annotations = map_str_dict(raw.get("annotations"), scrub);
    let state = raw
        .pointer("/status/state")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "active".into());
    let name = labels
        .get("alertname")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Grafana Alert".into());
    let severity = labels
        .get("severity")
        .map(|s| normalize_grafana_severity(s))
        .unwrap_or_else(|| "medium".into());
    let folder = labels.get("grafana_folder").cloned().unwrap_or_default();
    let rule_uid = labels
        .get("__alert_rule_uid__")
        .or_else(|| labels.get("rule_uid"))
        .cloned()
        .unwrap_or_default();
    let summary = annotations
        .get("summary")
        .or_else(|| annotations.get("description"))
        .or_else(|| annotations.get("message"))
        .cloned()
        .unwrap_or_else(|| name.clone());

    GrafanaActiveAlert {
        fingerprint: str_at(raw, "fingerprint", scrub),
        name,
        state,
        severity,
        folder,
        rule_uid,
        summary,
        starts_at: str_at(raw, "startsAt", scrub),
        ends_at: str_at(raw, "endsAt", scrub),
        updated_at: str_at(raw, "updatedAt", scrub),
        labels,
        annotations,
        silenced_by: str_list(raw.pointer("/status/silencedBy"), scrub),
        inhibited_by: str_list(raw.pointer("/status/inhibitedBy"), scrub),
        instance_id: instance_id.to_string(),
    }
}

fn find_ci<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
}

fn resolve_alert_tenant(
    alert: &GrafanaActiveAlert,
    tenant_fields: &[String],
    org_id: &str,
) -> String {
    for field in tenant_fields {
        if let Some(v) =
            find_ci(&alert.labels, field).or_else(|| find_ci(&alert.annotations, field))
        {
            return v.to_string();
        }
    }
    for fallback in ["tenant_id", "tenant", "customer", "client", "org", "bunit"] {
        if let Some(v) = find_ci(&alert.labels, fallback) {
            return v.to_string();
        }
    }
    let folder = alert.folder.trim();
    if !folder.is_empty() && !folder.eq_ignore_ascii_case("general") {
        return folder.to_string();
    }
    let org = org_id.trim();
    if !org.is_empty() {
        return format!("org_{org}");
    }
    "global".to_string()
}

pub(crate) fn alert_to_queue_item(
    raw: &Value,
    parsed: &GrafanaActiveAlert,
    cfg: &GrafanaConfig,
    workspace_id: &str,
    tenant_fields: &[String],
    scrub: &dyn Fn(&str) -> String,
) -> AlertQueueItem {
    let tenant_id = resolve_alert_tenant(parsed, tenant_fields, &cfg.org_id);
    let ext_id = if !parsed.fingerprint.is_empty() {
        parsed.fingerprint.clone()
    } else if !parsed.rule_uid.is_empty() {
        parsed.rule_uid.clone()
    } else {
        format!(
            "grafana-{}",
            parsed.name.to_ascii_lowercase().replace(' ', "_")
        )
    };

    let mut entities: Vec<String> = Vec::new();
    let label_keys = [
        "host",
        "hostname",
        "instance",
        "node",
        "pod",
        "service",
        "src_ip",
        "source_ip",
        "dest_ip",
        "ip",
        "user",
        "username",
        "namespace",
        "cluster",
    ];
    for key in label_keys {
        if let Some(val) = find_ci(&parsed.labels, key) {
            let owned = val.to_string();
            if !entities.contains(&owned) {
                entities.push(owned);
            }
        }
    }

    let host = find_ci(&parsed.labels, "host")
        .or_else(|| find_ci(&parsed.labels, "hostname"))
        .or_else(|| find_ci(&parsed.labels, "instance"))
        .or_else(|| find_ci(&parsed.labels, "node"))
        .unwrap_or_default()
        .to_string();
    let user = find_ci(&parsed.labels, "user")
        .or_else(|| find_ci(&parsed.labels, "username"))
        .unwrap_or_default()
        .to_string();
    let src_ip = find_ci(&parsed.labels, "src_ip")
        .or_else(|| find_ci(&parsed.labels, "source_ip"))
        .or_else(|| find_ci(&parsed.labels, "ip"))
        .unwrap_or_default()
        .to_string();
    let dest_ip = find_ci(&parsed.labels, "dest_ip")
        .unwrap_or_default()
        .to_string();

    let mut observables = Vec::new();
    if !host.is_empty() {
        observables.push(NormalizedObservable {
            kind: "host".into(),
            value: host.clone(),
            role: "source".into(),
            reputation: "unknown".into(),
            detail: tenant_id.clone(),
        });
    }
    if !src_ip.is_empty() {
        observables.push(NormalizedObservable {
            kind: "ip".into(),
            value: src_ip.clone(),
            role: "source".into(),
            reputation: "unknown".into(),
            detail: "grafana".into(),
        });
    }

    let mut facts = vec![
        EvidenceFact {
            label: "Instance".into(),
            value: cfg.instance_id.clone(),
            group: "observability".into(),
        },
        EvidenceFact {
            label: "Folder".into(),
            value: if parsed.folder.is_empty() {
                "General".into()
            } else {
                parsed.folder.clone()
            },
            group: "observability".into(),
        },
    ];
    if !parsed.rule_uid.is_empty() {
        facts.push(EvidenceFact {
            label: "Rule UID".into(),
            value: parsed.rule_uid.clone(),
            group: "observability".into(),
        });
    }
    if let Some(svc) = find_ci(&parsed.labels, "service") {
        facts.push(EvidenceFact {
            label: "Service".into(),
            value: svc.to_string(),
            group: "observability".into(),
        });
    }

    let mut safe_raw = scrub_json_value(raw, scrub);
    if let Value::Object(ref mut map) = safe_raw {
        map.insert(
            "grafana_instance_id".into(),
            Value::String(cfg.instance_id.clone()),
        );
        if !parsed.rule_uid.is_empty() {
            map.insert("rule_uid".into(), Value::String(parsed.rule_uid.clone()));
        }
    } else {
        let mut map = Map::new();
        map.insert(
            "grafana_instance_id".into(),
            Value::String(cfg.instance_id.clone()),
        );
        map.insert("payload".into(), safe_raw);
        safe_raw = Value::Object(map);
    }

    let occurred_at = DateTime::parse_from_rfc3339(&parsed.starts_at)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let fp = compute_alert_fingerprint(
        &AlertSource::Grafana,
        &tenant_id,
        &[&cfg.instance_id, &ext_id, &parsed.name],
    );
    let summary = scrub(&parsed.summary);

    AlertQueueItem {
        id: format!("grafana_{}_{ext_id}", cfg.instance_id),
        workspace_id: workspace_id.into(),
        source: AlertSource::Grafana,
        external_id: ext_id,
        title: scrub(&parsed.name),
        severity: parsed.severity.clone(),
        status: "firing".into(),
        tenant_id,
        entities,
        summary,
        raw_json: safe_raw,
        occurred_at,
        source_label: "Grafana".into(),
        source_category: "observability".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "siem_notable".into(),
            endpoint: Some(EndpointEvidence {
                hostname: host,
                username: user,
                classification: parsed.rule_uid.clone(),
                ..Default::default()
            }),
            network: Some(NetworkEvidence {
                src_ip,
                dest_ip,
                rule_name: parsed.name.clone(),
                ..Default::default()
            }),
            facts,
            observables,
            ..Default::default()
        }),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}

pub(crate) fn parse_alert_rules(
    val: &Value,
    scrub: &dyn Fn(&str) -> String,
) -> Vec<GrafanaAlertRule> {
    let Some(groups) = val.pointer("/data/groups").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for group in groups {
        let folder = str_at(group, "file", scrub);
        let group_name = str_at(group, "name", scrub);
        for rule in group
            .get("rules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let labels = map_str_dict(rule.get("labels"), scrub);
            let annotations = map_str_dict(rule.get("annotations"), scrub);
            let uid = str_at(rule, "uid", scrub);
            let fallback_uid = labels
                .get("__alert_rule_uid__")
                .cloned()
                .unwrap_or_default();
            out.push(GrafanaAlertRule {
                uid: if uid.is_empty() { fallback_uid } else { uid },
                name: str_at(rule, "name", scrub),
                folder: folder.clone(),
                group: group_name.clone(),
                state: str_at(rule, "state", scrub),
                health: str_at(rule, "health", scrub),
                query: str_at(rule, "query", scrub),
                labels,
                annotations,
            });
        }
    }
    out
}

pub(crate) fn parse_silences(val: &Value, scrub: &dyn Fn(&str) -> String) -> Vec<GrafanaSilence> {
    val.as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            let matchers = s
                .get("matchers")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|m| (str_at(m, "name", scrub), str_at(m, "value", scrub)))
                        .filter(|(k, _)| !k.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            GrafanaSilence {
                id: str_at(s, "id", scrub),
                state: s
                    .pointer("/status/state")
                    .and_then(Value::as_str)
                    .map(|x| scrub(x.trim()))
                    .unwrap_or_default(),
                created_by: str_at(s, "createdBy", scrub),
                comment: str_at(s, "comment", scrub),
                starts_at: str_at(s, "startsAt", scrub),
                ends_at: str_at(s, "endsAt", scrub),
                matchers,
            }
        })
        .collect()
}

pub(crate) fn parse_annotations(
    val: &Value,
    scrub: &dyn Fn(&str) -> String,
) -> Vec<GrafanaAnnotation> {
    val.as_array()
        .into_iter()
        .flatten()
        .map(|a| GrafanaAnnotation {
            id: a.get("id").and_then(Value::as_u64).unwrap_or(0),
            dashboard_id: a.get("dashboardId").and_then(Value::as_u64),
            dashboard_uid: str_at(a, "dashboardUID", scrub),
            panel_id: a.get("panelId").and_then(Value::as_u64),
            time_ms: a.get("time").and_then(Value::as_i64).unwrap_or(0),
            time_end_ms: a.get("timeEnd").and_then(Value::as_i64),
            text: str_at(a, "text", scrub),
            tags: str_list(a.get("tags"), scrub),
            login: str_at(a, "login", scrub),
        })
        .collect()
}

fn ns_to_rfc3339(ns_str: &str) -> String {
    let Ok(ns) = ns_str.trim().parse::<i64>() else {
        return String::new();
    };
    let secs = ns.div_euclid(1_000_000_000);
    let nanos = ns.rem_euclid(1_000_000_000) as u32;
    DateTime::<Utc>::from_timestamp(secs, nanos)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_default()
}

pub(crate) fn parse_loki_streams(
    result_arr: &[Value],
    limit: usize,
    scrub: &dyn Fn(&str) -> String,
) -> (Vec<LokiLogEntry>, usize, bool) {
    let mut entries = Vec::new();
    let mut total = 0usize;
    for stream in result_arr {
        let labels = map_str_dict(stream.get("stream"), scrub);
        for pair in stream
            .get("values")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            total += 1;
            if entries.len() >= limit {
                continue;
            }
            let ts_ns = pair
                .get(0)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let raw_line = pair.get(1).and_then(Value::as_str).unwrap_or_default();
            let clean = scrub(raw_line);
            let line: String = clean.chars().take(MAX_LOG_LINE_CHARS).collect();
            entries.push(LokiLogEntry {
                timestamp_rfc3339: ns_to_rfc3339(&ts_ns),
                timestamp_ns: ts_ns,
                line,
                labels: labels.clone(),
            });
        }
    }
    let truncated = total > entries.len();
    (entries, total, truncated)
}

pub(crate) fn parse_prom_series(
    result_arr: &[Value],
    scrub: &dyn Fn(&str) -> String,
) -> (Vec<PromSeries>, usize, bool) {
    let total = result_arr.len();
    let truncated = total > MAX_PROM_SERIES;
    let mut out = Vec::with_capacity(total.min(MAX_PROM_SERIES));

    for item in result_arr.iter().take(MAX_PROM_SERIES) {
        let metric = map_str_dict(item.get("metric"), scrub);
        let mut samples: Vec<(f64, String)> = Vec::new();
        if let Some(vals) = item.get("values").and_then(Value::as_array) {
            for pair in vals.iter().take(MAX_PROM_SAMPLES_PER_SERIES) {
                if let (Some(ts), Some(v)) = (
                    pair.get(0).and_then(Value::as_f64),
                    pair.get(1).and_then(Value::as_str),
                ) {
                    samples.push((ts, scrub(v)));
                }
            }
        } else if let Some(pair) = item.get("value").and_then(Value::as_array) {
            if let (Some(ts), Some(v)) = (
                pair.first().and_then(Value::as_f64),
                pair.get(1).and_then(Value::as_str),
            ) {
                samples.push((ts, scrub(v)));
            }
        }
        let nums: Vec<f64> = samples
            .iter()
            .filter_map(|(_, s)| s.parse::<f64>().ok().filter(|n| n.is_finite()))
            .collect();
        let latest_value = nums.last().copied();
        let min_value = nums.iter().copied().reduce(f64::min);
        let max_value = nums.iter().copied().reduce(f64::max);
        let avg_value = (!nums.is_empty()).then(|| nums.iter().sum::<f64>() / nums.len() as f64);
        out.push(PromSeries {
            metric,
            latest_value,
            min_value,
            max_value,
            avg_value,
            sample_count: samples.len(),
            samples,
        });
    }
    (out, total, truncated)
}

pub(crate) fn compute_baseline_comparison(
    offset_secs: u64,
    current: &[PromSeries],
    baseline: &[PromSeries],
) -> PromBaselineComparison {
    let mean = |series: &[PromSeries]| -> Option<f64> {
        let vals: Vec<f64> = series.iter().filter_map(|s| s.avg_value).collect();
        (!vals.is_empty()).then(|| vals.iter().sum::<f64>() / vals.len() as f64)
    };
    let current_avg = mean(current);
    let baseline_avg = mean(baseline);
    let delta_pct = match (current_avg, baseline_avg) {
        (Some(cur), Some(base)) if base.abs() > f64::EPSILON => {
            Some(((cur - base) / base.abs()) * 100.0)
        }
        _ => None,
    };
    PromBaselineComparison {
        offset_secs,
        current_avg,
        baseline_avg,
        delta_pct,
        baseline_series_count: baseline.len(),
    }
}
