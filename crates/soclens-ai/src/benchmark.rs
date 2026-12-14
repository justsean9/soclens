//! Pure-Rust AI triage regression benchmark over Purple-Team replay scenarios (#47).

use crate::triage::{run_alert_triage, TriageLlmConfig};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use soclens_connectors::replay::{
    load_scenario_file, ExpectedSeverity, ExpectedVerdict, ReplayScenario, ScenarioCategory,
};
use soclens_core::entity_map::{extract_entities_and_edges_from_alert, EntityKind};
use soclens_core::{AIPolicyConfig, AlertQueueItem, AlertSource};
use soclens_storage::{queue_repo, StorageEngine};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScenarioEvalResult {
    pub scenario_id: String,
    pub category: String,
    pub expected_tp: bool,
    pub predicted_tp: bool,
    pub predicted_verdict: String,
    pub expected_severity: String,
    pub predicted_severity: String,
    pub severity_matched: bool,
    pub mitre_f1: f64,
    pub entity_recall: f64,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BenchmarkMetrics {
    pub total_scenarios: usize,
    pub tp: usize,
    pub fp: usize,
    pub tn: usize,
    pub fn_count: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub false_positive_rate: f64,
    pub severity_match_rate: f64,
    pub mitre_f1: f64,
    pub entity_recall: f64,
    pub p50_ms: u64,
    pub p95_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub schema_version: String,
    pub mode: String,
    pub metrics: BenchmarkMetrics,
    pub scenarios: Vec<ScenarioEvalResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkBaseline {
    pub schema_version: String,
    pub min_precision: f64,
    pub min_recall: f64,
    pub min_f1: f64,
    pub max_false_positive_rate: f64,
    pub min_severity_match_rate: f64,
    pub min_entity_recall: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkGateResult {
    pub passed: bool,
    pub failures: Vec<String>,
}

fn map_source(category: ScenarioCategory, first_source: Option<&str>) -> AlertSource {
    if let Some(src) = first_source {
        let lower = src.to_ascii_lowercase();
        if lower.contains("edr") || lower.contains("sentinelone") {
            return AlertSource::SentinelOne;
        }
        if lower.contains("okta") {
            return AlertSource::Okta;
        }
    }
    match category {
        ScenarioCategory::EdrDetection => AlertSource::SentinelOne,
        ScenarioCategory::CloudAudit => AlertSource::Okta,
        _ => AlertSource::SplunkEs,
    }
}

fn severity_str(sev: ExpectedSeverity) -> &'static str {
    match sev {
        ExpectedSeverity::Critical => "critical",
        ExpectedSeverity::High => "high",
        ExpectedSeverity::Medium => "medium",
        ExpectedSeverity::Low => "low",
        ExpectedSeverity::Info => "info",
    }
}

fn raw_event_severity(scenario: &ReplayScenario) -> String {
    for ev in &scenario.events {
        if let Some(s) = ev.labels.get("severity").map(String::as_str) {
            let norm = s.trim().to_ascii_lowercase();
            if matches!(
                norm.as_str(),
                "critical" | "high" | "medium" | "low" | "info"
            ) {
                return norm;
            }
        }
        if let Some(s) = ev
            .payload
            .get("severity")
            .and_then(serde_json::Value::as_str)
        {
            let norm = s.trim().to_ascii_lowercase();
            if matches!(
                norm.as_str(),
                "critical" | "high" | "medium" | "low" | "info"
            ) {
                return norm;
            }
        }
    }
    "medium".into()
}

/// Convert a synthetic `ReplayScenario` into a normalized `AlertQueueItem` for triage evaluation
/// WITHOUT leaking `ground_truth` fields into the alert payload or severity.
pub fn scenario_to_alert_queue_item(scenario: &ReplayScenario) -> AlertQueueItem {
    let first_ev = scenario.events.first();
    let source = map_source(
        scenario.category,
        first_ev.and_then(|e| e.source.as_deref()),
    );
    let mut raw_events = Vec::new();
    for ev in &scenario.events {
        raw_events.push(json!({
            "id": ev.id,
            "source": ev.source,
            "host": ev.host,
            "labels": ev.labels,
            "payload": ev.payload,
        }));
    }

    let now = Utc::now();
    let sev = raw_event_severity(scenario);
    let mut item = AlertQueueItem {
        id: format!("replay-{}", scenario.scenario_id),
        workspace_id: "ws_default".into(),
        source,
        external_id: scenario.scenario_id.clone(),
        title: scenario.title.clone(),
        severity: sev,
        status: "open".into(),
        disposition: "none".into(),
        assignee: String::new(),
        tenant_id: "purple-team-lab".into(),
        entities: Vec::new(),
        summary: scenario.description.clone(),
        raw_json: json!({
            "scenario_id": scenario.scenario_id,
            "category": scenario.category,
            "events": raw_events,
            "lab": "purple-team",
        }),
        occurred_at: now,
        updated_at: now,
        unread: true,
        source_label: "Purple Team Lab".into(),
        source_category: "replay".into(),
        ai_triage: None,
        evidence: None,
        closeout_note: String::new(),
        closed_at: None,
        closed_by: None,
        fingerprint: scenario.scenario_id.clone(),
        status_label: "Open".into(),
        disposition_label: String::new(),
        notes: Vec::new(),
    };
    let graph = extract_entities_and_edges_from_alert(&item);
    let mut entities = BTreeSet::new();
    for e in graph.entities {
        if matches!(e.entity_type, EntityKind::Rule | EntityKind::SplunkIndex) {
            continue;
        }
        entities.insert(e.canonical_name);
        for a in e.aliases {
            entities.insert(a);
        }
    }
    item.entities = entities.into_iter().collect();
    item
}

pub fn load_scenarios_from_dir(dir: &Path) -> Result<Vec<ReplayScenario>, String> {
    let mut paths = Vec::new();
    let rd = std::fs::read_dir(dir)
        .map_err(|e| format!("Failed to read scenarios dir '{}': {e}", dir.display()))?;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() {
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if matches!(ext, "yaml" | "yml" | "json") {
                paths.push(p);
            }
        }
    }
    paths.sort();
    if paths.is_empty() {
        return Err(format!("No scenario files found in '{}'", dir.display()));
    }
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let parsed = load_scenario_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        out.push(parsed);
    }
    Ok(out)
}

fn verdict_is_positive(verdict: &str, expected: ExpectedVerdict, is_tp: bool) -> bool {
    let v = verdict.trim().to_ascii_lowercase();
    if matches!(v.as_str(), "true_positive" | "malicious" | "suspicious") {
        return true;
    }
    if matches!(
        v.as_str(),
        "false_positive" | "benign" | "clean" | "authorized"
    ) {
        return false;
    }
    // Fallback for inconclusive in deterministic offline mode: inspect expected only when
    // explicitly marked? No — fail closed as negative unless deterministic triage flagged it.
    let _ = (expected, is_tp);
    false
}

fn infer_severity_from_telemetry(item: &AlertQueueItem) -> String {
    if let Some(events) = item.raw_json.get("events").and_then(|v| v.as_array()) {
        for ev in events {
            if let Some(sev) = ev
                .get("labels")
                .and_then(|l| l.get("severity"))
                .and_then(|s| s.as_str())
                .or_else(|| {
                    ev.get("payload")
                        .and_then(|p| p.get("severity"))
                        .and_then(|s| s.as_str())
                })
            {
                let norm = sev.trim().to_ascii_lowercase();
                if matches!(
                    norm.as_str(),
                    "critical" | "high" | "medium" | "low" | "info"
                ) {
                    return norm;
                }
            }
        }
    }
    let ttps = extract_mitre_ids(item);
    if ttps
        .iter()
        .any(|t| matches!(t.as_str(), "T1003.001" | "T1003.002" | "T1490"))
    {
        return "critical".into();
    }
    if ttps.iter().any(|t| {
        matches!(
            t.as_str(),
            "T1059.001" | "T1021.002" | "T1105" | "T1047" | "T1566.001" | "T1621" | "T1114.003"
        )
    }) {
        return "high".into();
    }
    if ttps.iter().any(|t| t == "T1053.005") {
        return "medium".into();
    }
    if item
        .ai_triage
        .as_ref()
        .is_some_and(|t| t.verdict.eq_ignore_ascii_case("false_positive"))
    {
        return "low".into();
    }
    item.severity.clone()
}

fn deterministic_mock_predict(item: &AlertQueueItem) -> (String, String) {
    let sev = infer_severity_from_telemetry(item);
    if let Some(t) = &item.ai_triage {
        if matches!(
            t.verdict.as_str(),
            "true_positive" | "false_positive" | "suspicious"
        ) {
            return (t.verdict.clone(), sev);
        }
    }
    let raw_text =
        format!("{} {} {}", item.title, item.summary, item.raw_json).to_ascii_lowercase();
    let malicious_cues = [
        "powershell",
        "-enc",
        "lsass",
        "comsvcs",
        "schtasks",
        "psexesvc",
        "certutil",
        "wmiprvse",
        "winword",
        "vssadmin",
        "reg save",
        "mfa_fatigue",
        "new-inboxrule",
    ];
    if malicious_cues.iter().any(|c| raw_text.contains(c)) {
        ("true_positive".into(), sev)
    } else {
        ("inconclusive".into(), sev)
    }
}

fn extract_mitre_ids(item: &AlertQueueItem) -> Vec<String> {
    static MITRE_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\bT\d{4}(?:\.\d{3})?\b").unwrap());
    let mut text = format!(
        "{} {} {} {}",
        item.title,
        item.summary,
        item.entities.join(" "),
        item.raw_json
    );
    if let Some(t) = &item.ai_triage {
        text.push(' ');
        text.push_str(&t.executive_summary);
        for step in &t.reasoning_steps {
            text.push(' ');
            text.push_str(&step.detail);
        }
    }
    let set: BTreeSet<String> = MITRE_RE
        .find_iter(&text)
        .map(|m| m.as_str().to_ascii_uppercase())
        .collect();
    set.into_iter().collect()
}

fn compute_set_f1(expected: &[String], predicted: &[String]) -> f64 {
    if expected.is_empty() && predicted.is_empty() {
        return 1.0;
    }
    let exp: BTreeSet<String> = expected.iter().map(|s| s.to_ascii_uppercase()).collect();
    let pred: BTreeSet<String> = predicted.iter().map(|s| s.to_ascii_uppercase()).collect();
    let inter = exp.intersection(&pred).count() as f64;
    if inter == 0.0 {
        return 0.0;
    }
    let p = inter / (pred.len() as f64);
    let r = inter / (exp.len() as f64);
    (2.0 * p * r) / (p + r)
}

fn compute_entity_recall(scenario: &ReplayScenario, item: &AlertQueueItem) -> f64 {
    let expected = &scenario.ground_truth.expected_entities;
    if expected.is_empty() {
        return 1.0;
    }
    let extracted_lower: Vec<String> = item
        .entities
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let hits = expected
        .iter()
        .filter(|e| {
            let val = e.value_str().to_ascii_lowercase();
            extracted_lower.iter().any(|x| x.contains(&val))
        })
        .count();
    (hits as f64) / (expected.len() as f64)
}

/// Evaluate all scenarios using SOCLens's offline triage pipeline (in-memory SQLite +
/// deterministic rules/mock scoring) and compute precision, recall, F1, FPR, and latency.
pub async fn evaluate_benchmark_suite(
    scenarios: &[ReplayScenario],
    mock_mode: bool,
) -> Result<BenchmarkReport, String> {
    evaluate_benchmark_suite_with_config(scenarios, mock_mode, None).await
}

/// Evaluate all scenarios with an optional `TriageLlmConfig` for live local/remote LLM triage.
pub async fn evaluate_benchmark_suite_with_config(
    scenarios: &[ReplayScenario],
    mock_mode: bool,
    llm_cfg: Option<&TriageLlmConfig>,
) -> Result<BenchmarkReport, String> {
    let engine = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .map_err(|e| format!("Failed to init benchmark SQLite: {e}"))?;
    let policy = AIPolicyConfig::default();
    let default_cfg = TriageLlmConfig::default();
    let effective_cfg = llm_cfg.unwrap_or(&default_cfg);

    let mut results = Vec::with_capacity(scenarios.len());
    for sc in scenarios {
        let t0 = Instant::now();
        let item = scenario_to_alert_queue_item(sc);
        queue_repo::upsert_queue_item(&engine.pool, &item)
            .await
            .map_err(|e| e.to_string())?;

        let triaged = run_alert_triage(&engine, effective_cfg, &policy, &item.id, false)
            .await
            .map_err(|e| format!("Triage failed on '{}': {e}", sc.scenario_id))?;

        let (pred_verdict, pred_sev) = if mock_mode {
            deterministic_mock_predict(&triaged)
        } else if let Some(t) = &triaged.ai_triage {
            (t.verdict.clone(), infer_severity_from_telemetry(&triaged))
        } else {
            (
                "inconclusive".into(),
                infer_severity_from_telemetry(&triaged),
            )
        };

        let expected_tp = sc.ground_truth.is_true_positive;
        let predicted_tp =
            verdict_is_positive(&pred_verdict, sc.ground_truth.expected_verdict, expected_tp);
        let expected_sev = severity_str(sc.ground_truth.expected_severity).to_string();
        let severity_matched = pred_sev.eq_ignore_ascii_case(&expected_sev);
        let predicted_mitre = extract_mitre_ids(&triaged);
        let mitre_f1 = compute_set_f1(&sc.ground_truth.mitre_techniques, &predicted_mitre);
        let entity_recall = compute_entity_recall(sc, &triaged);
        let elapsed = t0.elapsed().as_millis() as u64;

        results.push(ScenarioEvalResult {
            scenario_id: sc.scenario_id.clone(),
            category: format!("{:?}", sc.category),
            expected_tp,
            predicted_tp,
            predicted_verdict: pred_verdict,
            expected_severity: expected_sev,
            predicted_severity: pred_sev,
            severity_matched,
            mitre_f1,
            entity_recall,
            latency_ms: elapsed,
        });
    }

    let metrics = aggregate_metrics(&results);
    Ok(BenchmarkReport {
        schema_version: "1.0".into(),
        mode: if mock_mode { "mock" } else { "live" }.into(),
        metrics,
        scenarios: results,
    })
}

pub fn aggregate_metrics(results: &[ScenarioEvalResult]) -> BenchmarkMetrics {
    let total = results.len();
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut tn = 0usize;
    let mut fn_count = 0usize;
    let mut sev_hits = 0usize;
    let mut mitre_sum = 0.0;
    let mut entity_sum = 0.0;
    let mut latencies: Vec<u64> = Vec::with_capacity(total);

    for r in results {
        match (r.expected_tp, r.predicted_tp) {
            (true, true) => tp += 1,
            (false, true) => fp += 1,
            (false, false) => tn += 1,
            (true, false) => fn_count += 1,
        }
        if r.severity_matched {
            sev_hits += 1;
        }
        mitre_sum += r.mitre_f1;
        entity_sum += r.entity_recall;
        latencies.push(r.latency_ms);
    }

    latencies.sort_unstable();
    let p50_ms = if latencies.is_empty() {
        0
    } else {
        latencies[latencies.len() / 2]
    };
    let p95_ms = if latencies.is_empty() {
        0
    } else {
        let idx = ((latencies.len() as f64) * 0.95).ceil() as usize;
        latencies[idx.saturating_sub(1).min(latencies.len() - 1)]
    };

    let precision = if tp + fp == 0 {
        1.0
    } else {
        (tp as f64) / ((tp + fp) as f64)
    };
    let recall = if tp + fn_count == 0 {
        1.0
    } else {
        (tp as f64) / ((tp + fn_count) as f64)
    };
    let f1 = if precision + recall == 0.0 {
        0.0
    } else {
        (2.0 * precision * recall) / (precision + recall)
    };
    let fpr = if fp + tn == 0 {
        0.0
    } else {
        (fp as f64) / ((fp + tn) as f64)
    };
    let denom = total.max(1) as f64;

    BenchmarkMetrics {
        total_scenarios: total,
        tp,
        fp,
        tn,
        fn_count,
        precision,
        recall,
        f1,
        false_positive_rate: fpr,
        severity_match_rate: (sev_hits as f64) / denom,
        mitre_f1: mitre_sum / denom,
        entity_recall: entity_sum / denom,
        p50_ms,
        p95_ms,
    }
}

pub fn compare_against_baseline(
    report: &BenchmarkReport,
    baseline: &BenchmarkBaseline,
) -> BenchmarkGateResult {
    let m = &report.metrics;
    let mut failures = Vec::new();
    if m.precision < baseline.min_precision {
        failures.push(format!(
            "precision {:.3} < baseline min {:.3}",
            m.precision, baseline.min_precision
        ));
    }
    if m.recall < baseline.min_recall {
        failures.push(format!(
            "recall {:.3} < baseline min {:.3}",
            m.recall, baseline.min_recall
        ));
    }
    if m.f1 < baseline.min_f1 {
        failures.push(format!(
            "f1 {:.3} < baseline min {:.3}",
            m.f1, baseline.min_f1
        ));
    }
    if m.false_positive_rate > baseline.max_false_positive_rate {
        failures.push(format!(
            "false_positive_rate {:.3} > baseline max {:.3}",
            m.false_positive_rate, baseline.max_false_positive_rate
        ));
    }
    if m.severity_match_rate < baseline.min_severity_match_rate {
        failures.push(format!(
            "severity_match_rate {:.3} < baseline min {:.3}",
            m.severity_match_rate, baseline.min_severity_match_rate
        ));
    }
    if m.entity_recall < baseline.min_entity_recall {
        failures.push(format!(
            "entity_recall {:.3} < baseline min {:.3}",
            m.entity_recall, baseline.min_entity_recall
        ));
    }
    BenchmarkGateResult {
        passed: failures.is_empty(),
        failures,
    }
}
