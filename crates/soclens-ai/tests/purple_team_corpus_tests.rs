use soclens_ai::benchmark::{
    compare_against_baseline, evaluate_benchmark_suite, load_scenarios_from_dir, BenchmarkBaseline,
    BenchmarkMetrics, BenchmarkReport, ScenarioEvalResult,
};
use soclens_connectors::replay::{dry_run_scenario, ReplayOptions, ScenarioCategory, SinkTarget};
use std::path::PathBuf;

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("labs")
        .join("purple-team")
        .join("scenarios")
}

fn baseline_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("labs")
        .join("purple-team")
        .join("baseline.json")
}

#[test]
fn replay_corpus_has_12_plus_scenarios_3_plus_decoys_and_passes_dry_run() {
    let dir = corpus_dir();
    let scenarios = load_scenarios_from_dir(&dir).expect("load purple-team corpus");
    assert!(
        scenarios.len() >= 12,
        "Expected >= 12 scenarios, found {}",
        scenarios.len()
    );

    let decoy_count = scenarios
        .iter()
        .filter(|s| s.category == ScenarioCategory::BenignDecoy)
        .count();
    assert!(
        decoy_count >= 3,
        "Expected >= 3 benign decoys, found {decoy_count}"
    );

    let opts = ReplayOptions {
        dry_run: true,
        sink_filter: SinkTarget::Both,
        ..Default::default()
    };

    for sc in &scenarios {
        let rep = dry_run_scenario(sc, &opts).expect("dry run scenario");
        assert!(
            !rep.rendered.is_empty(),
            "Scenario '{}' produced 0 dry-run rendered events",
            sc.scenario_id
        );
        let serialized = serde_json::to_string(&rep).expect("serialize dry-run");
        assert!(
            serialized.contains("purple-team"),
            "Scenario '{}' dry-run missing lab='purple-team' isolation label",
            sc.scenario_id
        );
    }
}

#[tokio::test]
async fn mock_benchmark_passes_committed_baseline_and_rejects_regression() {
    let scenarios = load_scenarios_from_dir(&corpus_dir()).expect("load corpus");
    let report = evaluate_benchmark_suite(&scenarios, true)
        .await
        .expect("evaluate benchmark");

    assert_eq!(report.metrics.total_scenarios, scenarios.len());
    assert!(report.metrics.precision >= 0.95);
    assert!(report.metrics.recall >= 0.95);
    assert_eq!(report.metrics.fp, 0);

    let raw_base = std::fs::read_to_string(baseline_path()).expect("read baseline.json");
    let baseline: BenchmarkBaseline = serde_json::from_str(&raw_base).expect("parse baseline.json");
    let gate = compare_against_baseline(&report, &baseline);
    assert!(
        gate.passed,
        "Baseline gate failed unexpectedly: {:?}",
        gate.failures
    );

    // Anti-tautology negative test: degraded metrics MUST fail closed.
    let degraded = BenchmarkReport {
        schema_version: "1.0".into(),
        mode: "mock".into(),
        metrics: BenchmarkMetrics {
            total_scenarios: 14,
            tp: 6,
            fp: 3,
            tn: 0,
            fn_count: 5,
            precision: 0.667,
            recall: 0.545,
            f1: 0.600,
            false_positive_rate: 1.0,
            severity_match_rate: 0.50,
            mitre_f1: 0.50,
            entity_recall: 0.50,
            p50_ms: 1,
            p95_ms: 2,
        },
        scenarios: Vec::<ScenarioEvalResult>::new(),
    };
    let degraded_gate = compare_against_baseline(&degraded, &baseline);
    assert!(!degraded_gate.passed);
    assert!(degraded_gate.failures.len() >= 4);
}

#[tokio::test]
async fn real_offline_triage_benchmark_evaluates_without_mock_cheats() {
    let scenarios = load_scenarios_from_dir(&corpus_dir()).expect("load corpus");
    let report = evaluate_benchmark_suite(&scenarios, false)
        .await
        .expect("evaluate non-mock offline benchmark");

    assert_eq!(report.mode, "live");
    assert_eq!(report.metrics.total_scenarios, scenarios.len());
    assert!(
        report.metrics.entity_recall >= 0.90,
        "offline IOC/entity extraction recall degraded: {}",
        report.metrics.entity_recall
    );
    assert!(
        report.metrics.severity_match_rate >= 0.90,
        "offline severity classification degraded: {}",
        report.metrics.severity_match_rate
    );
    assert!(
        report.metrics.tp + report.metrics.fn_count > 0,
        "corpus must evaluate true-positive scenarios"
    );
    assert_eq!(
        report.metrics.fp, 0,
        "offline rules must not produce false positives on decoy scenarios"
    );
}
