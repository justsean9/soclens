use soclens_ai::benchmark::{
    compare_against_baseline, evaluate_benchmark_suite, load_scenarios_from_dir, BenchmarkBaseline,
};
use std::path::PathBuf;

pub fn run_benchmark_cmd(
    scenarios_dir: PathBuf,
    mock: bool,
    baseline: Option<PathBuf>,
    write_baseline: Option<PathBuf>,
    json: bool,
) -> i32 {
    let scenarios = match load_scenarios_from_dir(&scenarios_dir) {
        Ok(list) => list,
        Err(e) => {
            eprintln!("[-] Failed to load scenarios: {e}");
            return 1;
        }
    };

    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("[-] Failed to initialize Tokio runtime: {e}");
            return 1;
        }
    };

    let report = match rt.block_on(evaluate_benchmark_suite(&scenarios, mock)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[-] Benchmark execution failed: {e}");
            return 1;
        }
    };

    if let Some(out_path) = write_baseline {
        let base = BenchmarkBaseline {
            schema_version: "1.0".into(),
            min_precision: (report.metrics.precision - 0.02).max(0.0),
            min_recall: (report.metrics.recall - 0.02).max(0.0),
            min_f1: (report.metrics.f1 - 0.02).max(0.0),
            max_false_positive_rate: (report.metrics.false_positive_rate + 0.02).min(1.0),
            min_severity_match_rate: (report.metrics.severity_match_rate - 0.05).max(0.0),
            min_entity_recall: (report.metrics.entity_recall - 0.05).max(0.0),
        };
        let Ok(serialized) = serde_json::to_string_pretty(&base) else {
            eprintln!("[-] Failed to serialize benchmark baseline.");
            return 1;
        };
        if let Err(e) = std::fs::write(&out_path, serialized) {
            eprintln!("[-] Failed to write baseline '{}': {e}", out_path.display());
            return 1;
        }
        if json {
            eprintln!("[+] Wrote benchmark baseline to {}", out_path.display());
        } else {
            println!("[+] Wrote benchmark baseline to {}", out_path.display());
        }
    }

    let mut exit_code = 0;
    let mut gate_failures = Vec::new();
    if let Some(base_path) = baseline {
        let raw = match std::fs::read_to_string(&base_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[-] Failed to read baseline '{}': {e}", base_path.display());
                return 1;
            }
        };
        let parsed: BenchmarkBaseline = match serde_json::from_str(&raw) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[-] Invalid baseline JSON '{}': {e}", base_path.display());
                return 1;
            }
        };
        let gate = compare_against_baseline(&report, &parsed);
        if !gate.passed {
            exit_code = 1;
            gate_failures = gate.failures;
        }
    }

    if json {
        let Ok(out) = serde_json::to_string_pretty(&serde_json::json!({
            "report": report,
            "gate_passed": exit_code == 0,
            "gate_failures": gate_failures,
        })) else {
            eprintln!("[-] Failed to serialize benchmark report JSON.");
            return 1;
        };
        println!("{out}");
    } else {
        let m = &report.metrics;
        println!(
            "[+] AI Triage Benchmark ({} scenarios, mode={}): P={:.3} R={:.3} F1={:.3} FPR={:.3} SevMatch={:.3} EntityRecall={:.3} p95={}ms",
            m.total_scenarios,
            report.mode,
            m.precision,
            m.recall,
            m.f1,
            m.false_positive_rate,
            m.severity_match_rate,
            m.entity_recall,
            m.p95_ms
        );
        for f in &gate_failures {
            eprintln!("[-] REGRESSION: {f}");
        }
    }

    exit_code
}
