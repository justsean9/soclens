use crate::replay_benchmark::run_benchmark_cmd;
use chrono::{DateTime, Utc};
use clap::{Subcommand, ValueEnum};
use soclens_connectors::replay::{
    dry_run_scenario, execute_replay, generate_replay_run_id, health_check_from_env,
    load_scenario_file, rebase_timestamp_ms, scenario_json_schema, LokiPushConfig, LokiPushEmitter,
    ReplayOptions, ReplayPacing, SinkTarget, SplunkHecConfig, SplunkHecEmitter, SplunkRestEmitter,
    SplunkRestReceiverConfig,
};
use soclens_core::redaction::redact_secrets;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum CliSink {
    Both,
    Splunk,
    SplunkRest,
    Loki,
}

impl From<CliSink> for SinkTarget {
    fn from(value: CliSink) -> Self {
        match value {
            CliSink::Both => Self::Both,
            CliSink::Splunk | CliSink::SplunkRest => Self::Splunk,
            CliSink::Loki => Self::Loki,
        }
    }
}

#[derive(Subcommand)]
pub enum ReplayAction {
    /// Validate and replay a scenario (or render payloads with --dry-run)
    Run {
        /// Path to scenario YAML or JSON file
        scenario: PathBuf,
        #[arg(long, value_enum, default_value_t = CliSink::Both)]
        sink: CliSink,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        anchor: Option<String>,
        #[arg(long)]
        seed: Option<String>,
        #[arg(long, default_value_t = 0)]
        pace_ms: u64,
        #[arg(long)]
        json: bool,
    },
    /// Validate a scenario YAML/JSON file against the v1.0 schema
    Validate {
        scenario: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Check Splunk HEC and/or Loki sink readiness from environment config
    HealthCheck {
        #[arg(long, value_enum, default_value_t = CliSink::Both)]
        sink: CliSink,
        #[arg(long)]
        json: bool,
    },
    /// Print the canonical JSON Schema (Draft 2020-12) for replay scenarios
    Schema,
    /// Run AI triage regression benchmark over a scenario corpus
    Benchmark {
        #[arg(long, default_value = "labs/purple-team/scenarios")]
        scenarios_dir: PathBuf,
        #[arg(long, default_value_t = false)]
        mock: bool,
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long)]
        write_baseline: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

pub fn execute_replay_cli(action: ReplayAction) -> i32 {
    match action {
        ReplayAction::Schema => {
            println!(
                "{}",
                serde_json::to_string_pretty(&scenario_json_schema()).unwrap_or_default()
            );
            0
        }
        ReplayAction::Validate { scenario, json } => match load_scenario_file(&scenario) {
            Ok(parsed) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "valid": true,
                            "schema_version": parsed.schema_version,
                            "scenario_id": parsed.scenario_id,
                            "events": parsed.events.len(),
                            "is_true_positive": parsed.ground_truth.is_true_positive,
                        }))
                        .unwrap_or_default()
                    );
                } else {
                    println!(
                        "[+] Scenario '{}' (v{}) is valid ({} events, tp={}).",
                        parsed.scenario_id,
                        parsed.schema_version,
                        parsed.events.len(),
                        parsed.ground_truth.is_true_positive
                    );
                }
                0
            }
            Err(e) => {
                eprintln!("[-] Scenario validation failed: {e}");
                1
            }
        },
        ReplayAction::Run {
            scenario,
            sink,
            dry_run,
            anchor,
            seed,
            pace_ms,
            json,
        } => run_scenario_cmd(scenario, sink, dry_run, anchor, seed, pace_ms, json),
        ReplayAction::HealthCheck { sink, json } => run_health_check_cmd(sink, json),
        ReplayAction::Benchmark {
            scenarios_dir,
            mock,
            baseline,
            write_baseline,
            json,
        } => run_benchmark_cmd(scenarios_dir, mock, baseline, write_baseline, json),
    }
}

fn run_scenario_cmd(
    path: PathBuf,
    cli_sink: CliSink,
    dry_run: bool,
    anchor: Option<String>,
    seed: Option<String>,
    pace_ms: u64,
    json: bool,
) -> i32 {
    let sink_filter: SinkTarget = cli_sink.into();
    let scenario = match load_scenario_file(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[-] Failed to load scenario: {e}");
            return 1;
        }
    };
    let anchor_ts: DateTime<Utc> = match anchor {
        Some(raw) => match DateTime::parse_from_rfc3339(raw.trim()) {
            Ok(dt) => dt.with_timezone(&Utc),
            Err(e) => {
                eprintln!("[-] Invalid --anchor RFC3339 timestamp '{raw}': {e}");
                return 1;
            }
        },
        None => Utc::now(),
    };
    let pacing = if pace_ms > 0 {
        ReplayPacing::FixedIntervalMs(pace_ms)
    } else {
        ReplayPacing::Immediate
    };
    let opts = ReplayOptions {
        sink_filter,
        anchor: anchor_ts,
        seed,
        pacing,
        dry_run,
        ..Default::default()
    };

    let report = if dry_run {
        match dry_run_scenario(&scenario, &opts) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[-] Dry-run failed: {e}");
                return 1;
            }
        }
    } else if cli_sink == CliSink::SplunkRest {
        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("[-] Failed to initialize async runtime: {e}");
                return 1;
            }
        };
        let run_id = generate_replay_run_id(&scenario.scenario_id, anchor_ts, opts.seed.as_deref());
        let res: Result<usize, soclens_connectors::ConnectorError> = rt.block_on(async {
            let emitter = SplunkRestEmitter::new(SplunkRestReceiverConfig::from_env()?)?;
            let mut sent = 0usize;
            for (idx, ev) in scenario.events.iter().enumerate() {
                if idx > 0 {
                    match opts.pacing {
                        ReplayPacing::FixedIntervalMs(ms) if ms > 0 => {
                            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                        }
                        _ => {}
                    }
                }
                let ts = rebase_timestamp_ms(anchor_ts, ev.offset_ms);
                emitter
                    .emit_scenario_event(&scenario, ev, ts, &run_id, "purple-team-lab")
                    .await?;
                sent += 1;
            }
            Ok(sent)
        });
        match res {
            Ok(sent) => soclens_connectors::replay::ReplayRunReport {
                scenario_id: scenario.scenario_id.clone(),
                replay_run_id: run_id,
                anchor_timestamp: anchor_ts,
                dry_run: false,
                splunk_events_sent: sent,
                loki_events_sent: 0,
                rendered: Vec::new(),
            },
            Err(e) => {
                eprintln!(
                    "[-] Splunk REST replay failed: {}",
                    redact_secrets(&e.to_string())
                );
                return 1;
            }
        }
    } else {
        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("[-] Failed to initialize async runtime: {e}");
                return 1;
            }
        };
        let res = rt.block_on(async {
            let splunk_emitter = if sink_filter.includes_splunk() {
                Some(SplunkHecEmitter::new(SplunkHecConfig::from_env()?)?)
            } else {
                None
            };
            let loki_emitter = if sink_filter.includes_loki() {
                Some(LokiPushEmitter::new(LokiPushConfig::from_env()?)?)
            } else {
                None
            };
            execute_replay(
                &scenario,
                &opts,
                splunk_emitter.as_ref(),
                loki_emitter.as_ref(),
            )
            .await
        });
        match res {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[-] Replay failed: {}", redact_secrets(&e.to_string()));
                return 1;
            }
        }
    };

    if json || dry_run {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!(
            "[+] Replayed scenario '{}' (run_id={}): splunk={}, loki={}",
            report.scenario_id,
            report.replay_run_id,
            report.splunk_events_sent,
            report.loki_events_sent
        );
    }
    0
}

fn run_health_check_cmd(cli_sink: CliSink, json: bool) -> i32 {
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("[-] Failed to initialize async runtime: {e}");
            return 1;
        }
    };
    if cli_sink == CliSink::SplunkRest {
        return match rt.block_on(async {
            SplunkRestEmitter::new(SplunkRestReceiverConfig::from_env()?)?
                .health_check()
                .await
        }) {
            Ok(msg) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "healthy": true,
                            "sinks": [msg],
                        }))
                        .unwrap_or_default()
                    );
                } else {
                    println!("[+] {msg}");
                }
                0
            }
            Err(e) => {
                eprintln!(
                    "[-] Splunk REST health-check failed: {}",
                    redact_secrets(&e.to_string())
                );
                1
            }
        };
    }
    let sink_filter: SinkTarget = cli_sink.into();
    match rt.block_on(health_check_from_env(sink_filter)) {
        Ok(statuses) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "healthy": true,
                        "sinks": statuses,
                    }))
                    .unwrap_or_default()
                );
            } else {
                for s in statuses {
                    println!("[+] {s}");
                }
            }
            0
        }
        Err(e) => {
            eprintln!(
                "[-] Sink health-check failed: {}",
                redact_secrets(&e.to_string())
            );
            1
        }
    }
}
