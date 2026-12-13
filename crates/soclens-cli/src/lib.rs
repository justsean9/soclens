mod replay_benchmark;
mod replay_cmd;
use clap::{Parser, Subcommand};
use replay_cmd::{execute_replay_cli, ReplayAction};
use soclens_core::leak_scanner::{scan_diff_range, scan_repository, ScanMode};
use soclens_core::redaction::redact_secrets;
use soclens_secrets::settings_store::load_settings_store;
use soclens_sigma::{
    convert_sigma_yaml, export_directory_to_splunk, SigmaConversionProfile, MAX_SIGMA_YAML_BYTES,
};
use soclens_storage::e2e_seed::{export_e2e_snapshot, seed_e2e_demo};
use soclens_storage::StorageEngine;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "soclens",
    version,
    about = "SOCLens Native Desktop & Sigma CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Convert or bulk-export Sigma rules to Splunk SPL, CIM tstats, savedsearches.conf, and S1QL
    Sigma {
        #[command(subcommand)]
        action: SigmaAction,
    },
    /// Run native repository anti-leak guardrail scan
    LeakCheck {
        #[arg(long)]
        staged: bool,
        #[arg(long)]
        diff_range: Option<String>,
        #[arg(long)]
        repo: Option<PathBuf>,
    },
    /// Verify local SOCLens environment & zero-webserver invariants
    Doctor,
    /// Seed a deterministic, sanitized E2E demo dataset into PostgreSQL or SQLite
    E2eSeed {
        /// Target PostgreSQL DSN or sqlite:///path URL (defaults to SOCLENS_E2E_DATABASE_URL)
        #[arg(long)]
        database_url: Option<String>,
        /// Clear existing SOCLens tables before seeding for byte-deterministic output
        #[arg(long, default_value_t = false)]
        reset: bool,
        /// Export the seeded live-DB snapshot as deterministic JSON for UI E2E suites
        #[arg(long)]
        export_json: Option<PathBuf>,
        /// Analyst identity used when building the exported snapshot (default: carol.admin)
        #[arg(long)]
        analyst_id: Option<String>,
    },
    /// Purple-Team telemetry replay harness & AI triage benchmark
    Replay {
        #[command(subcommand)]
        action: ReplayAction,
    },
}

#[derive(Subcommand)]
enum SigmaAction {
    /// Convert a Sigma YAML file to SPL, CIM tstats, savedsearches.conf, and S1QL
    Convert {
        /// Path to Sigma YAML file
        file: PathBuf,
        #[arg(long, default_value = "splunk_windows")]
        pipeline: String,
        #[arg(long)]
        index: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Bulk export a folder of Sigma rules into Splunk savedsearches.conf
    Export {
        input_dir: PathBuf,
        output_dir: PathBuf,
        #[arg(long, default_value = "splunk_windows")]
        pipeline: String,
        #[arg(long)]
        split_by_index: bool,
    },
}

/// Returns `Some(exit_code)` if CLI subcommand/help/version flags were passed,
/// or `None` when launched normally so the Tauri desktop GUI starts.
pub fn try_run_cli_from_args() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 {
        return None;
    }
    let first = args[1].as_str();
    let is_cli = matches!(
        first,
        "sigma"
            | "leak-check"
            | "doctor"
            | "e2e-seed"
            | "replay"
            | "-h"
            | "--help"
            | "-V"
            | "--version"
            | "help"
    );
    if !is_cli {
        return None;
    }
    match Cli::try_parse_from(&args) {
        Ok(cli) => Some(execute_cli(cli)),
        Err(err) => {
            let _ = err.print();
            Some(if err.use_stderr() { 2 } else { 0 })
        }
    }
}

pub fn execute_cli_main() -> i32 {
    let cli = Cli::parse();
    execute_cli(cli)
}

fn execute_cli(cli: Cli) -> i32 {
    match cli.command {
        Commands::Sigma { action } => match action {
            SigmaAction::Convert {
                file,
                pipeline,
                index,
                json,
            } => {
                let Ok(meta) = std::fs::metadata(&file) else {
                    eprintln!("[-] Failed to read Sigma file: {}", file.display());
                    return 1;
                };
                if !meta.is_file() {
                    eprintln!(
                        "[-] Sigma path is not a regular file (refusing FIFO/device): {}",
                        file.display()
                    );
                    return 1;
                }
                if meta.len() as usize > MAX_SIGMA_YAML_BYTES {
                    eprintln!(
                        "[-] Sigma file exceeds maximum permitted size ({MAX_SIGMA_YAML_BYTES} bytes): {}",
                        file.display()
                    );
                    return 1;
                }
                let Ok(fh) = std::fs::File::open(&file) else {
                    eprintln!("[-] Failed to read Sigma file: {}", file.display());
                    return 1;
                };
                let mut yaml = String::new();
                use std::io::Read as _;
                if fh
                    .take((MAX_SIGMA_YAML_BYTES + 1) as u64)
                    .read_to_string(&mut yaml)
                    .is_err()
                {
                    eprintln!("[-] Failed to read Sigma file: {}", file.display());
                    return 1;
                }
                if yaml.len() > MAX_SIGMA_YAML_BYTES {
                    eprintln!(
                        "[-] Sigma file exceeds maximum permitted size ({MAX_SIGMA_YAML_BYTES} bytes): {}",
                        file.display()
                    );
                    return 1;
                }
                let profile = SigmaConversionProfile {
                    pipeline,
                    index_override: index,
                    ..Default::default()
                };
                match convert_sigma_yaml(&yaml, &profile) {
                    Ok(outputs) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&outputs).unwrap_or_default()
                            );
                        } else {
                            for out in outputs {
                                println!("=== {} ({}) ===", out.title, out.level);
                                println!("[Splunk SPL]\n{}\n", out.spl);
                                println!("[CIM tstats]\n{}\n", out.cim_tstats);
                                println!("[S1QL]\n{}\n", out.s1ql);
                                println!("[savedsearches.conf]\n{}", out.savedsearch_stanza);
                            }
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("[-] Sigma conversion failed: {e}");
                        1
                    }
                }
            }
            SigmaAction::Export {
                input_dir,
                output_dir,
                pipeline,
                split_by_index,
            } => {
                let profile = SigmaConversionProfile {
                    pipeline,
                    split_by_index,
                    ..Default::default()
                };
                match export_directory_to_splunk(&input_dir, &output_dir, &profile) {
                    Ok(rep) => {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                        if rep.failed_rules.is_empty() {
                            0
                        } else {
                            1
                        }
                    }
                    Err(e) => {
                        eprintln!("[-] Export failed: {e}");
                        1
                    }
                }
            }
        },
        Commands::LeakCheck {
            staged,
            diff_range,
            repo,
        } => {
            let root =
                repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| ".".into()));
            let scan_res = if let Some(ref range) = diff_range {
                scan_diff_range(&root, range)
            } else {
                let mode = if staged {
                    ScanMode::Staged
                } else {
                    ScanMode::Tracked
                };
                scan_repository(&root, mode)
            };
            match scan_res {
                Ok(findings) if findings.is_empty() => {
                    println!("[+] SOCLens Leak Check passed (0 findings).");
                    0
                }
                Ok(findings) => {
                    for f in &findings {
                        eprintln!("[-] LEAK BLOCKED [{}] {}: {}", f.rule, f.path, f.detail);
                    }
                    1
                }
                Err(e) => {
                    eprintln!("[-] Leak scan error: {e}");
                    1
                }
            }
        }
        Commands::Doctor => {
            let loaded = load_settings_store(None);
            let active_count = loaded
                .store
                .profiles
                .get(&loaded.store.active_profile)
                .map(|m| m.len())
                .unwrap_or(0);
            println!("SOCLens Native Desktop Diagnostics");
            println!("  Version: {}", env!("CARGO_PKG_VERSION"));
            println!("  Architecture: Zero webserver backends (Tauri v2 IPC)");
            println!("  Sigma Engine: Native Rust (SPL / CIM tstats / savedsearches.conf / S1QL)");
            println!("  OSINT Feeds: 16 passive feeds compiled");
            println!("  Settings Path: {}", loaded.settings_path);
            println!("  Settings Encryption: {}", loaded.encryption_summary);
            println!(
                "  Active Profile: {} ({} configured setting keys)",
                loaded.store.active_profile, active_count
            );
            0
        }
        Commands::E2eSeed {
            database_url,
            reset,
            export_json,
            analyst_id,
        } => run_e2e_seed_command(database_url, reset, export_json, analyst_id),
        Commands::Replay { action } => execute_replay_cli(action),
    }
}

fn run_e2e_seed_command(
    database_url: Option<String>,
    reset: bool,
    export_json: Option<PathBuf>,
    analyst_id: Option<String>,
) -> i32 {
    let Some(raw_url) = database_url
        .or_else(|| std::env::var("SOCLENS_E2E_DATABASE_URL").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        eprintln!("[-] Missing --database-url (or SOCLENS_E2E_DATABASE_URL env var).");
        return 2;
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("[-] Failed to initialize Tokio runtime: {err}");
            return 1;
        }
    };

    let outcome: Result<(), String> = rt.block_on(async move {
        let engine = if raw_url.starts_with("postgres://") || raw_url.starts_with("postgresql://") {
            StorageEngine::connect_postgres(&raw_url)
                .await
                .map_err(|e| redact_secrets(&e.to_string()))?
        } else if let Some(path_str) = raw_url.strip_prefix("sqlite://") {
            let clean_path = path_str.split(['?', '#']).next().unwrap_or(path_str);
            let path = PathBuf::from(clean_path);
            StorageEngine::connect_sqlite(&path)
                .await
                .map_err(|e| redact_secrets(&e.to_string()))?
        } else {
            return Err(
                "Unsupported --database-url scheme (expected postgres://, postgresql://, or sqlite://)."
                    .into(),
            );
        };

        let report = seed_e2e_demo(&engine.pool, reset)
            .await
            .map_err(|e| redact_secrets(&e.to_string()))?;

        if let Some(out_path) = export_json {
            if let Some(parent) = out_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("Failed to create snapshot parent dir: {e}"))?;
                }
            }
            let snapshot = export_e2e_snapshot(&engine.pool, analyst_id.as_deref())
                .await
                .map_err(|e| redact_secrets(&e.to_string()))?;
            let payload = serde_json::to_string_pretty(&snapshot)
                .map_err(|e| format!("Failed to serialize E2E snapshot: {}", redact_secrets(&e.to_string())))?;
            soclens_secrets::fs_secure::write_private_atomic(&out_path, payload.as_bytes())
                .map_err(|e| format!("Failed to write {}: {}", out_path.display(), redact_secrets(&e.to_string())))?;
        }

        let report_json = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("Failed to serialize seed report: {e}"))?;
        println!("{report_json}");
        Ok(())
    });

    match outcome {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("[-] E2E seed failed: {err}");
            1
        }
    }
}
