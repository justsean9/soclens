use clap::{Parser, Subcommand};
use soclens_core::leak_scanner::{scan_diff_range, scan_repository, ScanMode};
use soclens_secrets::legacy_settings::load_original_settings_store;
use soclens_sigma::{
    convert_sigma_yaml, export_directory_to_splunk, SigmaConversionProfile, MAX_SIGMA_YAML_BYTES,
};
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
        "sigma" | "leak-check" | "doctor" | "-h" | "--help" | "-V" | "--version" | "help"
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
                if let Ok(meta) = std::fs::metadata(&file) {
                    if meta.len() as usize > MAX_SIGMA_YAML_BYTES {
                        eprintln!(
                            "[-] Sigma file exceeds maximum permitted size ({MAX_SIGMA_YAML_BYTES} bytes): {}",
                            file.display()
                        );
                        return 1;
                    }
                }
                let Ok(yaml) = std::fs::read_to_string(&file) else {
                    eprintln!("[-] Failed to read Sigma file: {}", file.display());
                    return 1;
                };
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
            let loaded = load_original_settings_store(None);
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
            if loaded.migrated_from_legacy {
                println!(
                    "  Legacy Migration: Auto-detected & loaded recorded-future-soc/settings.json"
                );
            }
            0
        }
    }
}
