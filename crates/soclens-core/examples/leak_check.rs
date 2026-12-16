use soclens_core::leak_scanner::{scan_diff_range, scan_repository, ScanMode};
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "Usage: cargo run --locked -p soclens-core --example leak_check [-- [--staged] [--diff-range <RANGE>] [--repo <PATH>]]"
    );
}

fn main() -> ExitCode {
    let mut staged = false;
    let mut diff_range: Option<String> = None;
    let mut repo: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--staged" => staged = true,
            "--diff-range" => {
                let Some(val) = args.next() else {
                    eprintln!("[-] --diff-range requires a value");
                    return ExitCode::from(2);
                };
                diff_range = Some(val);
            }
            "--repo" => {
                let Some(val) = args.next() else {
                    eprintln!("[-] --repo requires a value");
                    return ExitCode::from(2);
                };
                repo = Some(PathBuf::from(val));
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("[-] Unknown argument: {other}");
                print_usage();
                return ExitCode::from(2);
            }
        }
    }

    let root = repo.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| ".".into()));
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
            ExitCode::SUCCESS
        }
        Ok(findings) => {
            for f in &findings {
                eprintln!("[-] LEAK [{}] {} — {}", f.rule, f.path, f.detail);
            }
            eprintln!("[-] Leak check failed with {} finding(s).", findings.len());
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("[-] Leak check failed: {e}");
            ExitCode::from(2)
        }
    }
}
