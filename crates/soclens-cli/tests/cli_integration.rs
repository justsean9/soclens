use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::TempDir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_soclens-cli")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(cli_bin())
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("execute soclens-cli binary")
}

#[test]
fn cli_help_version_and_invalid_args() {
    let help = run_cli(&["--help"]);
    assert!(help.status.success(), "--help failed");
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("sigma") && help_out.contains("replay"));

    let ver = run_cli(&["--version"]);
    assert!(ver.status.success(), "--version failed");

    let bad_sub = run_cli(&["definitely-invalid-subcommand"]);
    assert!(
        !bad_sub.status.success(),
        "invalid subcommand must exit non-zero"
    );

    let bad_flag = run_cli(&["sigma", "--nonexistent-flag"]);
    assert!(
        !bad_flag.status.success(),
        "invalid flag must exit non-zero"
    );
}

#[test]
fn cli_sigma_convert_and_bulk_export() {
    let dir = TempDir::new().unwrap();
    let rule_path = dir.path().join("proc.yml");
    std::fs::write(
        &rule_path,
        r#"title: Suspicious Encoded PowerShell
id: 11111111-1111-1111-1111-111111111111
status: stable
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: '-EncodedCommand'
  condition: selection
level: high
"#,
    )
    .unwrap();

    let conv = run_cli(&[
        "sigma",
        "convert",
        rule_path.to_str().unwrap(),
        "--pipeline",
        "splunk_windows",
        "--json",
    ]);
    assert!(
        conv.status.success(),
        "sigma convert failed: {}",
        String::from_utf8_lossy(&conv.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&conv.stdout).expect("sigma convert --json must emit valid JSON");
    assert!(parsed.is_array() && !parsed.as_array().unwrap().is_empty());

    let out_dir = dir.path().join("exported");
    let exp = run_cli(&[
        "sigma",
        "export",
        dir.path().to_str().unwrap(),
        out_dir.to_str().unwrap(),
        "--pipeline",
        "splunk_windows",
    ]);
    assert!(
        exp.status.success(),
        "sigma export failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );
    assert!(
        out_dir.join("savedsearches.conf").exists()
            || std::fs::read_dir(&out_dir).unwrap().next().is_some(),
        "sigma export produced no output files"
    );
}

#[test]
fn cli_doctor_and_leak_check() {
    let doc = run_cli(&["doctor"]);
    assert!(
        doc.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc.stderr)
    );

    let leak_clean = run_cli(&["leak-check", "--repo", repo_root().to_str().unwrap()]);
    assert!(
        leak_clean.status.success(),
        "repo leak-check failed: {}",
        String::from_utf8_lossy(&leak_clean.stderr)
    );
}

#[test]
fn cli_e2e_seed_sqlite_and_private_export_json() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("seed.db");
    let export_path = dir.path().join("snapshot.json");
    let db_url = format!("sqlite://{}", db_path.display());

    let seed = run_cli(&[
        "e2e-seed",
        "--database-url",
        &db_url,
        "--reset",
        "--export-json",
        export_path.to_str().unwrap(),
        "--analyst-id",
        "carol.admin",
    ]);
    assert!(
        seed.status.success(),
        "e2e-seed failed: {}",
        String::from_utf8_lossy(&seed.stderr)
    );
    assert!(db_path.exists(), "SQLite seed DB not created");
    assert!(export_path.exists(), "export-json snapshot not created");

    let snap: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&export_path).unwrap())
            .expect("export-json must be valid JSON");
    assert!(snap.is_object());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&export_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "export-json must have 0600 permissions");
    }
}

#[test]
fn cli_replay_schema_validate_dry_run_and_benchmark() {
    let schema = run_cli(&["replay", "schema"]);
    assert!(schema.status.success(), "replay schema failed");
    let schema_json: serde_json::Value =
        serde_json::from_slice(&schema.stdout).expect("replay schema must output JSON");
    assert!(schema_json.is_object());

    let scenarios_dir = repo_root().join("labs/purple-team/scenarios");
    let first_scenario = std::fs::read_dir(&scenarios_dir)
        .expect("labs/purple-team/scenarios exists")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            matches!(
                p.extension().and_then(|s| s.to_str()),
                Some("yml" | "yaml" | "json")
            )
        })
        .expect("at least one purple-team scenario file");

    let val = run_cli(&[
        "replay",
        "validate",
        first_scenario.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        val.status.success(),
        "replay validate failed: {}",
        String::from_utf8_lossy(&val.stderr)
    );
    let val_json: serde_json::Value =
        serde_json::from_slice(&val.stdout).expect("replay validate --json must output JSON");
    assert_eq!(val_json["valid"], true);

    let dry = run_cli(&[
        "replay",
        "run",
        first_scenario.to_str().unwrap(),
        "--dry-run",
        "--json",
    ]);
    assert!(
        dry.status.success(),
        "replay run --dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let _: serde_json::Value =
        serde_json::from_slice(&dry.stdout).expect("replay run --dry-run --json must output JSON");

    let dir = TempDir::new().unwrap();
    let baseline_path = dir.path().join("baseline.json");
    let bench = run_cli(&[
        "replay",
        "benchmark",
        "--scenarios-dir",
        scenarios_dir.to_str().unwrap(),
        "--json",
        "--write-baseline",
        baseline_path.to_str().unwrap(),
    ]);
    assert!(
        bench.status.success(),
        "replay benchmark failed: {}",
        String::from_utf8_lossy(&bench.stderr)
    );
    let bench_json: serde_json::Value = serde_json::from_slice(&bench.stdout)
        .expect("replay benchmark --json --write-baseline must emit valid JSON only on stdout");
    assert!(bench_json.get("report").is_some());
    assert_eq!(bench_json["gate_passed"], true);
    assert!(baseline_path.exists());

    // Regression against an impossible stricter baseline (min_f1 = 1.5) must exit non-zero.
    let mut bad_base: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&baseline_path).unwrap()).unwrap();
    if let Some(obj) = bad_base.as_object_mut() {
        obj.insert("min_f1".into(), serde_json::json!(1.5));
        obj.insert("min_recall".into(), serde_json::json!(1.5));
    }
    let bad_base_path = dir.path().join("bad_baseline.json");
    std::fs::write(
        &bad_base_path,
        serde_json::to_string_pretty(&bad_base).unwrap(),
    )
    .unwrap();
    let reg = run_cli(&[
        "replay",
        "benchmark",
        "--scenarios-dir",
        scenarios_dir.to_str().unwrap(),
        "--baseline",
        bad_base_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        !reg.status.success(),
        "replay benchmark regression against stricter baseline must exit non-zero"
    );
}
