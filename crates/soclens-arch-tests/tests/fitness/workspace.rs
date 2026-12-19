use crate::common::{
    assert_contains_all, is_test_rs_path, production_rs_files, rel_unix, repo_root,
    strip_production_code,
};
use regex::Regex;
use soclens_connectors::http_client::{build_http_client, HttpClientConfig, HttpClientOptions};
use soclens_connectors::sigma_validation::{LokiValidationConfig, SplunkValidationConfig};
use soclens_connectors::splunk::SplunkConnector;
use soclens_core::settings_specs::SETTING_SPECS;
use soclens_core::ConnectorSettings;
use soclens_secrets::http::{build_hardened_http_client, HardenedHttpConfig};
use std::collections::HashSet;
use std::process::Command;
use std::sync::OnceLock;
use walkdir::WalkDir;

#[test]
fn zero_hardcoded_fallback_vault_passphrases() {
    let root = repo_root();
    let forbidden_literal = concat!("soclens-local", "-default-key");
    let keyring_fallback_re = Regex::new(
        r#"(?:load_from_os_keyring|get_or_create_os_keyring_master_key)[^;]{0,240}\.unwrap_or(?:_else)?\s*\([^)]*"[^"]+""#,
    )
    .unwrap();

    for path in production_rs_files(&root) {
        let prod = strip_production_code(&std::fs::read_to_string(&path).unwrap());
        assert!(
            !prod.to_ascii_lowercase().contains(forbidden_literal),
            "Hardcoded fallback vault passphrase found in {}",
            path.display()
        );
        assert!(
            !keyring_fallback_re.is_match(&prod),
            "Hardcoded string fallback on OS keyring lookup found in {}",
            path.display()
        );
    }
}

#[test]
fn zero_bare_reqwest_client_new_in_production_crates() {
    let root = repo_root();
    let client_new_re = Regex::new(r"\b(?:reqwest::)?Client::new\s*\(").unwrap();
    let builder_re =
        Regex::new(r"\b(?:reqwest::)?(?:Client::builder|ClientBuilder::new)\s*\(").unwrap();

    for path in production_rs_files(&root) {
        let rel = rel_unix(&root, &path);
        let prod = strip_production_code(&std::fs::read_to_string(&path).unwrap());
        assert!(
            !client_new_re.is_match(&prod),
            "Forbidden bare reqwest::Client::new() found in {rel}"
        );
        let is_central = rel == "crates/soclens-connectors/src/http_client/mod.rs"
            || rel == "crates/soclens-secrets/src/http.rs";
        if !is_central {
            assert!(
                !builder_re.is_match(&prod),
                "HTTP ClientBuilder used outside centralized builders in {rel}"
            );
        }
    }
}

#[test]
fn splunk_verify_ssl_defaults_true() {
    let root = repo_root();
    let splunk_spec = SETTING_SPECS
        .iter()
        .find(|s| s.key == "splunk_verify_ssl")
        .expect("splunk_verify_ssl spec missing");
    assert_eq!(splunk_spec.default_val, "true");

    let allow_insecure_spec = SETTING_SPECS
        .iter()
        .find(|s| s.key == "allow_insecure_certs")
        .expect("allow_insecure_certs spec missing");
    assert_eq!(allow_insecure_spec.default_val, "false");

    for spec in SETTING_SPECS.iter().filter(|s| {
        s.value_type == "bool" && (s.key == "verify_ssl" || s.key.ends_with("_verify_ssl"))
    }) {
        assert_eq!(spec.default_val, "true", "SSL setting must default to true");
    }
    assert!(SplunkConnector::default().verify_ssl);
    assert!(SplunkValidationConfig::default().verify_ssl);
    assert!(LokiValidationConfig::default().verify_ssl);
    assert!(!ConnectorSettings::default().allow_insecure_certs);
    assert!(ConnectorSettings::default().effective_verify_ssl());
    assert!(ConnectorSettings::default().splunk_verify_ssl);
    assert!(ConnectorSettings::default().s1_verify_ssl);
    assert!(HttpClientConfig::default().verify_ssl);
    assert!(HttpClientOptions::default().verify_ssl);
    assert!(HardenedHttpConfig::default().verify_ssl);
    assert!(build_http_client(false, None).is_ok());
    assert!(build_hardened_http_client(&HardenedHttpConfig {
        verify_ssl: false,
        ..Default::default()
    })
    .is_ok());

    let mut found_state_splunk_ssl = false;
    for path in production_rs_files(&root) {
        let rel = rel_unix(&root, &path);
        let prod = strip_production_code(&std::fs::read_to_string(&path).unwrap());

        if rel.starts_with("src-tauri/src/") && prod.contains("\"splunk_verify_ssl\"") {
            for (idx, _) in prod.match_indices("\"splunk_verify_ssl\"") {
                let stmt = prod[idx..].split(';').next().unwrap_or(&prod[idx..]);
                assert!(
                    !stmt.contains("unwrap_or(false)"),
                    "splunk_verify_ssl defaults false in {rel}"
                );
                if rel == "src-tauri/src/state.rs"
                    && (stmt.contains("unwrap_or(true)") || stmt.contains("!= \"false\""))
                {
                    found_state_splunk_ssl = true;
                }
            }
        }
        let allow_invalid_certs_here = matches!(
            rel.as_str(),
            "crates/soclens-connectors/src/http_client/mod.rs"
                | "crates/soclens-secrets/src/http.rs"
        );
        if !allow_invalid_certs_here {
            assert!(
                !prod.contains("danger_accept_invalid_certs"),
                "Disabling TLS certificate validation is forbidden in {rel}"
            );
        } else {
            for (idx, _) in prod.match_indices("danger_accept_invalid_certs(") {
                let stmt = prod[idx + "danger_accept_invalid_certs(".len()..]
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim();
                let valid = stmt.starts_with("TlsCertVerification::from_verify_ssl(verify_ssl).should_accept_invalid_certs()")
                    || stmt.starts_with("TlsCertVerification::from_verify_ssl(cfg.verify_ssl).should_accept_invalid_certs()");
                assert!(
                    valid,
                    "danger_accept_invalid_certs must use TlsCertVerification::from_verify_ssl(...) in {rel}, got `{stmt}`"
                );
            }
        }
        assert!(
            !prod.contains("danger_accept_invalid_hostnames"),
            "Disabling TLS hostname validation is forbidden in {rel}"
        );
    }
    assert!(
        found_state_splunk_ssl,
        "src-tauri/src/state.rs must explicitly default splunk_verify_ssl to true"
    );
}

#[test]
fn zero_hardcoded_host_home_paths() {
    let root = repo_root();
    let out = Command::new("git")
        .args([
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ])
        .current_dir(&root)
        .output()
        .expect("git ls-files");
    assert!(out.status.success(), "git ls-files failed");

    let pattern = format!(
        r"(?:{}|{}|(?i){})([A-Za-z0-9._-]+)[/\\]",
        concat!("/ho", "me/"),
        concat!("/Us", "ers/"),
        concat!("C:\\\\", "Us", "ers\\\\")
    );
    let re = Regex::new(&pattern).unwrap();
    let placeholders: HashSet<&str> =
        ["alice", "bob", "user", "analyst", "example", "test", "demo"]
            .into_iter()
            .collect();

    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let rel = String::from_utf8_lossy(raw);
        if rel == "Cargo.lock"
            || rel.ends_with("package-lock.json")
            || rel.ends_with("leak_scanner.rs")
        {
            continue;
        }
        let full = root.join(rel.as_ref());
        let Ok(bytes) = std::fs::read(&full) else {
            continue;
        };
        if !full.is_file() || bytes.contains(&0) {
            continue;
        }
        let content = String::from_utf8_lossy(&bytes);
        let is_test = rel.contains("/tests/")
            || rel.contains("/test/")
            || rel.ends_with("_tests.rs")
            || rel.ends_with(".test.ts")
            || rel.ends_with(".test.tsx");
        for cap in re.captures_iter(&content) {
            let user = cap[1].to_ascii_lowercase();
            if is_test && placeholders.contains(user.as_str()) {
                continue;
            }
            panic!("Hardcoded local host home path detected in {rel}");
        }
    }
}

#[test]
fn outbound_http_clients_disable_redirects_and_enforce_tls() {
    let root = repo_root();
    for rel in [
        "crates/soclens-connectors/src/http_client/mod.rs",
        "crates/soclens-secrets/src/http.rs",
    ] {
        let prod = strip_production_code(&std::fs::read_to_string(root.join(rel)).unwrap());
        assert_contains_all(
            &prod,
            rel,
            &[
                "redirect::Policy::none()",
                "min_tls_version(",
                "TLS_1_2",
                "connect_timeout(",
                ".timeout(",
            ],
        );
    }
}

#[test]
fn local_vault_and_settings_use_strong_argon2_and_zeroize() {
    let root = repo_root();
    for path in production_rs_files(&root) {
        let prod = strip_production_code(&std::fs::read_to_string(&path).unwrap());
        assert!(
            !prod.contains("Argon2::default("),
            "Weak Argon2::default() in {}",
            path.display()
        );
    }

    let vault = strip_production_code(
        &std::fs::read_to_string(root.join("crates/soclens-secrets/src/local_vault.rs")).unwrap(),
    );
    assert_contains_all(
        &vault,
        "local_vault.rs",
        &[
            "Algorithm::Argon2id",
            "Params::new(",
            "MIN_VAULT_ARGON2_MEMORY_KIB",
            "MAX_VAULT_ARGON2_MEMORY_KIB",
            "VAULT_NONCE_LEN",
            "Zeroizing",
            "ZeroizeOnDrop",
        ],
    );

    let crypto = strip_production_code(
        &std::fs::read_to_string(root.join("crates/soclens-secrets/src/settings_store/crypto.rs"))
            .unwrap(),
    );
    assert_contains_all(
        &crypto,
        "settings_store/crypto.rs",
        &[
            "Algorithm::Argon2id",
            "Params::new(",
            "validate_argon2_params",
            "MIN_ARGON2_MEMORY_KIB",
            "MAX_ARGON2_MEMORY_KIB",
            "nonce.len() != 12",
            "wrap_nonce.len() != 12",
            "Zeroizing",
        ],
    );

    for entry in WalkDir::new(root.join("crates/soclens-secrets/src/settings_store"))
        .into_iter()
        .filter_map(Result::ok)
    {
        let p = entry.path();
        if !p.is_file()
            || p.extension().and_then(|s| s.to_str()) != Some("rs")
            || is_test_rs_path(p)
        {
            continue;
        }
        let prod = strip_production_code(&std::fs::read_to_string(p).unwrap());
        assert!(
            !prod.contains(".pointer("),
            "JSON Pointer forbidden in {}",
            p.display()
        );
        assert!(
            !prod.contains("Command::new(\"secret-tool\")")
                && !prod.contains("Command::new(\"security\")"),
            "External keychain subprocess forbidden in {}",
            p.display()
        );
    }
}

#[test]
fn zero_deprecated_yaml_crate_in_workspace() {
    let root = repo_root();
    let mut manifests = vec![root.join("Cargo.toml"), root.join("Cargo.lock")];
    for entry in WalkDir::new(&root)
        .max_depth(3)
        .into_iter()
        .filter_map(Result::ok)
    {
        let p = entry.path();
        if p.is_file() && p.file_name().and_then(|s| s.to_str()) == Some("Cargo.toml") {
            manifests.push(p.to_path_buf());
        }
    }
    for path in manifests {
        let txt = std::fs::read_to_string(&path).unwrap();
        assert!(
            !txt.contains("serde_yaml") && !txt.contains("unsafe-libyaml"),
            "Deprecated YAML crate found in {}",
            path.display()
        );
    }
    assert!(std::fs::read_to_string(root.join("Cargo.toml"))
        .unwrap()
        .contains("yaml-rust2"));
    assert!(std::fs::read_to_string(root.join("Cargo.lock"))
        .unwrap()
        .contains("name = \"yaml-rust2\""));
}

#[test]
fn release_workflow_attaches_slsa_provenance_before_immutable_publish() {
    let root = repo_root();
    let release_yml = std::fs::read_to_string(root.join(".github/workflows/release.yml")).unwrap();
    assert!(
        release_yml.contains("upload-assets: false"),
        "slsa-provenance must set upload-assets: false so provenance is attached before immutable publish"
    );
    assert!(
        !release_yml.contains("upload-assets: true"),
        "release.yml must not post-publish upload SLSA provenance to an immutable release"
    );
    assert!(
        release_yml.contains("--draft") && release_yml.contains("--draft=false"),
        "publish-release must upload all assets to a draft release before finalizing immutable publish"
    );
}

#[test]
fn zero_banned_old_code_terminology_in_workspace() {
    let root = repo_root();
    let needle = String::from_utf8(vec![b'l', b'e', b'g', b'a', b'c', b'y']).unwrap();

    for rel_dir in ["crates", "src-tauri/src", "ui/src", "ui/scripts", "docs"] {
        let base = root.join(rel_dir);
        if !base.exists() {
            continue;
        }
        for entry in WalkDir::new(&base).into_iter().filter_map(Result::ok) {
            let path = entry.path();
            let rel_str = rel_unix(&root, path);
            if rel_str.starts_with("docs/api_specs") {
                continue;
            }
            assert!(
                !rel_str.to_ascii_lowercase().contains(&needle),
                "Banned terminology in path: {rel_str}"
            );
            if path.is_file() {
                if let Ok(content) = std::fs::read_to_string(path) {
                    assert!(
                        !content.to_ascii_lowercase().contains(&needle),
                        "Banned terminology found in {rel_str}"
                    );
                }
            }
        }
    }

    for rel_file in ["SECURITY.md", "CHANGELOG.md", "README.md"] {
        let path = root.join(rel_file);
        if path.is_file() {
            let content = std::fs::read_to_string(&path).unwrap();
            assert!(
                !content.to_ascii_lowercase().contains(&needle),
                "Banned terminology found in {rel_file}"
            );
        }
    }
}

#[test]
fn rustcrypto_crates_enable_zeroize_feature_in_resolved_graph() {
    let root = repo_root();
    let meta = cargo_metadata::MetadataCommand::new()
        .manifest_path(root.join("Cargo.toml"))
        .exec()
        .expect("cargo metadata");
    let resolve = meta.resolve.expect("cargo metadata resolve");

    let required_zeroize_crates: std::collections::HashMap<&str, &str> = [
        ("aes", "0.9."),
        ("aes-gcm", "0.11."),
        ("aes-gcm-siv", "0.12."),
        ("argon2", "0.6."),
        ("sha2", "0.11."),
        ("digest", "0.11."),
        ("ghash", "0.6."),
    ]
    .into_iter()
    .collect();

    let pkg_by_id: std::collections::HashMap<_, _> =
        meta.packages.iter().map(|p| (&p.id, p)).collect();

    let mut seen = std::collections::HashSet::new();
    for node in &resolve.nodes {
        let Some(pkg) = pkg_by_id.get(&node.id) else {
            continue;
        };
        let name = pkg.name.as_str();
        let Some(ver_prefix) = required_zeroize_crates.get(name) else {
            continue;
        };
        let ver_str = pkg.version.to_string();
        if !ver_str.starts_with(ver_prefix) {
            continue;
        }
        seen.insert(name);
        assert!(
            node.features.iter().any(|f| f.as_str() == "zeroize"),
            "Resolved crate {name} {ver_str} must enable the 'zeroize' feature to wipe key material on Drop (features: {:?})",
            node.features
        );
    }

    for expected in required_zeroize_crates.keys() {
        assert!(
            seen.contains(expected),
            "Expected resolved RustCrypto crate '{expected}' was not found in Cargo metadata"
        );
    }
}

/// Files containing `"rundll32"` strictly as static threat-detection/demo data
/// (never as a subprocess invocation). All other subprocess regexes remain enforced here.
const RUNDLL32_DATA_ALLOWLIST: &[&str] = &[
    "crates/soclens-ai/src/triage_rules.rs",
    "crates/soclens-sigma/src/library.rs",
    "crates/soclens-storage/src/migrations.rs",
];

const FORBIDDEN_SETTINGS_ENV_VARS: &[&str] =
    &["SOCLENS_SETTINGS_FILE", "SOCLENS_SETTINGS_KEY_FILE"];

struct SubprocessMatchers {
    always: Vec<(&'static str, Regex)>,
    std_process: Regex,
    std_process_allowed_tail: Regex,
    rundll32: Regex,
    leak_scanner: Regex,
}

fn subprocess_matchers() -> &'static SubprocessMatchers {
    static MATCHERS: OnceLock<SubprocessMatchers> = OnceLock::new();
    MATCHERS.get_or_init(|| SubprocessMatchers {
        always: vec![
            (
                "Command::new",
                Regex::new(r"\bCommand\s*::\s*new\b").unwrap(),
            ),
            (
                "tokio::process",
                Regex::new(r"\btokio\s*::\s*process\b").unwrap(),
            ),
            (
                "process::Command",
                Regex::new(r"\bprocess\s*::\s*Command\b").unwrap(),
            ),
            (
                "process::{Command,*}",
                Regex::new(r"\bprocess\s*::\s*\{[^}]*(?:\bCommand\b|\*)").unwrap(),
            ),
            ("process::*", Regex::new(r"\bprocess\s*::\s*\*").unwrap()),
            ("process as", Regex::new(r"\bprocess\s+as\b").unwrap()),
            ("icacls", Regex::new(r"(?i)icacls").unwrap()),
            ("open_browser", Regex::new(r"\bopen_browser\b").unwrap()),
            (
                "opener::reveal",
                Regex::new(r"\bopener\s*::\s*reveal\b").unwrap(),
            ),
            (
                "opener::{reveal,*}",
                Regex::new(r"\bopener\s*::\s*\{[^}]*(?:\breveal\b|\*)").unwrap(),
            ),
            ("opener::*", Regex::new(r"\bopener\s*::\s*\*").unwrap()),
            ("opener as", Regex::new(r"\bopener\s+as\b").unwrap()),
        ],
        std_process: Regex::new(r"\bstd\s*::\s*process\b").unwrap(),
        // Only `std::process::exit` (src-tauri/src/main.rs) and `std::process::ExitCode`
        // (src-tauri/src/main.rs or examples/leak_check.rs) are permitted; neither spawns a process.
        std_process_allowed_tail: Regex::new(r"^\s*::\s*(?:exit|ExitCode)\b").unwrap(),
        rundll32: Regex::new(r"(?i)rundll32").unwrap(),
        leak_scanner: Regex::new(r"\bleak_scanner\b").unwrap(),
    })
}

fn cwd_fallback_matchers() -> &'static [(&'static str, Regex)] {
    static MATCHERS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    MATCHERS.get_or_init(|| {
        vec![
            (
                "PathBuf::from(\".\")",
                Regex::new(r##"\bPathBuf\s*::\s*from\s*\(\s*(?:r#*)?"\.(?:/|\\{1,2})?"#*\s*\)"##)
                    .unwrap(),
            ),
            (
                "current_dir(",
                Regex::new(r"\b(?:current_dir\s*\(|std\s*::\s*env\s*::\s*current_dir\b)").unwrap(),
            ),
            (
                "Path::new(\".\")",
                Regex::new(r##"\bPath\s*::\s*new\s*\(\s*(?:r#*)?"\.(?:/|\\{1,2})?"#*\s*\)"##)
                    .unwrap(),
            ),
            (
                "OsStr::new(\".\")",
                Regex::new(r##"\bOsStr\s*::\s*new\s*\(\s*(?:r#*)?"\.(?:/|\\{1,2})?"#*\s*\)"##)
                    .unwrap(),
            ),
            (
                "canonicalize(\".\")",
                Regex::new(r##"\bcanonicalize\s*\(\s*(?:r#*)?"\.(?:/|\\{1,2})?"#*\s*\)"##).unwrap(),
            ),
        ]
    })
}

fn is_cli_only_leak_scanner(rel: &str) -> bool {
    rel == "crates/soclens-core/src/leak_scanner.rs"
        || rel.starts_with("crates/soclens-core/src/leak_scanner/")
}

fn is_cwd_fallback_guarded_path(rel: &str) -> bool {
    rel == "crates/soclens-core/src/lib.rs"
        || rel.starts_with("crates/soclens-secrets/src/keybag/")
        || rel.starts_with("crates/soclens-secrets/src/settings_store/")
        || rel == "crates/soclens-secrets/src/fs_secure.rs"
        || rel == "crates/soclens-secrets/src/local_vault.rs"
        || rel == "crates/soclens-sigma/src/savedsearches.rs"
        || rel == "crates/soclens-storage/src/fs_perms.rs"
        || rel == "src-tauri/src/auth_state.rs"
        || rel == "src-tauri/src/commands/fs_guard.rs"
        || rel == "src-tauri/src/commands/settings_store.rs"
        || rel == "src-tauri/src/keybag_bridge.rs"
        || rel.starts_with("src-tauri/src/commands/settings_db/")
        || (rel.starts_with("src-tauri/src/state") && rel.ends_with(".rs"))
}

fn find_forbidden_subprocess_token(prod: &str, rel: &str) -> Option<&'static str> {
    let m = subprocess_matchers();
    for (label, re) in &m.always {
        if re.is_match(prod) {
            return Some(label);
        }
    }
    for hit in m.std_process.find_iter(prod) {
        let allowed_tail = m.std_process_allowed_tail.is_match(&prod[hit.end()..]);
        let allowed_file =
            rel == "src-tauri/src/main.rs" || rel == "crates/soclens-core/examples/leak_check.rs";
        if !allowed_tail || !allowed_file {
            return Some("std::process");
        }
    }
    let is_runtime_non_core = rel.starts_with("src-tauri/src/")
        || (rel.starts_with("crates/soclens-") && !rel.starts_with("crates/soclens-core/"));
    if is_runtime_non_core && m.leak_scanner.is_match(prod) {
        return Some("leak_scanner");
    }
    if !RUNDLL32_DATA_ALLOWLIST.contains(&rel) && m.rundll32.is_match(prod) {
        return Some("rundll32");
    }
    None
}

fn find_forbidden_path_token(prod: &str, rel: &str) -> Option<&'static str> {
    if let Some(&var) = FORBIDDEN_SETTINGS_ENV_VARS
        .iter()
        .find(|&&v| prod.contains(v))
    {
        return Some(var);
    }
    if is_cwd_fallback_guarded_path(rel) {
        for (label, re) in cwd_fallback_matchers() {
            if re.is_match(prod) {
                return Some(label);
            }
        }
    }
    None
}

#[test]
fn zero_desktop_runtime_subprocess_spawns() {
    // Verify the regex matchers catch synthetic obfuscated forms and respect allowlists.
    let synthetic_cases = [
        (
            ["let _ = Command", "::new (\"cmd\");"].concat(),
            "src-tauri/src/a.rs",
            "Command::new",
        ),
        (
            ["let _ = Command", "::new\n(\"cmd\");"].concat(),
            "src-tauri/src/a.rs",
            "Command::new",
        ),
        (
            ["let _f = Command", "::new;"].concat(),
            "src-tauri/src/a.rs",
            "Command::new",
        ),
        (
            ["use std::process", "::{Command, Stdio};"].concat(),
            "src-tauri/src/a.rs",
            "process::{Command,*}",
        ),
        (
            ["use std::process", "::Command;"].concat(),
            "src-tauri/src/a.rs",
            "process::Command",
        ),
        (
            ["use std::process", "::*;"].concat(),
            "src-tauri/src/a.rs",
            "process::*",
        ),
        (
            ["use std::process", ";"].concat(),
            "src-tauri/src/a.rs",
            "std::process",
        ),
        (
            ["use tokio::process", " as p;"].concat(),
            "src-tauri/src/a.rs",
            "tokio::process",
        ),
        (
            ["let _ = \"ICA", "CLS.exe\";"].concat(),
            "src-tauri/src/a.rs",
            "icacls",
        ),
        (
            ["opener::open_", "browser(url);"].concat(),
            "src-tauri/src/a.rs",
            "open_browser",
        ),
        (
            ["use opener::open_", "browser;"].concat(),
            "src-tauri/src/a.rs",
            "open_browser",
        ),
        (
            ["let _ = \"RunDll", "32.exe\";"].concat(),
            "src-tauri/src/a.rs",
            "rundll32",
        ),
        (
            ["Command", "::new(\"x\");"].concat(),
            "crates/soclens-ai/src/triage_rules.rs",
            "Command::new",
        ),
        (
            ["soclens_core::leak_", "scanner::scan_repository(p);"].concat(),
            "src-tauri/src/a.rs",
            "leak_scanner",
        ),
    ];
    for (sample, rel, expected) in synthetic_cases {
        assert_eq!(
            find_forbidden_subprocess_token(&sample, rel),
            Some(expected),
            "Matcher failed to flag {expected} in synthetic sample for {rel}"
        );
    }
    assert_eq!(
        find_forbidden_subprocess_token(
            &strip_production_code(
                &["std::/*x*/process::", "Command::/*y*/new(\"cmd\");"].concat()
            ),
            "src-tauri/src/a.rs",
        ),
        Some("Command::new"),
        "Block comments must not evade subprocess matchers"
    );
    assert_eq!(
        find_forbidden_subprocess_token("opener::reveal(&p);", "src-tauri/src/a.rs"),
        Some("opener::reveal")
    );
    assert_eq!(
        find_forbidden_subprocess_token("use opener::{open, reveal};", "src-tauri/src/a.rs"),
        Some("opener::{reveal,*}")
    );
    assert_eq!(
        find_forbidden_subprocess_token("use opener::*;", "src-tauri/src/a.rs"),
        Some("opener::*")
    );
    assert_eq!(
        find_forbidden_subprocess_token(
            "use soclens_core::leak_scanner;",
            "crates/soclens-ai/src/a.rs"
        ),
        Some("leak_scanner")
    );
    assert_eq!(
        find_forbidden_subprocess_token("std::process::exit(1);", "src-tauri/src/commands/a.rs"),
        Some("std::process")
    );

    let allowed_samples = [
        (
            strip_production_code(
                &["// Command", "::new(\"cmd\")\nopener::open(&url);\n"].concat(),
            ),
            "src-tauri/src/a.rs",
        ),
        (
            "use std::process::ExitCode;\nstd::process::exit(1);".to_string(),
            "src-tauri/src/main.rs",
        ),
        (
            ["let _ = \"rundll", "32.exe\";"].concat(),
            "crates/soclens-sigma/src/library.rs",
        ),
        (
            ["let _ = MetadataCommand", "::new();"].concat(),
            "crates/soclens-core/src/a.rs",
        ),
    ];
    for (sample, rel) in allowed_samples {
        assert_eq!(
            find_forbidden_subprocess_token(&sample, rel),
            None,
            "Matcher falsely flagged allowed sample for {rel}: {sample}"
        );
    }

    let root = repo_root();
    let mut scanned = 0usize;
    let mut violations = Vec::new();
    for path in production_rs_files(&root) {
        let rel = rel_unix(&root, &path);
        if is_cli_only_leak_scanner(&rel) {
            continue;
        }
        scanned += 1;
        let content = std::fs::read_to_string(&path).unwrap();
        let prod = strip_production_code(&content);
        if let Some(tok) = find_forbidden_subprocess_token(&prod, &rel) {
            violations.push(format!("{rel}: `{tok}`"));
        }
    }
    assert!(scanned > 0, "Expected to scan production Rust files");
    assert!(
        violations.is_empty(),
        "Forbidden subprocess spawn tokens found:\n{}",
        violations.join("\n")
    );
}

#[test]
fn no_settings_path_env_override_or_cwd_fallback() {
    // Verify the matchers catch synthetic env-override and CWD-fallback tokens.
    let synthetic_cases = [
        (
            ["std::env::var(\"SOCLENS_SETTINGS_", "FILE\")"].concat(),
            "src-tauri/src/state_persistence.rs",
            "SOCLENS_SETTINGS_FILE",
        ),
        (
            ["std::env::var(\"SOCLENS_SETTINGS_", "KEY_FILE\")"].concat(),
            "crates/soclens-core/src/any.rs",
            "SOCLENS_SETTINGS_KEY_FILE",
        ),
        (
            ["PathBuf::from( \"", ".\" )"].concat(),
            "crates/soclens-secrets/src/settings_store/mod.rs",
            "PathBuf::from(\".\")",
        ),
        (
            ["Path::new(\"", ".\")"].concat(),
            "crates/soclens-secrets/src/fs_secure.rs",
            "Path::new(\".\")",
        ),
        (
            ["std::env::current_", "dir()"].concat(),
            "src-tauri/src/state.rs",
            "current_dir(",
        ),
        (
            ["Path::new(\"", ".\")"].concat(),
            "crates/soclens-secrets/src/keybag/mod.rs",
            "Path::new(\".\")",
        ),
    ];
    for (sample, rel, expected) in synthetic_cases {
        assert_eq!(
            find_forbidden_path_token(&sample, rel),
            Some(expected),
            "Matcher failed to flag {expected} in {rel}"
        );
    }
    assert_eq!(
        find_forbidden_path_token("Path::new(\"./\")", "src-tauri/src/auth_state.rs"),
        Some("Path::new(\".\")")
    );
    assert_eq!(
        find_forbidden_path_token("Path::new(r\".\")", "src-tauri/src/auth_state.rs"),
        Some("Path::new(\".\")")
    );
    assert_eq!(
        find_forbidden_path_token(
            &strip_production_code("Path::/*x*/new(\".\")"),
            "crates/soclens-secrets/src/local_vault.rs",
        ),
        Some("Path::new(\".\")")
    );
    assert_eq!(
        find_forbidden_path_token(
            "resolve_default_settings_path()",
            "crates/soclens-secrets/src/settings_store/mod.rs",
        ),
        None
    );
    assert_eq!(
        find_forbidden_path_token(
            &strip_production_code(
                &[
                    "// Path::new(\"",
                    ".\")\n#[cfg(test)]\nmod t { fn f() { let _ = current_",
                    "dir(); } }\n",
                ]
                .concat()
            ),
            "crates/soclens-secrets/src/fs_secure.rs",
        ),
        None
    );

    let root = repo_root();
    let mut env_scanned = 0usize;
    let mut seen_settings_store = false;
    let mut seen_keybag = false;
    let mut seen_fs_secure = false;
    let mut seen_tauri_state = false;
    let mut violations = Vec::new();
    for path in production_rs_files(&root) {
        let rel = rel_unix(&root, &path);
        env_scanned += 1;
        seen_settings_store |= rel.starts_with("crates/soclens-secrets/src/settings_store/");
        seen_keybag |= rel.starts_with("crates/soclens-secrets/src/keybag/");
        seen_fs_secure |= rel == "crates/soclens-secrets/src/fs_secure.rs";
        seen_tauri_state |= rel.starts_with("src-tauri/src/state") && rel.ends_with(".rs");
        let content = std::fs::read_to_string(&path).unwrap();
        let prod = strip_production_code(&content);
        if let Some(tok) = find_forbidden_path_token(&prod, &rel) {
            violations.push(format!("{rel}: `{tok}`"));
        }
    }
    assert!(env_scanned > 0, "Expected to scan production Rust files");
    assert!(
        seen_settings_store && seen_keybag && seen_fs_secure && seen_tauri_state,
        "Expected to scan settings_store/**, keybag/**, fs_secure.rs, and src-tauri/src/state*.rs"
    );
    assert!(
        violations.is_empty(),
        "Forbidden settings path override/CWD tokens found:\n{}",
        violations.join("\n")
    );
}
