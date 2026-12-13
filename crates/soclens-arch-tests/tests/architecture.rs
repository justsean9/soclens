mod common;

use cargo_metadata::{DependencyKind, MetadataCommand, PackageId};
use common::{is_test_rs_path, production_rs_files, rel_unix, repo_root, strip_production_code};
use soclens_core::leak_scanner::{scan_repository, ScanMode};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use walkdir::WalkDir;
use yaml_rust2::{Yaml, YamlLoader};

fn contains_word(line: &str, word: &str) -> bool {
    let bytes = line.as_bytes();
    let wlen = word.len();
    let mut start = 0;
    while let Some(pos) = line[start..].find(word) {
        let abs = start + pos;
        let left_ok =
            abs == 0 || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
        let right_idx = abs + wlen;
        let right_ok = right_idx == bytes.len()
            || !(bytes[right_idx].is_ascii_alphanumeric() || bytes[right_idx] == b'_');
        if left_ok && right_ok {
            return true;
        }
        start = abs + wlen;
    }
    false
}

fn is_forbidden_invisible_unicode(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

#[test]
fn zero_webserver_listeners_in_production_crates() {
    let root = repo_root();
    let forbidden = [
        "TcpListener",
        "UdpSocket::bind",
        "axum::",
        "actix_web",
        "tiny_http",
        "hyper::server",
        "warp::",
        "rocket::",
    ];
    for p in production_rs_files(&root) {
        let txt = strip_production_code(&std::fs::read_to_string(&p).unwrap());
        for pat in forbidden {
            assert!(
                !txt.contains(pat),
                "Forbidden webserver symbol '{pat}' found in {}",
                p.display()
            );
        }
    }

    // Transitive normal-dependency check via cargo_metadata (permits wiremock in dev-dependencies only).
    let meta = MetadataCommand::new()
        .manifest_path(root.join("Cargo.toml"))
        .exec()
        .expect("cargo metadata");
    let pkg_names: HashMap<PackageId, String> = meta
        .packages
        .iter()
        .map(|p| (p.id.clone(), p.name.to_string()))
        .collect();
    let resolve = meta.resolve.expect("cargo metadata resolve");
    let node_map: HashMap<PackageId, _> = resolve.nodes.iter().map(|n| (n.id.clone(), n)).collect();
    let banned_crates: HashSet<&str> = [
        "axum",
        "actix-web",
        "warp",
        "rocket",
        "tiny_http",
        "tide",
        "poem",
        "rouille",
        "wiremock",
    ]
    .into_iter()
    .collect();

    for member_id in &meta.workspace_members {
        let member_name = pkg_names.get(member_id).map(String::as_str).unwrap_or("");
        if member_name == "soclens-arch-tests" {
            continue;
        }
        let mut visited: HashSet<PackageId> = HashSet::new();
        let mut queue: VecDeque<PackageId> = VecDeque::new();
        queue.push_back(member_id.clone());
        while let Some(cur) = queue.pop_front() {
            if !visited.insert(cur.clone()) {
                continue;
            }
            if let Some(node) = node_map.get(&cur) {
                for dep in &node.deps {
                    let has_normal = dep.dep_kinds.is_empty()
                        || dep
                            .dep_kinds
                            .iter()
                            .any(|k| k.kind == DependencyKind::Normal);
                    if !has_normal {
                        continue;
                    }
                    let dep_name = pkg_names.get(&dep.pkg).map(String::as_str).unwrap_or("");
                    assert!(
                        !banned_crates.contains(dep_name),
                        "Workspace crate '{member_name}' pulls banned webserver/mock crate '{dep_name}' into production Normal dependencies"
                    );
                    queue.push_back(dep.pkg.clone());
                }
            }
        }
    }
}

#[test]
fn zero_external_cdn_urls_in_ui() {
    let root = repo_root();
    let ui_dir = root.join("ui");
    for entry in WalkDir::new(&ui_dir).into_iter().filter_map(Result::ok) {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let s = p.to_string_lossy().replace('\\', "/");
        if s.contains("node_modules")
            || s.contains("/dist/")
            || s.contains("/coverage/")
            || s.contains("/src/test/")
            || s.contains(".test.")
        {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "html" | "ts" | "tsx" | "css") {
            continue;
        }
        let txt = std::fs::read_to_string(p).unwrap();
        for scheme in ["http://", "https://", "ws://", "wss://"] {
            if s.ends_with("vite.config.ts") {
                continue;
            }
            assert!(
                !txt.contains(scheme),
                "External runtime URL '{scheme}' found in {}",
                p.display()
            );
        }
    }
}

#[test]
fn module_loc_budget_enforced() {
    let root = repo_root();
    for p in production_rs_files(&root) {
        let lines = std::fs::read_to_string(&p).unwrap().lines().count();
        assert!(
            lines <= 1100,
            "Production Rust module {} has {lines} LOC (exceeds 1,100 LOC ceiling)",
            rel_unix(&root, &p)
        );
    }

    for entry in WalkDir::new(root.join("ui/src"))
        .into_iter()
        .filter_map(Result::ok)
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let rel = rel_unix(&root, p);
        if rel.contains("/test/")
            || rel.ends_with(".test.ts")
            || rel.ends_with(".test.tsx")
            || rel.ends_with(".spec.ts")
            || rel.ends_with(".spec.tsx")
        {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "ts" | "tsx" | "css") {
            continue;
        }
        let lines = std::fs::read_to_string(p).unwrap().lines().count();
        assert!(
            lines <= 1100,
            "Production UI module {rel} has {lines} LOC (exceeds 1,100 LOC ceiling)"
        );
    }
}

#[test]
fn repository_anti_leak_scan_clean() {
    let root = repo_root();
    let findings = scan_repository(&root, ScanMode::Tracked).expect("leak scan");
    assert!(findings.is_empty(), "Leak findings: {findings:?}");
}

#[test]
fn zero_unsafe_blocks_in_production_crates() {
    let root = repo_root();
    for p in production_rs_files(&root) {
        let txt = strip_production_code(&std::fs::read_to_string(&p).unwrap());
        for (idx, line) in txt.lines().enumerate() {
            assert!(
                !contains_word(line, "unsafe"),
                "Forbidden 'unsafe' keyword found in {}:{}",
                p.display(),
                idx + 1
            );
        }
    }
}

#[test]
fn zero_dangerous_dom_sinks_in_ui() {
    let root = repo_root();
    let sinks = [
        "dangerouslySetInnerHTML",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "window.eval",
        "eval(",
        "new Function(",
        "Function(",
    ];
    for entry in WalkDir::new(root.join("ui/src"))
        .into_iter()
        .filter_map(Result::ok)
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let s = p.to_string_lossy().replace('\\', "/");
        if s.contains("node_modules")
            || s.contains("/dist/")
            || s.contains("/coverage/")
            || s.contains("/src/test/")
            || s.contains(".test.")
        {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "ts" | "tsx" | "js" | "jsx") {
            continue;
        }
        let txt = std::fs::read_to_string(p).unwrap();
        for sink in sinks {
            assert!(
                !txt.contains(sink),
                "Forbidden DOM/JS sink '{sink}' found in {}",
                p.display()
            );
        }
    }
}

#[test]
fn zero_invisible_unicode_or_bidi_overrides() {
    let root = repo_root();
    let targets: Vec<PathBuf> = vec![
        root.join("crates"),
        root.join("src-tauri/src"),
        root.join("ui/src"),
        root.join("e2e"),
        root.join("scripts"),
        root.join("AGENTS.md"),
        root.join(".agents"),
        root.join(".github"),
    ];
    for target in targets {
        if !target.exists() {
            continue;
        }
        if target.is_file() {
            let txt = std::fs::read_to_string(&target).unwrap();
            for (idx, line) in txt.lines().enumerate() {
                for ch in line.chars() {
                    assert!(
                        !is_forbidden_invisible_unicode(ch),
                        "Forbidden invisible/BiDi Unicode U+{:04X} found in {}:{}",
                        ch as u32,
                        target.display(),
                        idx + 1
                    );
                }
            }
            continue;
        }
        for entry in WalkDir::new(&target).into_iter().filter_map(Result::ok) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let s = p.to_string_lossy();
            if s.contains("node_modules")
                || s.contains("/dist/")
                || s.contains("/target/")
                || s.contains("/__pycache__/")
            {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !matches!(
                ext,
                "rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "md" | "yml" | "yaml" | "json" | "toml"
            ) && name != "CODEOWNERS"
            {
                continue;
            }
            let txt = std::fs::read_to_string(p).unwrap();
            for (idx, line) in txt.lines().enumerate() {
                for ch in line.chars() {
                    assert!(
                        !is_forbidden_invisible_unicode(ch),
                        "Forbidden invisible/BiDi Unicode U+{:04X} found in {}:{}",
                        ch as u32,
                        p.display(),
                        idx + 1
                    );
                }
            }
        }
    }
}

fn yaml_get<'a>(doc: &'a Yaml, key: &str) -> Option<&'a Yaml> {
    match doc {
        Yaml::Hash(map) => map.get(&Yaml::String(key.to_string())),
        _ => None,
    }
}

#[test]
fn github_workflows_hardened_and_sha_pinned() {
    let root = repo_root();
    let wf_dir = root.join(".github/workflows");
    let mut workflow_count = 0usize;

    for entry in WalkDir::new(&wf_dir).into_iter().filter_map(Result::ok) {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "yml" | "yaml") {
            continue;
        }
        workflow_count += 1;
        let txt = std::fs::read_to_string(p).unwrap();
        let docs = YamlLoader::load_from_str(&txt)
            .unwrap_or_else(|e| panic!("Invalid YAML in {}: {e}", p.display()));
        let doc = docs
            .first()
            .unwrap_or_else(|| panic!("Empty YAML in {}", p.display()));

        match yaml_get(doc, "permissions") {
            Some(Yaml::Hash(h)) if h.is_empty() => {}
            other => panic!(
                "Workflow {} must set top-level 'permissions: {{}}' (got {other:?})",
                p.display()
            ),
        }

        let Some(Yaml::Hash(jobs)) = yaml_get(doc, "jobs") else {
            panic!("Workflow {} missing 'jobs' mapping", p.display());
        };
        for (job_key, job_val) in jobs {
            let job_name = job_key.as_str().unwrap_or("<job>");
            if let Some(Yaml::Array(steps)) = yaml_get(job_val, "steps") {
                for (step_idx, step) in steps.iter().enumerate() {
                    let Some(uses) = yaml_get(step, "uses").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if uses.starts_with("./") {
                        continue;
                    }
                    let Some((action, reference)) = uses.split_once('@') else {
                        panic!(
                            "Unpinned action reference '{uses}' in {} (job '{job_name}', step {step_idx})",
                            p.display()
                        );
                    };
                    let is_sha = reference.len() == 40
                        && reference
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
                    assert!(
                        is_sha,
                        "Action '{action}@{reference}' is not pinned to a 40-char commit SHA in {} (job '{job_name}', step {step_idx})",
                        p.display()
                    );
                    if action == "actions/checkout" {
                        let persist = yaml_get(step, "with")
                            .and_then(|w| yaml_get(w, "persist-credentials"))
                            .and_then(|v| v.as_bool());
                        assert_eq!(
                            persist,
                            Some(false),
                            "actions/checkout in {} (job '{job_name}', step {step_idx}) must set 'persist-credentials: false'",
                            p.display()
                        );
                    }
                }
            }
        }
    }

    assert!(
        workflow_count >= 7,
        "Expected at least 7 GitHub workflow files in {}, found {workflow_count}",
        wf_dir.display()
    );
}

fn collect_normal_dep_names(manifest: &toml::Value) -> Vec<String> {
    let mut deps = Vec::new();
    if let Some(tbl) = manifest.get("dependencies").and_then(|v| v.as_table()) {
        deps.extend(tbl.keys().cloned());
    }
    if let Some(targets) = manifest.get("target").and_then(|v| v.as_table()) {
        for target_val in targets.values() {
            if let Some(tbl) = target_val.get("dependencies").and_then(|v| v.as_table()) {
                deps.extend(tbl.keys().cloned());
            }
        }
    }
    deps
}

#[test]
fn inward_crate_dependency_isolation() {
    let root = repo_root();
    let rules: &[(&str, &[&str])] = &[
        (
            "crates/soclens-guards/Cargo.toml",
            &[
                "tauri",
                "tauri-build",
                "soclens-app",
                "soclens-core",
                "soclens-storage",
                "soclens-connectors",
                "soclens-ai",
                "soclens-secrets",
                "soclens-sigma",
                "sigma-studio",
                "soclens-mcp",
                "soclens-cli",
                "reqwest",
                "sqlx",
            ],
        ),
        (
            "crates/soclens-core/Cargo.toml",
            &[
                "tauri",
                "tauri-build",
                "soclens-app",
                "soclens-storage",
                "soclens-connectors",
                "soclens-ai",
                "reqwest",
            ],
        ),
        (
            "crates/soclens-storage/Cargo.toml",
            &["tauri", "tauri-build", "soclens-app"],
        ),
        (
            "crates/soclens-sigma/Cargo.toml",
            &["tauri", "tauri-build", "soclens-app", "reqwest", "sqlx"],
        ),
        (
            "crates/sigma-studio/Cargo.toml",
            &["tauri", "tauri-build", "soclens-app"],
        ),
        (
            "crates/soclens-secrets/Cargo.toml",
            &["tauri", "tauri-build", "soclens-app"],
        ),
        (
            "crates/soclens-connectors/Cargo.toml",
            &["tauri", "tauri-build", "soclens-app"],
        ),
        (
            "crates/soclens-ai/Cargo.toml",
            &["tauri", "tauri-build", "soclens-app"],
        ),
        (
            "crates/soclens-mcp/Cargo.toml",
            &["tauri", "tauri-build", "soclens-app"],
        ),
        (
            "crates/soclens-cli/Cargo.toml",
            &["tauri", "tauri-build", "soclens-app"],
        ),
    ];

    for (rel, forbidden) in rules {
        let manifest_path = root.join(rel);
        let parsed: toml::Value =
            toml::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
        let deps = collect_normal_dep_names(&parsed);
        for dep in *forbidden {
            assert!(
                !deps.iter().any(|d| d == dep),
                "{rel} must not depend on '{dep}'"
            );
        }
    }
    let _ = is_test_rs_path;
}
