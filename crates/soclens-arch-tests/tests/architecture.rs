use soclens_core::leak_scanner::{scan_repository, ScanMode};
use std::path::PathBuf;
use walkdir::WalkDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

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
    ];
    for dir in [root.join("crates"), root.join("src-tauri/src")] {
        for entry in WalkDir::new(dir).into_iter().filter_map(Result::ok) {
            let p = entry.path();
            if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            if p.to_string_lossy().contains("soclens-arch-tests") {
                continue;
            }
            let txt = std::fs::read_to_string(p).unwrap();
            for pat in forbidden {
                assert!(
                    !txt.contains(pat),
                    "Forbidden webserver symbol '{pat}' found in {}",
                    p.display()
                );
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
        let s = p.to_string_lossy();
        if s.contains("node_modules") || s.contains("/dist/") || s.contains(".test.") {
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
    for dir in [
        root.join("crates"),
        root.join("src-tauri/src"),
        root.join("ui/src"),
    ] {
        for entry in WalkDir::new(dir).into_iter().filter_map(Result::ok) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "rs" | "ts" | "tsx" | "css") {
                continue;
            }
            let lines = std::fs::read_to_string(p).unwrap().lines().count();
            assert!(
                lines <= 1100,
                "Module {} has {lines} LOC (exceeds 1,100 LOC ceiling)",
                p.display()
            );
        }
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
    for dir in [root.join("crates"), root.join("src-tauri/src")] {
        for entry in WalkDir::new(dir).into_iter().filter_map(Result::ok) {
            let p = entry.path();
            if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            if p.to_string_lossy().contains("soclens-arch-tests") {
                continue;
            }
            let txt = std::fs::read_to_string(p).unwrap();
            for (idx, line) in txt.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                assert!(
                    !contains_word(code, "unsafe"),
                    "Forbidden 'unsafe' keyword found in {}:{}",
                    p.display(),
                    idx + 1
                );
            }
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
        "eval(",
        "new Function(",
    ];
    for entry in WalkDir::new(root.join("ui/src"))
        .into_iter()
        .filter_map(Result::ok)
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let s = p.to_string_lossy();
        if s.contains("node_modules") || s.contains("/dist/") || s.contains(".test.") {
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
    let targets = [
        root.join("crates"),
        root.join("src-tauri/src"),
        root.join("ui/src"),
        root.join("AGENTS.md"),
        root.join(".agents"),
        root.join(".github"),
    ];
    for target in targets {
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
            if s.contains("node_modules") || s.contains("/dist/") || s.contains("/target/") {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !matches!(
                ext,
                "rs" | "ts" | "tsx" | "js" | "jsx" | "md" | "yml" | "yaml" | "json" | "toml"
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
        let lines: Vec<&str> = txt.lines().collect();

        let has_top_level_permissions = lines.iter().any(|line| line.starts_with("permissions:"));
        assert!(
            has_top_level_permissions,
            "Workflow {} is missing explicit top-level 'permissions:'",
            p.display()
        );

        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            let rest = if let Some(r) = trimmed.strip_prefix("uses:") {
                r
            } else if let Some(r) = trimmed.strip_prefix("- uses:") {
                r
            } else {
                continue;
            };
            let target = rest
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if target.starts_with("./") {
                continue;
            }
            let Some((action, reference)) = target.split_once('@') else {
                panic!(
                    "Unpinned action reference '{target}' (missing '@<40-char SHA>') in {}:{}",
                    p.display(),
                    i + 1
                );
            };
            let is_sha = reference.len() == 40
                && reference
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            assert!(
                is_sha,
                "Action '{action}@{reference}' is not pinned to a 40-char commit SHA in {}:{}",
                p.display(),
                i + 1
            );

            if action == "actions/checkout" {
                let step_indent = line.len() - trimmed.len();
                let mut found_persist_false = false;
                for next in lines.iter().skip(i + 1) {
                    let next_trim = next.trim();
                    if next_trim.is_empty() || next_trim.starts_with('#') {
                        continue;
                    }
                    let next_indent = next.len() - next.trim_start().len();
                    if next_indent < step_indent
                        || (next_indent == step_indent && next_trim.starts_with("- "))
                    {
                        break;
                    }
                    let cleaned = next_trim.split('#').next().unwrap_or("").trim();
                    if cleaned == "persist-credentials: false" {
                        found_persist_false = true;
                        break;
                    }
                }
                assert!(
                    found_persist_false,
                    "actions/checkout in {}:{} must set 'persist-credentials: false'",
                    p.display(),
                    i + 1
                );
            }
        }
    }

    assert!(
        workflow_count >= 7,
        "Expected at least 7 GitHub workflow files in {}, found {workflow_count}",
        wf_dir.display()
    );
}

#[test]
fn soclens_core_dependency_isolation() {
    let root = repo_root();
    let manifest_path = root.join("crates/soclens-core/Cargo.toml");
    let txt = std::fs::read_to_string(&manifest_path).unwrap();
    let forbidden = [
        "soclens-storage",
        "soclens-connectors",
        "soclens-ai",
        "reqwest",
    ];
    let mut in_deps = false;
    for (idx, line) in txt.lines().enumerate() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            in_deps = trimmed.contains("dependencies");
            continue;
        }
        if !in_deps {
            continue;
        }
        let key = trimmed.split('=').next().unwrap_or("").trim();
        for dep in forbidden {
            assert!(
                key != dep,
                "soclens-core must not depend on '{dep}' ({}:{})",
                manifest_path.display(),
                idx + 1
            );
        }
    }
}

#[test]
fn soclens_guards_and_mcp_zero_tauri_or_gui_dependencies() {
    let root = repo_root();
    let forbidden_guards = [
        "tauri",
        "tauri-build",
        "soclens-app",
        "soclens-core",
        "soclens-storage",
        "soclens-connectors",
        "soclens-ai",
        "reqwest",
        "sqlx",
    ];
    let forbidden_mcp = ["tauri", "tauri-build", "soclens-app"];

    for (rel, forbidden) in [
        (
            "crates/soclens-guards/Cargo.toml",
            forbidden_guards.as_slice(),
        ),
        ("crates/soclens-mcp/Cargo.toml", forbidden_mcp.as_slice()),
    ] {
        let manifest_path = root.join(rel);
        let txt = std::fs::read_to_string(&manifest_path).unwrap();
        let mut in_deps = false;
        for (idx, line) in txt.lines().enumerate() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('[') {
                in_deps = trimmed.contains("dependencies");
                continue;
            }
            if !in_deps {
                continue;
            }
            let key = trimmed.split('=').next().unwrap_or("").trim();
            for dep in forbidden {
                assert!(
                    key != *dep,
                    "{rel} must not depend on '{dep}' ({}:{})",
                    manifest_path.display(),
                    idx + 1
                );
            }
        }
    }
}
