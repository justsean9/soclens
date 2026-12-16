use crate::common::{
    extract_tauri_commands, production_rs_files, rel_unix, repo_root, TauriCommandInfo,
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use walkdir::WalkDir;

fn extract_registered_handlers(lib_rs: &str) -> HashSet<String> {
    let start = lib_rs
        .find("tauri::generate_handler![")
        .expect("lib.rs missing tauri::generate_handler![");
    let after = &lib_rs[start + "tauri::generate_handler![".len()..];
    let end = after.find(']').expect("unclosed generate_handler![");
    let body = &after[..end];
    let mut out = HashSet::new();
    for raw in body.split(',') {
        let cleaned = raw
            .lines()
            .map(|l| l.split("//").next().unwrap_or("").trim())
            .collect::<Vec<_>>()
            .join("");
        if cleaned.is_empty() {
            continue;
        }
        if let Some(name) = cleaned.rsplit("::").next() {
            out.insert(name.trim().to_string());
        }
    }
    out
}

fn extract_inline_obj_keys(obj_src: &str) -> Option<Vec<String>> {
    let bytes = obj_src.as_bytes();
    if bytes.first() != Some(&b'{') {
        return None;
    }
    let mut keys = Vec::new();
    let mut depth = 0usize;
    let mut in_str: Option<u8> = None;
    let mut escaped = false;
    let mut i = 0usize;
    let mut token_start: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            in_str = Some(b);
            token_start = None;
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' | b'(' => {
                depth += 1;
                if depth == 1 && b == b'{' {
                    token_start = Some(i + 1);
                } else {
                    token_start = None;
                }
            }
            b'}' | b']' | b')' => {
                if depth == 1 && b == b'}' {
                    if let Some(st) = token_start {
                        let seg = obj_src[st..i].trim();
                        if seg.starts_with("...") {
                            return None;
                        }
                        if !seg.is_empty() {
                            let key = seg.split(':').next().unwrap_or("").trim();
                            if !key.is_empty()
                                && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                            {
                                keys.push(key.to_string());
                            }
                        }
                    }
                    break;
                }
                depth = depth.saturating_sub(1);
                token_start = None;
            }
            b',' if depth == 1 => {
                if let Some(st) = token_start {
                    let seg = obj_src[st..i].trim();
                    if seg.starts_with("...") {
                        return None;
                    }
                    if !seg.is_empty() {
                        let key = seg.split(':').next().unwrap_or("").trim();
                        if !key.is_empty()
                            && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                        {
                            keys.push(key.to_string());
                        }
                    }
                }
                token_start = Some(i + 1);
            }
            _ => {}
        }
        i += 1;
    }
    Some(keys)
}

#[test]
fn frontend_ipc_commands_and_arg_keys_match_rust_handlers() {
    let root = repo_root();
    let lib_rs = std::fs::read_to_string(root.join("src-tauri/src/lib.rs")).unwrap();
    let registered = extract_registered_handlers(&lib_rs);

    let mut rust_cmds: HashMap<String, TauriCommandInfo> = HashMap::new();
    for path in production_rs_files(&root) {
        if !rel_unix(&root, &path).starts_with("src-tauri/src/") {
            continue;
        }
        let src = std::fs::read_to_string(&path).unwrap();
        for cmd in extract_tauri_commands(&src) {
            rust_cmds.insert(cmd.fn_name.clone(), cmd);
        }
    }

    for reg in &registered {
        assert!(
            rust_cmds.contains_key(reg),
            "Registered handler '{reg}' in lib.rs has no #[tauri::command] definition"
        );
    }
    for name in rust_cmds.keys() {
        assert!(
            registered.contains(name),
            "#[tauri::command] '{name}' is not registered in soclens_invoke_handler! in lib.rs"
        );
    }

    // Scan UI IPC call sites in ui/src/ (excluding tests)
    let invoke_re =
        Regex::new(r#"\b(?:ipcInvoke|invoke)\s*(?:<[^>]*>)?\s*\(\s*["']([a-zA-Z0-9_]+)["']\s*(?:,\s*(\{[^;]*\}))?"#).unwrap();

    let mut checked_calls = 0usize;
    for entry in WalkDir::new(root.join("ui/src"))
        .into_iter()
        .filter_map(Result::ok)
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let rel = rel_unix(&root, p);
        if rel.contains("/test/") || rel.ends_with(".test.ts") || rel.ends_with(".test.tsx") {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "ts" | "tsx") {
            continue;
        }
        let src = std::fs::read_to_string(p).unwrap();
        for cap in invoke_re.captures_iter(&src) {
            let cmd_name = &cap[1];
            checked_calls += 1;
            let rust_cmd = rust_cmds.get(cmd_name).unwrap_or_else(|| {
                panic!("UI file {rel} invokes unregistered/unknown Tauri command '{cmd_name}'")
            });

            if let Some(obj_m) = cap.get(2) {
                if let Some(keys) = extract_inline_obj_keys(obj_m.as_str()) {
                    let valid_camel: HashSet<&str> = rust_cmd
                        .params
                        .iter()
                        .filter(|param| !param.is_tauri_injected)
                        .map(|param| param.camel_name.as_str())
                        .collect();
                    for k in &keys {
                        assert!(
                            valid_camel.contains(k.as_str()),
                            "UI {rel} passes unknown arg key '{k}' to '{cmd_name}' (expected one of {valid_camel:?})"
                        );
                    }
                    let key_set: HashSet<&str> = keys.iter().map(String::as_str).collect();
                    for param in &rust_cmd.params {
                        if !param.is_tauri_injected && !param.is_optional {
                            assert!(
                                key_set.contains(param.camel_name.as_str()),
                                "UI {rel} missing required arg '{}' for '{cmd_name}'",
                                param.camel_name
                            );
                        }
                    }
                }
            }
        }
    }

    assert!(
        checked_calls >= 50,
        "Expected >= 50 UI IPC calls verified, found only {checked_calls}"
    );
}
