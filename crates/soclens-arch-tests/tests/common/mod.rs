use regex::Regex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

pub fn is_test_rs_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('\\', "/");
    if norm.contains("/tests/") || norm.contains("soclens-arch-tests") {
        return true;
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name == "tests.rs" || name.ends_with("_tests.rs") || name.contains("_tests_")
}

pub fn production_rs_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in [root.join("crates"), root.join("src-tauri/src")] {
        for entry in WalkDir::new(dir).into_iter().filter_map(Result::ok) {
            let p = entry.path();
            if p.is_file()
                && p.extension().and_then(|s| s.to_str()) == Some("rs")
                && !is_test_rs_path(p)
            {
                out.push(p.to_path_buf());
            }
        }
    }
    out.sort();
    out
}

pub fn rel_unix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/")
}

fn skip_char_literal(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'\'') {
        return None;
    }
    if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
        return Some(4);
    }
    if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
        return Some(3);
    }
    None
}

fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if let Some(step) = skip_char_literal(bytes, i) {
            i += step;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn count_braces(code: &str) -> (usize, usize) {
    let bytes = code.as_bytes();
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if let Some(step) = skip_char_literal(bytes, i) {
            i += step;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'{' => opens += 1,
            b'}' => closes += 1,
            _ => {}
        }
        i += 1;
    }
    (opens, closes)
}

/// Remove `#[cfg(test)]` items (both `mod tests;` declarations and `{ ... }` blocks)
/// and strip `//` comments outside string literals.
pub fn strip_production_code(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut skipping = false;
    let mut seen_open = false;
    let mut brace_depth: isize = 0;

    for raw_line in src.lines() {
        let code = strip_line_comment(raw_line);
        let trimmed = code.trim();
        if !skipping
            && (trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(all(test"))
        {
            skipping = true;
            seen_open = false;
            brace_depth = 0;
            continue;
        }
        if skipping {
            if trimmed.is_empty() || trimmed.starts_with("#[") {
                continue;
            }
            let (opens, closes) = count_braces(code);
            if opens > 0 {
                seen_open = true;
            }
            brace_depth += opens as isize - closes as isize;
            if (!seen_open && trimmed.ends_with(';')) || (seen_open && brace_depth <= 0) {
                skipping = false;
            }
            continue;
        }
        out.push_str(code);
        out.push('\n');
    }
    out
}

pub fn extract_brace_block(src: &str, open_brace_idx: usize) -> Option<&str> {
    let bytes = src.as_bytes();
    if bytes.get(open_brace_idx) != Some(&b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = open_brace_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if let Some(step) = skip_char_literal(bytes, i) {
            i += step;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&src[open_brace_idx..=i]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub fn extract_functions(src: &str) -> HashMap<String, String> {
    let fn_re = Regex::new(r"(?m)\bfn\s+([a-zA-Z0-9_]+)\s*(?:<[^>]*>)?\s*\(").unwrap();
    let mut map = HashMap::new();
    for cap in fn_re.captures_iter(src) {
        let name = cap[1].to_string();
        let after_paren = cap.get(0).unwrap().end();
        let tail = &src[after_paren..];
        let mut paren_depth = 1usize;
        let mut idx = 0usize;
        for (i, ch) in tail.char_indices() {
            match ch {
                '(' => paren_depth += 1,
                ')' => {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        idx = i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        if idx == 0 {
            continue;
        }
        let sig_rest = &tail[idx..];
        let brace_rel = sig_rest.find('{');
        let semi_rel = sig_rest.find(';');
        if let Some(br) = brace_rel {
            if semi_rel.is_none_or(|sr| br < sr) {
                let abs_open = after_paren + idx + br;
                if let Some(block) = extract_brace_block(src, abs_open) {
                    map.insert(name, block.to_string());
                }
            }
        }
    }
    map
}

pub fn assert_contains_all(haystack: &str, label: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            haystack.contains(needle),
            "{label} missing required invariant '{needle}'"
        );
    }
}
