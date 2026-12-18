#![allow(dead_code)]

use regex::Regex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};
use syn::{Attribute, ExprPath, File, FnArg, Item, ItemFn, ItemMod, Pat, Type};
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
    name == "tests.rs"
        || name == "test_support.rs"
        || name.ends_with("_tests.rs")
        || name.ends_with("_test.rs")
        || name.contains("_tests_")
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

/// Strip `//` line comments and nested `/* ... */` block comments outside normal, raw, and char
/// literals, replacing removed comment spans with newlines (preserving line structure) or nothing.
fn strip_rust_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if block_depth > 0 {
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_depth += 1;
                i += 2;
            } else if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                block_depth -= 1;
                i += 2;
            } else {
                if b == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_depth = 1;
            i += 2;
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br#"..."#
        let raw_start = if b == b'b' && bytes.get(i + 1) == Some(&b'r') {
            Some(i + 2)
        } else if b == b'r' {
            Some(i + 1)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let mut hashes = 0usize;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut k = j + 1;
                        while k - (j + 1) < hashes && bytes.get(k) == Some(&b'#') {
                            k += 1;
                        }
                        if k - (j + 1) == hashes {
                            j = k;
                            break;
                        }
                    }
                    j += 1;
                }
                out.push_str(&src[i..j]);
                i = j;
                continue;
            }
        }
        if b == b'"' {
            let start = i;
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[i] == b'\\' {
                    escaped = true;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if let Some(step) = skip_char_literal(bytes, i) {
            out.push_str(&src[i..i + step]);
            i += step;
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Remove `#[cfg(test)]` items (both `mod tests;` declarations and `{ ... }` blocks)
/// and strip `//` line comments and `/* ... */` block comments outside string literals.
pub fn strip_production_code(src: &str) -> String {
    let uncommented = strip_rust_comments(src);
    let mut out = String::with_capacity(uncommented.len());
    let mut skipping = false;
    let mut seen_open = false;
    let mut brace_depth: isize = 0;

    for raw_line in uncommented.lines() {
        let code = raw_line;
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

#[derive(Debug, Clone)]
pub struct TauriParam {
    pub rust_name: String,
    pub camel_name: String,
    pub is_optional: bool,
    pub is_tauri_injected: bool,
}

#[derive(Debug, Clone)]
pub struct TauriCommandInfo {
    pub fn_name: String,
    pub params: Vec<TauriParam>,
}

fn has_cfg_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut is_test = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("test") {
                is_test = true;
            } else if meta.path.is_ident("all") {
                let _ = meta.parse_nested_meta(|inner| {
                    if inner.path.is_ident("test") {
                        is_test = true;
                    }
                    Ok(())
                });
            }
            Ok(())
        });
        is_test
    })
}

fn is_tauri_command_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let segs: Vec<String> = attr
            .path()
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        segs == ["tauri", "command"] || segs == ["command"]
    })
}

pub fn snake_to_camel(snake: &str) -> String {
    let mut out = String::new();
    let mut upper_next = false;
    for ch in snake.chars() {
        if ch == '_' {
            upper_next = true;
        } else if upper_next {
            for uc in ch.to_uppercase() {
                out.push(uc);
            }
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

fn type_last_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(tr) => type_last_ident(&tr.elem),
        _ => None,
    }
}

fn collect_tauri_commands_from_items(items: &[Item], out: &mut Vec<TauriCommandInfo>) {
    for item in items {
        match item {
            Item::Fn(func) => {
                if has_cfg_test_attr(&func.attrs) || !is_tauri_command_attr(&func.attrs) {
                    continue;
                }
                let mut params = Vec::new();
                for arg in &func.sig.inputs {
                    if let FnArg::Typed(pat_ty) = arg {
                        let rust_name = match &*pat_ty.pat {
                            Pat::Ident(pi) => pi.ident.to_string(),
                            _ => continue,
                        };
                        let last = type_last_ident(&pat_ty.ty).unwrap_or_default();
                        let is_tauri_injected = matches!(
                            last.as_str(),
                            "State" | "AppHandle" | "Window" | "WebviewWindow"
                        );
                        let is_optional = last == "Option";
                        params.push(TauriParam {
                            camel_name: snake_to_camel(&rust_name),
                            rust_name,
                            is_optional,
                            is_tauri_injected,
                        });
                    }
                }
                out.push(TauriCommandInfo {
                    fn_name: func.sig.ident.to_string(),
                    params,
                });
            }
            Item::Mod(m) => {
                if has_cfg_test_attr(&m.attrs) {
                    continue;
                }
                if let Some((_, inner)) = &m.content {
                    collect_tauri_commands_from_items(inner, out);
                }
            }
            _ => {}
        }
    }
}

pub fn extract_tauri_commands(src: &str) -> Vec<TauriCommandInfo> {
    let Ok(parsed) = syn::parse_file(src) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_tauri_commands_from_items(&parsed.items, &mut out);
    out
}

struct ReqwestCallVisitor {
    banned: Vec<String>,
}

impl<'ast> Visit<'ast> for ReqwestCallVisitor {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        let segs: Vec<String> = node
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        let joined = segs.join("::");
        if matches!(
            joined.as_str(),
            "reqwest::Client::new" | "reqwest::Client::default" | "reqwest::get"
        ) {
            self.banned.push(joined);
        }
        visit::visit_expr_path(self, node);
    }
}

pub fn find_banned_reqwest_calls(src: &str) -> Vec<String> {
    let Ok(parsed): Result<File, _> = syn::parse_file(src) else {
        return Vec::new();
    };
    let mut visitor = ReqwestCallVisitor { banned: Vec::new() };
    visitor.visit_file(&parsed);
    visitor.banned
}
