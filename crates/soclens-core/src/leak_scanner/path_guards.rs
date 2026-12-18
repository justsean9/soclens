use crate::leak_scanner::LeakFinding;
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

const FORBIDDEN_FILENAMES: &[&str] = &[
    "apikey.key",
    ".settings.key",
    ".soclens_settings.key",
    "settings.json",
    "vault.enc.json",
    "db_backend.json",
    ".env",
    "brands.csv",
    "watchlist.csv",
];

const ALLOWED_ENV_TEMPLATES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

const FORBIDDEN_SUFFIXES: &[&str] = &[
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".db",
    ".db-wal",
    ".db-shm",
    ".sqlite",
    ".sqlite3",
    ".enc.json",
];

const FORBIDDEN_DIR_SEGMENTS: &[&[&str]] = &[
    &[".planning"],
    &["docs", "api_specs"],
    &["docs", "ignore"],
    &["instructions"],
];

const MAX_SYMLINK_HOPS: usize = 8;

pub(super) fn lexical_components(raw: &str) -> (bool, Vec<String>) {
    let norm = raw.replace('\\', "/");
    let is_abs = norm.starts_with('/')
        || (norm.len() >= 2
            && norm.as_bytes()[0].is_ascii_alphabetic()
            && norm.as_bytes()[1] == b':');
    let mut escaped = false;
    let mut stack: Vec<String> = Vec::new();
    for part in norm.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if stack.last().is_some_and(|last| last != "..") {
                stack.pop();
            } else {
                escaped = true;
                stack.push("..".to_string());
            }
        } else {
            stack.push(part.to_ascii_lowercase());
        }
    }
    (is_abs || escaped, stack)
}

pub(super) fn canonical_rel_key(rel: &str) -> String {
    lexical_components(rel).1.join("/")
}

pub(super) fn is_forbidden_filename(rel: &str) -> Option<String> {
    let (_, components) = lexical_components(rel);
    if components.is_empty() {
        return None;
    }
    for dir_segs in FORBIDDEN_DIR_SEGMENTS {
        if components.len() >= dir_segs.len()
            && components
                .windows(dir_segs.len())
                .any(|w| w.iter().zip(dir_segs.iter()).all(|(a, b)| a == b))
        {
            return Some(rel.to_string());
        }
    }

    let lower_name = components.last()?;
    let is_forbidden_env = lower_name == ".env"
        || (lower_name.starts_with(".env.")
            && !ALLOWED_ENV_TEMPLATES.contains(&lower_name.as_str()));
    if is_forbidden_env
        || FORBIDDEN_FILENAMES.contains(&lower_name.as_str())
        || FORBIDDEN_SUFFIXES.iter().any(|s| lower_name.ends_with(s))
    {
        return Some(lower_name.clone());
    }
    None
}

fn resolve_relative_components(
    rel_base_file: &str,
    raw_target: &str,
) -> Result<Vec<String>, String> {
    let target = raw_target.trim_end_matches(['\r', '\n']);
    let target_norm = target.replace('\\', "/");
    let is_abs = target_norm.starts_with('/')
        || (target_norm.len() >= 2
            && target_norm.as_bytes()[0].is_ascii_alphabetic()
            && target_norm.as_bytes()[1] == b':');
    if is_abs {
        return Err("symlink target points to an absolute path".to_string());
    }

    let (_, mut parent_parts) = lexical_components(rel_base_file);
    parent_parts.pop();
    let combined = if parent_parts.is_empty() {
        target_norm
    } else {
        format!("{}/{target_norm}", parent_parts.join("/"))
    };
    let (escaped, resolved_parts) = lexical_components(&combined);
    if escaped {
        return Err("symlink target escapes repository root".to_string());
    }
    Ok(resolved_parts)
}

pub(super) fn check_symlink_target_with_map(
    rel_link_path: &str,
    raw_target: &str,
    symlink_map: &HashMap<String, String>,
) -> Option<String> {
    if raw_target.trim_end_matches(['\r', '\n']).is_empty() {
        return None;
    }
    let mut parts = match resolve_relative_components(rel_link_path, raw_target) {
        Ok(p) => p,
        Err(reason) => return Some(reason),
    };
    for hop in 0..=MAX_SYMLINK_HOPS {
        let resolved = parts.join("/");
        if let Some(hit) = is_forbidden_filename(&resolved) {
            return Some(format!("symlink target resolves to forbidden path '{hit}'"));
        }
        let mut expanded = false;
        for prefix_len in 1..=parts.len() {
            let prefix = parts[..prefix_len].join("/");
            if let Some(next_target) = symlink_map.get(&prefix) {
                if hop == MAX_SYMLINK_HOPS {
                    return Some("symlink resolution exceeded hop limit".to_string());
                }
                let mut next_parts = match resolve_relative_components(&prefix, next_target) {
                    Ok(p) => p,
                    Err(reason) => return Some(reason),
                };
                next_parts.extend_from_slice(&parts[prefix_len..]);
                let combined = next_parts.join("/");
                let (escaped, collapsed) = lexical_components(&combined);
                if escaped {
                    return Some("symlink target escapes repository root".to_string());
                }
                parts = collapsed;
                expanded = true;
                break;
            }
        }
        if !expanded {
            break;
        }
    }
    None
}

#[cfg(test)]
pub(super) fn check_symlink_target(rel_link_path: &str, raw_target: &str) -> Option<String> {
    check_symlink_target_with_map(rel_link_path, raw_target, &HashMap::new())
}

fn read_git_blob_text(repo_root: &Path, sha: &str) -> Result<String, String> {
    let blob = Command::new("git")
        .args(["cat-file", "-p", sha])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed to invoke git cat-file for '{sha}': {e}"))?;
    if !blob.status.success() {
        return Err(format!(
            "git cat-file -p '{sha}' failed: {}",
            String::from_utf8_lossy(&blob.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&blob.stdout).to_string())
}

pub(super) fn load_index_symlinks(repo_root: &Path) -> Result<Vec<(String, String)>, String> {
    let out = Command::new("git")
        .args(["-c", "core.quotePath=false", "ls-files", "--stage", "-z"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed to invoke git ls-files --stage: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).to_string());
    }
    let mut symlinks = Vec::new();
    for entry in out.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(entry);
        let Some((meta, rel)) = line.split_once('\t') else {
            continue;
        };
        let mut parts = meta.split_whitespace();
        let Some(mode) = parts.next() else {
            continue;
        };
        let Some(sha) = parts.next() else {
            continue;
        };
        if mode != "120000" {
            continue;
        }
        let target = read_git_blob_text(repo_root, sha)?;
        symlinks.push((rel.to_string(), target));
    }
    Ok(symlinks)
}

pub(super) fn scan_raw_git_entries(
    repo_root: &Path,
    raw_bytes: &[u8],
    symlink_map: &mut HashMap<String, String>,
    pending_symlinks: &mut Vec<(String, String)>,
    push_unique: &mut impl FnMut(LeakFinding),
) -> Result<(), String> {
    let tokens: Vec<&[u8]> = raw_bytes.split(|&b| b == 0).collect();
    let mut i = 0;
    while i < tokens.len() {
        let meta_raw = String::from_utf8_lossy(tokens[i]);
        let meta = meta_raw.trim_matches(['\r', '\n']);
        i += 1;
        if meta.is_empty() || !meta.starts_with(':') {
            continue;
        }
        let fields: Vec<&str> = meta.trim_start_matches(':').split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let new_mode = fields[1];
        let new_sha = fields[3];
        let status = fields[4];

        if i >= tokens.len() {
            break;
        }
        let src_path = String::from_utf8_lossy(tokens[i]).to_string();
        i += 1;

        let effective_path = if status.starts_with('R') || status.starts_with('C') {
            if i >= tokens.len() {
                break;
            }
            let dst = String::from_utf8_lossy(tokens[i]).to_string();
            i += 1;
            dst
        } else {
            src_path
        };

        if let Some(name) = is_forbidden_filename(&effective_path) {
            push_unique(LeakFinding {
                path: effective_path.clone(),
                rule: "forbidden_sensitive_file".into(),
                detail: format!("Sensitive runtime file '{name}' must not be committed."),
            });
        }

        if new_mode == "120000" {
            let target = read_git_blob_text(repo_root, new_sha)?;
            symlink_map.insert(canonical_rel_key(&effective_path), target.clone());
            pending_symlinks.push((effective_path, target));
        }
    }
    Ok(())
}
