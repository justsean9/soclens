//! Canonical filesystem containment helpers for IPC commands that read or write local paths.

use crate::state::AppState;
use soclens_secrets::settings_store::default_settings_path;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const MAX_SETTINGS_IMPORT_BYTES: u64 = 2 * 1024 * 1024;
pub const ALLOWED_SIGMA_DIRS_ENV: &str = "SOCLENS_ALLOWED_SIGMA_DIRS";
pub const ALLOWED_IMPORT_DIRS_ENV: &str = "SOCLENS_ALLOWED_IMPORT_DIRS";

const SENSITIVE_COMPONENTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".azure",
    ".gcp",
    ".git",
    ".config-secrets",
];

fn validate_raw_path_syntax(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Validation error: filesystem path cannot be empty.".into());
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(
            "Validation error: filesystem path contains forbidden control characters.".into(),
        );
    }
    let path = PathBuf::from(trimmed);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(
                "Validation error: parent directory traversal (`..`) is not permitted.".into(),
            );
        }
    }
    Ok(path)
}

#[cfg(target_os = "macos")]
fn is_macos_user_temp_dir(canonical: &Path) -> bool {
    let Ok(canon_tmp) = fs::canonicalize(std::env::temp_dir()) else {
        return false;
    };
    let tmp_norm = canon_tmp
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    tmp_norm.starts_with("/private/var/folders/")
        && (canonical == canon_tmp || canonical.starts_with(&canon_tmp))
}

#[cfg(not(target_os = "macos"))]
fn is_macos_user_temp_dir(_canonical: &Path) -> bool {
    false
}

fn is_forbidden_system_or_sensitive_path(canonical: &Path) -> bool {
    let norm = canonical.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();

    #[cfg(unix)]
    {
        const UNIX_FORBIDDEN_ROOTS: &[&str] = &[
            "/etc",
            "/proc",
            "/sys",
            "/dev",
            "/boot",
            "/root",
            "/var",
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/run",
            "/private/etc",
            "/private/var",
            "/system",
        ];
        if lower == "/" {
            return true;
        }
        if !is_macos_user_temp_dir(canonical) {
            for root in UNIX_FORBIDDEN_ROOTS {
                if lower == *root || lower.starts_with(&format!("{root}/")) {
                    return true;
                }
            }
        }
    }

    #[cfg(windows)]
    {
        for pat in [
            "/windows",
            "/program files",
            "/program files (x86)",
            "/programdata",
        ] {
            if lower.contains(pat) {
                return true;
            }
        }
    }

    for comp in canonical.components() {
        if let Component::Normal(name) = comp {
            let name_lower = name.to_string_lossy().to_ascii_lowercase();
            if SENSITIVE_COMPONENTS.contains(&name_lower.as_str()) {
                return true;
            }
        }
    }
    false
}

fn push_canonical_if_dir(out: &mut Vec<PathBuf>, candidate: &Path) {
    if let Ok(canon) = fs::canonicalize(candidate) {
        if canon.is_dir() && !is_forbidden_system_or_sensitive_path(&canon) && !out.contains(&canon)
        {
            out.push(canon);
        }
    }
}

fn collect_allowed_roots(
    state: &AppState,
    env_var: &str,
    include_settings_dirs: bool,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    push_canonical_if_dir(&mut roots, &state.workspace_dir);

    if let Ok(extra) = state.extra_allowed_fs_roots.lock() {
        for p in extra.iter() {
            push_canonical_if_dir(&mut roots, p);
        }
    }

    for user_dir in [
        dirs::document_dir(),
        dirs::download_dir(),
        dirs::desktop_dir(),
    ]
    .into_iter()
    .flatten()
    {
        push_canonical_if_dir(&mut roots, &user_dir);
    }

    if include_settings_dirs {
        if let Some(p) = Path::new(&state.settings_path).parent() {
            push_canonical_if_dir(&mut roots, p);
        }
        if let Some(p) = default_settings_path().parent() {
            push_canonical_if_dir(&mut roots, p);
        }
        if let Some(cfg) = dirs::config_dir() {
            push_canonical_if_dir(&mut roots, &cfg.join("soclens"));
        }
        if let Some(data) = dirs::data_local_dir() {
            push_canonical_if_dir(&mut roots, &data.join("soclens"));
        }
    }

    if let Ok(raw_env) = std::env::var(env_var) {
        for entry in std::env::split_paths(&raw_env) {
            if !entry.as_os_str().is_empty() {
                push_canonical_if_dir(&mut roots, &entry);
            }
        }
    }

    roots
}

fn is_contained_in_roots(canonical: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| canonical.starts_with(root))
}

fn reject_symlink_at_path(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(
                "Validation error: symbolic links are not permitted at target path.".into(),
            );
        }
    }
    Ok(())
}

/// Validate an existing directory for read operations (`scan_sigma_folder`, `export_sigma_bulk` input).
pub fn validate_existing_dir_contained(
    state: &AppState,
    raw_path: &str,
) -> Result<PathBuf, String> {
    let raw = validate_raw_path_syntax(raw_path)?;
    reject_symlink_at_path(&raw)?;

    let canonical = fs::canonicalize(&raw).map_err(|_| {
        "Validation error: target directory does not exist or is inaccessible.".to_string()
    })?;
    if !canonical.is_dir() {
        return Err("Validation error: target path is not a directory.".into());
    }
    if is_forbidden_system_or_sensitive_path(&canonical) {
        return Err(
            "Permission denied: access to system or sensitive directory is forbidden.".into(),
        );
    }

    let roots = collect_allowed_roots(state, ALLOWED_SIGMA_DIRS_ENV, false);
    if !is_contained_in_roots(&canonical, &roots) {
        return Err(
            "Permission denied: directory is outside SOCLens allowed workspace/user directories."
                .into(),
        );
    }

    Ok(canonical)
}

/// Validate and prepare an output directory for bulk Sigma exports (`export_sigma_bulk`).
pub fn validate_output_dir_contained(state: &AppState, raw_path: &str) -> Result<PathBuf, String> {
    let raw = validate_raw_path_syntax(raw_path)?;
    reject_symlink_at_path(&raw)?;

    let roots = collect_allowed_roots(state, ALLOWED_SIGMA_DIRS_ENV, false);

    if raw.exists() {
        let canonical = fs::canonicalize(&raw)
            .map_err(|_| "Validation error: output directory cannot be resolved.".to_string())?;
        if !canonical.is_dir() {
            return Err("Validation error: output path exists and is not a directory.".into());
        }
        if is_forbidden_system_or_sensitive_path(&canonical) {
            return Err(
                "Permission denied: writing to a system or sensitive directory is forbidden."
                    .into(),
            );
        }
        if !is_contained_in_roots(&canonical, &roots) {
            return Err(
                "Permission denied: output directory is outside SOCLens allowed directories."
                    .into(),
            );
        }
        return Ok(canonical);
    }

    // Walk up to the nearest existing ancestor and collect clean relative tail segments.
    let mut existing = raw.as_path();
    let mut tail_segments: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        let name = existing.file_name().ok_or_else(|| {
            "Validation error: output directory has no valid existing parent.".to_string()
        })?;
        tail_segments.push(name.to_os_string());
        existing = existing.parent().ok_or_else(|| {
            "Validation error: output directory has no valid existing parent.".to_string()
        })?;
    }
    reject_symlink_at_path(existing)?;

    let canonical_parent = fs::canonicalize(existing)
        .map_err(|_| "Validation error: output parent directory cannot be resolved.".to_string())?;
    if !canonical_parent.is_dir() {
        return Err("Validation error: output parent path is not a directory.".into());
    }
    if is_forbidden_system_or_sensitive_path(&canonical_parent)
        || !is_contained_in_roots(&canonical_parent, &roots)
    {
        return Err(
            "Permission denied: output directory is outside SOCLens allowed directories.".into(),
        );
    }

    let mut target = canonical_parent;
    for seg in tail_segments.into_iter().rev() {
        let seg_str = seg.to_string_lossy();
        if seg_str == "." || seg_str == ".." || seg_str.contains(['/', '\\', '\0']) {
            return Err("Validation error: invalid output directory segment.".into());
        }
        target.push(&seg);
    }
    if is_forbidden_system_or_sensitive_path(&target) || !is_contained_in_roots(&target, &roots) {
        return Err(
            "Permission denied: output directory escapes SOCLens allowed directories.".into(),
        );
    }

    fs::create_dir_all(&target).map_err(|e| format!("Failed to create output directory: {e}"))?;
    let canonical_target = fs::canonicalize(&target).map_err(|_| {
        "Validation error: output directory cannot be verified after creation.".to_string()
    })?;
    if is_forbidden_system_or_sensitive_path(&canonical_target)
        || !is_contained_in_roots(&canonical_target, &roots)
    {
        return Err("Permission denied: created output directory escapes allowed roots.".into());
    }
    Ok(canonical_target)
}

/// Validate a JSON settings import file (`import_settings_from_path`).
pub fn validate_settings_import_file(state: &AppState, raw_path: &str) -> Result<PathBuf, String> {
    let raw = validate_raw_path_syntax(raw_path)?;
    reject_symlink_at_path(&raw)?;

    let meta = fs::symlink_metadata(&raw).map_err(|_| {
        "Validation error: settings file does not exist or is inaccessible.".to_string()
    })?;
    if !meta.is_file() {
        return Err("Validation error: settings import path must be a regular file.".into());
    }
    if meta.len() > MAX_SETTINGS_IMPORT_BYTES {
        return Err(format!(
            "Validation error: settings file exceeds maximum allowed size ({MAX_SETTINGS_IMPORT_BYTES} bytes)."
        ));
    }

    let ext = raw.extension().and_then(|s| s.to_str()).unwrap_or("");
    if !ext.eq_ignore_ascii_case("json") {
        return Err("Validation error: settings import file must have a .json extension.".into());
    }

    let canonical = fs::canonicalize(&raw)
        .map_err(|_| "Validation error: settings file path could not be resolved.".to_string())?;
    if is_forbidden_system_or_sensitive_path(&canonical) {
        return Err(
            "Permission denied: importing from system or sensitive path is forbidden.".into(),
        );
    }

    let roots = collect_allowed_roots(state, ALLOWED_IMPORT_DIRS_ENV, true);
    if !is_contained_in_roots(&canonical, &roots) {
        return Err(
            "Permission denied: settings import file is outside allowed SOCLens/user directories."
                .into(),
        );
    }

    Ok(canonical)
}
