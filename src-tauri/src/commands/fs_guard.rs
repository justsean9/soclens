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

#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_FORBIDDEN_ROOT_DIRS: &[&str] = &[
    "windows",
    "winnt",
    "program files",
    "program files (x86)",
    "programdata",
    "system volume information",
    "$recycle.bin",
];

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsPathPrefix {
    Drive(u8),
    Unc,
    RootRelative,
    Relative,
}

#[cfg_attr(not(windows), allow(dead_code))]
fn strip_windows_drive_root(norm_lower: &str) -> Option<(u8, &str)> {
    let bytes = norm_lower.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/' {
        Some((bytes[0].to_ascii_lowercase(), &norm_lower[3..]))
    } else {
        None
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn split_windows_segments(rest: &str) -> Option<Vec<&str>> {
    if rest.contains(':') {
        return None;
    }
    let mut segments = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segments.push(seg);
    }
    Some(segments)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_windows_path(norm_lower: &str) -> Option<(WindowsPathPrefix, Vec<&str>)> {
    if norm_lower.is_empty() || norm_lower.chars().any(|c| c == '\0' || c.is_control()) {
        return None;
    }
    let (prefix, rest) = if let Some(after_verbatim) = norm_lower.strip_prefix("//?/") {
        if let Some(after_unc) = after_verbatim.strip_prefix("unc/") {
            if after_unc.is_empty() || after_unc.starts_with('/') {
                return None;
            }
            (WindowsPathPrefix::Unc, after_unc)
        } else if let Some((drive, tail)) = strip_windows_drive_root(after_verbatim) {
            (WindowsPathPrefix::Drive(drive), tail)
        } else {
            return None;
        }
    } else if norm_lower.starts_with("//./") {
        return None;
    } else if let Some(after_unc) = norm_lower.strip_prefix("//") {
        if after_unc.is_empty() || after_unc.starts_with('/') {
            return None;
        }
        (WindowsPathPrefix::Unc, after_unc)
    } else if let Some((drive, tail)) = strip_windows_drive_root(norm_lower) {
        (WindowsPathPrefix::Drive(drive), tail)
    } else if let Some(tail) = norm_lower.strip_prefix('/') {
        (WindowsPathPrefix::RootRelative, tail)
    } else {
        let bytes = norm_lower.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return None;
        }
        (WindowsPathPrefix::Relative, norm_lower)
    };
    let segments = split_windows_segments(rest)?;
    if (prefix == WindowsPathPrefix::Unc && segments.len() < 2)
        || (prefix == WindowsPathPrefix::Relative && segments.is_empty())
    {
        return None;
    }
    Some((prefix, segments))
}

/// Fail-closed drive-root-anchored check for forbidden Windows system, UNC, and device paths.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn is_forbidden_windows_path(norm_lower: &str, system_root_lower: Option<&str>) -> bool {
    let normalized = norm_lower.replace('\\', "/").to_ascii_lowercase();
    let Some((WindowsPathPrefix::Drive(drive), segments)) = parse_windows_path(&normalized) else {
        return true;
    };
    let Some(first) = segments.first() else {
        return true;
    };
    let first_clean = first.trim_end_matches(['.', ' ']);
    if first_clean.is_empty() || WINDOWS_FORBIDDEN_ROOT_DIRS.contains(&first_clean) {
        return true;
    }
    if let Some(raw_sys_root) = system_root_lower.filter(|s| !s.trim().is_empty()) {
        let sys_norm = raw_sys_root.replace('\\', "/").to_ascii_lowercase();
        if let Some((WindowsPathPrefix::Drive(sys_drive), sys_segments)) =
            parse_windows_path(&sys_norm)
        {
            if drive == sys_drive
                && !sys_segments.is_empty()
                && segments.len() >= sys_segments.len()
                && segments
                    .iter()
                    .zip(sys_segments.iter())
                    .all(|(a, b)| a.trim_end_matches(['.', ' ']) == b.trim_end_matches(['.', ' ']))
            {
                return true;
            }
        }
    }
    false
}

/// Case-insensitive Windows path containment check over normalized separators and matching prefixes.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn windows_path_starts_with_ci(candidate: &Path, root: &Path) -> bool {
    let (Some(cand_raw), Some(root_raw)) = (candidate.to_str(), root.to_str()) else {
        return false;
    };
    let cand_norm = cand_raw.replace('\\', "/").to_ascii_lowercase();
    let root_norm = root_raw.replace('\\', "/").to_ascii_lowercase();
    let (Some((cand_prefix, cand_segs)), Some((root_prefix, root_segs))) = (
        parse_windows_path(&cand_norm),
        parse_windows_path(&root_norm),
    ) else {
        return false;
    };
    cand_prefix == root_prefix && cand_segs.starts_with(&root_segs)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const MACOS_SENSITIVE_LIBRARY_DIRS: &[&str] = &[
    "keychains",
    "cookies",
    "safari",
    "mail",
    "messages",
    "group containers",
    "containers",
    "accounts",
    "httpstorages",
    "preferences",
    "calendars",
    "contacts",
    "biome",
    "identityservices",
    "webkit",
];

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn is_forbidden_macos_char(c: char) -> bool {
    c == '\0'
        || c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200D}'
                | '\u{2060}'
                | '\u{FEFF}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn macos_fold_lower(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            let mapped = if c == '\u{017F}' { 's' } else { c };
            mapped.to_lowercase()
        })
        .collect()
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_macos_abs_segments(path: &Path) -> Option<Vec<String>> {
    let raw = path.to_str()?;
    if raw.is_empty() || raw.chars().any(is_forbidden_macos_char) {
        return None;
    }
    let mut comps = path.components();
    if !matches!(comps.next(), Some(Component::RootDir)) {
        return None;
    }
    let mut segments = Vec::new();
    for comp in comps {
        match comp {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                let seg_str = seg.to_str()?;
                if seg_str.is_empty() {
                    return None;
                }
                segments.push(macos_fold_lower(seg_str));
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments)
}

/// Case-insensitive APFS containment check for absolute Unix paths rejecting traversal and sibling prefixes.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn macos_path_starts_with_ci(candidate: &Path, root: &Path) -> bool {
    let (Some(cand_segs), Some(root_segs)) = (
        parse_macos_abs_segments(candidate),
        parse_macos_abs_segments(root),
    ) else {
        return false;
    };
    cand_segs.len() >= root_segs.len()
        && cand_segs.iter().zip(root_segs.iter()).all(|(a, b)| a == b)
}

/// Fail-closed check blocking sensitive macOS `Library` subpaths while allowing SOCLens app data.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn is_forbidden_macos_sensitive_library_path(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return true;
    };
    if raw.chars().any(is_forbidden_macos_char) {
        return true;
    }
    let mut segments = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let Some(seg_str) = seg.to_str() else {
                    return true;
                };
                segments.push(macos_fold_lower(seg_str));
            }
            Component::ParentDir => return true,
            _ => {}
        }
    }
    segments.windows(2).any(|pair| {
        pair[0] == "library" && MACOS_SENSITIVE_LIBRARY_DIRS.contains(&pair[1].as_str())
    }) || segments.windows(3).any(|triple| {
        triple[0] == "library" && triple[1] == "application support" && triple[2] == "com.apple.tcc"
    })
}

#[cfg(target_os = "macos")]
fn is_macos_user_temp_dir(canonical: &Path) -> bool {
    let Ok(canon_tmp) = dunce::canonicalize(std::env::temp_dir()) else {
        return false;
    };
    let tmp_norm = canon_tmp
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    tmp_norm.starts_with("/private/var/folders/")
        && macos_path_starts_with_ci(canonical, &canon_tmp)
}

#[cfg(all(unix, not(target_os = "macos")))]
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

    #[cfg(target_os = "macos")]
    {
        if is_forbidden_macos_sensitive_library_path(canonical) {
            return true;
        }
    }

    #[cfg(windows)]
    {
        let system_root = std::env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .map(|v| {
                let resolved = dunce::canonicalize(&v).unwrap_or_else(|_| PathBuf::from(v));
                resolved
                    .to_string_lossy()
                    .replace('\\', "/")
                    .to_ascii_lowercase()
            });
        if is_forbidden_windows_path(&lower, system_root.as_deref()) {
            return true;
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
    if let Ok(canon) = dunce::canonicalize(candidate) {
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

/// Cross-platform containment check matching a canonical candidate against a canonical root.
pub(crate) fn is_path_contained_in(candidate: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        windows_path_starts_with_ci(candidate, root)
    }
    #[cfg(target_os = "macos")]
    {
        macos_path_starts_with_ci(candidate, root)
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        candidate.starts_with(root)
    }
}

fn is_contained_in_roots(canonical: &Path, roots: &[PathBuf]) -> bool {
    roots
        .iter()
        .any(|root| is_path_contained_in(canonical, root))
}

fn reject_symlink_at_path(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if soclens_core::is_symlink_or_reparse_point(&meta) {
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

    let canonical = dunce::canonicalize(&raw).map_err(|_| {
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
        let canonical = dunce::canonicalize(&raw)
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

    let canonical_parent = dunce::canonicalize(existing)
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
    let canonical_target = dunce::canonicalize(&target).map_err(|_| {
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

    let canonical = dunce::canonicalize(&raw)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_path_guard_blocks_system_roots_and_allows_sigma_windows_rules() {
        let traversal = concat!("c:/", "users", "/alice/../../windows");
        let blocked = [
            "",
            "c:",
            "c:relative",
            "c:/",
            "c:///",
            "//?/c:/",
            "c:/windows",
            "c:/windows/",
            "c:/windows/system32/cmd.exe",
            "c://windows/system32",
            "c:/./windows",
            "c:/windows.",
            "c:/windows ",
            "c:/windows:$i30:$index_allocation",
            r"C:\Windows\System32",
            "//?/c:/windows/win.ini",
            "c:/program files/app/bin.exe",
            "c:/program files (x86)/app",
            "c:/programdata/secrets.json",
            "d:/winnt/system32",
            "c:/$recycle.bin/foo",
            "c:/system volume information",
            "//attacker/share/rules",
            "//?/unc/attacker/share/rules",
            "//./unc/attacker/share/rules",
            "//./physicaldrive0",
            "//./com1",
            "//./c:/soc/rules.yml",
            "/etc/passwd",
            "relative/path",
            "c:/soc/rules\0.yml",
            traversal,
        ];
        for path in blocked {
            assert!(
                is_forbidden_windows_path(path, None),
                "expected Windows guard to block {path:?}"
            );
        }

        assert!(is_forbidden_windows_path(
            "e:/customwin/system32",
            Some("e:/customwin")
        ));
        assert!(is_forbidden_windows_path(
            r"E:\CustomWin\System32",
            Some(r"\\?\E:\CustomWin\")
        ));
        assert!(!is_forbidden_windows_path(
            "e:/customwin_backup/rule.yml",
            Some("e:/customwin")
        ));
        assert!(!is_forbidden_windows_path(
            "c:/customwin/rule.yml",
            Some("e:/customwin")
        ));

        let sigma_win = concat!(
            "c:/",
            "users",
            "/alice/documents/sigma/rules/windows/process_creation/rule.yml"
        );
        let verbatim_notes = concat!(
            "//?/c:/",
            "users",
            "/alice/documents/windows_notes/test.yml"
        );
        let allowed = [
            sigma_win,
            verbatim_notes,
            "d:/soc/exports/windows/savedsearches.conf",
            "c:/windows_backup/rules.yml",
        ];
        for path in allowed {
            assert!(
                !is_forbidden_windows_path(path, Some("c:/windows")),
                "expected Windows guard to allow {path:?}"
            );
        }
    }

    #[test]
    fn windows_case_insensitive_containment_handles_drive_and_folder_casing() {
        let root = concat!("C:\\", "Users", "\\alice\\Documents");
        let root_slash = concat!("C:\\", "Users", "\\alice\\Documents\\");
        let inside_mixed = concat!("c:\\", "users", "\\Alice\\Documents\\sigma\\windows");
        let inside_verbatim = concat!("\\\\?\\C:\\", "Users", "\\Alice\\Documents\\sigma");
        let inside_fwd = concat!("C:/", "Users", "/Alice/Documents/sigma");
        let exact_upper = concat!("C:\\", "Users", "\\Alice\\Documents");
        let sibling_evil = concat!("C:\\", "Users", "\\Alice\\DocumentsEvil\\sigma");
        let other_drive = concat!("D:\\", "Users", "\\Alice\\Documents\\sigma");
        let traversal = concat!("C:\\", "Users", "\\Alice\\Documents\\..\\Secrets");
        let root_traversal = concat!("C:\\", "Users", "\\alice\\Documents\\..\\Documents");
        let device_cand = concat!("\\\\.\\C:\\", "Users", "\\Alice\\Documents\\sigma");
        let trailing_dot = concat!("C:\\", "Users", "\\Alice\\Documents.\\sigma");

        assert!(windows_path_starts_with_ci(
            Path::new(inside_mixed),
            Path::new(root)
        ));
        assert!(windows_path_starts_with_ci(
            Path::new(inside_verbatim),
            Path::new(root)
        ));
        assert!(windows_path_starts_with_ci(
            Path::new(inside_fwd),
            Path::new(root_slash)
        ));
        assert!(windows_path_starts_with_ci(
            Path::new(exact_upper),
            Path::new(root)
        ));
        assert!(windows_path_starts_with_ci(
            Path::new(r"\\?\UNC\server\share\a"),
            Path::new(r"\\server\share")
        ));

        for (cand, base) in [
            (sibling_evil, root),
            (other_drive, root),
            (r"\\server\share\a", r"server\share"),
            (r"\\?\UNC\server\share\a", r"unc\server\share"),
            (r"\\server\share\a", r"\\server"),
            (traversal, root),
            (exact_upper, root_traversal),
            (device_cand, root),
            (trailing_dot, root),
            (r"c:users\alice", r"c:\users"),
            (r"\Users\Alice", r"Users\Alice"),
        ] {
            assert!(
                !windows_path_starts_with_ci(Path::new(cand), Path::new(base)),
                "expected {cand:?} NOT to be contained in {base:?}"
            );
        }

        let short_root = concat!("C:\\", "Users", "\\alice\\out");
        let long_suffix = "a".repeat(260);
        let long_cand = format!(
            "{}{long_suffix}.conf",
            concat!("\\\\?\\C:\\", "Users", "\\Alice\\out\\savedsearches_")
        );
        let long_sibling = format!(
            "{}{long_suffix}.conf",
            concat!("\\\\?\\C:\\", "Users", "\\Alice\\out_evil\\savedsearches_")
        );
        let long_traversal = format!(
            "{}{long_suffix}.conf",
            concat!(
                "\\\\?\\C:\\",
                "Users",
                "\\Alice\\out\\..\\other\\savedsearches_"
            )
        );
        let long_device = format!(
            "{}{long_suffix}.conf",
            concat!("\\\\.\\C:\\", "Users", "\\Alice\\out\\savedsearches_")
        );
        assert!(short_root.len() < 260 && long_cand.len() > 260);
        assert!(windows_path_starts_with_ci(
            Path::new(&long_cand),
            Path::new(short_root)
        ));
        for bad in [&long_sibling, &long_traversal, &long_device] {
            assert!(
                !windows_path_starts_with_ci(Path::new(bad), Path::new(short_root)),
                "expected long path {bad:?} NOT to be contained in {short_root:?}"
            );
        }

        let cross_root = std::env::temp_dir().join("soclens-out");
        assert!(is_path_contained_in(
            &cross_root.join("sub").join("savedsearches.conf"),
            &cross_root
        ));
        assert!(!is_path_contained_in(
            &std::env::temp_dir()
                .join("soclens-out-evil")
                .join("savedsearches.conf"),
            &cross_root
        ));
    }
}

#[cfg(test)]
#[path = "fs_guard_macos_tests.rs"]
mod macos_tests;
