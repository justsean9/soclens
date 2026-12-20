//! Core domain models, identity, timezone, IOC extraction, secret redaction,
//! and anti-leak guardrails for SOCLens.

pub mod alert_schema;
pub mod case_export;
pub mod entity_drift;
pub mod entity_map;
pub mod field_mapping;
pub mod identity;
pub mod integrations;
pub mod ioc;
pub mod leak_scanner;
pub mod models;
pub mod multi_instance;
pub mod redaction;
pub mod saved_commands;
pub mod settings_specs;
pub mod splunk_catalog;
pub mod static_context;
pub mod timezone;
pub mod tools;

pub use alert_schema::*;
pub use entity_drift::*;
pub use entity_map::*;
pub use field_mapping::*;
pub use integrations::*;
pub use models::*;
pub use multi_instance::*;
pub use saved_commands::{SaveSavedCommandInput, SavedCommand, SavedCommandScope};
pub use static_context::*;

fn is_drive_root(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    matches!(bytes[2], b'\\' | b'/')
        && s[2..]
            .split(['\\', '/'])
            .all(|seg| seg.is_empty() || seg == ".")
}

fn is_unc_share_root(rest: &str) -> bool {
    let mut segments = rest.split(['\\', '/']);
    if segments.next().is_none_or(str::is_empty) {
        return false;
    }
    if segments.next().is_none_or(str::is_empty) {
        return false;
    }
    segments.all(|seg| seg.is_empty() || seg == ".")
}

fn is_windows_drive_or_unc_root_for(raw: &str, treat_leading_double_slash_as_unc: bool) -> bool {
    let norm = raw.replace('\\', "/");
    if let Some(rest) = norm
        .strip_prefix("//?/")
        .or_else(|| norm.strip_prefix("//./"))
    {
        if rest.len() >= 4
            && rest.as_bytes()[..3].eq_ignore_ascii_case(b"UNC")
            && rest.as_bytes()[3] == b'/'
        {
            return is_unc_share_root(&rest[4..]);
        }
        return is_drive_root(rest);
    }
    if let Some(rest) = raw.strip_prefix(r"\\") {
        return is_unc_share_root(rest);
    }
    if treat_leading_double_slash_as_unc {
        if let Some(rest) = norm.strip_prefix("//") {
            return is_unc_share_root(rest);
        }
    }
    is_drive_root(&norm)
}

pub(crate) fn is_windows_drive_or_unc_root(raw: &str) -> bool {
    is_windows_drive_or_unc_root_for(raw, cfg!(windows))
}

/// Return `true` if `meta` is a symbolic link (or, on Windows, any NTFS reparse point such as
/// a directory junction or mount point).
pub fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Return `true` when `dir` is a filesystem root, a Windows drive or UNC share
/// root, or the system temp directory (including canonical aliases).
pub fn is_shared_root_path(dir: &std::path::Path) -> bool {
    if dir.as_os_str().is_empty() {
        return false;
    }
    let temp_dir = std::env::temp_dir();
    if dir.parent().is_none()
        || dir == temp_dir
        || is_windows_drive_or_unc_root(&dir.to_string_lossy())
    {
        return true;
    }
    let Ok(canon_dir) = std::fs::canonicalize(dir) else {
        return false;
    };
    if canon_dir.parent().is_none() || is_windows_drive_or_unc_root(&canon_dir.to_string_lossy()) {
        return true;
    }
    std::fs::canonicalize(&temp_dir).is_ok_and(|canon_tmp| canon_dir == canon_tmp)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn is_retryable_windows_rename_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(5 | 32))
}

/// Rename `from` to `to`, retrying transient Windows access-denied / sharing-violation
/// errors (such as antivirus or indexer holds) with exponential backoff (up to 5 retries).
pub fn rename_with_windows_retry(
    from: &std::path::Path,
    to: &std::path::Path,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        const BACKOFF_MS: [u64; 5] = [10, 20, 40, 80, 160];
        let mut delays = BACKOFF_MS.into_iter();
        loop {
            match std::fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(err) if is_retryable_windows_rename_error(&err) => {
                    let Some(delay_ms) = delays.next() else {
                        return Err(err);
                    };
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to)
    }
}

/// Ensure `dir` exists as a non-symlink directory with owner-only (`0700` on Unix) permissions.
/// Rejects paths containing parent-directory (`..`) components before touching the filesystem.
/// When `reject_shared_root` is `true`, refuses Unix/Windows root directories (including
/// UNC share roots) and `std::env::temp_dir()`.
pub fn ensure_private_dir(dir: &std::path::Path, reject_shared_root: bool) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    if dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to create or modify private directory containing '..'",
        ));
    }
    let is_shared_root = is_shared_root_path(dir);
    if reject_shared_root && is_shared_root {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to set private permissions on root or system temp directory",
        ));
    }

    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Refusing to use symlink as private directory",
                ));
            }
            if !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Private directory path is not a directory",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(dir)?;
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir_all(dir)?;
            }
        }
        Err(e) => return Err(e),
    }

    #[cfg(unix)]
    if !is_shared_root {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};
    use std::path::Path;

    #[test]
    fn shared_root_guard_rejects_unix_and_windows_roots() {
        assert!(is_shared_root_path(Path::new("/")));
        assert!(is_shared_root_path(&std::env::temp_dir()));
        assert!(!is_shared_root_path(Path::new("")));

        let sub = tempfile::tempdir().expect("create tempdir");
        assert!(!is_shared_root_path(sub.path()));

        #[cfg(unix)]
        {
            let tmp_link = sub.path().join("tmp-link");
            std::os::unix::fs::symlink(std::env::temp_dir(), &tmp_link).expect("symlink temp_dir");
            assert!(is_shared_root_path(&tmp_link));
        }

        for root in [
            r"C:\",
            "D:/",
            r"c:\\",
            r"\\?\C:\",
            r"\\.\C:\",
            r"\\server\share",
            r"\\server\share\",
            r"\\?\UNC\server\share",
            r"\\?\UNC\server\share\",
            "//?/C:/",
            "//./C:/",
            "//?/UNC/server/share",
            "//?/UNC/server/share/",
        ] {
            assert!(
                is_windows_drive_or_unc_root(root),
                "expected Windows root to be rejected: {root}"
            );
        }
        for win_fwd_unc in ["//server/share", "//server/share/", "//server/share/."] {
            assert!(
                is_windows_drive_or_unc_root_for(win_fwd_unc, true),
                "expected forward-slash UNC root to be rejected on Windows: {win_fwd_unc}"
            );
        }

        let win_profile_sub = concat!("C:\\", "Users", "\\analyst\\AppData\\Local\\soclens");
        for non_root in [
            win_profile_sub,
            r"\\server\share\sub",
            r"\\?\UNC\server\share\sub",
            r"\\?\C:\sub",
            r"\\.\pipe\soclens",
            r"\\server",
            "C:",
            "//tmp/soclens/sub",
        ] {
            assert!(
                !is_windows_drive_or_unc_root(non_root),
                "expected non-root path to be allowed: {non_root}"
            );
        }
        assert!(!is_windows_drive_or_unc_root_for("//tmp/soclens", false));
        assert!(is_windows_drive_or_unc_root_for("//tmp/soclens", true));

        let root_err = ensure_private_dir(Path::new("/"), true).unwrap_err();
        assert_eq!(root_err.kind(), ErrorKind::InvalidInput);
        let tmp_err = ensure_private_dir(&std::env::temp_dir(), true).unwrap_err();
        assert_eq!(tmp_err.kind(), ErrorKind::InvalidInput);
        ensure_private_dir(sub.path(), true).expect("private subdir should succeed");
    }

    #[test]
    fn shared_root_guard_rejects_canonical_parent_traversal() {
        let temp_dir = std::env::temp_dir();
        let tmp_parent = temp_dir.join("..");
        #[cfg(target_os = "linux")]
        if temp_dir == Path::new("/tmp") {
            assert!(is_shared_root_path(&tmp_parent));
            let err = ensure_private_dir(&tmp_parent, true).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = tmp_parent;

        // Climb from a real subdir all the way to the filesystem root via `..`
        // so `parent()` is `Some(...)` lexically while `canonicalize` resolves to root.
        let sub = tempfile::tempdir().expect("create tempdir");
        let depth = std::fs::canonicalize(sub.path())
            .expect("canonicalize tempdir")
            .components()
            .count();
        let mut to_root = sub.path().to_path_buf();
        for _ in 0..depth {
            to_root.push("..");
        }
        assert!(to_root.parent().is_some());
        assert!(
            is_shared_root_path(&to_root),
            "expected canonical root traversal to be rejected: {}",
            to_root.display()
        );
        let err = ensure_private_dir(&to_root, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn ensure_private_dir_rejects_parent_dir_component_through_missing_subdir() {
        let root = tempfile::tempdir().expect("create tempdir");
        let base = root.path().join("base");
        std::fs::create_dir(&base).expect("create base dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755))
                .expect("set base permissions to 0755");
        }

        let missing_sub = base.join("nonexistent_subdir");
        let traversal = missing_sub.join("..");
        for reject_shared_root in [true, false] {
            let err = ensure_private_dir(&traversal, reject_shared_root).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(
                !missing_sub.exists(),
                "missing subdir must not be created (reject_shared_root={reject_shared_root})"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&base)
                    .expect("read base metadata")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(
                    mode, 0o755,
                    "base permissions must stay 0755 (reject_shared_root={reject_shared_root})"
                );
            }
        }
    }

    #[test]
    fn retryable_windows_rename_error_classifier() {
        assert!(is_retryable_windows_rename_error(&Error::from(
            ErrorKind::PermissionDenied
        )));
        assert!(is_retryable_windows_rename_error(
            &Error::from_raw_os_error(5)
        ));
        assert!(is_retryable_windows_rename_error(
            &Error::from_raw_os_error(32)
        ));
        assert!(!is_retryable_windows_rename_error(&Error::from(
            ErrorKind::NotFound
        )));
    }

    #[test]
    fn rename_with_windows_retry_replaces_existing_file() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let dst = dir.path().join("dst.json");
        let src = dir.path().join("src.tmp");
        std::fs::write(&dst, b"old").expect("write dst");
        std::fs::write(&src, b"new").expect("write src");

        rename_with_windows_retry(&src, &dst).expect("rename should replace existing file");
        assert!(!src.exists());
        assert_eq!(std::fs::read(&dst).expect("read dst"), b"new");

        let missing = dir.path().join("missing.tmp");
        let err = rename_with_windows_retry(&missing, &dst).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }
}
