//! Owner-only directory/file permissions and atomic persistence for secret material.
//!
//! Unix enforces `0700` directory and `0600` file modes directly. Windows relies on
//! `%LOCALAPPDATA%` owner-only NTFS inheritance and encrypted envelopes.

use crate::SecretError;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Ensure `dir` exists as a non-symlink directory, rejecting shared root and system temp paths.
///
/// Unix enforces owner-only (`0700`) modes; Windows relies on `%LOCALAPPDATA%` owner-only NTFS
/// inheritance and encrypted envelopes.
pub fn ensure_private_dir(dir: &Path) -> Result<(), SecretError> {
    soclens_core::ensure_private_dir(dir, true)?;
    Ok(())
}

/// Atomically write sensitive bytes to `path` via a randomly named temp file in the same
/// directory, using retry-backed replacement on Windows for transient sharing locks.
///
/// Unix enforces `0700` parent directory and `0600` file modes; Windows relies on
/// `%LOCALAPPDATA%` owner-only NTFS inheritance and encrypted envelopes.
pub fn write_private_atomic(path: &Path, contents: &[u8]) -> Result<(), SecretError> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Refusing to write secret file to empty path",
        )
        .into());
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Refusing to overwrite symlink at secret file path",
            )
            .into());
        }
        if meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Secret file target path is a directory",
            )
            .into());
        }
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Refusing to write secret file without an explicit parent directory",
            )
            .into());
        }
    };
    ensure_private_dir(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("secret");
    let rand_suffix: [u8; 8] = crate::os_random_array()?;
    let tmp_name = format!(".{file_name}.{}.tmp", hex::encode(rand_suffix));
    let tmp_path: PathBuf = parent.join(tmp_name);

    let write_result = (|| -> Result<(), SecretError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
        }

        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.flush()?;
        file.sync_all()?;

        #[cfg(unix)]
        {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        drop(file);

        soclens_core::rename_with_windows_retry(&tmp_path, path)?;
        #[cfg(unix)]
        {
            if let Ok(dir_file) = fs::File::open(parent) {
                let _ = dir_file.sync_all();
            }
        }
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

/// Atomically create `path` with `contents` and owner-only permissions ONLY if `path` does not
/// yet exist. Returns `Ok(true)` if created, `Ok(false)` if another file/link already existed at
/// `path` (leaving it untouched and removing the temporary file).
pub fn write_private_atomic_if_absent(path: &Path, contents: &[u8]) -> Result<bool, SecretError> {
    write_private_atomic_if_absent_with_hook(path, contents, || {})
}

pub(crate) fn write_private_atomic_if_absent_with_hook<F: FnOnce()>(
    path: &Path,
    contents: &[u8],
    before_publish: F,
) -> Result<bool, SecretError> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Refusing to write secret file to empty path",
        )
        .into());
    }
    if fs::symlink_metadata(path).is_ok() {
        return Ok(false);
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Refusing to write secret file without an explicit parent directory",
            )
            .into());
        }
    };
    ensure_private_dir(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("secret");
    let rand_suffix: [u8; 8] = crate::os_random_array()?;
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", hex::encode(rand_suffix)));

    let result = (|| -> Result<bool, SecretError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.flush()?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        drop(file);

        before_publish();
        match fs::hard_link(&tmp_path, path) {
            Ok(()) => {
                #[cfg(unix)]
                if let Ok(dir_file) = fs::File::open(parent) {
                    let _ = dir_file.sync_all();
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e.into()),
        }
    })();

    let _ = fs::remove_file(&tmp_path);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn enforces_0700_dir_and_0600_file_atomically() {
        let root = TempDir::new().unwrap();
        let nested_dir = root.path().join("private_dir");
        let file_path = nested_dir.join("secret.json");

        write_private_atomic(&file_path, b"payload-v1").unwrap();

        let dir_mode = fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "secret dir must be 0700");
        assert_eq!(file_mode, 0o600, "secret file must be 0600");
        assert_eq!(fs::read(&file_path).unwrap(), b"payload-v1");

        // Overwrite atomically and verify permissions stay 0600 and no temp files remain
        write_private_atomic(&file_path, b"payload-v2").unwrap();
        let file_mode_after = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode_after, 0o600);
        assert_eq!(fs::read(&file_path).unwrap(), b"payload-v2");

        let entries: Vec<_> = fs::read_dir(&nested_dir).unwrap().collect();
        assert_eq!(entries.len(), 1, "no orphaned temp files should remain");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_at_target_path() {
        let root = TempDir::new().unwrap();
        let real_target = root.path().join("real.txt");
        fs::write(&real_target, b"original").unwrap();
        let link_path = root.path().join("symlink.json");
        std::os::unix::fs::symlink(&real_target, &link_path).unwrap();

        let err = write_private_atomic(&link_path, b"overwrite").unwrap_err();
        assert!(err.to_string().contains("symlink"));
        assert_eq!(fs::read(&real_target).unwrap(), b"original");
    }

    #[test]
    fn write_private_atomic_overwrites_cleanly_without_leaving_temp_files() {
        let root = TempDir::new().unwrap();
        let nested_dir = root.path().join("private");
        let file_path = nested_dir.join("settings.json");

        write_private_atomic(&file_path, b"v1").unwrap();
        assert_eq!(fs::read(&file_path).unwrap(), b"v1");

        write_private_atomic(&file_path, b"v2").unwrap();
        assert_eq!(fs::read(&file_path).unwrap(), b"v2");

        let entries: Vec<_> = fs::read_dir(&nested_dir)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(entries.len(), 1, "expected only the target file to remain");
        assert_eq!(entries[0].file_name(), "settings.json");
    }

    #[test]
    fn refuses_empty_path_without_touching_cwd() {
        let cwd = std::env::current_dir().unwrap();
        let mut before_entries: Vec<_> = fs::read_dir(&cwd)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().ends_with(".tmp"))
            .collect();
        before_entries.sort();
        #[cfg(unix)]
        let before_mode = fs::symlink_metadata(&cwd).unwrap().permissions().mode() & 0o777;

        let err = write_private_atomic(Path::new(""), b"secret").unwrap_err();
        assert!(
            matches!(
                err,
                SecretError::Io(ref io_err)
                    if io_err.kind() == io::ErrorKind::InvalidInput
                        && io_err.to_string().contains("empty")
            ),
            "expected InvalidInput for empty path, got: {err}"
        );

        let mut after_entries: Vec<_> = fs::read_dir(&cwd)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().ends_with(".tmp"))
            .collect();
        after_entries.sort();
        assert_eq!(after_entries, before_entries);
        #[cfg(unix)]
        {
            let after_mode = fs::symlink_metadata(&cwd).unwrap().permissions().mode() & 0o777;
            assert_eq!(after_mode, before_mode);
        }
    }

    #[test]
    fn refuses_bare_relative_filename_without_touching_cwd() {
        let cwd = std::env::current_dir().unwrap();
        let target = cwd.join("soclens-bare-relative-test.json");
        assert!(
            fs::symlink_metadata(&target).is_err(),
            "precondition: test target file must not already exist"
        );
        let mut before_entries: Vec<_> = fs::read_dir(&cwd)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().ends_with(".tmp"))
            .collect();
        before_entries.sort();
        #[cfg(unix)]
        let before_mode = fs::symlink_metadata(&cwd).unwrap().permissions().mode() & 0o777;

        let err =
            write_private_atomic(Path::new("soclens-bare-relative-test.json"), b"x").unwrap_err();
        assert!(
            matches!(
                err,
                SecretError::Io(ref io_err)
                    if io_err.kind() == io::ErrorKind::InvalidInput
                        && io_err.to_string().contains("explicit parent directory")
            ),
            "expected InvalidInput for bare relative filename, got: {err}"
        );
        assert!(
            !target.exists() && fs::symlink_metadata(&target).is_err(),
            "bare relative filename must not be created in cwd"
        );

        let mut after_entries: Vec<_> = fs::read_dir(&cwd)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().ends_with(".tmp"))
            .collect();
        after_entries.sort();
        assert_eq!(after_entries, before_entries);
        #[cfg(unix)]
        {
            let after_mode = fs::symlink_metadata(&cwd).unwrap().permissions().mode() & 0o777;
            assert_eq!(after_mode, before_mode);
        }
    }

    #[test]
    fn refuses_root_and_system_temp_dir() {
        let root_err = ensure_private_dir(Path::new("/")).unwrap_err();
        assert!(root_err.to_string().contains("root") || root_err.to_string().contains("temp"));
        let tmp_err = ensure_private_dir(&std::env::temp_dir()).unwrap_err();
        assert!(tmp_err.to_string().contains("root") || tmp_err.to_string().contains("temp"));
    }

    #[test]
    fn write_private_atomic_if_absent_preserves_concurrent_target_and_cleans_tmp() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("settings.json");

        // Fresh creation succeeds.
        assert!(write_private_atomic_if_absent(&target, b"first").unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"first");
        assert!(!write_private_atomic_if_absent(&target, b"second").unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"first");

        // Concurrent creation between pre-check and hard_link publish preserves winner.
        let raced = dir.path().join("raced.json");
        let raced_clone = raced.clone();
        let created = write_private_atomic_if_absent_with_hook(&raced, b"stale-roaming", || {
            fs::write(&raced_clone, b"newer-concurrent").unwrap();
        })
        .unwrap();
        assert!(
            !created,
            "concurrently created target must not be overwritten"
        );
        assert_eq!(fs::read(&raced).unwrap(), b"newer-concurrent");

        #[cfg(unix)]
        {
            let raced_link = dir.path().join("raced_dangling_link.json");
            let dangling_dst = dir.path().join("must_not_exist.json");
            let raced_link_clone = raced_link.clone();
            let dangling_dst_clone = dangling_dst.clone();
            let link_created =
                write_private_atomic_if_absent_with_hook(&raced_link, b"stale-roaming", || {
                    std::os::unix::fs::symlink(&dangling_dst_clone, &raced_link_clone).unwrap();
                })
                .unwrap();
            assert!(
                !link_created,
                "concurrently planted dangling symlink must not be followed"
            );
            assert!(fs::symlink_metadata(&raced_link)
                .unwrap()
                .file_type()
                .is_symlink());
            assert!(fs::symlink_metadata(&dangling_dst).is_err());
        }

        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }
}
