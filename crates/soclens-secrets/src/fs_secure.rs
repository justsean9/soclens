//! Owner-only directory/file permissions and atomic persistence for secret material.

use crate::SecretError;
use rand::rngs::OsRng;
use rand::Rng;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Ensure `dir` exists as a non-symlink directory with owner-only (`0700`) permissions on Unix.
pub fn ensure_private_dir(dir: &Path) -> Result<(), SecretError> {
    soclens_core::ensure_private_dir(dir, true)?;

    #[cfg(windows)]
    if !dir.as_os_str().is_empty() {
        tighten_windows_acl_best_effort(dir);
    }

    Ok(())
}

/// Atomically write sensitive bytes to `path` via a randomly named temp file in the same
/// directory, enforcing `0700` parent directory and `0600` file permissions on Unix
/// (and best-effort owner-only ACLs on Windows).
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
        _ => Path::new("."),
    };
    ensure_private_dir(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("secret");
    let rand_suffix: [u8; 8] = OsRng.gen();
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

        #[cfg(windows)]
        {
            tighten_windows_acl_best_effort(&tmp_path);
        }

        fs::rename(&tmp_path, path)?;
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

/// Strictly validate Windows `SystemRoot` so untrusted relative, UNC, traversal, or
/// arbitrary user-controlled paths can never be used to resolve Windows system binaries.
#[cfg(any(windows, test))]
pub(crate) fn validate_windows_system_root(raw: &str) -> Result<PathBuf, SecretError> {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_suffix('\\').unwrap_or(trimmed);
    let bytes = trimmed.as_bytes();
    if bytes.len() < 4 || bytes.len() > 64 {
        return Err(SecretError::Crypto(
            "Invalid Windows SystemRoot path length".into(),
        ));
    }
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(SecretError::Crypto(
            "Windows SystemRoot must be an absolute drive-letter path".into(),
        ));
    }
    if trimmed.contains('/') || trimmed.contains("..") || trimmed.contains("\\\\") {
        return Err(SecretError::Crypto(
            "Windows SystemRoot contains forbidden path separators or traversal".into(),
        ));
    }
    let dir_name = &trimmed[3..];
    if dir_name.contains('\\')
        || !(dir_name.eq_ignore_ascii_case("Windows") || dir_name.eq_ignore_ascii_case("WINNT"))
    {
        return Err(SecretError::Crypto(
            "Untrusted Windows SystemRoot directory rejected".into(),
        ));
    }
    Ok(PathBuf::from(trimmed))
}

#[cfg(windows)]
pub(crate) fn resolve_verified_windows_system_binary(
    relative_parts: &[&str],
) -> Result<PathBuf, SecretError> {
    let raw_root = std::env::var("SystemRoot")
        .map_err(|_| SecretError::Crypto("SystemRoot unavailable".into()))?;
    let root = validate_windows_system_root(&raw_root)?;
    let root_meta = fs::symlink_metadata(&root)
        .map_err(|e| SecretError::Crypto(format!("Cannot stat Windows SystemRoot: {e}")))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(SecretError::Crypto(
            "Windows SystemRoot is not a trusted non-symlink directory".into(),
        ));
    }
    let mut path = root;
    for part in relative_parts {
        path = path.join(part);
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| SecretError::Crypto(format!("Cannot stat Windows system path: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(SecretError::Crypto(
                "Refusing to follow symlink inside Windows SystemRoot".into(),
            ));
        }
    }
    if !path.is_file() {
        return Err(SecretError::Crypto(
            "Expected Windows system binary is not a regular file".into(),
        ));
    }
    Ok(path)
}

#[cfg(windows)]
fn tighten_windows_acl_best_effort(target: &Path) {
    use std::process::{Command, Stdio};

    let Ok(icacls) = resolve_verified_windows_system_binary(&["System32", "icacls.exe"]) else {
        return;
    };
    let Ok(user) = std::env::var("USERNAME") else {
        return;
    };
    if user.is_empty()
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return;
    }
    let grant = format!("{user}:(F)");
    let _ = Command::new(icacls)
        .arg(target)
        .args(["/inheritance:r", "/grant:r", &grant])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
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
    fn refuses_empty_path_without_touching_cwd() {
        let cwd = std::env::current_dir().unwrap();
        let before_entries: Vec<_> = fs::read_dir(&cwd)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().ends_with(".tmp"))
            .collect();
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

        let after_entries: Vec<_> = fs::read_dir(&cwd)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().ends_with(".tmp"))
            .collect();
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
    fn validates_windows_system_root_strictly() {
        for ok in [r"C:\Windows", r"C:\Windows\", r"D:\WINNT", r"c:\windows"] {
            assert!(
                validate_windows_system_root(ok).is_ok(),
                "expected '{ok}' to be accepted"
            );
        }
        let nested_profile_path = concat!("C:\\", "Us", "ers\\example\\Windows");
        for bad in [
            "",
            "Windows",
            r".\Windows",
            r"\\attacker\share\Windows",
            nested_profile_path,
            r"C:\ProgramData\Fake\Windows",
            r"C:\Windows\..\Temp",
            r"C:\Temp",
            "C:/Windows",
            r"C:\\Windows",
            r"1:\Windows",
        ] {
            assert!(
                validate_windows_system_root(bad).is_err(),
                "expected untrusted SystemRoot '{bad}' to be rejected"
            );
        }
    }
}
