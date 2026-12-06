//! Restrictive filesystem permission helpers for local database files and directories.

use crate::StorageError;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

fn reject_symlink_or_non_dir(dir: &Path) -> Result<bool, StorageError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Refusing to use symlink as database directory",
                )
                .into());
            }
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Database directory path is not a directory",
                )
                .into());
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn reject_symlink_or_dir(path: &Path, label: &str) -> Result<bool, StorageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Refusing to access symlink as {label}"),
                )
                .into());
            }
            if meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Expected file for {label}, found directory"),
                )
                .into());
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Ensure a directory exists as a non-symlink with owner-only (`0700` on Unix) permissions.
pub fn ensure_private_dir(dir: &Path) -> Result<(), StorageError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let existed = reject_symlink_or_non_dir(dir)?;
    #[cfg(unix)]
    {
        use std::fs::DirBuilder;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        if !existed {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        let is_shared_root = dir == Path::new("/") || dir == std::env::temp_dir();
        if !is_shared_root {
            reject_symlink_or_non_dir(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    {
        if !existed {
            // On Windows, user-profile directories inherit restrictive user ACLs.
            fs::create_dir_all(dir)?;
        }
    }
    Ok(())
}

/// Create (if missing) and enforce owner-only (`0600` on Unix) permissions on a non-symlink database file.
pub fn ensure_private_file(path: &Path) -> Result<(), StorageError> {
    if path.as_os_str().is_empty() || path.as_os_str() == ":memory:" {
        return Ok(());
    }
    let _ = reject_symlink_or_dir(path, "database file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        let _ = reject_symlink_or_dir(path, "database file")?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)?;
    }
    Ok(())
}

/// Tighten permissions (`0600` on Unix) on an existing non-symlink file (e.g., `-wal`, `-shm`).
pub fn restrict_existing_file(path: &Path) -> Result<(), StorageError> {
    if !reject_symlink_or_dir(path, "database sidecar file")? {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Restrict permissions on a SQLite database file and any present WAL/SHM sidecar files.
pub fn restrict_sqlite_sidecars(db_path: &Path) -> Result<(), StorageError> {
    if db_path.as_os_str() == ":memory:" {
        return Ok(());
    }
    restrict_existing_file(db_path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        restrict_existing_file(&PathBuf::from(sidecar))?;
    }
    Ok(())
}
