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

/// Ensure `dir` exists as a non-symlink directory with owner-only (`0700` on Unix) permissions.
/// When `reject_shared_root` is `true`, refuses `/` and `std::env::temp_dir()`.
pub fn ensure_private_dir(dir: &std::path::Path, reject_shared_root: bool) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let is_shared_root = dir == std::path::Path::new("/") || dir == std::env::temp_dir();
    if reject_shared_root && is_shared_root {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to set private permissions on root or system temp directory",
        ));
    }

    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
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
