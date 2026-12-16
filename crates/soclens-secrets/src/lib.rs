//! Local OS keyring + Argon2id/HKDF-SHA512/AES-256-GCM-SIV encrypted vault
//! and outbound enterprise PAM secret store hydration (HashiCorp Vault,
//! 1Password Connect, Bitwarden, Delinea Secret Server, Akeyless).

pub mod fs_secure;
pub mod http;
pub mod local_vault;
pub mod os_auth;
pub mod pam;
pub mod pam_akeyless;
#[cfg(test)]
mod pam_tests;
pub mod role_passwords;
pub mod settings_store;

pub use os_auth::{
    NativeOsAuthenticator, OsAuthAvailability, OsAuthError, OsAuthMethod, OsAuthenticator,
    StaticOsAuthenticator,
};
pub use role_passwords::{
    hash_role_password, verify_role_password, MAX_ROLE_PASSWORD_LEN, MIN_ROLE_PASSWORD_LEN,
};
pub use settings_store::{
    inspect_settings_protection_mode, save_settings_with_passphrase_async, SettingsProtectionMode,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("Vault locked or invalid passphrase")]
    LockedOrInvalidKey,
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("HTTP/PAM error: {0}")]
    Http(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
