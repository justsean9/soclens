//! Local OS keyring + Argon2id/HKDF-SHA512/AES-256-GCM-SIV encrypted vault
//! and outbound enterprise PAM secret store hydration (HashiCorp Vault,
//! 1Password Connect, Bitwarden, Delinea Secret Server, Akeyless).

pub mod fs_secure;
pub mod http;
pub mod legacy_settings;
pub mod local_vault;
pub mod pam;
pub mod pam_akeyless;
#[cfg(test)]
mod pam_tests;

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
