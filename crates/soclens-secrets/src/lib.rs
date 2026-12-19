//! Local OS keyring + Argon2id/HKDF-SHA512/AES-256-GCM-SIV encrypted vault
//! and outbound enterprise PAM secret store hydration (HashiCorp Vault,
//! 1Password Connect, Bitwarden, Delinea Secret Server, Akeyless).

pub mod fs_secure;
pub mod http;
pub mod keybag;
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

fn fill_with_crypto_rng<R: rand::TryCryptoRng>(
    rng: &mut R,
    buf: &mut [u8],
) -> Result<(), SecretError> {
    use zeroize::Zeroize;
    if let Err(err) = rng.try_fill_bytes(buf) {
        buf.zeroize();
        return Err(SecretError::Crypto(format!("OS CSPRNG unavailable: {err}")));
    }
    Ok(())
}

/// Fill `buf` from the OS CSPRNG (`SysRng`), zeroizing `buf` and failing closed on error.
pub(crate) fn fill_os_random(buf: &mut [u8]) -> Result<(), SecretError> {
    fill_with_crypto_rng(&mut rand::rngs::SysRng, buf)
}

fn random_array_with_crypto_rng<R: rand::TryCryptoRng, const N: usize>(
    rng: &mut R,
) -> Result<[u8; N], SecretError> {
    // Assemble bytes from `try_next_u64()` (`getrandom::u64()` for `SysRng`) without a
    // `[0u8; N]` literal so static analysis never mistakes a zero-initialized buffer for a
    // hard-coded cryptographic salt/nonce; `Zeroizing<Vec<u8>>` scrubs bytes on error and drop.
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(N));
    while out.len() < N {
        let word = rng
            .try_next_u64()
            .map_err(|err| SecretError::Crypto(format!("OS CSPRNG unavailable: {err}")))?;
        let remaining = N - out.len();
        let chunk = word.to_le_bytes();
        out.extend_from_slice(&chunk[..remaining.min(chunk.len())]);
    }
    Ok(core::array::from_fn(|i| out[i]))
}

/// Generate a fixed-size array from the OS CSPRNG, failing closed on error.
pub(crate) fn os_random_array<const N: usize>() -> Result<[u8; N], SecretError> {
    random_array_with_crypto_rng(&mut rand::rngs::SysRng)
}

/// Generate a zeroizing fixed-size key array directly from the OS CSPRNG.
pub(crate) fn os_random_zeroizing<const N: usize>(
) -> Result<zeroize::Zeroizing<[u8; N]>, SecretError> {
    os_random_array::<N>().map(zeroize::Zeroizing::new)
}

#[cfg(test)]
mod csprng_tests {
    use super::*;
    use rand::{TryCryptoRng, TryRng};

    struct PartialThenFailRng;
    impl TryRng for PartialThenFailRng {
        type Error = std::io::Error;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(std::io::Error::other("simulated entropy failure"))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(std::io::Error::other("simulated entropy failure"))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.fill(0xA5);
            Err(std::io::Error::other("simulated entropy failure"))
        }
    }
    impl TryCryptoRng for PartialThenFailRng {}

    #[test]
    fn fill_with_crypto_rng_zeroizes_and_fails_closed_on_error() {
        let mut buf = [0xFFu8; 32];
        let err = fill_with_crypto_rng(&mut PartialThenFailRng, &mut buf).unwrap_err();
        assert!(matches!(err, SecretError::Crypto(msg) if msg.contains("OS CSPRNG unavailable")));
        assert_eq!(buf, [0u8; 32]);

        let arr_err = random_array_with_crypto_rng::<_, 16>(&mut PartialThenFailRng).unwrap_err();
        assert!(
            matches!(arr_err, SecretError::Crypto(msg) if msg.contains("OS CSPRNG unavailable"))
        );
    }
}
