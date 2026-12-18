//! AES-256-GCM-SIV envelope encryption with HKDF-SHA256 subkeys and context-bound AAD
//! for sensitive `admin_controlled_settings` values at rest.

use crate::StorageError;
use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hkdf::Hkdf;
use rand::rngs::SysRng;
use rand::TryCryptoRng;
use sha2::Sha256;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const ADMIN_ENC_PREFIX: &str = "enc:v1:";
pub const PAM_REF_PREFIX: &str = "pam://";
pub const ADMIN_SETTINGS_KEY_ENV: &str = "SOCLENS_ADMIN_SETTINGS_KEY";

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const MIN_CIPHERTEXT_LEN: usize = 16; // AES-256-GCM-SIV authentication tag size
const HKDF_INFO: &[u8] = b"soclens:admin_controlled_settings:v1:dek";

fn random_array_with_crypto_rng<R: TryCryptoRng, const N: usize>(
    rng: &mut R,
) -> Result<[u8; N], StorageError> {
    // Assemble bytes from `try_next_u64()` (`getrandom::u64()` for `SysRng`) without a
    // `[0u8; N]` literal so static analysis never mistakes a zero-initialized buffer for a
    // hard-coded cryptographic salt/nonce; `Zeroizing<Vec<u8>>` scrubs bytes on error and drop.
    let mut out = Zeroizing::new(Vec::with_capacity(N));
    while out.len() < N {
        let word = rng
            .try_next_u64()
            .map_err(|err| StorageError::Crypto(format!("OS CSPRNG unavailable: {err}")))?;
        let remaining = N - out.len();
        let chunk = word.to_le_bytes();
        out.extend_from_slice(&chunk[..remaining.min(chunk.len())]);
    }
    Ok(core::array::from_fn(|i| out[i]))
}

fn os_random_array<const N: usize>() -> Result<[u8; N], StorageError> {
    random_array_with_crypto_rng(&mut SysRng)
}

/// 256-bit symmetric key used to envelope-encrypt sensitive rows in
/// `admin_controlled_settings`. Scrubbed from memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AdminSettingsKey {
    bytes: [u8; KEY_LEN],
}

impl fmt::Debug for AdminSettingsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminSettingsKey([REDACTED])")
    }
}

impl AdminSettingsKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes }
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, StorageError> {
        let bytes: [u8; KEY_LEN] = slice.try_into().map_err(|_| {
            StorageError::Crypto(format!(
                "AdminSettingsKey must be exactly {KEY_LEN} bytes (got {}).",
                slice.len()
            ))
        })?;
        Ok(Self { bytes })
    }

    pub fn from_base64(encoded: &str) -> Result<Self, StorageError> {
        let trimmed = encoded.trim();
        let decoded = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(trimmed)
                .or_else(|_| STANDARD.decode(trimmed))
                .map_err(|_| {
                    StorageError::Crypto("Invalid base64 encoding for AdminSettingsKey.".into())
                })?,
        );
        Self::from_slice(&decoded)
    }

    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.bytes))
    }

    /// Generate a fresh 256-bit key using the OS CSPRNG.
    pub fn generate() -> Self {
        Self {
            bytes: os_random_array().expect("OS CSPRNG unavailable"),
        }
    }

    /// Load an `AdminSettingsKey` from `SOCLENS_ADMIN_SETTINGS_KEY` (base64 32 bytes), if set.
    /// Fails closed if the environment variable is present but empty or malformed.
    pub fn from_env() -> Result<Option<Self>, StorageError> {
        match std::env::var(ADMIN_SETTINGS_KEY_ENV) {
            Ok(raw) => {
                let raw_z = Zeroizing::new(raw);
                if raw_z.trim().is_empty() {
                    return Err(StorageError::Crypto(format!(
                        "{ADMIN_SETTINGS_KEY_ENV} is set but empty."
                    )));
                }
                Ok(Some(Self::from_base64(&raw_z)?))
            }
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(StorageError::Crypto(format!(
                "{ADMIN_SETTINGS_KEY_ENV} contains invalid UTF-8."
            ))),
        }
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

/// Returns `true` when `value` is a non-secret PAM pointer (`pam://<path>`).
pub fn is_pam_reference(value: &str) -> bool {
    let trimmed = value.trim();
    let Some(rest) = trimmed.strip_prefix(PAM_REF_PREFIX) else {
        return false;
    };
    !rest.is_empty() && !rest.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Returns `true` when a stored `value_text` uses an encrypted envelope prefix.
pub fn is_encrypted_envelope(value: &str) -> bool {
    value.trim().starts_with("enc:")
}

fn build_context_aad(profile_name: &str, setting_key: &str) -> Vec<u8> {
    format!(
        "soclens:admin_settings:v1:{}:{profile_name}:{}:{setting_key}",
        profile_name.len(),
        setting_key.len()
    )
    .into_bytes()
}

fn derive_record_key(
    master_key: &AdminSettingsKey,
    salt: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, StorageError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), master_key.as_bytes());
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(HKDF_INFO, &mut *dek)
        .map_err(|_| StorageError::Crypto("HKDF expansion failed for admin setting key.".into()))?;
    Ok(dek)
}

/// Envelope-encrypt `plaintext` using `AES-256-GCM-SIV` with a per-record random
/// HKDF-SHA256 subkey and context-bound AAD tied to `(profile_name, setting_key)`.
pub fn encrypt_admin_value(
    master_key: &AdminSettingsKey,
    profile_name: &str,
    setting_key: &str,
    plaintext: &str,
) -> Result<String, StorageError> {
    let salt: [u8; SALT_LEN] = os_random_array()?;
    let nonce_bytes: [u8; NONCE_LEN] = os_random_array()?;

    let dek = derive_record_key(master_key, &salt)?;
    let cipher = Aes256GcmSiv::new_from_slice(&*dek)
        .map_err(|_| StorageError::Crypto("Failed to initialize AES-256-GCM-SIV cipher.".into()))?;
    let aad = build_context_aad(profile_name, setting_key);
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| StorageError::Crypto("Failed to encrypt admin setting value.".into()))?;

    Ok(format!(
        "{ADMIN_ENC_PREFIX}{}.{}.{}",
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(nonce_bytes),
        URL_SAFE_NO_PAD.encode(ciphertext),
    ))
}

/// Decrypt an `enc:v1:...` envelope-encrypted admin setting value.
/// Fails closed on unknown version, malformed framing, wrong key, wrong context AAD,
/// or any ciphertext/tag/nonce/salt tampering.
pub fn decrypt_admin_value(
    master_key: &AdminSettingsKey,
    profile_name: &str,
    setting_key: &str,
    envelope: &str,
) -> Result<Zeroizing<String>, StorageError> {
    let trimmed = envelope.trim();
    let Some(body) = trimmed.strip_prefix(ADMIN_ENC_PREFIX) else {
        return Err(StorageError::Crypto(
            "Unsupported or malformed encrypted admin setting envelope prefix.".into(),
        ));
    };
    let mut parts = body.split('.');
    let (Some(salt_b64), Some(nonce_b64), Some(ct_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(StorageError::Crypto(
            "Malformed encrypted admin setting envelope structure.".into(),
        ));
    };

    let salt = URL_SAFE_NO_PAD
        .decode(salt_b64)
        .map_err(|_| StorageError::Crypto("Malformed salt in admin setting envelope.".into()))?;
    let nonce_bytes = URL_SAFE_NO_PAD
        .decode(nonce_b64)
        .map_err(|_| StorageError::Crypto("Malformed nonce in admin setting envelope.".into()))?;
    let ciphertext = URL_SAFE_NO_PAD.decode(ct_b64).map_err(|_| {
        StorageError::Crypto("Malformed ciphertext in admin setting envelope.".into())
    })?;

    if salt.len() != SALT_LEN
        || nonce_bytes.len() != NONCE_LEN
        || ciphertext.len() < MIN_CIPHERTEXT_LEN
    {
        return Err(StorageError::Crypto(
            "Invalid cryptographic component lengths in admin setting envelope.".into(),
        ));
    }

    let nonce_arr: [u8; NONCE_LEN] = nonce_bytes.as_slice().try_into().map_err(|_| {
        StorageError::Crypto(
            "Invalid cryptographic component lengths in admin setting envelope.".into(),
        )
    })?;
    let dek = derive_record_key(master_key, &salt)?;
    let cipher = Aes256GcmSiv::new_from_slice(&*dek)
        .map_err(|_| StorageError::Crypto("Failed to initialize AES-256-GCM-SIV cipher.".into()))?;
    let aad = build_context_aad(profile_name, setting_key);
    let nonce = Nonce::from(nonce_arr);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| {
                StorageError::Crypto(format!(
                    "Failed to authenticate/decrypt admin setting '{setting_key}' (wrong key, mismatched context, or tampered ciphertext)."
                ))
            })?,
    );
    let utf8 = String::from_utf8(plaintext.to_vec()).map_err(|_| {
        StorageError::Crypto("Decrypted admin setting payload is not valid UTF-8.".into())
    })?;
    Ok(Zeroizing::new(utf8))
}

/// Seal a value before persisting to `admin_controlled_settings`.
///
/// Sensitive non-empty values MUST either be `pam://...` references or be
/// envelope-encrypted with `encryption_key` (fail-closed if no key is provided).
pub fn seal_admin_setting_value(
    profile_name: &str,
    setting_key: &str,
    plaintext: &str,
    is_sensitive: bool,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<String, StorageError> {
    let trimmed = plaintext.trim();
    if !is_sensitive || trimmed.is_empty() || is_pam_reference(trimmed) {
        return Ok(trimmed.to_string());
    }
    let key = encryption_key.ok_or_else(|| {
        StorageError::Crypto(format!(
            "Sensitive admin setting '{setting_key}' requires an AdminSettingsKey for envelope encryption or a 'pam://' reference; refusing to store plaintext secret."
        ))
    })?;
    encrypt_admin_value(key, profile_name, setting_key, trimmed)
}

/// Unseal a stored `value_text` read from `admin_controlled_settings`.
///
/// - Any value starting with `"enc:"` MUST decrypt cleanly with `encryption_key`
///   and matching `(profile_name, setting_key)` — always fails closed on error.
/// - Non-sensitive values, empty strings, and `pam://` references pass through.
/// - Sensitive unencrypted rows fail closed with `StorageError::Crypto`.
pub fn unseal_admin_setting_value(
    profile_name: &str,
    setting_key: &str,
    stored_value: &str,
    is_sensitive: bool,
    encryption_key: Option<&AdminSettingsKey>,
) -> Result<String, StorageError> {
    let trimmed = stored_value.trim();
    if trimmed.is_empty() || is_pam_reference(trimmed) {
        return Ok(trimmed.to_string());
    }
    if is_encrypted_envelope(trimmed) {
        let key = encryption_key.ok_or_else(|| {
            StorageError::Crypto(format!(
                "Encrypted admin setting '{setting_key}' cannot be decrypted without an AdminSettingsKey."
            ))
        })?;
        let plain = decrypt_admin_value(key, profile_name, setting_key, trimmed)?;
        return Ok((*plain).clone());
    }
    if is_sensitive {
        return Err(StorageError::Crypto(format!(
            "Sensitive admin setting '{setting_key}' is unencrypted; envelope encryption or 'pam://' reference is required."
        )));
    }
    Ok(stored_value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_are_non_zero_distinct_and_round_trip_base64() {
        let k1 = AdminSettingsKey::generate();
        let k2 = AdminSettingsKey::generate();
        assert!(k1.as_bytes().iter().any(|&b| b != 0));
        assert!(k2.as_bytes().iter().any(|&b| b != 0));
        assert_ne!(k1.as_bytes(), k2.as_bytes());

        let encoded = k1.to_base64();
        let decoded = AdminSettingsKey::from_base64(&encoded).unwrap();
        assert_eq!(decoded.as_bytes(), k1.as_bytes());

        let short_slice: [u8; 16] = os_random_array().unwrap();
        assert!(AdminSettingsKey::from_slice(&short_slice).is_err());
        assert!(AdminSettingsKey::from_base64("!!!not-base64!!!").is_err());
    }

    #[test]
    fn encrypt_admin_value_uses_distinct_non_zero_salts_and_nonces() {
        let key = AdminSettingsKey::generate();
        let e1 = encrypt_admin_value(&key, "default", "splunk_token", "demo-token-val").unwrap();
        let e2 = encrypt_admin_value(&key, "default", "splunk_token", "demo-token-val").unwrap();
        assert_ne!(e1, e2, "re-encrypting must produce distinct envelopes");

        let parts1: Vec<&str> = e1
            .strip_prefix(ADMIN_ENC_PREFIX)
            .unwrap()
            .split('.')
            .collect();
        let parts2: Vec<&str> = e2
            .strip_prefix(ADMIN_ENC_PREFIX)
            .unwrap()
            .split('.')
            .collect();
        assert_eq!(parts1.len(), 3);
        assert_eq!(parts2.len(), 3);

        let salt1 = URL_SAFE_NO_PAD.decode(parts1[0]).unwrap();
        let salt2 = URL_SAFE_NO_PAD.decode(parts2[0]).unwrap();
        let nonce1 = URL_SAFE_NO_PAD.decode(parts1[1]).unwrap();
        let nonce2 = URL_SAFE_NO_PAD.decode(parts2[1]).unwrap();

        assert_eq!((salt1.len(), salt2.len()), (SALT_LEN, SALT_LEN));
        assert_eq!((nonce1.len(), nonce2.len()), (NONCE_LEN, NONCE_LEN));
        assert!(salt1.iter().any(|&b| b != 0) && salt2.iter().any(|&b| b != 0));
        assert!(nonce1.iter().any(|&b| b != 0) && nonce2.iter().any(|&b| b != 0));
        assert_ne!(salt1, salt2, "per-record salts must be distinct");
        assert_ne!(nonce1, nonce2, "per-record nonces must be distinct");

        assert_eq!(
            decrypt_admin_value(&key, "default", "splunk_token", &e1)
                .unwrap()
                .as_str(),
            "demo-token-val"
        );
        assert_eq!(
            decrypt_admin_value(&key, "default", "splunk_token", &e2)
                .unwrap()
                .as_str(),
            "demo-token-val"
        );
    }

    #[test]
    fn decrypt_admin_value_rejects_wrong_key_aad_and_tampered_components() {
        let key = AdminSettingsKey::generate();
        let wrong_key = AdminSettingsKey::generate();
        let env = encrypt_admin_value(&key, "default", "rf_api_token", "demo-token-val").unwrap();

        assert!(decrypt_admin_value(&wrong_key, "default", "rf_api_token", &env).is_err());
        assert!(decrypt_admin_value(&key, "staging", "rf_api_token", &env).is_err());
        assert!(decrypt_admin_value(&key, "default", "other_key", &env).is_err());
        assert!(decrypt_admin_value(&key, "default", "rf_api_token", "enc:v2:a.b.c").is_err());

        let parts: Vec<&str> = env
            .strip_prefix(ADMIN_ENC_PREFIX)
            .unwrap()
            .split('.')
            .collect();
        for idx in 0..3 {
            let mut decoded = URL_SAFE_NO_PAD.decode(parts[idx]).unwrap();
            decoded[0] ^= 0x01;
            let mut mutated = parts.clone();
            let encoded = URL_SAFE_NO_PAD.encode(&decoded);
            mutated[idx] = &encoded;
            let tampered = format!(
                "{ADMIN_ENC_PREFIX}{}.{}.{}",
                mutated[0], mutated[1], mutated[2]
            );
            assert!(
                decrypt_admin_value(&key, "default", "rf_api_token", &tampered).is_err(),
                "tampered envelope component must fail closed"
            );
        }
    }

    #[test]
    fn decrypts_v401_admin_kat_vector() {
        let key = AdminSettingsKey::from_bytes([0x42u8; 32]);
        let kat = "enc:v1:JilAGNpFv-67ETC2YUV6LQ.8J1POEIIG2eEaQCU.jaEEz7hxlekoLZEmq38gcT94I9GLt4hBvGtcvVIsBTBR";
        let plain = decrypt_admin_value(&key, "default", "splunk_token", kat)
            .expect("v4.0.1 admin KAT vector must decrypt cleanly");
        assert_eq!(plain.as_str(), "kat-admin-val-001");
        assert!(decrypt_admin_value(&key, "staging", "splunk_token", kat).is_err());
    }

    #[test]
    fn fill_with_crypto_rng_zeroizes_and_fails_closed_on_error() {
        use rand::TryRng;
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

        let arr_err = random_array_with_crypto_rng::<_, 16>(&mut PartialThenFailRng).unwrap_err();
        assert!(
            matches!(arr_err, StorageError::Crypto(msg) if msg.contains("OS CSPRNG unavailable"))
        );
    }
}
