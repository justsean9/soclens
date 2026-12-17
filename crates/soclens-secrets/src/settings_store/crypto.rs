//! AEAD envelope operations, canonical JSON AAD serialization, and bounded Argon2id KDF.

use super::keystore::{
    fetch_kek_from_local_keyfile, validate_key_id, validate_pinned_keystore_identity,
    KeystoreProvider,
};
use super::{CIPHER_GCM, CIPHER_GCM_SIV, ENCRYPTED_SETTINGS_FORMAT};
use crate::SecretError;
use aes_gcm::aead::Aead as _;
use aes_gcm::Aes256Gcm;
use aes_gcm_siv::aead::{KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::rngs::OsRng;
use rand::Rng;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use zeroize::Zeroizing;

pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 131_072;
pub const DEFAULT_ARGON2_TIME_COST: u32 = 4;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 4;

pub const MIN_ARGON2_MEMORY_KIB: u64 = 8_192;
pub const MAX_ARGON2_MEMORY_KIB: u64 = 262_144;
pub const MIN_ARGON2_TIME_COST: u64 = 2;
pub const MAX_ARGON2_TIME_COST: u64 = 10;
pub const MIN_ARGON2_PARALLELISM: u64 = 1;
pub const MAX_ARGON2_PARALLELISM: u64 = 8;
pub const REQUIRED_ARGON2_DKLEN: u64 = 32;
pub const MIN_ARGON2_SALT_LEN: usize = 16;
pub const MAX_ARGON2_SALT_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ValidatedArgon2Params {
    pub memory_cost: u32,
    pub time_cost: u32,
    pub parallelism: u32,
    pub dklen: usize,
}

/// Canonical JSON matching Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"))`.
pub(crate) fn canonical_json_bytes(val: &Value) -> Result<Vec<u8>, SecretError> {
    let sorted = sort_json_value(val);
    let text = serde_json::to_string(&sorted).map_err(|e| SecretError::Crypto(e.to_string()))?;
    Ok(text.into_bytes())
}

fn sort_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut btree = BTreeMap::new();
            for (k, v) in map {
                btree.insert(k.clone(), sort_json_value(v));
            }
            let mut out = Map::new();
            for (k, v) in btree {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

pub(crate) fn aead_decrypt(
    cipher_name: &str,
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    if key.len() != 32 || nonce.len() != 12 {
        return Err(SecretError::Crypto(
            "Invalid AEAD key or nonce length".into(),
        ));
    }
    let nonce_arr: [u8; 12] = nonce
        .try_into()
        .map_err(|_| SecretError::Crypto("Invalid AEAD key or nonce length".into()))?;
    if ciphertext.len() < 16 {
        return Err(SecretError::LockedOrInvalidKey);
    }
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    let decrypted = match cipher_name {
        CIPHER_GCM_SIV => {
            let cipher = Aes256GcmSiv::new_from_slice(key)
                .map_err(|e| SecretError::Crypto(e.to_string()))?;
            cipher
                .decrypt(&Nonce::from(nonce_arr), payload)
                .map_err(|_| SecretError::LockedOrInvalidKey)?
        }
        CIPHER_GCM => {
            let cipher =
                Aes256Gcm::new_from_slice(key).map_err(|e| SecretError::Crypto(e.to_string()))?;
            cipher
                .decrypt(&aes_gcm::Nonce::from(nonce_arr), payload)
                .map_err(|_| SecretError::LockedOrInvalidKey)?
        }
        other => return Err(SecretError::Crypto(format!("Unsupported cipher: {other}"))),
    };
    Ok(Zeroizing::new(decrypted))
}

pub(crate) fn aead_encrypt_siv(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, SecretError> {
    if key.len() != 32 || nonce.len() != 12 {
        return Err(SecretError::Crypto(
            "Invalid AEAD key or nonce length".into(),
        ));
    }
    let nonce_arr: [u8; 12] = nonce
        .try_into()
        .map_err(|_| SecretError::Crypto("Invalid AEAD key or nonce length".into()))?;
    let cipher =
        Aes256GcmSiv::new_from_slice(key).map_err(|e| SecretError::Crypto(e.to_string()))?;
    cipher
        .encrypt(
            &Nonce::from(nonce_arr),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| SecretError::Crypto(e.to_string()))
}

pub(crate) fn validate_argon2_params(
    memory_cost: u64,
    time_cost: u64,
    parallelism: u64,
    dklen: u64,
    salt_len: usize,
) -> Result<ValidatedArgon2Params, SecretError> {
    if !(MIN_ARGON2_MEMORY_KIB..=MAX_ARGON2_MEMORY_KIB).contains(&memory_cost) {
        return Err(SecretError::Crypto(format!(
            "Argon2id memory_cost {memory_cost} KiB out of allowed bounds ({MIN_ARGON2_MEMORY_KIB}..={MAX_ARGON2_MEMORY_KIB})"
        )));
    }
    if !(MIN_ARGON2_TIME_COST..=MAX_ARGON2_TIME_COST).contains(&time_cost) {
        return Err(SecretError::Crypto(format!(
            "Argon2id time_cost {time_cost} out of allowed bounds ({MIN_ARGON2_TIME_COST}..={MAX_ARGON2_TIME_COST})"
        )));
    }
    if !(MIN_ARGON2_PARALLELISM..=MAX_ARGON2_PARALLELISM).contains(&parallelism) {
        return Err(SecretError::Crypto(format!(
            "Argon2id parallelism {parallelism} out of allowed bounds ({MIN_ARGON2_PARALLELISM}..={MAX_ARGON2_PARALLELISM})"
        )));
    }
    if dklen != REQUIRED_ARGON2_DKLEN {
        return Err(SecretError::Crypto(format!(
            "Argon2id dklen {dklen} invalid (expected {REQUIRED_ARGON2_DKLEN})"
        )));
    }
    if !(MIN_ARGON2_SALT_LEN..=MAX_ARGON2_SALT_LEN).contains(&salt_len) {
        return Err(SecretError::Crypto(format!(
            "Argon2id salt length {salt_len} out of allowed bounds ({MIN_ARGON2_SALT_LEN}..={MAX_ARGON2_SALT_LEN})"
        )));
    }
    Ok(ValidatedArgon2Params {
        memory_cost: memory_cost as u32,
        time_cost: time_cost as u32,
        parallelism: parallelism as u32,
        dklen: dklen as usize,
    })
}

pub(crate) fn derive_argon2id_kek(
    passphrase: &str,
    salt: &[u8],
    validated: ValidatedArgon2Params,
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    let params = Params::new(
        validated.memory_cost,
        validated.time_cost,
        validated.parallelism,
        Some(validated.dklen),
    )
    .map_err(|e| SecretError::Crypto(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new(vec![0u8; validated.dklen]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut_slice())
        .map_err(|e| SecretError::Crypto(e.to_string()))?;
    Ok(out)
}

pub(crate) fn wrap_dek_with_kek(
    dek: &[u8],
    kek: &[u8],
    meta_fields: &Map<String, Value>,
) -> Result<([u8; 12], Vec<u8>), SecretError> {
    let mut meta = Map::new();
    meta.insert("purpose".into(), Value::String("dek-wrap".into()));
    meta.insert(
        "format".into(),
        Value::String(ENCRYPTED_SETTINGS_FORMAT.into()),
    );
    for (k, v) in meta_fields {
        meta.insert(k.clone(), v.clone());
    }
    let aad = canonical_json_bytes(&Value::Object(meta))?;
    let wrap_nonce: [u8; 12] = OsRng.gen();
    let wrapped = aead_encrypt_siv(kek, &wrap_nonce, dek, &aad)?;
    Ok((wrap_nonce, wrapped))
}

fn parse_optional_u64_param(
    kp: &Map<String, Value>,
    field: &str,
    default_val: u64,
) -> Result<u64, SecretError> {
    match kp.get(field) {
        None => Ok(default_val),
        Some(val) => val.as_u64().ok_or_else(|| {
            SecretError::Crypto(format!(
                "Invalid Argon2id parameter '{field}': expected unsigned integer"
            ))
        }),
    }
}

pub(crate) fn unwrap_dek(
    kp: &Map<String, Value>,
    keyfile_path: &Path,
    passphrase: Option<&str>,
    provider: &dyn KeystoreProvider,
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    let kp_type = kp.get("type").and_then(Value::as_str).unwrap_or("");

    let has_wrap_cipher = kp.contains_key("wrap_cipher");
    let wrap_cipher = kp
        .get("wrap_cipher")
        .and_then(Value::as_str)
        .unwrap_or(CIPHER_GCM);
    if wrap_cipher != CIPHER_GCM_SIV && wrap_cipher != CIPHER_GCM {
        return Err(SecretError::Crypto(format!(
            "Unsupported wrap cipher: {wrap_cipher}"
        )));
    }

    let wrap_nonce = STANDARD
        .decode(kp.get("wrap_nonce").and_then(Value::as_str).unwrap_or(""))
        .map_err(|_| SecretError::LockedOrInvalidKey)?;
    if wrap_nonce.len() != 12 {
        return Err(SecretError::Crypto("Invalid wrap_nonce length".into()));
    }
    let wrapped_dek = STANDARD
        .decode(kp.get("wrapped_dek").and_then(Value::as_str).unwrap_or(""))
        .map_err(|_| SecretError::LockedOrInvalidKey)?;
    if wrapped_dek.len() < 16 {
        return Err(SecretError::LockedOrInvalidKey);
    }

    let mut meta = Map::new();
    meta.insert("purpose".into(), Value::String("dek-wrap".into()));
    meta.insert(
        "format".into(),
        Value::String(ENCRYPTED_SETTINGS_FORMAT.into()),
    );
    meta.insert("type".into(), Value::String(kp_type.into()));
    if has_wrap_cipher {
        meta.insert("wrap_cipher".into(), Value::String(wrap_cipher.into()));
    }

    let kek: Zeroizing<Vec<u8>> = match kp_type {
        "local_keyfile" => {
            let key_id = kp.get("key_id").and_then(Value::as_str).unwrap_or("");
            let valid_id = validate_key_id(key_id)?;
            meta.insert("key_id".into(), Value::String(valid_id.into()));
            fetch_kek_from_local_keyfile(keyfile_path, valid_id)?
        }
        "macos_keychain" | "linux_secret_service" | "windows_credential_manager" | "os_keyring" => {
            let (pinned_service, pinned_account) = validate_pinned_keystore_identity(kp)?;
            meta.insert("service".into(), Value::String(pinned_service.into()));
            meta.insert("account".into(), Value::String(pinned_account.into()));
            provider.fetch_kek(pinned_service, pinned_account)?
        }
        "argon2id_passphrase" => {
            if let Some(kdf) = kp.get("kdf").and_then(Value::as_str) {
                if kdf != "argon2id" {
                    return Err(SecretError::Crypto(format!("Unsupported KDF: {kdf}")));
                }
            }
            let salt_b64 = kp.get("salt").and_then(Value::as_str).unwrap_or("");
            let salt = STANDARD
                .decode(salt_b64)
                .map_err(|_| SecretError::LockedOrInvalidKey)?;
            let time_cost =
                parse_optional_u64_param(kp, "time_cost", DEFAULT_ARGON2_TIME_COST as u64)?;
            let memory_cost =
                parse_optional_u64_param(kp, "memory_cost", DEFAULT_ARGON2_MEMORY_KIB as u64)?;
            let parallelism =
                parse_optional_u64_param(kp, "parallelism", DEFAULT_ARGON2_PARALLELISM as u64)?;
            let dklen = parse_optional_u64_param(kp, "dklen", REQUIRED_ARGON2_DKLEN)?;

            // Enforce parameter bounds BEFORE running KDF or prompting/reading secrets.
            let validated =
                validate_argon2_params(memory_cost, time_cost, parallelism, dklen, salt.len())?;

            let env_pw = std::env::var("SOCLENS_SETTINGS_PASSPHRASE")
                .ok()
                .map(Zeroizing::new);
            let pw = passphrase
                .or(env_pw.as_deref().map(String::as_str))
                .filter(|s| !s.is_empty())
                .ok_or(SecretError::LockedOrInvalidKey)?;

            meta.insert("kdf".into(), Value::String("argon2id".into()));
            meta.insert("salt".into(), Value::String(salt_b64.into()));
            meta.insert(
                "time_cost".into(),
                Value::Number(validated.time_cost.into()),
            );
            meta.insert(
                "memory_cost".into(),
                Value::Number(validated.memory_cost.into()),
            );
            meta.insert(
                "parallelism".into(),
                Value::Number(validated.parallelism.into()),
            );
            meta.insert(
                "dklen".into(),
                Value::Number((validated.dklen as u64).into()),
            );
            derive_argon2id_kek(pw, &salt, validated)?
        }
        other => {
            return Err(SecretError::Crypto(format!(
                "Unsupported key_protection type: {other}"
            )));
        }
    };

    let aad = canonical_json_bytes(&Value::Object(meta))?;
    let dek = aead_decrypt(wrap_cipher, kek.as_slice(), &wrap_nonce, &wrapped_dek, &aad)?;
    if dek.len() != 32 {
        return Err(SecretError::Crypto(
            "Unwrapped settings DEK has unexpected length".into(),
        ));
    }
    Ok(dek)
}
