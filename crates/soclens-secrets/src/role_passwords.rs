//! Argon2id PHC hashing and constant-time verification for SOCLens role elevation
//! passwords (`tier2`, `admin`).

use crate::settings_store::crypto::{
    derive_argon2id_kek, validate_argon2_params, DEFAULT_ARGON2_MEMORY_KIB,
    DEFAULT_ARGON2_PARALLELISM, DEFAULT_ARGON2_TIME_COST, REQUIRED_ARGON2_DKLEN,
};
use crate::SecretError;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::PasswordHasher;
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MIN_ROLE_PASSWORD_LEN: usize = 12;
pub const MAX_ROLE_PASSWORD_LEN: usize = 256;

/// Hash a role elevation password using Argon2id (`v=19`, `m=131072`, `t=4`, `p=4`, 16-byte CSPRNG salt).
pub fn hash_role_password(password: &str) -> Result<String, SecretError> {
    if password.chars().count() < MIN_ROLE_PASSWORD_LEN {
        return Err(SecretError::Crypto(format!(
            "Role password must be at least {MIN_ROLE_PASSWORD_LEN} characters"
        )));
    }
    if password.len() > MAX_ROLE_PASSWORD_LEN {
        return Err(SecretError::Crypto(format!(
            "Role password must be at most {MAX_ROLE_PASSWORD_LEN} bytes"
        )));
    }

    let mut salt_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut salt_bytes);

    let params = Params::new(
        DEFAULT_ARGON2_MEMORY_KIB,
        DEFAULT_ARGON2_TIME_COST,
        DEFAULT_ARGON2_PARALLELISM,
        Some(REQUIRED_ARGON2_DKLEN as usize),
    )
    .map_err(|e| SecretError::Crypto(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let phc = argon
        .hash_password_with_salt(password.as_bytes(), &salt_bytes)
        .map_err(|e| SecretError::Crypto(e.to_string()))?;
    Ok(phc.to_string())
}

fn parse_phc_u64_param(phc: &PasswordHash, name: &str) -> Result<u64, SecretError> {
    let val = phc
        .params
        .get(name)
        .ok_or_else(|| SecretError::Crypto(format!("Missing Argon2id PHC parameter '{name}'")))?;
    let parsed = val.decimal().map_err(|e| {
        SecretError::Crypto(format!("Invalid Argon2id PHC parameter '{name}': {e}"))
    })?;
    Ok(u64::from(parsed))
}

/// Verify a candidate role password against an Argon2id PHC hash in constant time.
/// Validates `m`, `t`, `p`, `dklen`, and `salt_len` via [`validate_argon2_params`]
/// BEFORE executing Argon2id.
pub fn verify_role_password(password: &str, phc_hash: &str) -> Result<bool, SecretError> {
    let parsed = PasswordHash::new(phc_hash)
        .map_err(|e| SecretError::Crypto(format!("Invalid PHC hash: {e}")))?;

    if parsed.algorithm.as_str() != "argon2id" {
        return Err(SecretError::Crypto(format!(
            "Unsupported password hash algorithm: {}",
            parsed.algorithm
        )));
    }
    let Some(version) = parsed.version else {
        return Err(SecretError::Crypto(
            "Missing Argon2id version in PHC hash".into(),
        ));
    };
    if version != Version::V0x13 as u32 {
        return Err(SecretError::Crypto(format!(
            "Unsupported Argon2id version: {version}"
        )));
    }

    let memory_cost = parse_phc_u64_param(&parsed, "m")?;
    let time_cost = parse_phc_u64_param(&parsed, "t")?;
    let parallelism = parse_phc_u64_param(&parsed, "p")?;

    let salt = parsed
        .salt
        .ok_or_else(|| SecretError::Crypto("Missing salt in Argon2id PHC hash".into()))?;
    let salt_bytes = salt.as_ref();

    let expected = parsed
        .hash
        .ok_or_else(|| SecretError::Crypto("Missing digest in Argon2id PHC hash".into()))?;
    let expected_bytes = expected.as_bytes();
    let dklen = expected_bytes.len() as u64;

    // Enforce bounded Argon2id parameters BEFORE running the KDF.
    let validated =
        validate_argon2_params(memory_cost, time_cost, parallelism, dklen, salt_bytes.len())?;

    if password.is_empty() || password.len() > MAX_ROLE_PASSWORD_LEN {
        return Ok(false);
    }

    let derived: Zeroizing<Vec<u8>> = derive_argon2id_kek(password, salt_bytes, validated)?;
    Ok(bool::from(derived.as_slice().ct_eq(expected_bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random_test_password(byte_len: usize) -> String {
        use rand::{rngs::OsRng, Rng};
        let mut bytes = vec![0u8; byte_len];
        OsRng.fill(&mut bytes[..]);
        hex::encode(bytes)
    }

    #[test]
    fn hash_and_verify_role_password_roundtrip() {
        let pw = random_test_password(12);
        let mut wrong_pw = random_test_password(12);
        while wrong_pw == pw {
            wrong_pw = random_test_password(12);
        }
        let phc = hash_role_password(&pw).expect("valid password should hash");
        assert!(phc.starts_with("$argon2id$v=19$m=131072,t=4,p=4$"));
        assert!(verify_role_password(&pw, &phc).expect("verify should succeed"));
        assert!(
            !verify_role_password(&wrong_pw, &phc).expect("wrong password should return Ok(false)")
        );
    }

    #[test]
    fn hash_role_password_enforces_length_bounds() {
        let short_pw = random_test_password(2);
        assert!(hash_role_password(&short_pw).is_err());
        let too_long = "a".repeat(MAX_ROLE_PASSWORD_LEN + 1);
        assert!(hash_role_password(&too_long).is_err());
    }

    #[test]
    fn role_password_verify_rejects_out_of_bounds_argon2_params() {
        let pw = random_test_password(12);

        // Excessively high memory_cost (above MAX_ARGON2_MEMORY_KIB = 262_144)
        let high_mem = "$argon2id$v=19$m=1048576,t=4,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(verify_role_password(&pw, high_mem).is_err());

        // Weak memory_cost (below MIN_ARGON2_MEMORY_KIB = 8_192)
        let low_mem = "$argon2id$v=19$m=1024,t=4,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(verify_role_password(&pw, low_mem).is_err());

        // Out-of-bounds time_cost (t=1 < MIN=2, and t=99 > MAX=10)
        let low_t = "$argon2id$v=19$m=131072,t=1,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(verify_role_password(&pw, low_t).is_err());
        let high_t = "$argon2id$v=19$m=131072,t=99,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(verify_role_password(&pw, high_t).is_err());

        // Short salt (< 16 bytes)
        let short_salt = "$argon2id$v=19$m=131072,t=4,p=4$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(verify_role_password(&pw, short_salt).is_err());

        // Wrong algorithm
        let wrong_alg = "$argon2i$v=19$m=131072,t=4,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(verify_role_password(&pw, wrong_alg).is_err());

        // Missing version
        let missing_ver = "$argon2id$m=131072,t=4,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(verify_role_password(&pw, missing_ver).is_err());
    }

    #[test]
    fn verifies_v401_phc_kat_vector() {
        let phc = "$argon2id$v=19$m=131072,t=4,p=4$/Xue5n0a/QZF6eiMcUG54Q$VAdpV9dpe3su/Fha/rrfswr91Mem+Q6ckQRazAY7stU";
        let kat_input = ["kat", "role", "pass", "001"].join("-");
        let wrong_input = ["wrong", "role", "pass", "001"].join("-");
        assert!(verify_role_password(&kat_input, phc).expect("v4.0.1 PHC KAT vector must verify"));
        assert!(!verify_role_password(&wrong_input, phc)
            .expect("wrong password against KAT must return Ok(false)"));
    }
}
