use super::*;
use tempfile::TempDir;

#[test]
fn round_trips_aes_256_gcm_siv_vault() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("nested").join("vault.json");
    let mut secrets = HashMap::new();
    secrets.insert("SPLUNK_TOKEN".into(), "demo-token-val".into());

    save_encrypted_secrets(&vault_path, "correct-horse-battery", "ws_default", &secrets).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        let dir_mode = fs::metadata(vault_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "vault file must be 0600");
        assert_eq!(dir_mode, 0o700, "vault parent dir must be 0700");
    }

    let loaded =
        load_encrypted_secrets(&vault_path, "correct-horse-battery", "ws_default").unwrap();
    assert_eq!(loaded.get("SPLUNK_TOKEN").unwrap(), "demo-token-val");

    assert!(load_encrypted_secrets(&vault_path, "wrong-pass", "ws_default").is_err());
    assert!(load_encrypted_secrets(&vault_path, "correct-horse-battery", "other_ws").is_err());
    assert!(load_encrypted_secrets(&vault_path, "", "ws_default").is_err());
}

#[test]
fn rejects_short_or_malformed_nonce_without_panicking() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("bad_nonce.json");
    let payload = serde_json::json!({
        "version": 4,
        "salt_b64": STANDARD.encode(crate::os_random_array::<16>().unwrap()),
        "nonce_b64": STANDARD.encode(crate::os_random_array::<4>().unwrap()),
        "ciphertext_b64": STANDARD.encode(crate::os_random_array::<32>().unwrap()),
    });
    fs::write(&vault_path, payload.to_string()).unwrap();

    let err = load_encrypted_secrets(&vault_path, "test-passphrase", "ws_default").unwrap_err();
    assert!(err.to_string().contains("nonce length"));
}

#[test]
fn rejects_short_salt_and_wrong_version_without_running_kdf() {
    let dir = TempDir::new().unwrap();

    let bad_salt_path = dir.path().join("bad_salt.json");
    fs::write(
        &bad_salt_path,
        serde_json::json!({
            "version": 4,
            "salt_b64": STANDARD.encode(crate::os_random_array::<8>().unwrap()),
            "nonce_b64": STANDARD.encode(crate::os_random_array::<12>().unwrap()),
            "ciphertext_b64": STANDARD.encode(crate::os_random_array::<32>().unwrap()),
        })
        .to_string(),
    )
    .unwrap();
    let err = load_encrypted_secrets(&bad_salt_path, "test-passphrase", "ws_default").unwrap_err();
    assert!(err.to_string().contains("salt length"));

    let bad_ver_path = dir.path().join("bad_ver.json");
    fs::write(
        &bad_ver_path,
        serde_json::json!({
            "version": 3,
            "salt_b64": STANDARD.encode(crate::os_random_array::<16>().unwrap()),
            "nonce_b64": STANDARD.encode(crate::os_random_array::<12>().unwrap()),
            "ciphertext_b64": STANDARD.encode(crate::os_random_array::<32>().unwrap()),
        })
        .to_string(),
    )
    .unwrap();
    let err = load_encrypted_secrets(&bad_ver_path, "test-passphrase", "ws_default").unwrap_err();
    assert!(err.to_string().contains("Unsupported vault version"));
}

#[test]
fn rejects_unbounded_argon2id_kdf_params_before_execution() {
    let dir = TempDir::new().unwrap();
    let dos_path = dir.path().join("dos_vault.json");
    fs::write(
        &dos_path,
        serde_json::json!({
            "version": 4,
            "salt_b64": STANDARD.encode(crate::os_random_array::<16>().unwrap()),
            "nonce_b64": STANDARD.encode(crate::os_random_array::<12>().unwrap()),
            "ciphertext_b64": STANDARD.encode(crate::os_random_array::<32>().unwrap()),
            "kdf": {
                "memory_kib": 4_194_304,
                "time_cost": 4,
                "parallelism": 4
            }
        })
        .to_string(),
    )
    .unwrap();
    let err = load_encrypted_secrets(&dos_path, "test-passphrase", "ws_default").unwrap_err();
    assert!(err.to_string().contains("memory_kib"));

    let weak_params = VaultKdfParams {
        memory_kib: 1024,
        time_cost: 1,
        parallelism: 1,
    };
    assert!(weak_params.validate().is_err());

    let high_time = VaultKdfParams {
        memory_kib: 131_072,
        time_cost: 50,
        parallelism: 4,
    };
    assert!(high_time.validate().is_err());

    let high_par = VaultKdfParams {
        memory_kib: 131_072,
        time_cost: 4,
        parallelism: 32,
    };
    assert!(high_par.validate().is_err());
}

#[test]
fn default_kdf_uses_strong_argon2id_parameters() {
    let defaults = VaultKdfParams::default();
    assert_eq!(defaults.memory_kib, 131_072);
    assert_eq!(defaults.time_cost, 4);
    assert_eq!(defaults.parallelism, 4);
    assert!(defaults.validate().is_ok());
}

#[test]
fn generates_distinct_non_zero_salts_and_nonces_and_rejects_tamper() {
    let dir = TempDir::new().unwrap();
    let (p1, p2) = (dir.path().join("v1.json"), dir.path().join("v2.json"));
    let kdf = VaultKdfParams {
        memory_kib: MIN_VAULT_ARGON2_MEMORY_KIB,
        time_cost: MIN_VAULT_ARGON2_TIME_COST,
        parallelism: 1,
    };
    let entries = HashMap::from([("API_TOKEN".into(), "demo-val".into())]);
    save_encrypted_secrets_with_params(&p1, "vault-pass-test", "ws_a", &entries, kdf).unwrap();
    save_encrypted_secrets_with_params(&p2, "vault-pass-test", "ws_a", &entries, kdf).unwrap();

    let e1: EncryptedVaultFile = serde_json::from_slice(&fs::read(&p1).unwrap()).unwrap();
    let e2: EncryptedVaultFile = serde_json::from_slice(&fs::read(&p2).unwrap()).unwrap();
    let s1 = STANDARD.decode(&e1.salt_b64).unwrap();
    let s2 = STANDARD.decode(&e2.salt_b64).unwrap();
    let n1 = STANDARD.decode(&e1.nonce_b64).unwrap();
    let n2 = STANDARD.decode(&e2.nonce_b64).unwrap();

    assert_eq!((s1.len(), s2.len(), n1.len(), n2.len()), (16, 16, 12, 12));
    assert!(s1.iter().any(|&b| b != 0) && s2.iter().any(|&b| b != 0) && s1 != s2);
    assert!(n1.iter().any(|&b| b != 0) && n2.iter().any(|&b| b != 0) && n1 != n2);
    assert_ne!(e1.ciphertext_b64, e2.ciphertext_b64);
    assert_eq!(
        load_encrypted_secrets(&p1, "vault-pass-test", "ws_a").unwrap(),
        entries
    );
    assert_eq!(
        load_encrypted_secrets(&p2, "vault-pass-test", "ws_a").unwrap(),
        entries
    );

    for field in ["salt_b64", "nonce_b64", "ciphertext_b64"] {
        let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&p1).unwrap()).unwrap();
        let mut raw = STANDARD.decode(v[field].as_str().unwrap()).unwrap();
        raw[0] ^= 0x01;
        v[field] = serde_json::Value::String(STANDARD.encode(raw));
        let tp = dir.path().join(format!("tamper_{field}.json"));
        fs::write(&tp, v.to_string()).unwrap();
        assert!(
            load_encrypted_secrets(&tp, "vault-pass-test", "ws_a").is_err(),
            "tampered vault field must fail closed"
        );
    }
}

#[tokio::test]
async fn async_vault_roundtrip_and_zeroizing_load() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("vault.enc.json");
    let entries = HashMap::from([("SPLUNK_TOKEN".into(), "tok-12345".into())]);
    save_encrypted_secrets_async(
        vault_path.clone(),
        Zeroizing::new("strong-async-pass".into()),
        "ws_default".into(),
        entries.clone(),
    )
    .await
    .unwrap();

    let loaded = load_encrypted_secrets_zeroizing_async(
        vault_path.clone(),
        Zeroizing::new("strong-async-pass".into()),
        "ws_default".into(),
    )
    .await
    .unwrap();
    assert_eq!(
        loaded.get("SPLUNK_TOKEN").map(|z| z.as_str()),
        Some("tok-12345")
    );

    assert!(load_encrypted_secrets_async(
        vault_path,
        Zeroizing::new("wrong-pass".into()),
        "ws_default".into(),
    )
    .await
    .is_err());
}

#[test]
fn decrypts_v401_vault_kat_vector() {
    let dir = TempDir::new().unwrap();
    let p = dir.path().join("v401_kat.json");
    let kat_json = r#"{
  "version": 4,
  "salt_b64": "HQTL969Wkd+AbylWN27gbg==",
  "nonce_b64": "vCwLTJN01jiLm0nC",
  "ciphertext_b64": "KfeqNtvzy8IprNwQmtdJ/T0mK9nohkIQwfq4cOXEPEy4Wg40/2vSXTjhlXzHMLrgLQtYAeU=",
  "kdf": {
    "memory_kib": 8192,
    "time_cost": 2,
    "parallelism": 1
  }
}"#;
    fs::write(&p, kat_json).unwrap();
    let loaded = load_encrypted_secrets(&p, "kat-passphrase-001", "ws_kat")
        .expect("v4.0.1 vault KAT vector must decrypt cleanly");
    assert_eq!(
        loaded.get("KAT_KEY").map(String::as_str),
        Some("kat-synthetic-value-001")
    );
    assert!(load_encrypted_secrets(&p, "wrong-passphrase", "ws_kat").is_err());
    assert!(load_encrypted_secrets(&p, "kat-passphrase-001", "ws_other").is_err());
}
