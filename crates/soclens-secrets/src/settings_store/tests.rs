use super::crypto::{canonical_json_bytes, unwrap_dek, wrap_dek_with_kek};
use super::keystore::{
    fetch_kek_from_keyring_entry, fetch_kek_from_local_keyfile, get_or_create_kek_in_keyring_entry,
    get_or_create_local_kek, KeystoreProvider,
};
use super::*;
use aes_gcm::aead::Aead as _;
use aes_gcm::{Aes256Gcm, KeyInit};
use serde_json::{Map, Value};
use std::sync::Mutex;
use tempfile::TempDir;

struct MockMemoryKeystore {
    platform: &'static str,
    stored: Mutex<Option<Vec<u8>>>,
}

impl MockMemoryKeystore {
    fn new(platform: &'static str) -> Self {
        Self {
            platform,
            stored: Mutex::new(None),
        }
    }
}

impl KeystoreProvider for MockMemoryKeystore {
    fn platform_type(&self) -> &'static str {
        self.platform
    }

    fn fetch_kek(&self, service: &str, account: &str) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        assert_eq!(service, KEYCHAIN_SERVICE_NAME);
        assert_eq!(account, DEFAULT_KEYCHAIN_ACCOUNT);
        self.stored
            .lock()
            .unwrap()
            .clone()
            .map(Zeroizing::new)
            .ok_or(SecretError::LockedOrInvalidKey)
    }

    fn get_or_create_kek(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        assert_eq!(service, KEYCHAIN_SERVICE_NAME);
        assert_eq!(account, DEFAULT_KEYCHAIN_ACCOUNT);
        let mut guard = self.stored.lock().unwrap();
        if let Some(existing) = guard.as_ref() {
            return Ok(Zeroizing::new(existing.clone()));
        }
        let kek_bytes = Zeroizing::new(crate::os_random_array::<32>().unwrap());
        let kek = kek_bytes.to_vec();
        *guard = Some(kek.clone());
        Ok(Zeroizing::new(kek))
    }
}

struct UnavailableKeystore;

impl KeystoreProvider for UnavailableKeystore {
    fn platform_type(&self) -> &'static str {
        "linux_secret_service"
    }

    fn fetch_kek(&self, _service: &str, _account: &str) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        Err(SecretError::Crypto("OS keystore unavailable".into()))
    }

    fn get_or_create_kek(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        Err(SecretError::Crypto("OS keystore unavailable".into()))
    }
}

#[test]
fn decrypts_python_aes_gcm_local_keyfile_envelope() {
    let dir = TempDir::new().unwrap();
    let keyfile = dir.path().join(".settings.key");
    let settings_path = dir.path().join("settings.json");

    let kek = Zeroizing::new(crate::os_random_array::<32>().unwrap());
    let dek = Zeroizing::new(crate::os_random_array::<32>().unwrap());
    let key_id = "abcd1234abcd1234";
    fs::write(
        &keyfile,
        serde_json::json!({
            "schema_version": 1,
            "active_key_id": key_id,
            "keys": { key_id: STANDARD.encode(kek.as_slice()) }
        })
        .to_string(),
    )
    .unwrap();

    let wrap_nonce: [u8; 12] = crate::os_random_array().unwrap();
    let wrap_aad = canonical_json_bytes(&serde_json::json!({
        "purpose": "dek-wrap",
        "format": ENCRYPTED_SETTINGS_FORMAT,
        "type": "local_keyfile",
        "key_id": key_id
    }))
    .unwrap();
    let wrapped_dek = Aes256Gcm::new_from_slice(kek.as_slice())
        .unwrap()
        .encrypt(
            &aes_gcm::Nonce::from(wrap_nonce),
            aes_gcm::aead::Payload {
                msg: dek.as_slice(),
                aad: &wrap_aad,
            },
        )
        .unwrap();

    let kp = serde_json::json!({
        "type": "local_keyfile",
        "key_id": key_id,
        "wrap_nonce": STANDARD.encode(wrap_nonce),
        "wrapped_dek": STANDARD.encode(wrapped_dek),
    });
    let payload_aad = canonical_json_bytes(&serde_json::json!({
        "format": ENCRYPTED_SETTINGS_FORMAT,
        "schema_version": 2,
        "mode": "os_keystore",
        "cipher": CIPHER_GCM,
        "key_protection": kp
    }))
    .unwrap();
    let nonce: [u8; 12] = crate::os_random_array().unwrap();
    let plaintext = serde_json::json!({
        "schema_version": 2,
        "active_profile": "default",
        "profiles": {
            "default": {
                "splunk_host": "https://splunk.example:8089",
                "rf_api_token": "rf-demo-secret"
            }
        }
    })
    .to_string();
    let ciphertext = Aes256Gcm::new_from_slice(dek.as_slice())
        .unwrap()
        .encrypt(
            &aes_gcm::Nonce::from(nonce),
            aes_gcm::aead::Payload {
                msg: plaintext.as_bytes(),
                aad: &payload_aad,
            },
        )
        .unwrap();

    fs::write(
        &settings_path,
        serde_json::json!({
            "schema_version": 2,
            "encrypted": true,
            "format": ENCRYPTED_SETTINGS_FORMAT,
            "mode": "os_keystore",
            "cipher": CIPHER_GCM,
            "key_protection": kp,
            "nonce": STANDARD.encode(nonce),
            "ciphertext": STANDARD.encode(ciphertext),
        })
        .to_string(),
    )
    .unwrap();

    let (loaded, summary) = load_settings_from_path(&settings_path, &keyfile, None).unwrap();
    assert!(summary.contains("AES-256-GCM"));
    assert_eq!(
        loaded.profiles["default"].get("splunk_host").unwrap(),
        "https://splunk.example:8089"
    );
    assert_eq!(
        loaded.profiles["default"].get("rf_api_token").unwrap(),
        "rf-demo-secret"
    );
}

#[test]
fn local_keyfile_key_id_never_matches_raw_kek_prefix_and_enforces_0600_perms() {
    let dir = TempDir::new().unwrap();
    let nested = dir.path().join("secure_store");
    let keyfile = nested.join(".settings.key");

    let (key_id, kek) = get_or_create_local_kek(&keyfile).unwrap();
    assert_eq!(key_id.len(), 16);
    assert!(key_id.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(
        key_id,
        hex::encode(&kek[..8]),
        "key_id must never be derived from raw KEK prefix bytes"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&keyfile).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "keyfile directory must be 0700");
        assert_eq!(file_mode, 0o600, ".settings.key must be 0600");
    }
}

#[test]
fn rejects_json_pointer_traversal_key_ids_in_local_keyfile() {
    let dir = TempDir::new().unwrap();
    let keyfile = dir.path().join(".settings.key");
    let secret_kek = Zeroizing::new(crate::os_random_array::<32>().unwrap());
    let valid_kek = Zeroizing::new(crate::os_random_array::<32>().unwrap());
    fs::write(
        &keyfile,
        serde_json::json!({
            "schema_version": 1,
            "active_key_id": "validkey12345678",
            "other_secret": STANDARD.encode(secret_kek.as_slice()),
            "keys": {
                "validkey12345678": STANDARD.encode(valid_kek.as_slice()),
                "nested": { "inner": STANDARD.encode(secret_kek.as_slice()) }
            }
        })
        .to_string(),
    )
    .unwrap();

    for malicious in [
        "../other_secret",
        "nested/inner",
        "/other_secret",
        "~1other_secret",
        "",
        "valid/../../other",
    ] {
        let err = fetch_kek_from_local_keyfile(&keyfile, malicious).unwrap_err();
        assert!(
            err.to_string().contains("Invalid local keyfile key_id"),
            "expected traversal key_id '{malicious}' to be rejected, got: {err}"
        );
    }
}

#[test]
fn rejects_untrusted_service_and_account_in_keystore_envelope() {
    let dir = TempDir::new().unwrap();
    let keyfile = dir.path().join(".settings.key");
    let provider = MockMemoryKeystore::new("macos_keychain");
    let kek = provider
        .get_or_create_kek(KEYCHAIN_SERVICE_NAME, DEFAULT_KEYCHAIN_ACCOUNT)
        .unwrap();
    let dek = Zeroizing::new(crate::os_random_array::<32>().unwrap());

    let mut evil_meta = Map::new();
    evil_meta.insert("type".into(), Value::String("macos_keychain".into()));
    evil_meta.insert("service".into(), Value::String("com.other.app".into()));
    evil_meta.insert("account".into(), Value::String("victim-user".into()));
    evil_meta.insert("wrap_cipher".into(), Value::String(CIPHER_GCM_SIV.into()));
    let (wrap_nonce, wrapped) =
        wrap_dek_with_kek(dek.as_slice(), kek.as_slice(), &evil_meta).unwrap();

    let mut kp = evil_meta;
    kp.insert(
        "wrap_nonce".into(),
        Value::String(STANDARD.encode(wrap_nonce)),
    );
    kp.insert(
        "wrapped_dek".into(),
        Value::String(STANDARD.encode(wrapped)),
    );

    let err = unwrap_dek(&kp, &keyfile, None, &provider).unwrap_err();
    assert!(
        err.to_string().contains("Untrusted keystore service"),
        "expected untrusted service rejection, got: {err}"
    );

    kp.insert(
        "service".into(),
        Value::String(KEYCHAIN_SERVICE_NAME.into()),
    );
    let err2 = unwrap_dek(&kp, &keyfile, None, &provider).unwrap_err();
    assert!(
        err2.to_string().contains("Untrusted keystore account"),
        "expected untrusted account rejection, got: {err2}"
    );
}

#[test]
fn rejects_unbounded_argon2id_parameters_before_running_kdf() {
    let dir = TempDir::new().unwrap();
    let keyfile = dir.path().join(".settings.key");
    let provider = UnavailableKeystore;
    let salt_b64 = STANDARD.encode(crate::os_random_array::<16>().unwrap());
    let wrap_nonce_b64 = STANDARD.encode(crate::os_random_array::<12>().unwrap());
    let wrapped_dek_bytes = [
        crate::os_random_array::<32>().unwrap().as_slice(),
        crate::os_random_array::<16>().unwrap().as_slice(),
    ]
    .concat();
    let wrapped_dek_b64 = STANDARD.encode(wrapped_dek_bytes);

    let invalid_cases: Vec<(&str, Value)> = vec![
        (
            "memory_cost too high (OOM DoS)",
            serde_json::json!({
                "type": "argon2id_passphrase",
                "kdf": "argon2id",
                "salt": salt_b64,
                "memory_cost": 4_194_304u64,
                "time_cost": 4u64,
                "parallelism": 4u64,
                "dklen": 32u64,
                "wrap_cipher": CIPHER_GCM_SIV,
                "wrap_nonce": wrap_nonce_b64,
                "wrapped_dek": wrapped_dek_b64,
            }),
        ),
        (
            "memory_cost u32 truncation wraparound",
            serde_json::json!({
                "type": "argon2id_passphrase",
                "kdf": "argon2id",
                "salt": salt_b64,
                "memory_cost": 4_294_967_296u64 + 131_072u64,
                "time_cost": 4u64,
                "parallelism": 4u64,
                "dklen": 32u64,
                "wrap_cipher": CIPHER_GCM_SIV,
                "wrap_nonce": wrap_nonce_b64,
                "wrapped_dek": wrapped_dek_b64,
            }),
        ),
        (
            "time_cost too high (CPU DoS)",
            serde_json::json!({
                "type": "argon2id_passphrase",
                "kdf": "argon2id",
                "salt": salt_b64,
                "memory_cost": 65_536u64,
                "time_cost": 99u64,
                "parallelism": 4u64,
                "dklen": 32u64,
                "wrap_cipher": CIPHER_GCM_SIV,
                "wrap_nonce": wrap_nonce_b64,
                "wrapped_dek": wrapped_dek_b64,
            }),
        ),
        (
            "parallelism too high",
            serde_json::json!({
                "type": "argon2id_passphrase",
                "kdf": "argon2id",
                "salt": salt_b64,
                "memory_cost": 65_536u64,
                "time_cost": 4u64,
                "parallelism": 64u64,
                "dklen": 32u64,
                "wrap_cipher": CIPHER_GCM_SIV,
                "wrap_nonce": wrap_nonce_b64,
                "wrapped_dek": wrapped_dek_b64,
            }),
        ),
        (
            "invalid dklen",
            serde_json::json!({
                "type": "argon2id_passphrase",
                "kdf": "argon2id",
                "salt": salt_b64,
                "memory_cost": 65_536u64,
                "time_cost": 4u64,
                "parallelism": 4u64,
                "dklen": 64u64,
                "wrap_cipher": CIPHER_GCM_SIV,
                "wrap_nonce": wrap_nonce_b64,
                "wrapped_dek": wrapped_dek_b64,
            }),
        ),
        (
            "weak memory_cost below minimum",
            serde_json::json!({
                "type": "argon2id_passphrase",
                "kdf": "argon2id",
                "salt": salt_b64,
                "memory_cost": 64u64,
                "time_cost": 4u64,
                "parallelism": 4u64,
                "dklen": 32u64,
                "wrap_cipher": CIPHER_GCM_SIV,
                "wrap_nonce": wrap_nonce_b64,
                "wrapped_dek": wrapped_dek_b64,
            }),
        ),
    ];

    for (label, val) in invalid_cases {
        let kp = val.as_object().unwrap();
        let err = unwrap_dek(kp, &keyfile, Some("correct-passphrase"), &provider).unwrap_err();
        assert!(
            matches!(err, SecretError::Crypto(_)),
            "case '{label}' must fail with SecretError::Crypto before KDF, got: {err}"
        );
    }
}

#[test]
fn os_keystore_create_and_read_round_trips_and_fails_closed_when_unavailable() {
    let dir = TempDir::new().unwrap();
    let settings_path = dir.path().join("cfg").join("settings.json");
    let keyfile = dir.path().join("keys").join(".settings.key");

    let mut store = SettingsStore::default();
    store
        .profiles
        .get_mut("default")
        .unwrap()
        .insert("rf_api_token".into(), "demo-secret-123".into());

    // 1. Fail-closed when OS keystore is unavailable and fallback is NOT explicitly enabled.
    let err = save_settings_to_path_with_provider(
        &store,
        &settings_path,
        &keyfile,
        KeystoreFallbackPolicy::FailClosed,
        &UnavailableKeystore,
    )
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("refusing to silently create local keyfile"));
    assert!(!keyfile.exists(), "must not silently create .settings.key");
    assert!(
        !settings_path.exists(),
        "must not write settings.json on failure"
    );

    // 2. Succeeds cleanly via OS keystore create-and-read (zero local keyfile created).
    let provider = MockMemoryKeystore::new("linux_secret_service");
    let summary = save_settings_to_path_with_provider(
        &store,
        &settings_path,
        &keyfile,
        KeystoreFallbackPolicy::FailClosed,
        &provider,
    )
    .unwrap();
    assert!(summary.contains("linux_secret_service"));
    assert!(
        !keyfile.exists(),
        "OS keystore mode must not create local keyfile"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&settings_path).unwrap().permissions().mode() & 0o777;
        let dir_mode = fs::metadata(settings_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "settings.json must be 0600");
        assert_eq!(dir_mode, 0o700, "settings parent dir must be 0700");
    }

    let (loaded, load_summary) =
        load_settings_from_path_with_provider(&settings_path, &keyfile, None, &provider).unwrap();
    assert!(load_summary.contains("linux_secret_service"));
    assert_eq!(
        loaded.profiles["default"].get("rf_api_token").unwrap(),
        "demo-secret-123"
    );

    // 3. Explicit local keyfile opt-in works and sets 0600/0700 permissions.
    let explicit_settings = dir.path().join("explicit").join("settings.json");
    let summary2 = save_settings_to_path_with_provider(
        &store,
        &explicit_settings,
        &keyfile,
        KeystoreFallbackPolicy::AllowLocalKeyfile,
        &UnavailableKeystore,
    )
    .unwrap();
    assert!(summary2.contains("local_keyfile"));
    assert!(keyfile.is_file());
    let (loaded2, _) = load_settings_from_path(&explicit_settings, &keyfile, None).unwrap();
    assert_eq!(
        loaded2.profiles["default"].get("rf_api_token").unwrap(),
        "demo-secret-123"
    );
}

#[test]
fn keyring_entry_create_and_read_round_trips_using_mock_credential() {
    let cred = keyring::mock::default_credential_builder()
        .build(None, KEYCHAIN_SERVICE_NAME, DEFAULT_KEYCHAIN_ACCOUNT)
        .unwrap();
    let entry = keyring::Entry::new_with_credential(cred);

    let created_kek = get_or_create_kek_in_keyring_entry(&entry).unwrap();
    assert_eq!(created_kek.len(), 32);

    let fetched_kek = fetch_kek_from_keyring_entry(&entry).unwrap();
    assert_eq!(created_kek.as_slice(), fetched_kek.as_slice());

    let second_call = get_or_create_kek_in_keyring_entry(&entry).unwrap();
    assert_eq!(created_kek.as_slice(), second_call.as_slice());
}

#[test]
fn passphrase_envelope_round_trips_and_rejects_short_payload_nonce() {
    let dir = TempDir::new().unwrap();
    let settings_path = dir.path().join("passphrase_cfg").join("settings.json");
    let keyfile = dir.path().join(".settings.key");

    let mut store = SettingsStore::default();
    store
        .profiles
        .get_mut("default")
        .unwrap()
        .insert("splunk_host".into(), "https://splunk.example:8089".into());

    let summary =
        save_settings_with_passphrase(&store, &settings_path, "strong-passphrase-test").unwrap();
    assert!(summary.contains("argon2id_passphrase"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&settings_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let (loaded, _) =
        load_settings_from_path(&settings_path, &keyfile, Some("strong-passphrase-test")).unwrap();
    assert_eq!(
        loaded.profiles["default"].get("splunk_host").unwrap(),
        "https://splunk.example:8089"
    );
    assert!(load_settings_from_path(&settings_path, &keyfile, Some("wrong-passphrase")).is_err());

    // Corrupt payload nonce length and verify clean rejection without panicking
    let mut raw: Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    raw["nonce"] = Value::String(STANDARD.encode(crate::os_random_array::<5>().unwrap()));
    let bad_nonce_path = dir.path().join("bad_nonce_settings.json");
    fs::write(&bad_nonce_path, raw.to_string()).unwrap();

    let err = load_settings_from_path(&bad_nonce_path, &keyfile, Some("strong-passphrase-test"))
        .unwrap_err();
    assert!(err.to_string().contains("nonce length"));
}

#[test]
fn wrap_dek_and_passphrase_envelopes_use_distinct_non_zero_salts_and_nonces_and_reject_tamper() {
    let dek = Zeroizing::new(crate::os_random_array::<32>().unwrap());
    let kek = Zeroizing::new(crate::os_random_array::<32>().unwrap());
    let mut meta = Map::new();
    meta.insert("type".into(), Value::String("local_keyfile".into()));
    meta.insert("key_id".into(), Value::String("abcd1234abcd1234".into()));
    meta.insert("wrap_cipher".into(), Value::String(CIPHER_GCM_SIV.into()));

    let (wn1, ct1) = wrap_dek_with_kek(dek.as_slice(), kek.as_slice(), &meta).unwrap();
    let (wn2, ct2) = wrap_dek_with_kek(dek.as_slice(), kek.as_slice(), &meta).unwrap();
    assert!(wn1.iter().any(|&b| b != 0) && wn2.iter().any(|&b| b != 0));
    assert_ne!(wn1, wn2, "wrap_dek_with_kek must generate distinct nonces");
    assert_ne!(ct1, ct2, "wrap_dek_with_kek ciphertexts must differ");

    let dir = TempDir::new().unwrap();
    let keyfile = dir.path().join(".settings.key");
    let p1 = dir.path().join("s1.json");
    let p2 = dir.path().join("s2.json");
    let mut store = SettingsStore::default();
    store
        .profiles
        .get_mut("default")
        .unwrap()
        .insert("splunk_host".into(), "https://splunk.example:8089".into());

    save_settings_with_passphrase(&store, &p1, "strong-passphrase-test").unwrap();
    save_settings_with_passphrase(&store, &p2, "strong-passphrase-test").unwrap();

    let j1: Value = serde_json::from_str(&fs::read_to_string(&p1).unwrap()).unwrap();
    let j2: Value = serde_json::from_str(&fs::read_to_string(&p2).unwrap()).unwrap();

    let salt1 = STANDARD
        .decode(j1["key_protection"]["salt"].as_str().unwrap())
        .unwrap();
    let salt2 = STANDARD
        .decode(j2["key_protection"]["salt"].as_str().unwrap())
        .unwrap();
    let wrap_n1 = STANDARD
        .decode(j1["key_protection"]["wrap_nonce"].as_str().unwrap())
        .unwrap();
    let wrap_n2 = STANDARD
        .decode(j2["key_protection"]["wrap_nonce"].as_str().unwrap())
        .unwrap();
    let pay_n1 = STANDARD.decode(j1["nonce"].as_str().unwrap()).unwrap();
    let pay_n2 = STANDARD.decode(j2["nonce"].as_str().unwrap()).unwrap();

    assert_eq!((salt1.len(), salt2.len()), (32, 32));
    assert_eq!((wrap_n1.len(), wrap_n2.len()), (12, 12));
    assert_eq!((pay_n1.len(), pay_n2.len()), (12, 12));
    assert!(salt1.iter().any(|&b| b != 0) && salt2.iter().any(|&b| b != 0));
    assert!(wrap_n1.iter().any(|&b| b != 0) && wrap_n2.iter().any(|&b| b != 0));
    assert!(pay_n1.iter().any(|&b| b != 0) && pay_n2.iter().any(|&b| b != 0));
    assert_ne!(salt1, salt2, "passphrase salts must be distinct");
    assert_ne!(wrap_n1, wrap_n2, "wrap nonces must be distinct");
    assert_ne!(pay_n1, pay_n2, "payload nonces must be distinct");
    assert_ne!(j1["ciphertext"], j2["ciphertext"]);

    // Tampering ciphertext, payload nonce, wrap_nonce, wrapped_dek, or wrong KEK must fail closed
    let provider = MockMemoryKeystore::new("linux_secret_service");
    let ks_path = dir.path().join("ks_envelope.json");
    save_settings_to_path_with_provider(
        &store,
        &ks_path,
        &keyfile,
        KeystoreFallbackPolicy::FailClosed,
        &provider,
    )
    .unwrap();
    let ks_json: Value = serde_json::from_str(&fs::read_to_string(&ks_path).unwrap()).unwrap();

    // Wrong KEK provider fails closed
    let wrong_provider = MockMemoryKeystore::new("linux_secret_service");
    wrong_provider
        .get_or_create_kek(KEYCHAIN_SERVICE_NAME, DEFAULT_KEYCHAIN_ACCOUNT)
        .unwrap();
    assert!(
        load_settings_from_path_with_provider(&ks_path, &keyfile, None, &wrong_provider).is_err(),
        "wrong KEK must fail closed"
    );

    for (label, mutate_fn) in [
        (
            "ciphertext",
            Box::new(|v: &mut Value| {
                let mut b = STANDARD.decode(v["ciphertext"].as_str().unwrap()).unwrap();
                b[0] ^= 0x01;
                v["ciphertext"] = Value::String(STANDARD.encode(b));
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "nonce",
            Box::new(|v: &mut Value| {
                let mut b = STANDARD.decode(v["nonce"].as_str().unwrap()).unwrap();
                b[0] ^= 0x01;
                v["nonce"] = Value::String(STANDARD.encode(b));
            }),
        ),
        (
            "wrap_nonce",
            Box::new(|v: &mut Value| {
                let mut b = STANDARD
                    .decode(v["key_protection"]["wrap_nonce"].as_str().unwrap())
                    .unwrap();
                b[0] ^= 0x01;
                v["key_protection"]["wrap_nonce"] = Value::String(STANDARD.encode(b));
            }),
        ),
        (
            "wrapped_dek",
            Box::new(|v: &mut Value| {
                let mut b = STANDARD
                    .decode(v["key_protection"]["wrapped_dek"].as_str().unwrap())
                    .unwrap();
                b[0] ^= 0x01;
                v["key_protection"]["wrapped_dek"] = Value::String(STANDARD.encode(b));
            }),
        ),
    ] {
        let mut tampered = ks_json.clone();
        mutate_fn(&mut tampered);
        let tp = dir.path().join(format!("tampered_ks_{label}.json"));
        fs::write(&tp, tampered.to_string()).unwrap();
        assert!(
            load_settings_from_path_with_provider(&tp, &keyfile, None, &provider).is_err(),
            "tampered keystore settings envelope must fail closed"
        );
    }

    // Tampered passphrase salt must also fail closed
    let mut tampered_pw = j1.clone();
    let mut bad_salt = salt1;
    bad_salt[0] ^= 0x01;
    tampered_pw["key_protection"]["salt"] = Value::String(STANDARD.encode(bad_salt));
    let tp_pw = dir.path().join("tampered_pw_salt.json");
    fs::write(&tp_pw, tampered_pw.to_string()).unwrap();
    assert!(
        load_settings_from_path(&tp_pw, &keyfile, Some("strong-passphrase-test")).is_err(),
        "tampered passphrase salt must fail closed"
    );

    // Corrupt existing local keyfile must fail closed and NEVER be silently overwritten
    let corrupt_keyfile = dir.path().join("corrupt.settings.key");
    let corrupt_bytes = b"{not valid json";
    fs::write(&corrupt_keyfile, corrupt_bytes).unwrap();
    let err = super::keystore::get_or_create_local_kek(&corrupt_keyfile).unwrap_err();
    assert!(
        err.to_string().contains("Corrupt local keyfile"),
        "unexpected error: {err}"
    );
    assert_eq!(
        fs::read(&corrupt_keyfile).unwrap(),
        corrupt_bytes,
        "corrupt keyfile must never be overwritten"
    );
}

#[test]
fn concurrent_get_or_create_local_kek_returns_single_consistent_kek() {
    let dir = TempDir::new().unwrap();
    let keyfile = std::sync::Arc::new(dir.path().join(".settings.key"));
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let kf = std::sync::Arc::clone(&keyfile);
        let b = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            super::keystore::get_or_create_local_kek(&kf)
        }));
    }
    let results: Vec<(String, Vec<u8>)> = handles
        .into_iter()
        .map(|h| {
            let (id, kek) = h.join().unwrap().unwrap();
            (id, kek.to_vec())
        })
        .collect();
    let first = &results[0];
    for res in &results[1..] {
        assert_eq!(res, first, "concurrent KEK creation must not overwrite");
    }
}

#[test]
fn load_settings_store_surfaces_load_error_on_corrupt_file() {
    let dir = TempDir::new().unwrap();
    let bad_settings = dir.path().join("settings.json");
    fs::write(&bad_settings, b"{corrupt json").unwrap();
    let keyfile = dir.path().join(".settings.key");
    let err = load_settings_from_path(&bad_settings, &keyfile, None).unwrap_err();
    assert!(err.to_string().contains("Invalid settings JSON"));

    let loaded = LoadedSettingsResult::from_load_result(&bad_settings, Err(err));
    assert!(loaded.load_error.is_some());
    assert!(loaded.encryption_summary.starts_with("Locked/Error:"));
}

#[test]
fn inspect_settings_protection_mode_identifies_all_modes_without_keyring_access() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("missing.json");
    assert_eq!(
        inspect_settings_protection_mode(&missing),
        SettingsProtectionMode::NotCreated
    );

    let corrupt = dir.path().join("corrupt.json");
    fs::write(&corrupt, b"{not json").unwrap();
    assert_eq!(
        inspect_settings_protection_mode(&corrupt),
        SettingsProtectionMode::Corrupt
    );

    let unenc = dir.path().join("unenc.json");
    fs::write(&unenc, r#"{"schema_version":2,"profiles":{}}"#).unwrap();
    assert_eq!(
        inspect_settings_protection_mode(&unenc),
        SettingsProtectionMode::Unencrypted
    );

    let keyfile_env = dir.path().join("keyfile.json");
    let kf_path = dir.path().join(".settings.key");
    let store = SettingsStore::default();
    save_settings_to_path_with_provider(
        &store,
        &keyfile_env,
        &kf_path,
        KeystoreFallbackPolicy::AllowLocalKeyfile,
        &UnavailableKeystore,
    )
    .unwrap();
    assert_eq!(
        inspect_settings_protection_mode(&keyfile_env),
        SettingsProtectionMode::LocalKeyfile
    );

    let os_env = dir.path().join("os.json");
    let mock_provider = MockMemoryKeystore::new("linux_secret_service");
    save_settings_to_path_with_provider(
        &store,
        &os_env,
        &kf_path,
        KeystoreFallbackPolicy::FailClosed,
        &mock_provider,
    )
    .unwrap();
    assert_eq!(
        inspect_settings_protection_mode(&os_env),
        SettingsProtectionMode::OsKeystore
    );

    let pw_env = dir.path().join("pw.json");
    save_settings_with_passphrase(&store, &pw_env, "strong-passphrase-test").unwrap();
    assert_eq!(
        inspect_settings_protection_mode(&pw_env),
        SettingsProtectionMode::Passphrase
    );
}

#[tokio::test]
async fn save_settings_with_passphrase_async_preserves_passphrase_mode() {
    let dir = TempDir::new().unwrap();
    let settings_path = dir.path().join("settings.json");
    let keyfile_path = dir.path().join(".settings.key");
    let mut store = SettingsStore::default();
    store.profiles.entry("default".into()).or_default().insert(
        "splunk_host".into(),
        "https://splunk.example.com:8089".into(),
    );

    let pw = Zeroizing::new("strong-async-passphrase".to_string());
    let summary = save_settings_with_passphrase_async(store, settings_path.clone(), pw.clone())
        .await
        .expect("async passphrase save should succeed");
    assert!(summary.contains("argon2id_passphrase"));
    assert_eq!(
        inspect_settings_protection_mode(&settings_path),
        SettingsProtectionMode::Passphrase
    );

    let (loaded, _) =
        load_settings_from_path(&settings_path, &keyfile_path, Some(pw.as_str())).unwrap();
    assert_eq!(
        loaded.profiles["default"]
            .get("splunk_host")
            .map(String::as_str),
        Some("https://splunk.example.com:8089")
    );
}

#[test]
fn resolve_paths_ignore_path_env_overrides() {
    let settings = resolve_default_settings_path().expect("settings path should resolve");
    let keyfile = resolve_default_local_keyfile_path().expect("keyfile path should resolve");

    assert_eq!(
        settings.file_name().and_then(|n| n.to_str()),
        Some("settings.json")
    );
    assert_eq!(
        keyfile.file_name().and_then(|n| n.to_str()),
        Some(".settings.key")
    );
    let settings_parent = settings.parent().expect("settings path must have parent");
    let keyfile_parent = keyfile.parent().expect("keyfile path must have parent");
    assert_ne!(settings_parent, Path::new("."));
    assert_ne!(keyfile_parent, Path::new("."));
    assert_eq!(
        settings_parent.file_name().and_then(|n| n.to_str()),
        Some("soclens")
    );
    assert_eq!(
        keyfile_parent.file_name().and_then(|n| n.to_str()),
        Some("soclens")
    );
    assert_eq!(default_settings_path(), settings);
    assert_eq!(default_local_keyfile_path(), keyfile);

    // Verify pure platform path resolution rules without mutating process env.
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let local = dir.path().join("local");
    let xdg = dir.path().join("xdg");
    let xdg_str = xdg.to_string_lossy().to_string();

    assert_eq!(
        resolve_path_from_dirs(
            PathPlatform::Windows,
            Some(home.clone()),
            Some(local.clone()),
            Some(xdg_str.clone()),
            "settings.json",
            ".config",
            "user settings directory",
        )
        .unwrap(),
        local.join("soclens").join("settings.json")
    );
    assert_eq!(
        resolve_path_from_dirs(
            PathPlatform::Windows,
            Some(home.clone()),
            Some(local.clone()),
            Some(xdg_str.clone()),
            ".settings.key",
            ".local/share",
            "user local keyfile directory",
        )
        .unwrap(),
        local.join("soclens").join(".settings.key")
    );
    assert_eq!(
        resolve_path_from_dirs(
            PathPlatform::Macos,
            Some(home.clone()),
            Some(local.clone()),
            Some(xdg_str.clone()),
            "settings.json",
            ".config",
            "user settings directory",
        )
        .unwrap(),
        home.join("Library/Application Support/soclens/settings.json")
    );
    assert_eq!(
        resolve_path_from_dirs(
            PathPlatform::Unix,
            Some(home.clone()),
            Some(local.clone()),
            Some(xdg_str),
            "settings.json",
            ".config",
            "user settings directory",
        )
        .unwrap(),
        xdg.join("soclens").join("settings.json")
    );
    assert_eq!(
        resolve_path_from_dirs(
            PathPlatform::Unix,
            Some(home.clone()),
            Some(local),
            Some("   ".into()),
            ".settings.key",
            ".local/share",
            "user local keyfile directory",
        )
        .unwrap(),
        home.join(".local/share/soclens/.settings.key")
    );
    assert_eq!(
        resolve_path_from_dirs(
            PathPlatform::Unix,
            Some(home.clone()),
            None,
            Some("relative/xdg".into()),
            "settings.json",
            ".config",
            "user settings directory",
        )
        .unwrap(),
        home.join(".config/soclens/settings.json")
    );
}

#[test]
fn resolve_paths_fail_closed_when_dirs_unavailable() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let xdg_str = dir.path().join("xdg").to_string_lossy().to_string();

    let cases = [
        (PathPlatform::Macos, None, None, None),
        (
            PathPlatform::Macos,
            Some(PathBuf::new()),
            None,
            Some(xdg_str.clone()),
        ),
        (
            PathPlatform::Windows,
            Some(home.clone()),
            None,
            Some(xdg_str),
        ),
        (
            PathPlatform::Windows,
            Some(home),
            Some(PathBuf::new()),
            None,
        ),
        (PathPlatform::Unix, None, None, None),
        (PathPlatform::Unix, None, None, Some(String::new())),
        (PathPlatform::Unix, None, None, Some("   ".into())),
        (PathPlatform::Unix, None, None, Some(".".into())),
        (PathPlatform::Unix, Some(PathBuf::new()), None, None),
    ];

    for (platform, home_dir, local_dir, xdg_dir) in cases {
        let err = resolve_path_from_dirs(
            platform,
            home_dir,
            local_dir,
            xdg_dir,
            "settings.json",
            ".config",
            "user settings directory",
        )
        .unwrap_err();
        assert!(
            matches!(err, SecretError::Crypto(ref m) if m.contains("Cannot resolve user settings directory")),
            "expected fail-closed Crypto error for {platform:?}, got: {err}"
        );
    }
}

#[test]
fn roaming_migration_copies_regular_file_and_preserves_backup() {
    let dir = TempDir::new().unwrap();
    let roaming = dir
        .path()
        .join("roaming")
        .join("soclens")
        .join("settings.json");
    let target = dir
        .path()
        .join("local")
        .join("soclens")
        .join("settings.json");

    // Missing roaming file -> NotNeeded without creating target.
    assert_eq!(
        migrate_roaming_windows_settings_if_needed(&target, &roaming).unwrap(),
        RoamingMigrationOutcome::NotNeeded
    );
    assert!(fs::symlink_metadata(&target).is_err());

    fs::create_dir_all(roaming.parent().unwrap()).unwrap();
    let payload = br#"{"schema_version":2,"active_profile":"default","profiles":{}}"#;
    fs::write(&roaming, payload).unwrap();

    // Same path -> NotNeeded.
    assert_eq!(
        migrate_roaming_windows_settings_if_needed(&roaming, &roaming).unwrap(),
        RoamingMigrationOutcome::NotNeeded
    );

    // Normal migration copies roaming and leaves roaming intact.
    assert_eq!(
        migrate_roaming_windows_settings_if_needed(&target, &roaming).unwrap(),
        RoamingMigrationOutcome::Migrated
    );
    assert_eq!(fs::read(&target).unwrap(), payload);
    assert_eq!(fs::read(&roaming).unwrap(), payload);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Second call returns NotNeeded and never overwrites existing target.
    fs::write(&target, b"{\"updated\":true}").unwrap();
    assert_eq!(
        migrate_roaming_windows_settings_if_needed(&target, &roaming).unwrap(),
        RoamingMigrationOutcome::NotNeeded
    );
    assert_eq!(fs::read(&target).unwrap(), b"{\"updated\":true}");

    // Exact MAX_ROAMING_MIGRATION_BYTES boundary succeeds.
    let exact_roaming = dir.path().join("exact_roaming.json");
    let exact_target = dir.path().join("exact_target").join("settings.json");
    let exact_bytes = vec![b'a'; MAX_ROAMING_MIGRATION_BYTES as usize];
    fs::write(&exact_roaming, &exact_bytes).unwrap();
    assert_eq!(
        migrate_roaming_windows_settings_if_needed(&exact_target, &exact_roaming).unwrap(),
        RoamingMigrationOutcome::Migrated
    );
    assert_eq!(fs::read(&exact_target).unwrap().len(), exact_bytes.len());
}

#[cfg(unix)]
#[test]
fn roaming_migration_rejects_symlink_and_oversized_file() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = TempDir::new().unwrap();

    // 1. Symlink at roaming -> RejectedPolicy, target untouched.
    let secret = dir.path().join("outside.txt");
    fs::write(&secret, b"do-not-copy").unwrap();
    let sym_roaming = dir.path().join("sym_roaming.json");
    symlink(&secret, &sym_roaming).unwrap();
    let sym_target = dir.path().join("sym_target").join("settings.json");
    assert!(matches!(
        migrate_roaming_windows_settings_if_needed(&sym_target, &sym_roaming).unwrap(),
        RoamingMigrationOutcome::RejectedPolicy(_)
    ));
    assert!(fs::symlink_metadata(&sym_target).is_err());

    // 2. Dangling symlink at roaming -> RejectedPolicy.
    let dangling_roaming = dir.path().join("dangling_roaming.json");
    symlink(dir.path().join("missing.txt"), &dangling_roaming).unwrap();
    assert!(matches!(
        migrate_roaming_windows_settings_if_needed(&sym_target, &dangling_roaming).unwrap(),
        RoamingMigrationOutcome::RejectedPolicy(_)
    ));

    // 3. Symlinked parent directory for roaming -> RejectedPolicy.
    let real_roaming_dir = dir.path().join("real_roaming_dir");
    fs::create_dir_all(&real_roaming_dir).unwrap();
    fs::write(real_roaming_dir.join("settings.json"), b"{}").unwrap();
    let link_roaming_dir = dir.path().join("link_roaming_dir");
    symlink(&real_roaming_dir, &link_roaming_dir).unwrap();
    assert!(matches!(
        migrate_roaming_windows_settings_if_needed(
            &sym_target,
            &link_roaming_dir.join("settings.json")
        )
        .unwrap(),
        RoamingMigrationOutcome::RejectedPolicy(_)
    ));
    assert!(fs::symlink_metadata(&sym_target).is_err());

    // 4. Symlinked parent directory for target -> RejectedBlocking (fails closed at boot).
    let real_target_dir = dir.path().join("real_target_dir");
    fs::create_dir_all(&real_target_dir).unwrap();
    let link_target_dir = dir.path().join("link_target_dir");
    symlink(&real_target_dir, &link_target_dir).unwrap();
    let good_roaming = dir.path().join("good_roaming.json");
    fs::write(&good_roaming, b"{}").unwrap();
    assert!(matches!(
        migrate_roaming_windows_settings_if_needed(
            &link_target_dir.join("settings.json"),
            &good_roaming
        )
        .unwrap(),
        RoamingMigrationOutcome::RejectedBlocking(_)
    ));
    assert!(fs::symlink_metadata(real_target_dir.join("settings.json")).is_err());

    // 5. Dangling symlink at target -> NotNeeded (not treated as absent or overwritten).
    let dangling_dst = dir.path().join("never_created.json");
    let dangling_target = dir.path().join("dangling_target.json");
    symlink(&dangling_dst, &dangling_target).unwrap();
    assert_eq!(
        migrate_roaming_windows_settings_if_needed(&dangling_target, &good_roaming).unwrap(),
        RoamingMigrationOutcome::NotNeeded
    );
    assert!(fs::symlink_metadata(&dangling_target)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(fs::symlink_metadata(&dangling_dst).is_err());

    // 6. Oversized file (> 2 MiB) -> RejectedBlocking, target untouched.
    let big_roaming = dir.path().join("big_roaming.json");
    fs::write(
        &big_roaming,
        vec![b'x'; (MAX_ROAMING_MIGRATION_BYTES + 1) as usize],
    )
    .unwrap();
    let big_target = dir.path().join("big_target").join("settings.json");
    assert!(matches!(
        migrate_roaming_windows_settings_if_needed(&big_target, &big_roaming).unwrap(),
        RoamingMigrationOutcome::RejectedBlocking(_)
    ));
    assert!(fs::symlink_metadata(&big_target).is_err());

    // 7. Directory at roaming -> RejectedPolicy.
    let dir_roaming = dir.path().join("dir_roaming");
    fs::create_dir_all(&dir_roaming).unwrap();
    assert!(matches!(
        migrate_roaming_windows_settings_if_needed(&big_target, &dir_roaming).unwrap(),
        RoamingMigrationOutcome::RejectedPolicy(_)
    ));
    assert!(fs::symlink_metadata(&big_target).is_err());

    // 8. Empty paths -> RejectedBlocking.
    assert!(matches!(
        migrate_roaming_windows_settings_if_needed(Path::new(""), &good_roaming).unwrap(),
        RoamingMigrationOutcome::RejectedBlocking(_)
    ));
    assert!(matches!(
        migrate_roaming_windows_settings_if_needed(&big_target, Path::new("")).unwrap(),
        RoamingMigrationOutcome::RejectedBlocking(_)
    ));

    // 9. Unreadable roaming file returns Err when OS enforces 0o000 (non-root).
    let unreadable = dir.path().join("unreadable.json");
    fs::write(&unreadable, b"{}").unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let enforces_mode = fs::File::open(&unreadable).is_err();
    if enforces_mode {
        let unread_target = dir.path().join("unread_target").join("settings.json");
        let err =
            migrate_roaming_windows_settings_if_needed(&unread_target, &unreadable).unwrap_err();
        assert!(
            matches!(err, SecretError::Io(_)),
            "expected Io error, got: {err}"
        );
        assert!(fs::symlink_metadata(&unread_target).is_err());
    }
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn finish_roaming_windows_migration_redacts_errors_and_maps_outcomes() {
    assert_eq!(
        finish_roaming_windows_migration(Ok(RoamingMigrationOutcome::NotNeeded)),
        None
    );
    assert_eq!(
        finish_roaming_windows_migration(Ok(RoamingMigrationOutcome::Migrated)),
        None
    );
    assert_eq!(
        finish_roaming_windows_migration(Ok(RoamingMigrationOutcome::RejectedPolicy(
            "symlink rejected".into()
        ))),
        None
    );
    let fake_token = ["sk-proj-", "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"].concat();
    let blocking_msg = finish_roaming_windows_migration(Ok(
        RoamingMigrationOutcome::RejectedBlocking(format!("oversized with {fake_token}")),
    ))
    .expect("RejectedBlocking must yield load error so boot stays Locked");
    assert!(blocking_msg.starts_with("Failed to migrate roaming Windows settings:"));
    assert!(
        !blocking_msg.contains(&fake_token),
        "blocking migration error must redact secrets, got: {blocking_msg}"
    );
    let err = SecretError::Crypto(format!("read failed with {fake_token}"));
    let msg = finish_roaming_windows_migration(Err(err)).expect("Err must yield load error");
    assert!(msg.starts_with("Failed to migrate roaming Windows settings:"));
    assert!(
        !msg.contains(&fake_token),
        "migration error must redact secrets, got: {msg}"
    );
}

#[test]
fn get_or_create_local_kek_refuses_empty_path_without_touching_cwd() {
    let cwd = std::env::current_dir().unwrap();
    let before_entries: Vec<_> = fs::read_dir(&cwd)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .filter(|n| n.to_string_lossy().ends_with(".tmp"))
        .collect();
    #[cfg(unix)]
    let before_mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(&cwd).unwrap().permissions().mode() & 0o777
    };

    let err = get_or_create_local_kek(Path::new("")).unwrap_err();
    assert!(
        matches!(err, SecretError::Crypto(ref m) if m.contains("empty")),
        "expected Crypto error for empty keyfile path, got: {err}"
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
        use std::os::unix::fs::PermissionsExt;
        let after_mode = fs::symlink_metadata(&cwd).unwrap().permissions().mode() & 0o777;
        assert_eq!(after_mode, before_mode);
    }
}

#[test]
fn get_or_create_local_kek_refuses_bare_relative_filename_without_touching_cwd() {
    let cwd = std::env::current_dir().unwrap();
    let target = cwd.join("soclens-bare-relative-test.key");
    assert!(
        fs::symlink_metadata(&target).is_err(),
        "precondition: test target keyfile must not already exist"
    );
    let mut before_entries: Vec<_> = fs::read_dir(&cwd)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .filter(|n| n.to_string_lossy().ends_with(".tmp"))
        .collect();
    before_entries.sort();
    #[cfg(unix)]
    let before_mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(&cwd).unwrap().permissions().mode() & 0o777
    };

    let err = get_or_create_local_kek(Path::new("soclens-bare-relative-test.key")).unwrap_err();
    assert!(
        matches!(err, SecretError::Crypto(ref m) if m.contains("explicit parent directory")),
        "expected Crypto error for bare relative keyfile path, got: {err}"
    );
    assert!(
        !target.exists() && fs::symlink_metadata(&target).is_err(),
        "bare relative keyfile must not be created in cwd"
    );

    let mut after_entries: Vec<_> = fs::read_dir(&cwd)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .filter(|n| n.to_string_lossy().ends_with(".tmp"))
        .collect();
    after_entries.sort();
    assert_eq!(after_entries, before_entries);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let after_mode = fs::symlink_metadata(&cwd).unwrap().permissions().mode() & 0o777;
        assert_eq!(after_mode, before_mode);
    }
}
