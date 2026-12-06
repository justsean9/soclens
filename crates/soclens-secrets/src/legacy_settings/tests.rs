use super::crypto::{canonical_json_bytes, unwrap_dek, wrap_dek_with_kek};
use super::keystore::{
    fetch_kek_from_keyring_entry, fetch_kek_from_local_keyfile, get_or_create_kek_in_keyring_entry,
    get_or_create_local_kek, unwrap_windows_dpapi_dek_with, KeystoreProvider,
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
        let mut kek = vec![0u8; 32];
        OsRng.fill_bytes(&mut kek);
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

    let kek = [0x11u8; 32];
    let dek = [0x22u8; 32];
    let key_id = "abcd1234abcd1234";
    fs::write(
        &keyfile,
        serde_json::json!({
            "schema_version": 1,
            "active_key_id": key_id,
            "keys": { key_id: STANDARD.encode(kek) }
        })
        .to_string(),
    )
    .unwrap();

    let wrap_nonce = [0x33u8; 12];
    let wrap_aad = canonical_json_bytes(&serde_json::json!({
        "purpose": "dek-wrap",
        "format": ENCRYPTED_SETTINGS_FORMAT,
        "type": "local_keyfile",
        "key_id": key_id
    }))
    .unwrap();
    let wrapped_dek = Aes256Gcm::new_from_slice(&kek)
        .unwrap()
        .encrypt(
            aes_gcm::Nonce::from_slice(&wrap_nonce),
            aes_gcm::aead::Payload {
                msg: &dek,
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
    let nonce = [0x44u8; 12];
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
    let ciphertext = Aes256Gcm::new_from_slice(&dek)
        .unwrap()
        .encrypt(
            aes_gcm::Nonce::from_slice(&nonce),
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
    let secret_kek = [0xAAu8; 32];
    fs::write(
        &keyfile,
        serde_json::json!({
            "schema_version": 1,
            "active_key_id": "validkey12345678",
            "other_secret": STANDARD.encode(secret_kek),
            "keys": {
                "validkey12345678": STANDARD.encode([0xBBu8; 32]),
                "nested": { "inner": STANDARD.encode(secret_kek) }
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
    let dek = [0x55u8; 32];

    let mut evil_meta = Map::new();
    evil_meta.insert("type".into(), Value::String("macos_keychain".into()));
    evil_meta.insert("service".into(), Value::String("com.other.app".into()));
    evil_meta.insert("account".into(), Value::String("victim-user".into()));
    evil_meta.insert("wrap_cipher".into(), Value::String(CIPHER_GCM_SIV.into()));
    let (wrap_nonce, wrapped) = wrap_dek_with_kek(&dek, kek.as_slice(), &evil_meta).unwrap();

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
    let salt_b64 = STANDARD.encode([0x77u8; 16]);
    let wrap_nonce_b64 = STANDARD.encode([0x88u8; 12]);
    let wrapped_dek_b64 = STANDARD.encode([0x99u8; 48]);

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

    let mut store = OriginalSettingsStore::default();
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
fn windows_dpapi_envelope_validates_fields_and_decodes_expected_entropy() {
    let expected_dek = [0x42u8; 32];
    let salt = [0x19u8; 32];
    let wrapped_blob = b"mock-dpapi-protected-blob";

    let kp = serde_json::json!({
        "type": "windows_dpapi",
        "entropy_salt": STANDARD.encode(salt),
        "wrapped_dek": STANDARD.encode(wrapped_blob),
    });
    let dek = unwrap_windows_dpapi_dek_with(kp.as_object().unwrap(), |blob, entropy| {
        assert_eq!(blob, wrapped_blob);
        assert!(entropy.starts_with(b"soclens-settings-dpapi-v1:"));
        assert_eq!(&entropy[26..], &salt);
        Ok(Zeroizing::new(expected_dek.to_vec()))
    })
    .unwrap();
    assert_eq!(dek.as_slice(), &expected_dek);

    // Reject invalid entropy_salt length
    let bad_salt = serde_json::json!({
        "type": "windows_dpapi",
        "entropy_salt": STANDARD.encode([0x01u8; 8]),
        "wrapped_dek": STANDARD.encode(wrapped_blob),
    });
    assert!(
        unwrap_windows_dpapi_dek_with(bad_salt.as_object().unwrap(), |_, _| {
            Ok(Zeroizing::new(expected_dek.to_vec()))
        })
        .is_err()
    );

    // Reject unexpected unwrapped DEK length
    assert!(
        unwrap_windows_dpapi_dek_with(kp.as_object().unwrap(), |_, _| {
            Ok(Zeroizing::new(vec![0u8; 16]))
        })
        .is_err()
    );

    // Via unwrap_dek directly: must validate DPAPI without requiring wrap_nonce
    let dir = TempDir::new().unwrap();
    let keyfile = dir.path().join(".settings.key");
    let err = unwrap_dek(
        kp.as_object().unwrap(),
        &keyfile,
        None,
        &UnavailableKeystore,
    )
    .unwrap_err()
    .to_string();
    assert!(
        !err.contains("wrap_nonce"),
        "windows_dpapi must not require wrap_nonce, got: {err}"
    );
}

#[test]
fn passphrase_envelope_round_trips_and_rejects_short_payload_nonce() {
    let dir = TempDir::new().unwrap();
    let settings_path = dir.path().join("passphrase_cfg").join("settings.json");
    let keyfile = dir.path().join(".settings.key");

    let mut store = OriginalSettingsStore::default();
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
    raw["nonce"] = Value::String(STANDARD.encode([0x55u8; 5]));
    let bad_nonce_path = dir.path().join("bad_nonce_settings.json");
    fs::write(&bad_nonce_path, raw.to_string()).unwrap();

    let err = load_settings_from_path(&bad_nonce_path, &keyfile, Some("strong-passphrase-test"))
        .unwrap_err();
    assert!(err.to_string().contains("nonce length"));
}
