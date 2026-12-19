use super::*;
use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn sample_kek(seed: u8) -> [u8; 32] {
    core::array::from_fn(|i| seed.wrapping_add((i as u8).wrapping_mul(13)))
}

fn sample_entries() -> BTreeMap<String, Zeroizing<String>> {
    let mut entries = BTreeMap::new();
    entries.insert(
        KEY_VAULT_MASTER.to_string(),
        Zeroizing::new("synthetic-vault-value-01".to_string()),
    );
    entries.insert(
        KEY_POSTGRES_DB_DSN.to_string(),
        Zeroizing::new(
            [
                "post",
                "gres://",
                "test",
                ":",
                "example",
                "@192.0.2.10:5432/soclens",
            ]
            .concat(),
        ),
    );
    entries.insert(
        KEY_ADMIN_SETTINGS_KEY.to_string(),
        Zeroizing::new("synthetic-admin-key-value-03".to_string()),
    );
    entries
}

fn parse_envelope(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("envelope must be valid JSON")
}

#[test]
fn hkdf_subkey_derivation_is_deterministic_and_domain_separated() {
    let kek_a = sample_kek(0x11);
    let kek_b = sample_kek(0x22);

    let sub_a1 = derive_keybag_subkey(&kek_a).unwrap();
    let sub_a2 = derive_keybag_subkey(&kek_a).unwrap();
    let sub_b = derive_keybag_subkey(&kek_b).unwrap();

    assert_eq!(*sub_a1, *sub_a2);
    assert_ne!(*sub_a1, kek_a);
    assert_ne!(*sub_a1, *sub_b);
}

#[test]
fn round_trip_seal_open_matches_expected_envelope_and_hides_plaintext() {
    let kek = sample_kek(0x33);
    let entries = sample_entries();

    let sealed = KeybagStore::seal_to_bytes(&kek, &entries).unwrap();
    let sealed_text = std::str::from_utf8(&sealed).unwrap();
    assert!(!sealed_text.contains("synthetic-vault-value-01"));
    assert!(!sealed_text.contains("192.0.2.10"));
    assert!(!sealed_text.contains("synthetic-admin-key-value-03"));

    let env = parse_envelope(&sealed);
    assert_eq!(
        env.get("schema_version").and_then(Value::as_u64),
        Some(KEYBAG_SCHEMA_VERSION as u64)
    );
    assert_eq!(
        env.get("format").and_then(Value::as_str),
        Some(KEYBAG_FORMAT)
    );
    assert_eq!(
        env.get("cipher").and_then(Value::as_str),
        Some(KEYBAG_CIPHER)
    );
    let nonce = STANDARD
        .decode(env.get("nonce").and_then(Value::as_str).unwrap())
        .unwrap();
    assert_eq!(nonce.len(), KEYBAG_NONCE_LEN);
    let ct = STANDARD
        .decode(env.get("ciphertext").and_then(Value::as_str).unwrap())
        .unwrap();
    assert!(ct.len() >= 16);

    let opened = KeybagStore::open_from_bytes(&kek, &sealed).unwrap();
    assert_eq!(opened.len(), entries.len());
    for (k, v) in &entries {
        assert_eq!(opened.get(k).map(|s| s.as_str()), Some(v.as_str()));
    }
}

#[test]
fn file_save_load_round_trip_absent_and_private_permissions() {
    let dir = TempDir::new().unwrap();
    let private_dir = dir.path().join("keybag-dir");
    let path = private_dir.join("keybag.json");
    let store = KeybagStore::new(path.clone()).unwrap();
    let kek = sample_kek(0x44);

    assert_eq!(store.path(), path.as_path());
    assert!(!store.exists());
    assert!(store.load(&kek).unwrap().is_none());

    let entries = sample_entries();
    store.save(&kek, &entries).unwrap();
    assert!(store.exists());

    #[cfg(unix)]
    {
        let dir_mode = fs::symlink_metadata(&private_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    let loaded = store.load(&kek).unwrap().expect("saved keybag must load");
    assert_eq!(loaded.len(), entries.len());
    for (k, v) in &entries {
        assert_eq!(loaded.get(k).map(|s| s.as_str()), Some(v.as_str()));
    }

    // Overwrite atomically and confirm updated contents and private mode persist.
    let mut updated = entries;
    updated.insert(
        KEY_ADMIN_SETTINGS_KEY.to_string(),
        Zeroizing::new("synthetic-admin-key-value-04".to_string()),
    );
    store.save(&kek, &updated).unwrap();
    #[cfg(unix)]
    {
        let file_mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
    }
    let reloaded = store
        .load(&kek)
        .unwrap()
        .expect("overwritten keybag must load");
    assert_eq!(
        reloaded.get(KEY_ADMIN_SETTINGS_KEY).map(|s| s.as_str()),
        Some("synthetic-admin-key-value-04")
    );

    let leftover_tmp: Vec<_> = fs::read_dir(&private_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftover_tmp.is_empty());
}

#[test]
fn rejects_wrong_kek_with_locked_or_invalid_key() {
    let kek_right = sample_kek(0x55);
    let kek_wrong = sample_kek(0x56);
    let sealed = KeybagStore::seal_to_bytes(&kek_right, &sample_entries()).unwrap();

    let err = KeybagStore::open_from_bytes(&kek_wrong, &sealed).unwrap_err();
    assert!(matches!(err, SecretError::LockedOrInvalidKey), "got: {err}");
}

#[test]
fn rejects_tampered_ciphertext_and_short_ciphertext() {
    let kek = sample_kek(0x66);
    let sealed = KeybagStore::seal_to_bytes(&kek, &sample_entries()).unwrap();

    let mut env = parse_envelope(&sealed);
    let mut ct = STANDARD
        .decode(env.get("ciphertext").and_then(Value::as_str).unwrap())
        .unwrap();
    ct[0] ^= 0x01;
    env["ciphertext"] = Value::String(STANDARD.encode(&ct));
    let tampered = serde_json::to_vec(&env).unwrap();
    let err = KeybagStore::open_from_bytes(&kek, &tampered).unwrap_err();
    assert!(matches!(err, SecretError::LockedOrInvalidKey), "got: {err}");

    env["ciphertext"] = Value::String(STANDARD.encode([1u8; 15]));
    let short_ct = serde_json::to_vec(&env).unwrap();
    let err = KeybagStore::open_from_bytes(&kek, &short_ct).unwrap_err();
    assert!(matches!(err, SecretError::LockedOrInvalidKey), "got: {err}");
}

#[test]
fn rejects_tampered_aad_headers_and_mismatched_aead_aad() {
    let kek = sample_kek(0x77);
    let sealed = KeybagStore::seal_to_bytes(&kek, &sample_entries()).unwrap();

    let mut env = parse_envelope(&sealed);
    env["schema_version"] = Value::from(2u32);
    let err = KeybagStore::open_from_bytes(&kek, &serde_json::to_vec(&env).unwrap()).unwrap_err();
    assert!(err.to_string().contains("schema_version"), "got: {err}");

    let mut env = parse_envelope(&sealed);
    env["format"] = Value::String("soclens-keybag-v2".to_string());
    let err = KeybagStore::open_from_bytes(&kek, &serde_json::to_vec(&env).unwrap()).unwrap_err();
    assert!(err.to_string().contains("format"), "got: {err}");

    let mut env = parse_envelope(&sealed);
    env["cipher"] = Value::String("AES-256-GCM".to_string());
    let err = KeybagStore::open_from_bytes(&kek, &serde_json::to_vec(&env).unwrap()).unwrap_err();
    assert!(err.to_string().contains("cipher"), "got: {err}");

    let mut env = parse_envelope(&sealed);
    env["probe_unknown_field_name"] = Value::String("unexpected".to_string());
    let err = KeybagStore::open_from_bytes(&kek, &serde_json::to_vec(&env).unwrap()).unwrap_err();
    assert!(
        matches!(err, SecretError::Crypto(ref msg) if msg == "Invalid keybag envelope JSON"),
        "expected static envelope JSON error, got: {err}"
    );
    assert!(!err.to_string().contains("probe_unknown_field_name"));

    // Prove AEAD authentication binds the canonical AAD even when header JSON fields match v1.
    let subkey = derive_keybag_subkey(&kek).unwrap();
    let cipher = Aes256GcmSiv::new_from_slice(subkey.as_slice()).unwrap();
    let nonce_bytes: [u8; 12] = [0xAB; 12];
    let wrong_aad =
        br#"{"cipher":"AES-256-GCM-SIV","format":"soclens-keybag-v1","schema_version":2}"#;
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: br#"{"k":"v"}"#,
                aad: wrong_aad,
            },
        )
        .unwrap();
    let forged = serde_json::json!({
        "schema_version": KEYBAG_SCHEMA_VERSION,
        "format": KEYBAG_FORMAT,
        "cipher": KEYBAG_CIPHER,
        "nonce": STANDARD.encode(nonce_bytes),
        "ciphertext": STANDARD.encode(ct),
    });
    let err =
        KeybagStore::open_from_bytes(&kek, &serde_json::to_vec(&forged).unwrap()).unwrap_err();
    assert!(matches!(err, SecretError::LockedOrInvalidKey), "got: {err}");
}

#[test]
fn rejects_wrong_nonce_length_11_and_13_bytes() {
    let kek = sample_kek(0x88);
    let sealed = KeybagStore::seal_to_bytes(&kek, &sample_entries()).unwrap();

    for bad_len in [11usize, 13usize] {
        let mut env = parse_envelope(&sealed);
        env["nonce"] = Value::String(STANDARD.encode(vec![0x42u8; bad_len]));
        let err =
            KeybagStore::open_from_bytes(&kek, &serde_json::to_vec(&env).unwrap()).unwrap_err();
        assert!(
            matches!(err, SecretError::Crypto(ref msg) if msg.to_lowercase().contains("nonce")),
            "expected nonce error for len {bad_len}, got: {err}"
        );
    }
}

#[test]
fn rejects_oversized_payload_on_seal_open_and_load() {
    let kek = sample_kek(0x99);
    let mut big_entries = BTreeMap::new();
    big_entries.insert(
        "blob".to_string(),
        Zeroizing::new("A".repeat(MAX_KEYBAG_FILE_BYTES as usize)),
    );
    let err = KeybagStore::seal_to_bytes(&kek, &big_entries).unwrap_err();
    assert!(err.to_string().contains("byte limit"), "got: {err}");

    let oversized = vec![b' '; (MAX_KEYBAG_FILE_BYTES + 1) as usize];
    let err = KeybagStore::open_from_bytes(&kek, &oversized).unwrap_err();
    assert!(err.to_string().contains("byte limit"), "got: {err}");

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("oversized.json");
    fs::write(&path, &oversized).unwrap();
    let store = KeybagStore::new(path).unwrap();
    let err = store.load(&kek).unwrap_err();
    assert!(err.to_string().contains("byte limit"), "got: {err}");

    // Raw string lengths sit well under 256 KiB, but JSON escaping expands past the limit.
    let mut escaped_ctrl = BTreeMap::new();
    escaped_ctrl.insert(
        "ctrl".to_string(),
        Zeroizing::new("\u{0001}".repeat(50_000)),
    );
    let err = KeybagStore::seal_to_bytes(&kek, &escaped_ctrl).unwrap_err();
    assert!(err.to_string().contains("byte limit"), "got: {err}");

    let mut escaped_quotes = BTreeMap::new();
    escaped_quotes.insert("quotes".to_string(), Zeroizing::new("\"".repeat(150_000)));
    let err = KeybagStore::seal_to_bytes(&kek, &escaped_quotes).unwrap_err();
    assert!(err.to_string().contains("byte limit"), "got: {err}");
}

#[test]
fn rejects_corrupt_json_and_non_map_plaintext() {
    let kek = sample_kek(0xAA);
    let err = KeybagStore::open_from_bytes(&kek, b"{not json").unwrap_err();
    assert!(err.to_string().contains("envelope JSON"), "got: {err}");

    let subkey = derive_keybag_subkey(&kek).unwrap();
    let cipher = Aes256GcmSiv::new_from_slice(subkey.as_slice()).unwrap();
    let nonce_bytes: [u8; 12] = [0xCD; 12];
    let aad = serde_json::json!({
        "cipher": KEYBAG_CIPHER,
        "format": KEYBAG_FORMAT,
        "schema_version": KEYBAG_SCHEMA_VERSION,
    });
    let aad_bytes = crate::settings_store::crypto::canonical_json_bytes(&aad).unwrap();
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: br#"["not","an","object"]"#,
                aad: &aad_bytes,
            },
        )
        .unwrap();
    let env = serde_json::json!({
        "schema_version": KEYBAG_SCHEMA_VERSION,
        "format": KEYBAG_FORMAT,
        "cipher": KEYBAG_CIPHER,
        "nonce": STANDARD.encode(nonce_bytes),
        "ciphertext": STANDARD.encode(ct),
    });
    let err = KeybagStore::open_from_bytes(&kek, &serde_json::to_vec(&env).unwrap()).unwrap_err();
    assert!(err.to_string().contains("plaintext JSON"), "got: {err}");

    let malformed_ct = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: br#"{"k":"synthetic-secret-val",broken}"#,
                aad: &aad_bytes,
            },
        )
        .unwrap();
    let malformed_env = serde_json::json!({
        "schema_version": KEYBAG_SCHEMA_VERSION,
        "format": KEYBAG_FORMAT,
        "cipher": KEYBAG_CIPHER,
        "nonce": STANDARD.encode(nonce_bytes),
        "ciphertext": STANDARD.encode(malformed_ct),
    });
    let err = KeybagStore::open_from_bytes(&kek, &serde_json::to_vec(&malformed_env).unwrap())
        .unwrap_err();
    assert!(
        matches!(
            err,
            SecretError::Crypto(ref msg) if msg == "Invalid keybag plaintext JSON payload"
        ),
        "got: {err}"
    );
    assert!(!err.to_string().contains("synthetic-secret-val"));
}

#[test]
fn rejects_directory_target_and_missing_parent_returns_none_on_load() {
    let dir = TempDir::new().unwrap();
    let kek = sample_kek(0xBC);
    let entries = sample_entries();

    let missing_parent = dir.path().join("missing").join("keybag.json");
    assert!(KeybagStore::new(missing_parent)
        .unwrap()
        .load(&kek)
        .unwrap()
        .is_none());

    let subdir = dir.path().join("subdir");
    fs::create_dir(&subdir).unwrap();
    let dir_store = KeybagStore::new(subdir).unwrap();
    let load_err = dir_store.load(&kek).unwrap_err();
    assert!(
        load_err.to_string().contains("regular file"),
        "got: {load_err}"
    );
    let save_err = dir_store.save(&kek, &entries).unwrap_err();
    assert!(
        save_err.to_string().contains("directory"),
        "got: {save_err}"
    );
}

#[test]
fn rejects_empty_relative_and_traversal_paths() {
    assert!(KeybagStore::new(PathBuf::new()).is_err());
    assert!(KeybagStore::new(PathBuf::from("keybag.json")).is_err());
    assert!(KeybagStore::new(PathBuf::from("./keybag.json")).is_err());
    assert!(KeybagStore::new(PathBuf::from("../keybag.json")).is_err());
    assert!(KeybagStore::new(PathBuf::from("sub/keybag.json")).is_err());
    assert!(KeybagStore::new(PathBuf::from("sub/../keybag.json")).is_err());
    assert!(KeybagStore::new(PathBuf::from("/abs/sub/../keybag.json")).is_err());
    assert!(KeybagStore::new(PathBuf::from("/")).is_err());
}

#[cfg(unix)]
#[test]
fn rejects_symlink_destination_and_symlink_parent() {
    let dir = TempDir::new().unwrap();
    let kek = sample_kek(0xBB);
    let entries = sample_entries();

    let real_file = dir.path().join("real.json");
    let real_store = KeybagStore::new(real_file.clone()).unwrap();
    real_store.save(&kek, &entries).unwrap();
    let original_bytes = fs::read(&real_file).unwrap();

    let link_file = dir.path().join("link.json");
    std::os::unix::fs::symlink(&real_file, &link_file).unwrap();
    let link_store = KeybagStore::new(link_file.clone()).unwrap();
    assert!(link_store.exists());
    let load_err = link_store.load(&kek).unwrap_err();
    assert!(load_err.to_string().contains("symlink"), "got: {load_err}");
    let save_err = link_store.save(&kek, &entries).unwrap_err();
    assert!(save_err.to_string().contains("symlink"), "got: {save_err}");
    assert_eq!(fs::read(&real_file).unwrap(), original_bytes);

    let real_parent = dir.path().join("real-parent");
    fs::create_dir(&real_parent).unwrap();
    let nested_real = real_parent.join("keybag.json");
    KeybagStore::new(nested_real.clone())
        .unwrap()
        .save(&kek, &entries)
        .unwrap();
    let original_nested = fs::read(&nested_real).unwrap();

    let link_parent = dir.path().join("link-parent");
    std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();
    let via_link_parent = KeybagStore::new(link_parent.join("keybag.json")).unwrap();
    let load_err = via_link_parent.load(&kek).unwrap_err();
    assert!(load_err.to_string().contains("symlink"), "got: {load_err}");
    let save_err = via_link_parent.save(&kek, &entries).unwrap_err();
    assert!(save_err.to_string().contains("symlink"), "got: {save_err}");
    assert_eq!(fs::read(&nested_real).unwrap(), original_nested);

    assert!(KeybagStore::new(link_parent.join("..").join("keybag.json")).is_err());
}
