use super::*;
use crate::keybag::{KeybagStore, KEY_ADMIN_SETTINGS_KEY, KEY_POSTGRES_DB_DSN, KEY_VAULT_MASTER};
use crate::settings_store::{
    save_settings_with_passphrase, KeystoreFallbackPolicy, SettingsStore, DEFAULT_KEYCHAIN_ACCOUNT,
    KEYCHAIN_SERVICE_NAME,
};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

struct KeystoreGate {
    entered_tx: mpsc::SyncSender<()>,
    proceed_rx: Mutex<mpsc::Receiver<()>>,
}

#[derive(Default)]
struct MockKeystoreState {
    root_keks: BTreeMap<(String, String), Zeroizing<[u8; 32]>>,
    prior_secrets: BTreeMap<(String, String), Zeroizing<String>>,
    fetch_kek_calls: usize,
    get_or_create_kek_calls: usize,
    load_prior_calls: usize,
    prior_keys_probed: Vec<(String, String)>,
    distinct_entries_touched: HashSet<(String, String)>,
    fail_kek: bool,
    fail_prior: bool,
    gate: Option<Arc<KeystoreGate>>,
}

#[derive(Clone, Default)]
struct MockKeybagKeystore {
    state: Arc<Mutex<MockKeystoreState>>,
}

impl MockKeybagKeystore {
    fn with_root_kek(kek: [u8; 32]) -> Self {
        let mock = Self::default();
        mock.state.lock().unwrap().root_keks.insert(
            (
                KEYCHAIN_SERVICE_NAME.to_string(),
                DEFAULT_KEYCHAIN_ACCOUNT.to_string(),
            ),
            Zeroizing::new(kek),
        );
        mock
    }

    fn seed_prior(&self, account: &str, value: &str) {
        self.state.lock().unwrap().prior_secrets.insert(
            (PRIOR_KEYRING_SERVICE.to_string(), account.to_string()),
            Zeroizing::new(value.to_string()),
        );
    }

    fn reset_counts(&self) {
        let mut st = self.state.lock().unwrap();
        st.fetch_kek_calls = 0;
        st.get_or_create_kek_calls = 0;
        st.load_prior_calls = 0;
        st.prior_keys_probed.clear();
        st.distinct_entries_touched.clear();
    }

    fn total_kek_calls(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.fetch_kek_calls + st.get_or_create_kek_calls
    }

    fn total_calls(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.fetch_kek_calls + st.get_or_create_kek_calls + st.load_prior_calls
    }

    fn load_prior_calls(&self) -> usize {
        self.state.lock().unwrap().load_prior_calls
    }

    fn distinct_entries_touched(&self) -> HashSet<(String, String)> {
        self.state.lock().unwrap().distinct_entries_touched.clone()
    }

    fn prior_value(&self, account: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .prior_secrets
            .get(&(PRIOR_KEYRING_SERVICE.to_string(), account.to_string()))
            .map(|v| v.as_str().to_string())
    }

    fn fetch_kek_calls(&self) -> usize {
        self.state.lock().unwrap().fetch_kek_calls
    }

    fn get_or_create_kek_calls(&self) -> usize {
        self.state.lock().unwrap().get_or_create_kek_calls
    }

    fn set_fail_kek(&self, fail: bool) {
        self.state.lock().unwrap().fail_kek = fail;
    }

    fn set_fail_prior(&self, fail: bool) {
        self.state.lock().unwrap().fail_prior = fail;
    }

    fn set_gate(&self, gate: Arc<KeystoreGate>) {
        self.state.lock().unwrap().gate = Some(gate);
    }
}

impl KeybagKeystore for MockKeybagKeystore {
    fn platform_type(&self) -> &'static str {
        "os_keyring"
    }

    fn fetch_root_kek(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, SecretError> {
        let mut st = self.state.lock().unwrap();
        st.fetch_kek_calls += 1;
        st.distinct_entries_touched
            .insert((service.to_string(), account.to_string()));
        if st.fail_kek {
            return Err(SecretError::Crypto("mock keystore failure".into()));
        }
        Ok(st
            .root_keks
            .get(&(service.to_string(), account.to_string()))
            .map(|k| Zeroizing::new(**k)))
    }

    fn get_or_create_root_kek(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<[u8; 32]>, SecretError> {
        let gate = {
            let mut st = self.state.lock().unwrap();
            st.get_or_create_kek_calls += 1;
            st.distinct_entries_touched
                .insert((service.to_string(), account.to_string()));
            if st.fail_kek {
                return Err(SecretError::Crypto("mock keystore failure".into()));
            }
            st.gate.take()
        };
        if let Some(gate) = gate {
            let _ = gate.entered_tx.try_send(());
            let _ = gate
                .proceed_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
        }
        let mut st = self.state.lock().unwrap();
        let entry = st
            .root_keks
            .entry((service.to_string(), account.to_string()))
            .or_insert_with(|| Zeroizing::new(crate::os_random_array::<32>().unwrap()));
        Ok(Zeroizing::new(**entry))
    }

    fn load_prior_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<String>>, SecretError> {
        let mut st = self.state.lock().unwrap();
        st.load_prior_calls += 1;
        st.prior_keys_probed
            .push((service.to_string(), account.to_string()));
        st.distinct_entries_touched
            .insert((service.to_string(), account.to_string()));
        if st.fail_prior {
            return Err(SecretError::Crypto("mock prior read failure".into()));
        }
        Ok(st
            .prior_secrets
            .get(&(service.to_string(), account.to_string()))
            .cloned())
    }
}

fn sample_kek(seed: u8) -> [u8; 32] {
    core::array::from_fn(|i| seed.wrapping_add((i as u8).wrapping_mul(17)))
}

fn synthetic_dsn(ip_last_octet: u8) -> String {
    [
        "post",
        "gres://",
        "tester",
        ":",
        "example_pass",
        "@192.0.2.",
        &ip_last_octet.to_string(),
        ":5432/soclens",
    ]
    .concat()
}

fn sample_settings_store(marker: &str) -> SettingsStore {
    let mut store = SettingsStore::default();
    store
        .profiles
        .get_mut("default")
        .unwrap()
        .insert("SOCLENS_TEST_MARKER".to_string(), marker.to_string());
    store
}

#[test]
fn t1_repeated_reads_writes_and_settings_use_at_most_one_root_kek_read() {
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let settings_path = dir.path().join("settings.json");
    let keyfile_path = dir.path().join(".settings.key");
    let kek = sample_kek(0x11);
    let dsn = synthetic_dsn(10);

    let v1 = ["sample-", "vault-", "01"].concat();
    let v2 = ["sample-", "vault-", "02"].concat();
    let a1 = ["sample-", "admin-", "01"].concat();
    let a2 = ["sample-", "admin-", "02"].concat();
    let mut initial = BTreeMap::new();
    initial.insert(KEY_VAULT_MASTER.to_string(), Zeroizing::new(v1.clone()));
    initial.insert(KEY_POSTGRES_DB_DSN.to_string(), Zeroizing::new(dsn.clone()));
    initial.insert(
        KEY_ADMIN_SETTINGS_KEY.to_string(),
        Zeroizing::new(a1.clone()),
    );
    KeybagStore::new(keybag_path.clone())
        .unwrap()
        .save(&kek, &initial)
        .unwrap();

    let mock = MockKeybagKeystore::with_root_kek(kek);
    let session = KeybagSession::new(keybag_path, Arc::new(mock.clone())).unwrap();
    assert_eq!(session.mode(), KeybagMode::Locked);
    assert!(!session.is_unlocked());
    assert!(!session.has_cached_kek());
    assert_eq!(mock.total_calls(), 0);

    let gen1 = session.unlock_os_native(true).unwrap();
    assert_eq!(gen1, 1);
    assert_eq!(session.mode(), KeybagMode::OsNative);
    assert!(session.is_unlocked());
    assert!(session.has_cached_kek());
    assert_eq!(session.unlock_os_native(true).unwrap(), gen1);

    for _ in 0..5 {
        assert_eq!(
            session
                .get(KEY_VAULT_MASTER)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some(v1.as_str())
        );
        assert_eq!(
            session
                .get(KEY_POSTGRES_DB_DSN)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some(dsn.as_str())
        );
        assert_eq!(
            session
                .get(KEY_ADMIN_SETTINGS_KEY)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some(a1.as_str())
        );
    }

    assert!(session.set(KEY_VAULT_MASTER, &v2).unwrap());
    assert!(session.set(KEY_ADMIN_SETTINGS_KEY, &a2).unwrap());
    let hex_key = session
        .get_or_create_random_hex_if("session_hmac_key", 32, || true)
        .unwrap();
    assert_eq!(hex_key.len(), 64);
    assert_eq!(
        session
            .get_or_create_random_hex_if("session_hmac_key", 32, || true)
            .unwrap()
            .as_str(),
        hex_key.as_str()
    );

    let store_in = sample_settings_store("roundtrip-ok");
    let save_summary = session
        .save_settings_to_path(
            &store_in,
            &settings_path,
            &keyfile_path,
            KeystoreFallbackPolicy::FailClosed,
        )
        .unwrap();
    assert!(save_summary.contains("AES-256-GCM-SIV"));

    let (store_out, load_summary) = session
        .load_settings_from_path(&settings_path, &keyfile_path, None)
        .unwrap();
    assert!(load_summary.contains("AES-256-GCM-SIV"));
    assert_eq!(
        store_out
            .profiles
            .get("default")
            .and_then(|p| p.get("SOCLENS_TEST_MARKER"))
            .map(String::as_str),
        Some("roundtrip-ok")
    );

    assert_eq!(mock.total_kek_calls(), 1);
    assert_eq!(mock.load_prior_calls(), 0);
    let touched = mock.distinct_entries_touched();
    assert_eq!(touched.len(), 1);
    assert!(touched.contains(&(
        KEYCHAIN_SERVICE_NAME.to_string(),
        DEFAULT_KEYCHAIN_ACCOUNT.to_string()
    )));
}

#[test]
fn t2_writing_unchanged_value_is_strict_noop() {
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0x22));
    let session = KeybagSession::new(keybag_path.clone(), Arc::new(mock.clone())).unwrap();
    session.unlock_os_native(false).unwrap();

    let mirror_dsn = synthetic_dsn(20);
    assert!(session.set("mirror_dsn", &mirror_dsn).unwrap());
    let bytes_before = fs::read(&keybag_path).unwrap();
    let mtime_before = fs::metadata(&keybag_path).unwrap().modified().unwrap();

    thread::sleep(Duration::from_millis(25));
    mock.reset_counts();

    assert!(!session.set("mirror_dsn", &mirror_dsn).unwrap());
    assert!(!session.delete("nonexistent_key").unwrap());
    assert_eq!(mock.total_calls(), 0);
    assert_eq!(fs::read(&keybag_path).unwrap(), bytes_before);
    assert_eq!(
        fs::metadata(&keybag_path).unwrap().modified().unwrap(),
        mtime_before
    );
}

#[test]
fn t3_probed_absent_keys_are_cached_and_cleared_on_set() {
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0x33));
    let session = KeybagSession::new(keybag_path, Arc::new(mock.clone())).unwrap();
    session.unlock_os_native(true).unwrap();

    for &key in PRIOR_MIGRATION_KEYS {
        assert!(session.is_probed_absent(key));
    }
    mock.reset_counts();

    assert!(session.get("custom_missing_key").unwrap().is_none());
    assert!(session.is_probed_absent("custom_missing_key"));
    assert!(session.get("custom_missing_key").unwrap().is_none());
    assert_eq!(mock.total_calls(), 0);

    assert!(session.set("custom_missing_key", "now-present").unwrap());
    assert!(!session.is_probed_absent("custom_missing_key"));
    assert_eq!(
        session
            .get("custom_missing_key")
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some("now-present")
    );
    assert!(session.delete("custom_missing_key").unwrap());
    assert!(session.get("custom_missing_key").unwrap().is_none());
    assert!(session.is_probed_absent("custom_missing_key"));
    assert_eq!(mock.total_calls(), 0);
}

#[test]
fn t4_one_time_non_destructive_migration_persists_and_never_reprobes() {
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let dsn = synthetic_dsn(40);
    let prior_v = ["prior-", "sample-", "01"].concat();
    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0x44));
    mock.seed_prior(KEY_VAULT_MASTER, &prior_v);
    mock.seed_prior(KEY_POSTGRES_DB_DSN, &dsn);
    mock.seed_prior(KEY_ADMIN_SETTINGS_KEY, "   ");

    // allow_prior_migration=false must not probe prior entries or write keybag yet.
    let no_mig_session = KeybagSession::new(keybag_path.clone(), Arc::new(mock.clone())).unwrap();
    no_mig_session.unlock_os_native(false).unwrap();
    assert_eq!(mock.load_prior_calls(), 0);
    assert!(!keybag_path.exists());
    for &key in PRIOR_MIGRATION_KEYS {
        assert!(!no_mig_session.is_probed_absent(key));
    }
    no_mig_session.wipe();
    mock.reset_counts();

    let session = KeybagSession::new(keybag_path.clone(), Arc::new(mock.clone())).unwrap();
    session.unlock_os_native(true).unwrap();

    assert!(keybag_path.is_file());
    assert_eq!(mock.total_kek_calls(), 1);
    assert_eq!(mock.load_prior_calls(), PRIOR_MIGRATION_KEYS.len());

    assert_eq!(
        session
            .get(KEY_VAULT_MASTER)
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some(prior_v.as_str())
    );
    assert_eq!(
        session
            .get(KEY_POSTGRES_DB_DSN)
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some(dsn.as_str())
    );
    assert!(session.get(KEY_ADMIN_SETTINGS_KEY).unwrap().is_none());
    assert!(session.is_probed_absent(KEY_ADMIN_SETTINGS_KEY));

    // Non-destructive: prior keyring entries remain untouched.
    assert_eq!(
        mock.prior_value(KEY_VAULT_MASTER).as_deref(),
        Some(prior_v.as_str())
    );
    assert_eq!(
        mock.prior_value(KEY_POSTGRES_DB_DSN).as_deref(),
        Some(dsn.as_str())
    );
    assert_eq!(
        mock.prior_value(KEY_ADMIN_SETTINGS_KEY).as_deref(),
        Some("   ")
    );

    // Wipe and re-unlock: must read keybag.enc.json with 0 prior probes and 1 KEK read.
    session.wipe();
    mock.reset_counts();
    session.unlock_os_native(true).unwrap();

    assert_eq!(mock.total_kek_calls(), 1);
    assert_eq!(mock.load_prior_calls(), 0);
    assert_eq!(mock.distinct_entries_touched().len(), 1);
    assert_eq!(
        session
            .get(KEY_VAULT_MASTER)
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some(prior_v.as_str())
    );
}

#[test]
fn t5_master_passphrase_mode_makes_zero_os_keystore_calls() {
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let settings_path = dir.path().join("settings.json");
    let keyfile_path = dir.path().join(".settings.key");
    let passphrase = ["test", "-pass-", "phrase-01"].concat();

    save_settings_with_passphrase(
        &sample_settings_store("passphrase-mode"),
        &settings_path,
        &passphrase,
    )
    .unwrap();

    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0x55));
    mock.set_fail_kek(true);
    let session = KeybagSession::new(keybag_path.clone(), Arc::new(mock.clone())).unwrap();
    session.unlock_master_passphrase();

    assert_eq!(session.mode(), KeybagMode::MasterPassphrase);
    assert!(session.is_unlocked());
    assert!(!session.has_cached_kek());
    assert!(session.get(KEY_VAULT_MASTER).unwrap().is_none());
    assert!(!session.set(KEY_VAULT_MASTER, "ignored").unwrap());
    assert!(!session.delete(KEY_VAULT_MASTER).unwrap());
    assert!(!keybag_path.exists());

    let err = session
        .get_or_create_random_hex_if("admin_key", 32, || true)
        .unwrap_err();
    assert!(matches!(err, SecretError::LockedOrInvalidKey), "got: {err}");

    let (loaded, summary) = session
        .load_settings_from_path(&settings_path, &keyfile_path, Some(&passphrase))
        .unwrap();
    assert!(summary.contains("argon2id_passphrase"));
    assert_eq!(
        loaded
            .profiles
            .get("default")
            .and_then(|p| p.get("SOCLENS_TEST_MARKER"))
            .map(String::as_str),
        Some("passphrase-mode")
    );

    let save_err = session
        .save_settings_to_path(
            &loaded,
            &settings_path,
            &keyfile_path,
            KeystoreFallbackPolicy::FailClosed,
        )
        .unwrap_err();
    assert!(
        matches!(save_err, SecretError::LockedOrInvalidKey),
        "got: {save_err}"
    );
    assert_eq!(mock.total_calls(), 0);

    // Switching from OsNative to MasterPassphrase wipes cached KEK immediately.
    mock.set_fail_kek(false);
    session.unlock_os_native(false).unwrap();
    assert!(session.has_cached_kek());
    let gen_before = session.generation();
    session.unlock_master_passphrase();
    assert_eq!(session.mode(), KeybagMode::MasterPassphrase);
    assert!(!session.has_cached_kek());
    assert!(session.generation() > gen_before);
}

#[test]
fn t6_wipe_zeroizes_kek_and_fails_closed_until_reunlocked() {
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let settings_path = dir.path().join("settings.json");
    let keyfile_path = dir.path().join(".settings.key");
    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0x66));
    let session = KeybagSession::new(keybag_path.clone(), Arc::new(mock.clone())).unwrap();
    let gen1 = session.unlock_os_native(false).unwrap();
    assert!(session.set(KEY_VAULT_MASTER, "persisted-value").unwrap());
    session
        .save_settings_to_path(
            &sample_settings_store("wipe-check"),
            &settings_path,
            &keyfile_path,
            KeystoreFallbackPolicy::FailClosed,
        )
        .unwrap();
    let before_guard_fail = fs::read(&keybag_path).unwrap();

    // guard() returning false fails closed and leaves disk untouched.
    let guard_err = session
        .set_if(KEY_VAULT_MASTER, "should-not-write", || false)
        .unwrap_err();
    assert!(
        matches!(guard_err, SecretError::LockedOrInvalidKey),
        "got: {guard_err}"
    );
    let del_guard_err = session.delete_if(KEY_VAULT_MASTER, || false).unwrap_err();
    assert!(
        matches!(del_guard_err, SecretError::LockedOrInvalidKey),
        "got: {del_guard_err}"
    );
    assert!(session
        .get_or_create_random_hex_if("bad_len_zero", 0, || true)
        .is_err());
    assert!(session
        .get_or_create_random_hex_if("bad_len_over", 129, || true)
        .is_err());
    assert_eq!(fs::read(&keybag_path).unwrap(), before_guard_fail);

    session.wipe();
    assert_eq!(session.mode(), KeybagMode::Locked);
    assert!(!session.is_unlocked());
    assert!(!session.has_cached_kek());
    assert!(session.generation() > gen1);

    assert!(matches!(
        session.get(KEY_VAULT_MASTER),
        Err(SecretError::LockedOrInvalidKey)
    ));
    assert!(matches!(
        session.set(KEY_VAULT_MASTER, "after-wipe"),
        Err(SecretError::LockedOrInvalidKey)
    ));
    assert!(matches!(
        session.delete(KEY_VAULT_MASTER),
        Err(SecretError::LockedOrInvalidKey)
    ));
    assert!(matches!(
        session.load_settings_from_path(&settings_path, &keyfile_path, None),
        Err(SecretError::LockedOrInvalidKey)
    ));
    assert!(matches!(
        session.save_settings_to_path(
            &sample_settings_store("blocked"),
            &settings_path,
            &keyfile_path,
            KeystoreFallbackPolicy::FailClosed,
        ),
        Err(SecretError::LockedOrInvalidKey)
    ));

    // Re-unlock restores access.
    mock.reset_counts();
    let gen2 = session.unlock_os_native(false).unwrap();
    assert!(gen2 > gen1);
    assert_eq!(mock.total_kek_calls(), 1);
    assert_eq!(
        session
            .get(KEY_VAULT_MASTER)
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some("persisted-value")
    );
}

#[test]
fn t7_concurrent_wipe_aborts_inflight_unlock_and_concurrent_sets_stay_consistent() {
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0x77));
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (proceed_tx, proceed_rx) = mpsc::sync_channel(1);
    mock.set_gate(Arc::new(KeystoreGate {
        entered_tx,
        proceed_rx: Mutex::new(proceed_rx),
    }));

    let session = KeybagSession::new(keybag_path.clone(), Arc::new(mock.clone())).unwrap();
    let unlock_session = session.clone();
    let handle = thread::spawn(move || unlock_session.unlock_os_native(false));

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("unlock thread did not enter mock keystore");
    session.wipe();
    proceed_tx.send(()).unwrap();

    let unlock_res = handle.join().unwrap();
    assert!(
        matches!(unlock_res, Err(SecretError::LockedOrInvalidKey)),
        "expected concurrent wipe to abort unlock fail-closed, got: {unlock_res:?}"
    );
    assert_eq!(session.mode(), KeybagMode::Locked);
    assert!(!session.has_cached_kek());

    // Concurrent unlock_os_native calls must deduplicate to a single Root KEK read.
    mock.reset_counts();
    let mut unlock_workers = Vec::new();
    for _ in 0..4 {
        let s = session.clone();
        unlock_workers.push(thread::spawn(move || s.unlock_os_native(false).unwrap()));
    }
    let gens: Vec<u64> = unlock_workers
        .into_iter()
        .map(|w| w.join().unwrap())
        .collect();
    assert!(gens.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(mock.total_kek_calls(), 1);

    // Hammer concurrent sets across 8 threads and confirm zero lost updates.
    let saw_ok = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::new();
    for i in 0..8 {
        let s = session.clone();
        let flag = Arc::clone(&saw_ok);
        workers.push(thread::spawn(move || {
            let key = format!("worker_key_{i}");
            let val = format!("worker_val_{i}");
            if s.set(&key, &val).unwrap() {
                flag.store(true, Ordering::SeqCst);
            }
        }));
    }
    for w in workers {
        w.join().unwrap();
    }
    assert!(saw_ok.load(Ordering::SeqCst));
    for i in 0..8 {
        assert_eq!(
            session
                .get(&format!("worker_key_{i}"))
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some(format!("worker_val_{i}").as_str())
        );
    }

    // Re-unlock from disk sees all 8 persisted keys (no lost updates).
    session.wipe();
    session.unlock_os_native(false).unwrap();
    for i in 0..8 {
        assert_eq!(
            session
                .get(&format!("worker_key_{i}"))
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some(format!("worker_val_{i}").as_str())
        );
    }
}

#[test]
fn t8_disabled_keystore_fails_closed_and_low1_strips_reflected_header_values() {
    let disabled = DisabledKeybagKeystore;
    assert!(disabled
        .fetch_root_kek(KEYCHAIN_SERVICE_NAME, DEFAULT_KEYCHAIN_ACCOUNT)
        .is_err());
    assert!(disabled
        .get_or_create_root_kek(KEYCHAIN_SERVICE_NAME, DEFAULT_KEYCHAIN_ACCOUNT)
        .is_err());
    assert!(disabled
        .load_prior_secret(PRIOR_KEYRING_SERVICE, KEY_VAULT_MASTER)
        .unwrap()
        .is_none());

    let kek = sample_kek(0x88);
    let sealed = KeybagStore::seal_to_bytes(&kek, &BTreeMap::new()).unwrap();
    let mut env: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
    env["format"] = serde_json::Value::String("UNTRUSTED_FORMAT_CANARY".into());
    let err = KeybagStore::open_from_bytes(&kek, &serde_json::to_vec(&env).unwrap()).unwrap_err();
    assert_eq!(err.to_string(), "Crypto error: Unsupported keybag format");
    assert!(!err.to_string().contains("UNTRUSTED_FORMAT_CANARY"));

    let mut env: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
    env["cipher"] = serde_json::Value::String("UNTRUSTED_CIPHER_CANARY".into());
    let err = KeybagStore::open_from_bytes(&kek, &serde_json::to_vec(&env).unwrap()).unwrap_err();
    assert_eq!(err.to_string(), "Crypto error: Unsupported keybag cipher");
    assert!(!err.to_string().contains("UNTRUSTED_CIPHER_CANARY"));

    // Keystore identity pinning rejects mismatched service or account.
    let dir = TempDir::new().unwrap();
    let session = KeybagSession::new(
        dir.path().join("keybag.enc.json"),
        Arc::new(MockKeybagKeystore::with_root_kek(kek)),
    )
    .unwrap();
    session.unlock_os_native(false).unwrap();
    let adapter = CachedKekKeystoreProvider { session: &session };
    assert!(adapter
        .fetch_kek("untrusted.service", DEFAULT_KEYCHAIN_ACCOUNT)
        .is_err());
    assert!(adapter
        .fetch_kek(KEYCHAIN_SERVICE_NAME, "untrusted-account")
        .is_err());
    assert!(adapter
        .get_or_create_kek("untrusted.service", DEFAULT_KEYCHAIN_ACCOUNT)
        .is_err());

    // KEK decoding helpers reject invalid hex and wrong byte lengths.
    let valid_hex = Zeroizing::new(hex::encode(kek));
    assert_eq!(*decode_hex_kek(valid_hex).unwrap(), kek);
    assert!(decode_hex_kek(Zeroizing::new("not-hex!".to_string())).is_err());
    assert!(decode_hex_kek(Zeroizing::new("aa".repeat(31))).is_err());
    assert!(kek_vec_to_array(Zeroizing::new(vec![1u8; 31])).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t9_async_wrappers_and_load_settings_not_created_work() {
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let settings_path = dir.path().join("missing-settings.json");
    let keyfile_path = dir.path().join(".settings.key");
    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0x99));
    let session = KeybagSession::new(keybag_path, Arc::new(mock.clone())).unwrap();

    // NotCreated loads cleanly even while locked (0 keystore calls).
    let (_empty, summary) = session
        .load_settings_from_path_async(settings_path.clone(), keyfile_path.clone(), None)
        .await
        .unwrap();
    assert!(summary.contains("Not created yet"));
    assert_eq!(mock.total_calls(), 0);

    session.unlock_os_native_async(false).await.unwrap();
    assert!(session
        .set_if_async(
            KEY_ADMIN_SETTINGS_KEY.to_string(),
            Zeroizing::new("async-admin-key".to_string()),
            || true
        )
        .await
        .unwrap());
    assert_eq!(
        session
            .get_async(KEY_ADMIN_SETTINGS_KEY.to_string())
            .await
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some("async-admin-key")
    );
    assert!(session
        .delete_if_async(KEY_ADMIN_SETTINGS_KEY.to_string(), || true)
        .await
        .unwrap());
    assert!(session
        .get_async(KEY_ADMIN_SETTINGS_KEY.to_string())
        .await
        .unwrap()
        .is_none());

    let saved = session
        .save_settings_to_path_async(
            sample_settings_store("async-save"),
            settings_path.clone(),
            keyfile_path.clone(),
            KeystoreFallbackPolicy::FailClosed,
        )
        .await
        .unwrap();
    assert!(saved.contains("AES-256-GCM-SIV"));

    let (reloaded, _) = session
        .load_settings_from_path_async(settings_path, keyfile_path, None)
        .await
        .unwrap();
    assert_eq!(
        reloaded
            .profiles
            .get("default")
            .and_then(|p| p.get("SOCLENS_TEST_MARKER"))
            .map(String::as_str),
        Some("async-save")
    );
    assert_eq!(mock.total_kek_calls(), 1);
}

#[test]
fn t10_medium1_locked_error_never_falls_back_to_local_keyfile() {
    struct LockedProvider;
    impl KeystoreProvider for LockedProvider {
        fn platform_type(&self) -> &'static str {
            "os_keyring"
        }
        fn fetch_kek(
            &self,
            _service: &str,
            _account: &str,
        ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
            Err(SecretError::LockedOrInvalidKey)
        }
        fn get_or_create_kek(
            &self,
            _service: &str,
            _account: &str,
        ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
            Err(SecretError::LockedOrInvalidKey)
        }
    }

    let dir = TempDir::new().unwrap();
    let settings_path = dir.path().join("settings.json");
    let keyfile_path = dir.path().join(".settings.key");
    let store = sample_settings_store("must-not-write");

    for policy in [
        KeystoreFallbackPolicy::FailClosed,
        KeystoreFallbackPolicy::AllowLocalKeyfile,
    ] {
        let err = crate::settings_store::save_settings_to_path_with_provider(
            &store,
            &settings_path,
            &keyfile_path,
            policy,
            &LockedProvider,
        )
        .unwrap_err();
        assert!(matches!(err, SecretError::LockedOrInvalidKey), "got: {err}");
        assert!(!settings_path.exists());
        assert!(!keyfile_path.exists());
    }

    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0xA1));
    let session = KeybagSession::new(dir.path().join("keybag.enc.json"), Arc::new(mock)).unwrap();
    let err = session
        .save_settings_to_path(
            &store,
            &settings_path,
            &keyfile_path,
            KeystoreFallbackPolicy::AllowLocalKeyfile,
        )
        .unwrap_err();
    assert!(matches!(err, SecretError::LockedOrInvalidKey), "got: {err}");
    assert!(!settings_path.exists());
    assert!(!keyfile_path.exists());
}

#[test]
fn t11_medium2_guard_reentrancy_and_lock_order_no_deadlock() {
    let dir = TempDir::new().unwrap();
    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0xA2));
    let session = KeybagSession::new(dir.path().join("keybag.enc.json"), Arc::new(mock)).unwrap();
    session.unlock_os_native(false).unwrap();

    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let s = session.clone();
    thread::spawn(move || {
        let s_guard = s.clone();
        let wrote = s.set_if("reentrant_key", "val-1", move || s_guard.is_unlocked());
        let s_del = s.clone();
        let deleted = s.delete_if("reentrant_key", move || s_del.is_unlocked());
        let _ = done_tx.send((wrote.unwrap(), deleted.unwrap()));
    });
    assert_eq!(
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("re-entrant guard deadlocked"),
        (true, true)
    );

    // Multi-threaded lock-order check: external mutex held inside guard while another
    // thread takes external mutex then calls is_unlocked()/wipe().
    let ext = Arc::new(Mutex::new(()));
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (finish_tx, finish_rx) = mpsc::sync_channel(1);
    let s1 = session.clone();
    let ext1 = Arc::clone(&ext);
    let t1 = thread::spawn(move || {
        let res = s1.set_if("order_key", "v", || {
            let _g = ext1.lock().unwrap();
            let _ = entered_tx.try_send(());
            s1.is_unlocked()
        });
        let _ = finish_tx.send(res.is_ok() || matches!(res, Err(SecretError::LockedOrInvalidKey)));
    });
    let s2 = session.clone();
    let ext2 = Arc::clone(&ext);
    let t2 = thread::spawn(move || {
        let _ = entered_rx.recv_timeout(Duration::from_secs(2));
        let _g = ext2.lock().unwrap();
        let _ = s2.is_unlocked();
        s2.wipe();
    });
    assert!(finish_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("lock-order test deadlocked"));
    t1.join().unwrap();
    t2.join().unwrap();
}

#[test]
fn t12_medium3_post_save_guard_failure_locks_without_resurrecting_state() {
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0xA3));
    let session = KeybagSession::new(keybag_path.clone(), Arc::new(mock)).unwrap();
    session.unlock_os_native(false).unwrap();
    assert!(session.set("k_keep", "old-val").unwrap());
    assert!(session.set("k_del", "gone-val").unwrap());

    // Flip guard false strictly after keybag file bytes change on disk during set_if.
    let before_set = fs::read(&keybag_path).unwrap();
    let allow_set = Arc::new(AtomicBool::new(true));
    let allow_set_ref = Arc::clone(&allow_set);
    let path_for_set = keybag_path.clone();
    let err = session
        .set_if("k_keep", "new-val", move || {
            if fs::read(&path_for_set).ok().as_deref() != Some(before_set.as_slice()) {
                allow_set_ref.store(false, Ordering::SeqCst);
            }
            allow_set_ref.load(Ordering::SeqCst)
        })
        .unwrap_err();
    assert!(matches!(err, SecretError::LockedOrInvalidKey), "got: {err}");
    assert_eq!(session.mode(), KeybagMode::Locked);
    assert!(!session.has_cached_kek());
    assert!(matches!(
        session.get("k_keep"),
        Err(SecretError::LockedOrInvalidKey)
    ));

    // Re-unlock and write another key: k_keep must keep "new-val", never revert to "old-val".
    session.unlock_os_native(false).unwrap();
    assert!(session.set("other", "x").unwrap());
    assert_eq!(
        session
            .get("k_keep")
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some("new-val")
    );

    // Same post-save guard flip on delete_if: deleted key must never resurrect.
    let before_del = fs::read(&keybag_path).unwrap();
    let allow_del = Arc::new(AtomicBool::new(true));
    let allow_del_ref = Arc::clone(&allow_del);
    let path_for_del = keybag_path.clone();
    let del_err = session
        .delete_if("k_del", move || {
            if fs::read(&path_for_del).ok().as_deref() != Some(before_del.as_slice()) {
                allow_del_ref.store(false, Ordering::SeqCst);
            }
            allow_del_ref.load(Ordering::SeqCst)
        })
        .unwrap_err();
    assert!(
        matches!(del_err, SecretError::LockedOrInvalidKey),
        "got: {del_err}"
    );
    assert!(matches!(
        session.get("k_del"),
        Err(SecretError::LockedOrInvalidKey)
    ));

    session.unlock_os_native(false).unwrap();
    assert!(session.set("other2", "y").unwrap());
    assert!(session.get("k_del").unwrap().is_none());
}

#[test]
fn t13_medium4_upgrade_from_no_migration_to_migration_reuses_cached_kek() {
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let dsn = synthetic_dsn(50);
    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0xA4));
    let seeded_v = ["mig-", "sample-", "01"].concat();
    mock.seed_prior(KEY_VAULT_MASTER, &seeded_v);
    mock.seed_prior(KEY_POSTGRES_DB_DSN, &dsn);
    mock.seed_prior(KEY_ADMIN_SETTINGS_KEY, "********");

    let session = KeybagSession::new(keybag_path.clone(), Arc::new(mock.clone())).unwrap();
    session.unlock_os_native(false).unwrap();
    assert_eq!(mock.total_kek_calls(), 1);
    assert_eq!(mock.load_prior_calls(), 0);
    assert!(!keybag_path.exists());
    for &key in PRIOR_MIGRATION_KEYS {
        assert!(!session.is_probed_absent(key));
    }

    // Upgrade on the SAME session without wipe(): reuses cached Root KEK and migrates.
    session.unlock_os_native(true).unwrap();
    assert_eq!(mock.total_kek_calls(), 1);
    assert_eq!(mock.load_prior_calls(), PRIOR_MIGRATION_KEYS.len());
    assert!(keybag_path.is_file());
    assert_eq!(
        session
            .get(KEY_VAULT_MASTER)
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some(seeded_v.as_str())
    );
    assert_eq!(
        session
            .get(KEY_POSTGRES_DB_DSN)
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some(dsn.as_str())
    );
    assert!(session.get(KEY_ADMIN_SETTINGS_KEY).unwrap().is_none());
    assert!(session.is_probed_absent(KEY_ADMIN_SETTINGS_KEY));
}

#[test]
fn t14_low1_low2_and_negative_storage_cases() {
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let kek_a = sample_kek(0xA5);
    let kek_b = sample_kek(0xA6);
    let store = KeybagStore::new(keybag_path.clone()).unwrap();

    // LOW-1: save_if_absent preserves pre-existing file without overwriting.
    let mut first = BTreeMap::new();
    first.insert("k".to_string(), Zeroizing::new("first-val".to_string()));
    assert!(store.save_if_absent(&kek_a, &first).unwrap());
    let first_bytes = fs::read(&keybag_path).unwrap();
    let mut second = BTreeMap::new();
    second.insert("k".to_string(), Zeroizing::new("second-val".to_string()));
    assert!(!store.save_if_absent(&kek_a, &second).unwrap());
    assert_eq!(fs::read(&keybag_path).unwrap(), first_bytes);

    // LOW-2: existing keybag + empty keystore fails closed via fetch_root_kek (no create).
    let empty_mock = MockKeybagKeystore::default();
    let s_empty = KeybagSession::new(keybag_path.clone(), Arc::new(empty_mock.clone())).unwrap();
    let err = s_empty.unlock_os_native(true).unwrap_err();
    assert!(matches!(err, SecretError::LockedOrInvalidKey), "got: {err}");
    assert_eq!(empty_mock.fetch_kek_calls(), 1);
    assert_eq!(empty_mock.get_or_create_kek_calls(), 0);
    assert_eq!(empty_mock.load_prior_calls(), 0);

    // Wrong KEK on existing keybag: fails closed, 0 prior probes, file preserved.
    let wrong_mock = MockKeybagKeystore::with_root_kek(kek_b);
    let s_wrong = KeybagSession::new(keybag_path.clone(), Arc::new(wrong_mock.clone())).unwrap();
    assert!(matches!(
        s_wrong.unlock_os_native(true),
        Err(SecretError::LockedOrInvalidKey)
    ));
    assert_eq!(wrong_mock.load_prior_calls(), 0);
    assert_eq!(fs::read(&keybag_path).unwrap(), first_bytes);

    // Corrupt existing keybag: fails closed, 0 prior probes, file preserved.
    let corrupt_path = dir.path().join("corrupt.enc.json");
    fs::write(&corrupt_path, b"{not valid json").unwrap();
    let corrupt_bytes = fs::read(&corrupt_path).unwrap();
    let ok_mock = MockKeybagKeystore::with_root_kek(kek_a);
    let s_corrupt = KeybagSession::new(corrupt_path.clone(), Arc::new(ok_mock.clone())).unwrap();
    assert!(s_corrupt.unlock_os_native(true).is_err());
    assert_eq!(ok_mock.load_prior_calls(), 0);
    assert_eq!(fs::read(&corrupt_path).unwrap(), corrupt_bytes);

    // load_prior_secret returning Err leaves no partial keybag file behind.
    let fail_prior_path = dir.path().join("fail-prior.enc.json");
    let fail_prior_mock = MockKeybagKeystore::with_root_kek(kek_a);
    fail_prior_mock.set_fail_prior(true);
    let s_fail_prior =
        KeybagSession::new(fail_prior_path.clone(), Arc::new(fail_prior_mock)).unwrap();
    assert!(s_fail_prior.unlock_os_native(true).is_err());
    assert!(!fail_prior_path.exists());

    // Unencrypted & LocalKeyfile settings load cleanly while Locked with 0 keystore calls.
    let unenc_path = dir.path().join("unenc-settings.json");
    let keyfile_path = dir.path().join(".settings.key");
    fs::write(
        &unenc_path,
        r#"{"active_profile":"default","profiles":{"default":{"SOCLENS_TEST_MARKER":"plain"}}}"#,
    )
    .unwrap();
    let locked_mock = MockKeybagKeystore::default();
    locked_mock.set_fail_kek(true);
    let s_locked = KeybagSession::new(
        dir.path().join("locked.enc.json"),
        Arc::new(locked_mock.clone()),
    )
    .unwrap();
    let (plain_store, _) = s_locked
        .load_settings_from_path(&unenc_path, &keyfile_path, None)
        .unwrap();
    assert_eq!(
        plain_store
            .profiles
            .get("default")
            .and_then(|p| p.get("SOCLENS_TEST_MARKER"))
            .map(String::as_str),
        Some("plain")
    );

    let local_settings_path = dir.path().join("local-keyfile-settings.json");
    let local_keyfile_path = dir.path().join(".local-test.key");
    struct FailOsKeystore;
    impl KeystoreProvider for FailOsKeystore {
        fn platform_type(&self) -> &'static str {
            "os_keyring"
        }
        fn fetch_kek(
            &self,
            _service: &str,
            _account: &str,
        ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
            Err(SecretError::Crypto("unavailable".into()))
        }
        fn get_or_create_kek(
            &self,
            _service: &str,
            _account: &str,
        ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
            Err(SecretError::Crypto("unavailable".into()))
        }
    }
    crate::settings_store::save_settings_to_path_with_provider(
        &sample_settings_store("local-kf"),
        &local_settings_path,
        &local_keyfile_path,
        KeystoreFallbackPolicy::AllowLocalKeyfile,
        &FailOsKeystore,
    )
    .unwrap();
    let (kf_store, kf_summary) = s_locked
        .load_settings_from_path(&local_settings_path, &local_keyfile_path, None)
        .unwrap();
    assert!(kf_summary.contains("local_keyfile"));
    assert_eq!(
        kf_store
            .profiles
            .get("default")
            .and_then(|p| p.get("SOCLENS_TEST_MARKER"))
            .map(String::as_str),
        Some("local-kf")
    );
    assert_eq!(locked_mock.total_calls(), 0);
}

#[test]
fn h1_unlock_os_native_if_fails_closed_mid_fetch_and_post_commit_without_deadlock() {
    // 1. Mid-keystore-fetch guard flip leaves zero KEK in RAM and mode Locked.
    let dir = TempDir::new().unwrap();
    let keybag_path = dir.path().join("keybag.enc.json");
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (proceed_tx, proceed_rx) = mpsc::sync_channel(1);
    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0xB1));
    mock.set_gate(Arc::new(KeystoreGate {
        entered_tx,
        proceed_rx: Mutex::new(proceed_rx),
    }));
    let session = KeybagSession::new(keybag_path.clone(), Arc::new(mock)).unwrap();
    let allow = Arc::new(AtomicBool::new(true));
    let allow_for_thread = Arc::clone(&allow);
    let s_for_thread = session.clone();
    let handle = thread::spawn(move || {
        s_for_thread.unlock_os_native_if(false, move || allow_for_thread.load(Ordering::SeqCst))
    });
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("keystore fetch gate entered");
    allow.store(false, Ordering::SeqCst);
    proceed_tx.send(()).unwrap();
    let err = handle.join().unwrap().unwrap_err();
    assert!(matches!(err, SecretError::LockedOrInvalidKey), "got: {err}");
    assert_eq!(session.mode(), KeybagMode::Locked);
    assert!(!session.has_cached_kek());

    // 2. Guard flips false strictly on the post-commit check (6th invocation when store is absent
    // and allow_prior_migration=false): commits generation (+1), then invalidate_after_failed_guard
    // wipes KEK and bumps generation (+1) with zero deadlock.
    let dir2 = TempDir::new().unwrap();
    let mock2 = MockKeybagKeystore::with_root_kek(sample_kek(0xB2));
    let session2 =
        KeybagSession::new(dir2.path().join("keybag.enc.json"), Arc::new(mock2)).unwrap();
    let gen_before = session2.generation();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let s2 = session2.clone();
    let h2 = thread::spawn(move || {
        let res = s2.unlock_os_native_if(false, move || {
            let n = calls_ref.fetch_add(1, Ordering::SeqCst) + 1;
            n < 6
        });
        let _ = done_tx.send(true);
        res
    });
    assert!(done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("post-commit guard check deadlocked"));
    let err2 = h2.join().unwrap().unwrap_err();
    assert!(
        matches!(err2, SecretError::LockedOrInvalidKey),
        "got: {err2}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        6,
        "expected post-commit check at call #6"
    );
    assert_eq!(session2.mode(), KeybagMode::Locked);
    assert!(!session2.has_cached_kek());
    assert_eq!(
        session2.generation(),
        gen_before.wrapping_add(2),
        "expected commit (+1) plus invalidate_after_failed_guard (+1)"
    );
}

#[test]
fn h1_concurrent_wipe_and_master_passphrase_not_clobbered_by_unlock_os_native_if() {
    let dir = TempDir::new().unwrap();
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (proceed_tx, proceed_rx) = mpsc::sync_channel(1);
    let mock = MockKeybagKeystore::with_root_kek(sample_kek(0xB3));
    mock.set_gate(Arc::new(KeystoreGate {
        entered_tx,
        proceed_rx: Mutex::new(proceed_rx),
    }));
    let session = KeybagSession::new(dir.path().join("keybag.enc.json"), Arc::new(mock)).unwrap();
    let start_wipe_before = session.inner.wipe_counter.load(Ordering::SeqCst);
    let s_bg = session.clone();
    let handle = thread::spawn(move || s_bg.unlock_os_native_if(false, || true));
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("keystore fetch gate entered");

    // Concurrent lock + MasterPassphrase unlock advances wipe_counter past start_wipe.
    session.wipe();
    session.unlock_master_passphrase();
    proceed_tx.send(()).unwrap();

    let err = handle.join().unwrap().unwrap_err();
    assert!(matches!(err, SecretError::LockedOrInvalidKey), "got: {err}");
    assert_eq!(session.mode(), KeybagMode::MasterPassphrase);
    assert!(!session.has_cached_kek());

    // Direct check: stale invalidate_after_failed_guard(start_wipe_before) must not clobber mode.
    session.invalidate_after_failed_guard(start_wipe_before);
    assert_eq!(session.mode(), KeybagMode::MasterPassphrase);
    assert!(!session.has_cached_kek());
}
