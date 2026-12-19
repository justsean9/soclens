//! Integration tests for single-KEK keybag session wiring across auth, state, and persistence.

use crate::auth_state::{AuthPhase, UnlockMode};
use crate::commands::auth::{
    lock_workspace_inner, save_settings_store_for_state, unlock_workspace_inner,
};
use crate::commands::auth_preferences::resolve_admin_key_on_unlock;
use crate::commands::test_support::TestWorkspace;
use crate::state::AppState;
use soclens_secrets::keybag::{
    KeybagKeystore, KeybagMode, KeybagSession, KEY_ADMIN_SETTINGS_KEY, KEY_POSTGRES_DB_DSN,
    KEY_VAULT_MASTER,
};
use soclens_secrets::local_vault::save_encrypted_secrets_zeroizing_async;
use soclens_secrets::save_settings_with_passphrase_async;
use soclens_secrets::settings_store::{
    default_local_keyfile_path, KeystoreFallbackPolicy, SettingsStore, DEFAULT_KEYCHAIN_ACCOUNT,
    KEYCHAIN_SERVICE_NAME,
};
use soclens_secrets::{SecretError, StaticOsAuthenticator};
use soclens_storage::AdminSettingsKey;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

struct KeystoreGate {
    entered_tx: std::sync::mpsc::SyncSender<()>,
    proceed_rx: Mutex<std::sync::mpsc::Receiver<()>>,
}

#[derive(Default)]
struct MockKeystoreState {
    root_kek: Option<[u8; 32]>,
    prior: HashMap<(String, String), String>,
    calls: Vec<(String, String, String)>,
    gate: Option<Arc<KeystoreGate>>,
}

#[derive(Clone, Default)]
struct MockKeybagKeystore {
    inner: Arc<Mutex<MockKeystoreState>>,
}

impl MockKeybagKeystore {
    fn with_prior(prior: Vec<(&str, &str, String)>) -> Self {
        let mut map = HashMap::new();
        for (svc, acct, val) in prior {
            map.insert((svc.to_string(), acct.to_string()), val);
        }
        Self {
            inner: Arc::new(Mutex::new(MockKeystoreState {
                root_kek: None,
                prior: map,
                calls: Vec::new(),
                gate: None,
            })),
        }
    }

    fn set_gate(&self, gate: Arc<KeystoreGate>) {
        self.inner.lock().unwrap().gate = Some(gate);
    }

    fn reset_calls(&self) {
        self.inner.lock().unwrap().calls.clear();
    }

    fn total_calls(&self) -> usize {
        self.inner.lock().unwrap().calls.len()
    }

    fn distinct_entries(&self) -> HashSet<(String, String)> {
        self.inner
            .lock()
            .unwrap()
            .calls
            .iter()
            .map(|(_, s, a)| (s.clone(), a.clone()))
            .collect()
    }

    fn root_kek_call_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|(m, _, _)| m == "fetch_root_kek" || m == "get_or_create_root_kek")
            .count()
    }

    fn prior_call_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|(m, _, _)| m == "load_prior_secret")
            .count()
    }

    fn prior_still_present(&self, svc: &str, acct: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .prior
            .contains_key(&(svc.to_string(), acct.to_string()))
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
        let (kek, gate) = {
            let mut st = self.inner.lock().unwrap();
            st.calls
                .push(("fetch_root_kek".into(), service.into(), account.into()));
            (st.root_kek.map(Zeroizing::new), st.gate.take())
        };
        if let Some(g) = gate {
            let _ = g.entered_tx.send(());
            let _ = g.proceed_rx.lock().unwrap().recv();
        }
        Ok(kek)
    }

    fn get_or_create_root_kek(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<[u8; 32]>, SecretError> {
        let (kek, gate) = {
            let mut st = self.inner.lock().unwrap();
            st.calls.push((
                "get_or_create_root_kek".into(),
                service.into(),
                account.into(),
            ));
            let kek = match st.root_kek {
                Some(existing) => existing,
                None => {
                    let fresh = [0x42u8; 32];
                    st.root_kek = Some(fresh);
                    fresh
                }
            };
            (Zeroizing::new(kek), st.gate.take())
        };
        if let Some(g) = gate {
            let _ = g.entered_tx.send(());
            let _ = g.proceed_rx.lock().unwrap().recv();
        }
        Ok(kek)
    }

    fn load_prior_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<String>>, SecretError> {
        let mut st = self.inner.lock().unwrap();
        st.calls
            .push(("load_prior_secret".into(), service.into(), account.into()));
        Ok(st
            .prior
            .get(&(service.to_string(), account.to_string()))
            .cloned()
            .map(Zeroizing::new))
    }
}

fn sample_pg_dsn(tag: &str) -> Zeroizing<String> {
    Zeroizing::new(
        [
            "post",
            "gres://",
            "soc_user:",
            "sample-",
            tag,
            "@db.example.test:5432/soclens",
        ]
        .concat(),
    )
}

#[tokio::test]
async fn os_native_unlock_reunlock_touches_single_os_keystore_entry() {
    let ws = TestWorkspace::new("keybag_os_native");
    let vault_val = ["sample-", "vault-", "01"].concat();
    let dsn_val = sample_pg_dsn("01");
    let rotated_dsn = sample_pg_dsn("02");
    let admin_key = AdminSettingsKey::generate();
    let keystore = MockKeybagKeystore::with_prior(vec![
        ("soclens", KEY_VAULT_MASTER, vault_val.clone()),
        ("soclens", KEY_POSTGRES_DB_DSN, dsn_val.as_str().to_string()),
        (
            "soclens",
            KEY_ADMIN_SETTINGS_KEY,
            admin_key.to_base64().to_string(),
        ),
    ]);

    // Pre-encrypt settings.json under the mock keystore KEK using a throwaway seeding session
    // so settings.json is OS-keystore protected, then reset keystore call counts before unlock.
    let settings_path = ws.path_buf().join("settings.json");
    let seed_session = KeybagSession::new(
        ws.path_buf().join("seed_only.enc.json"),
        Arc::new(keystore.clone()),
    )
    .unwrap();
    seed_session.unlock_os_native_async(false).await.unwrap();
    let mut initial_store = SettingsStore::default();
    initial_store
        .profiles
        .entry("default".into())
        .or_default()
        .insert("display_name".into(), "Analyst Demo".into());
    seed_session
        .save_settings_to_path_async(
            initial_store,
            settings_path.clone(),
            default_local_keyfile_path(),
            KeystoreFallbackPolicy::FailClosed,
        )
        .await
        .unwrap();
    seed_session.wipe();
    let _ = std::fs::remove_file(ws.path_buf().join("seed_only.enc.json"));
    keystore.reset_calls();

    let state = AppState::new_locked_for_test_with_keybag(
        ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(keystore.clone()),
    )
    .await;

    unlock_workspace_inner(&state, None)
        .await
        .expect("OsNative unlock should succeed");

    assert!(state.keybag.has_cached_kek());
    assert_eq!(state.keybag.mode(), KeybagMode::OsNative);
    assert_eq!(keystore.root_kek_call_count(), 1);
    assert_eq!(keystore.prior_call_count(), 3);
    assert!(keystore.prior_still_present("soclens", KEY_VAULT_MASTER));
    assert!(keystore.prior_still_present("soclens", KEY_POSTGRES_DB_DSN));
    assert!(keystore.prior_still_present("soclens", KEY_ADMIN_SETTINGS_KEY));

    assert_eq!(
        state
            .vault_master_key_for_read_async()
            .await
            .as_deref()
            .map(String::as_str),
        Some(vault_val.as_str())
    );
    assert_eq!(
        state
            .load_db_dsn_from_keybag_async(UnlockMode::OsNative)
            .await
            .as_deref()
            .map(String::as_str),
        Some(dsn_val.as_str())
    );
    assert_eq!(
        state.admin_key_clone().map(|k| k.to_base64().to_string()),
        Some(admin_key.to_base64().to_string())
    );

    // Subsequent runtime operations must reuse the cached KEK with 0 extra OS keystore calls.
    let epoch = state.current_auth_epoch();
    let mut updated_store = state.settings_store.lock().unwrap().clone();
    updated_store
        .profiles
        .entry("default".into())
        .or_default()
        .insert("timezone".into(), "UTC".into());
    save_settings_store_for_state(&state, updated_store)
        .await
        .expect("save settings via cached KEK");
    state
        .store_db_dsn_in_keybag_at_epoch_async(rotated_dsn.clone(), UnlockMode::OsNative, epoch)
        .await
        .expect("store rotated DSN in keybag");
    assert_eq!(
        state
            .resolve_vault_master_key_for_write_async(None)
            .await
            .unwrap()
            .as_str(),
        vault_val.as_str()
    );
    assert_eq!(keystore.root_kek_call_count(), 1);
    assert_eq!(keystore.prior_call_count(), 3);

    lock_workspace_inner(&state).await.unwrap();
    assert!(!state.keybag.has_cached_kek());
    assert_eq!(state.keybag.mode(), KeybagMode::Locked);
    assert!(state.vault_master_key.lock().unwrap().is_none());
    assert!(state.admin_key_clone().is_none());

    // Re-unlock must touch ONLY the 1 pinned Root KEK entry and perform 0 prior probes.
    keystore.reset_calls();
    unlock_workspace_inner(&state, None)
        .await
        .expect("OsNative re-unlock should succeed");

    let distinct = keystore.distinct_entries();
    assert_eq!(
        distinct.len(),
        1,
        "expected 1 OS keystore entry, got {distinct:?}"
    );
    assert!(distinct.contains(&(
        KEYCHAIN_SERVICE_NAME.to_string(),
        DEFAULT_KEYCHAIN_ACCOUNT.to_string()
    )));
    assert_eq!(keystore.root_kek_call_count(), 1);
    assert_eq!(keystore.prior_call_count(), 0);
    assert_eq!(
        state
            .load_db_dsn_from_keybag_async(UnlockMode::OsNative)
            .await
            .as_deref()
            .map(String::as_str),
        Some(rotated_dsn.as_str())
    );
    assert_eq!(
        state
            .vault_master_key_for_read_async()
            .await
            .as_deref()
            .map(String::as_str),
        Some(vault_val.as_str())
    );
    assert_eq!(
        state.admin_key_clone().map(|k| k.to_base64().to_string()),
        Some(admin_key.to_base64().to_string())
    );
}

#[tokio::test]
async fn master_passphrase_unlock_touches_zero_os_keystore_entries() {
    let ws = TestWorkspace::new("keybag_master_passphrase");
    let pass = Zeroizing::new(["sample-", "master-", "pass-", "0123"].concat());
    let settings_path = ws.path_buf().join("settings.json");
    let vault_path = ws.path_buf().join("vault.enc.json");

    let mut store = SettingsStore::default();
    store
        .profiles
        .entry("default".into())
        .or_default()
        .insert("display_name".into(), "Passphrase Analyst".into());
    save_settings_with_passphrase_async(store, settings_path, pass.clone())
        .await
        .unwrap();
    let mut secrets = HashMap::new();
    secrets.insert(
        "splunk_token".to_string(),
        Zeroizing::new(["sample-", "tok-", "01"].concat()),
    );
    save_encrypted_secrets_zeroizing_async(vault_path, pass.clone(), "ws_default".into(), secrets)
        .await
        .unwrap();

    let keystore = MockKeybagKeystore::default();
    let state = AppState::new_locked_for_test_with_keybag(
        ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(keystore.clone()),
    )
    .await;

    unlock_workspace_inner(&state, Some(pass.as_str().to_string()))
        .await
        .expect("MasterPassphrase unlock should succeed");

    let epoch = state.current_auth_epoch();
    assert_eq!(state.keybag.mode(), KeybagMode::MasterPassphrase);
    assert!(!state.keybag.has_cached_kek());
    assert!(
        !state.workspace_dir.join("keybag.enc.json").exists(),
        "MasterPassphrase unlock must not create keybag.enc.json"
    );
    assert_eq!(
        state
            .load_db_dsn_from_keybag_async(UnlockMode::MasterPassphrase)
            .await,
        None
    );
    state
        .store_db_dsn_in_keybag_at_epoch_async(
            sample_pg_dsn("mp"),
            UnlockMode::MasterPassphrase,
            epoch,
        )
        .await
        .expect("MasterPassphrase DSN mirror should no-op");
    assert!(resolve_admin_key_on_unlock(
        &state,
        &state.pool(),
        false,
        UnlockMode::MasterPassphrase,
        epoch,
    )
    .await
    .is_none());
    let temp_admin = AdminSettingsKey::generate();
    state
        .persist_admin_settings_key_in_keybag_at_epoch_async(&temp_admin, epoch)
        .await
        .expect("MasterPassphrase admin key persist should no-op");
    assert_eq!(
        state
            .vault_master_key_for_read_async()
            .await
            .as_deref()
            .map(String::as_str),
        Some(pass.as_str())
    );
    assert_eq!(
        keystore.total_calls(),
        0,
        "MasterPassphrase unlock must touch zero OS keystore entries"
    );
}

#[tokio::test]
async fn lock_workspace_wipes_kek_and_rejects_stale_epoch_keybag_writes_fail_closed() {
    let ws = TestWorkspace::new("keybag_stale_epoch");
    let keystore = MockKeybagKeystore::default();
    let state = AppState::new_locked_for_test_with_keybag(
        ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(keystore.clone()),
    )
    .await;

    unlock_workspace_inner(&state, None).await.unwrap();
    let stale_epoch = state.current_auth_epoch();
    let initial_dsn = sample_pg_dsn("init");
    state
        .store_db_dsn_in_keybag_at_epoch_async(initial_dsn, UnlockMode::OsNative, stale_epoch)
        .await
        .unwrap();

    let keybag_path: PathBuf = state.workspace_dir.join("keybag.enc.json");
    assert!(keybag_path.is_file());
    let bytes_before_lock = std::fs::read(&keybag_path).unwrap();

    lock_workspace_inner(&state).await.unwrap();
    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Locked);
    assert!(!state.keybag.has_cached_kek());
    assert_eq!(state.keybag.mode(), KeybagMode::Locked);
    assert!(state.current_auth_epoch() > stale_epoch);

    let new_vk = Zeroizing::new(["sample-", "stale-", "vk"].concat());
    let new_dsn = sample_pg_dsn("stale");
    let new_admin = AdminSettingsKey::generate();

    assert!(state
        .commit_vault_master_key_at_epoch_async(&new_vk, true, stale_epoch)
        .await
        .is_err());
    assert!(state
        .store_db_dsn_in_keybag_at_epoch_async(new_dsn.clone(), UnlockMode::OsNative, stale_epoch)
        .await
        .is_err());
    assert!(state
        .persist_admin_settings_key_in_keybag_at_epoch_async(&new_admin, stale_epoch)
        .await
        .is_err());
    assert_eq!(
        std::fs::read(&keybag_path).unwrap(),
        bytes_before_lock,
        "locked stale-epoch writes must not mutate keybag.enc.json"
    );

    // Re-unlock so keybag is OsNative again, then verify old epoch writes still fail closed.
    unlock_workspace_inner(&state, None).await.unwrap();
    assert!(state.current_auth_epoch() > stale_epoch);
    assert!(state
        .commit_vault_master_key_at_epoch_async(&new_vk, true, stale_epoch)
        .await
        .is_err());
    assert!(state
        .store_db_dsn_in_keybag_at_epoch_async(new_dsn, UnlockMode::OsNative, stale_epoch)
        .await
        .is_err());
    assert!(state
        .persist_admin_settings_key_in_keybag_at_epoch_async(&new_admin, stale_epoch)
        .await
        .is_err());
    assert_eq!(
        std::fs::read(&keybag_path).unwrap(),
        bytes_before_lock,
        "re-unlocked stale-epoch writes must not mutate keybag.enc.json"
    );
}

fn minimal_onboarding_payload(
    unlock_mode: UnlockMode,
    master_passphrase: Option<String>,
) -> crate::commands::onboarding::CompleteOnboardingPayload {
    crate::commands::onboarding::CompleteOnboardingPayload {
        setup_mode: "local_sqlite".into(),
        unlock_mode,
        master_passphrase,
        postgres_url: None,
        seed_demo_alerts: false,
        allow_insecure_certs: false,
        admin_settings_key_b64: None,
        initial_admin_password: None,
        initial_tier2_password: None,
        role_session_ttl_minutes: None,
        display_name: Some("Demo Analyst".into()),
        timezone: None,
        network: None,
        pam: None,
        integrations: vec![],
        ai_config: None,
        personal_overrides: HashMap::new(),
    }
}

#[tokio::test]
async fn f1_onboarding_os_native_uses_keybag_and_fails_closed_without_keystore() {
    use crate::commands::onboarding::complete_onboarding_inner;
    use soclens_secrets::keybag::DisabledKeybagKeystore;

    let ws_ok = TestWorkspace::new("keybag_f1_ok");
    let keystore = MockKeybagKeystore::default();
    let state = AppState::new_onboarding_for_test_with_keybag(
        ws_ok.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(keystore.clone()),
    )
    .await;
    complete_onboarding_inner(
        &state,
        minimal_onboarding_payload(UnlockMode::OsNative, None),
    )
    .await
    .expect("OsNative onboarding with mock keystore should succeed");
    assert!(state.workspace_dir.join("keybag.enc.json").is_file());
    assert_eq!(keystore.distinct_entries().len(), 1);
    assert_eq!(keystore.root_kek_call_count(), 1);
    assert!(state.admin_key_clone().is_some());
    lock_workspace_inner(&state).await.unwrap();
    keystore.reset_calls();
    unlock_workspace_inner(&state, None).await.unwrap();
    assert_eq!(keystore.root_kek_call_count(), 1);
    assert_eq!(keystore.prior_call_count(), 0);
    assert!(state.vault_master_key_for_read_async().await.is_some());
    assert!(state.admin_key_clone().is_some());

    let ws_fail = TestWorkspace::new("keybag_f1_fail");
    let fail_state = AppState::new_onboarding_for_test_with_keybag(
        ws_fail.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(DisabledKeybagKeystore),
    )
    .await;
    let err = complete_onboarding_inner(
        &fail_state,
        minimal_onboarding_payload(UnlockMode::OsNative, None),
    )
    .await
    .unwrap_err();
    assert!(err.contains("OS keyring is unavailable"), "got: {err}");
    assert!(!fail_state.workspace_dir.join("db_backend.json").exists());
    assert!(!PathBuf::from(&fail_state.settings_path).exists());

    let ws_mp = TestWorkspace::new("keybag_f1_mp");
    let mp_keystore = MockKeybagKeystore::default();
    let mp_state = AppState::new_onboarding_for_test_with_keybag(
        ws_mp.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(mp_keystore.clone()),
    )
    .await;
    let pass = ["sample-", "mp-", "onboard-", "0123"].concat();
    complete_onboarding_inner(
        &mp_state,
        minimal_onboarding_payload(UnlockMode::MasterPassphrase, Some(pass)),
    )
    .await
    .expect("MasterPassphrase onboarding should succeed");
    assert_eq!(mp_keystore.total_calls(), 0);
    assert_eq!(mp_state.keybag.mode(), KeybagMode::MasterPassphrase);
    assert!(!mp_state.workspace_dir.join("keybag.enc.json").exists());
}

#[tokio::test]
async fn f2_f3_mode_switches_provision_fresh_key_rollback_on_failure_and_wipe_kek() {
    use crate::commands::auth_preferences::{
        update_auth_preferences_inner, UpdateAuthPreferencesPayload,
    };
    use soclens_secrets::keybag::DisabledKeybagKeystore;
    use soclens_secrets::local_vault::load_encrypted_secrets_zeroizing_async;

    let ws = TestWorkspace::new("keybag_f2_f3");
    let pass = Zeroizing::new(["sample-", "old-", "pass-", "01234"].concat());
    let tok_val = ["sample-", "secret-", "tok"].concat();
    let settings_path = ws.path_buf().join("settings.json");
    let vault_path = ws.path_buf().join("vault.enc.json");
    save_settings_with_passphrase_async(SettingsStore::default(), settings_path, pass.clone())
        .await
        .unwrap();
    let mut sec = HashMap::new();
    sec.insert("splunk_token".into(), Zeroizing::new(tok_val.clone()));
    save_encrypted_secrets_zeroizing_async(
        vault_path.clone(),
        pass.clone(),
        "ws_default".into(),
        sec,
    )
    .await
    .unwrap();

    let keystore = MockKeybagKeystore::default();
    let state = AppState::new_locked_for_test_with_keybag(
        ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(keystore.clone()),
    )
    .await;
    unlock_workspace_inner(&state, Some(pass.as_str().into()))
        .await
        .unwrap();
    update_auth_preferences_inner(
        &state,
        UpdateAuthPreferencesPayload {
            unlock_mode: UnlockMode::OsNative,
            current_passphrase: Some(pass.as_str().into()),
            new_master_passphrase: None,
        },
    )
    .await
    .expect("MasterPassphrase -> OsNative switch should succeed");
    assert!(
        load_encrypted_secrets_zeroizing_async(
            vault_path.clone(),
            pass.clone(),
            "ws_default".into()
        )
        .await
        .is_err(),
        "old master passphrase must not decrypt vault after switching to OsNative"
    );
    let keybag_vk = state
        .keybag
        .get(KEY_VAULT_MASTER)
        .unwrap()
        .expect("KEY_VAULT_MASTER must be persisted in keybag.enc.json");
    assert_ne!(keybag_vk.as_str(), pass.as_str());
    lock_workspace_inner(&state).await.unwrap();
    unlock_workspace_inner(&state, None).await.unwrap();
    let active_vk = state.vault_master_key_for_read_async().await.unwrap();
    let decrypted =
        load_encrypted_secrets_zeroizing_async(vault_path.clone(), active_vk, "ws_default".into())
            .await
            .unwrap();
    assert_eq!(
        decrypted.get("splunk_token").map(|v| v.as_str()),
        Some(tok_val.as_str())
    );

    // OsNative -> MasterPassphrase must wipe cached KEK and set MasterPassphrase mode before return.
    let new_pass = Zeroizing::new(["sample-", "new-", "pass-", "56789"].concat());
    update_auth_preferences_inner(
        &state,
        UpdateAuthPreferencesPayload {
            unlock_mode: UnlockMode::MasterPassphrase,
            current_passphrase: None,
            new_master_passphrase: Some(new_pass.as_str().into()),
        },
    )
    .await
    .expect("OsNative -> MasterPassphrase switch should succeed");
    assert!(!state.keybag.has_cached_kek());
    assert_eq!(state.keybag.mode(), KeybagMode::MasterPassphrase);

    // Failed MasterPassphrase -> OsNative switch must roll back keybag to MasterPassphrase.
    let ws_fail = TestWorkspace::new("keybag_f3_rollback");
    let fail_pass = Zeroizing::new(["sample-", "rb-", "pass-", "01234"].concat());
    save_settings_with_passphrase_async(
        SettingsStore::default(),
        ws_fail.path_buf().join("settings.json"),
        fail_pass.clone(),
    )
    .await
    .unwrap();
    let fail_state = AppState::new_locked_for_test_with_keybag(
        ws_fail.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(DisabledKeybagKeystore),
    )
    .await;
    unlock_workspace_inner(&fail_state, Some(fail_pass.as_str().into()))
        .await
        .unwrap();
    let err = update_auth_preferences_inner(
        &fail_state,
        UpdateAuthPreferencesPayload {
            unlock_mode: UnlockMode::OsNative,
            current_passphrase: Some(fail_pass.as_str().into()),
            new_master_passphrase: None,
        },
    )
    .await
    .unwrap_err();
    assert!(err.contains("OS keyring is unavailable"), "got: {err}");
    assert!(!fail_state.keybag.has_cached_kek());
    assert_eq!(fail_state.keybag.mode(), KeybagMode::MasterPassphrase);
    let epoch = fail_state.current_auth_epoch();
    fail_state
        .commit_vault_master_key_at_epoch_async(&fail_pass, true, epoch)
        .await
        .unwrap();
    assert!(!fail_state.workspace_dir.join("keybag.enc.json").exists());
}

#[tokio::test]
async fn f4_f5_dsn_rotation_master_passphrase_sync_and_unlock_failure_wipe() {
    use crate::commands::settings_store_guard::apply_profile_runtime_and_sync;

    let ws = TestWorkspace::new("keybag_f4_f5");
    let keystore = MockKeybagKeystore::default();
    let state = AppState::new_locked_for_test_with_keybag(
        ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(keystore.clone()),
    )
    .await;
    unlock_workspace_inner(&state, None).await.unwrap();
    let ep = state.current_auth_epoch();
    let rotated = sample_pg_dsn("rot");
    state
        .store_db_dsn_in_keybag_at_epoch_async(rotated.clone(), UnlockMode::OsNative, ep)
        .await
        .unwrap();
    assert_eq!(
        state
            .load_db_dsn_from_keybag_result_async(UnlockMode::OsNative)
            .await
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some(rotated.as_str())
    );
    lock_workspace_inner(&state).await.unwrap();
    keystore.reset_calls();
    unlock_workspace_inner(&state, None).await.unwrap();
    assert_eq!(keystore.root_kek_call_count(), 1);
    assert_eq!(
        state
            .load_db_dsn_from_keybag_async(UnlockMode::OsNative)
            .await
            .as_deref()
            .map(String::as_str),
        Some(rotated.as_str())
    );

    // F-4: MasterPassphrase apply_profile_runtime_and_sync with db_keys_changed = true makes 0 OS calls.
    let ws_mp = TestWorkspace::new("keybag_f4_mp_sync");
    let mp_ks = MockKeybagKeystore::default();
    let mp_pass = Zeroizing::new(["sample-", "sync-", "pass-", "0123"].concat());
    save_settings_with_passphrase_async(
        SettingsStore::default(),
        ws_mp.path_buf().join("settings.json"),
        mp_pass.clone(),
    )
    .await
    .unwrap();
    let mp_state = AppState::new_locked_for_test_with_keybag(
        ws_mp.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(mp_ks.clone()),
    )
    .await;
    unlock_workspace_inner(&mp_state, Some(mp_pass.as_str().into()))
        .await
        .unwrap();
    let mp_ep = mp_state.current_auth_epoch();
    let mut pg_map = HashMap::new();
    pg_map.insert("db_backend".into(), "postgres".into());
    pg_map.insert("db_dsn".into(), sample_pg_dsn("mp2").as_str().to_string());
    apply_profile_runtime_and_sync(&mp_state, &pg_map, &[], &[], true, false, mp_ep)
        .await
        .unwrap();
    assert_eq!(mp_ks.total_calls(), 0);
    assert!(!mp_state.workspace_dir.join("keybag.enc.json").exists());

    // F-5: unlock failing at settings_load_error after keybag unlock must wipe cached KEK;
    // sync_db_backend with OsNative + Locked keybag must return Err without writing db_backend.json.
    let ws_f5 = TestWorkspace::new("keybag_f5_wipe");
    let f5_ks = MockKeybagKeystore::default();
    let f5_state = AppState::new_locked_for_test_with_keybag(
        ws_f5.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(f5_ks),
    )
    .await;
    let err = f5_state
        .sync_db_backend_for_state_at_epoch_async(f5_state.workspace_dir.clone(), pg_map, None)
        .await
        .unwrap_err();
    assert!(!err.is_empty());
    assert!(!f5_state.workspace_dir.join("db_backend.json").exists());

    // Arm settings_load_error *inside* OS verification so unlock_workspace_inner runs past the
    // initial check, unlocks the keybag, then fails closed at the post-load check — proving
    // WipeKeybagOnDrop wipes the cached KEK on early return.
    struct InjectLoadErrorAuth {
        slot: Arc<Mutex<Option<String>>>,
    }
    impl soclens_secrets::OsAuthenticator for InjectLoadErrorAuth {
        fn availability(&self) -> soclens_secrets::OsAuthAvailability {
            StaticOsAuthenticator::always_ok().availability()
        }
        fn verify_local_user(&self, _reason: &str) -> Result<(), soclens_secrets::OsAuthError> {
            *self.slot.lock().unwrap() = Some("injected mid-unlock load error".into());
            Ok(())
        }
    }
    let f5_auth_slot = Arc::new(Mutex::new(None));
    let mut f5_state = AppState::new_locked_for_test_with_keybag(
        ws_f5.path_buf(),
        Arc::new(InjectLoadErrorAuth {
            slot: Arc::clone(&f5_auth_slot),
        }),
        Arc::new(MockKeybagKeystore::default()),
    )
    .await;
    f5_state.settings_load_error = f5_auth_slot;
    let err = unlock_workspace_inner(&f5_state, None).await.unwrap_err();
    assert!(err.contains("injected mid-unlock load error"), "got: {err}");
    assert!(!f5_state.keybag.has_cached_kek());
    assert_eq!(f5_state.keybag.mode(), KeybagMode::Locked);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_concurrent_lock_or_relock_during_mode_switch_never_leaves_os_kek_cached() {
    use crate::commands::auth_preferences::{
        update_auth_preferences_inner, UpdateAuthPreferencesPayload,
    };
    use std::time::Duration;

    // Variant 1: concurrent lock while MasterPassphrase -> OsNative is blocked in keystore fetch.
    let ws1 = TestWorkspace::new("keybag_h1_v1");
    let pass1 = Zeroizing::new(["sample-", "h1-v1-", "pass-", "0123"].concat());
    save_settings_with_passphrase_async(
        SettingsStore::default(),
        ws1.path_buf().join("settings.json"),
        pass1.clone(),
    )
    .await
    .unwrap();
    let ks1 = MockKeybagKeystore::default();
    let (e1_tx, e1_rx) = std::sync::mpsc::sync_channel(1);
    let (p1_tx, p1_rx) = std::sync::mpsc::sync_channel(1);
    ks1.set_gate(Arc::new(KeystoreGate {
        entered_tx: e1_tx,
        proceed_rx: Mutex::new(p1_rx),
    }));
    let st1 = Arc::new(
        AppState::new_locked_for_test_with_keybag(
            ws1.path_buf(),
            Arc::new(StaticOsAuthenticator::always_ok()),
            Arc::new(ks1),
        )
        .await,
    );
    unlock_workspace_inner(&st1, Some(pass1.as_str().into()))
        .await
        .unwrap();
    let st1_bg = Arc::clone(&st1);
    let p1_clone = pass1.clone();
    let switch_task = tokio::spawn(async move {
        update_auth_preferences_inner(
            &st1_bg,
            UpdateAuthPreferencesPayload {
                unlock_mode: UnlockMode::OsNative,
                current_passphrase: Some(p1_clone.as_str().into()),
                new_master_passphrase: None,
            },
        )
        .await
    });
    tokio::task::spawn_blocking(move || e1_rx.recv_timeout(Duration::from_secs(5)).unwrap())
        .await
        .unwrap();
    lock_workspace_inner(&st1).await.unwrap();
    p1_tx.send(()).unwrap();
    assert!(switch_task.await.unwrap().is_err());
    assert!(!st1.keybag.has_cached_kek());
    assert_eq!(st1.keybag.mode(), KeybagMode::Locked);
    assert_eq!(st1.auth.lock().unwrap().phase, AuthPhase::Locked);

    // Variant 2: concurrent lock + re-unlock (MasterPassphrase) while blocked in keystore fetch.
    let ws2 = TestWorkspace::new("keybag_h1_v2");
    let pass2 = Zeroizing::new(["sample-", "h1-v2-", "pass-", "0123"].concat());
    save_settings_with_passphrase_async(
        SettingsStore::default(),
        ws2.path_buf().join("settings.json"),
        pass2.clone(),
    )
    .await
    .unwrap();
    let ks2 = MockKeybagKeystore::default();
    let (e2_tx, e2_rx) = std::sync::mpsc::sync_channel(1);
    let (p2_tx, p2_rx) = std::sync::mpsc::sync_channel(1);
    ks2.set_gate(Arc::new(KeystoreGate {
        entered_tx: e2_tx,
        proceed_rx: Mutex::new(p2_rx),
    }));
    let st2 = Arc::new(
        AppState::new_locked_for_test_with_keybag(
            ws2.path_buf(),
            Arc::new(StaticOsAuthenticator::always_ok()),
            Arc::new(ks2),
        )
        .await,
    );
    unlock_workspace_inner(&st2, Some(pass2.as_str().into()))
        .await
        .unwrap();
    let st2_bg = Arc::clone(&st2);
    let p2_clone = pass2.clone();
    let switch_task2 = tokio::spawn(async move {
        update_auth_preferences_inner(
            &st2_bg,
            UpdateAuthPreferencesPayload {
                unlock_mode: UnlockMode::OsNative,
                current_passphrase: Some(p2_clone.as_str().into()),
                new_master_passphrase: None,
            },
        )
        .await
    });
    tokio::task::spawn_blocking(move || e2_rx.recv_timeout(Duration::from_secs(5)).unwrap())
        .await
        .unwrap();
    lock_workspace_inner(&st2).await.unwrap();
    unlock_workspace_inner(&st2, Some(pass2.as_str().into()))
        .await
        .unwrap();
    p2_tx.send(()).unwrap();
    assert!(switch_task2.await.unwrap().is_err());
    assert!(!st2.keybag.has_cached_kek());
    assert_eq!(st2.keybag.mode(), KeybagMode::MasterPassphrase);
    assert_eq!(
        st2.auth.lock().unwrap().unlock_mode,
        UnlockMode::MasterPassphrase
    );
}

#[cfg(unix)]
#[tokio::test]
async fn m1_mode_switch_provisions_vault_key_before_overwriting_settings_json() {
    use crate::commands::auth_preferences::{
        update_auth_preferences_inner, UpdateAuthPreferencesPayload,
    };
    use soclens_secrets::settings_store::load_settings_from_path_async;
    use std::os::unix::fs::PermissionsExt;

    struct RestoreDirPerms(PathBuf);
    impl Drop for RestoreDirPerms {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    let ws = TestWorkspace::new("keybag_m1_order");
    let pass = Zeroizing::new(["sample-", "m1-", "pass-", "01234"].concat());
    let settings_path = ws.path_buf().join("settings.json");
    let mut store = SettingsStore::default();
    store
        .profiles
        .entry("default".into())
        .or_default()
        .insert("display_name".into(), "Keep Intact".into());
    save_settings_with_passphrase_async(store, settings_path.clone(), pass.clone())
        .await
        .unwrap();
    let settings_before = std::fs::read(&settings_path).unwrap();

    // Put keybag.enc.json under a missing child dir inside a read-only (0500) subdir so
    // unlock_os_native_if_async succeeds (load sees ENOENT via +x bit), while
    // provision_os_native_vault_key_at_epoch_async fails with EACCES when creating the child dir
    // (ensure_private_dir only chmods the direct parent, never ro_dir).
    let ro_dir = ws.path_buf().join("ro_keybag_dir");
    std::fs::create_dir_all(&ro_dir).unwrap();
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let _restore = RestoreDirPerms(ro_dir.clone());

    let ks = MockKeybagKeystore::default();
    let mut state = AppState::new_locked_for_test_with_keybag(
        ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(ks.clone()),
    )
    .await;
    state.keybag = KeybagSession::new(
        ro_dir.join("missing_child").join("keybag.enc.json"),
        Arc::new(ks),
    )
    .unwrap();

    unlock_workspace_inner(&state, Some(pass.as_str().into()))
        .await
        .unwrap();
    let err = update_auth_preferences_inner(
        &state,
        UpdateAuthPreferencesPayload {
            unlock_mode: UnlockMode::OsNative,
            current_passphrase: Some(pass.as_str().into()),
            new_master_passphrase: None,
        },
    )
    .await
    .unwrap_err();
    assert!(!err.is_empty());
    assert_eq!(
        std::fs::read(&settings_path).unwrap(),
        settings_before,
        "settings.json must remain byte-for-byte unchanged when keybag provisioning fails"
    );
    let (reloaded, _) =
        load_settings_from_path_async(settings_path, default_local_keyfile_path(), Some(pass))
            .await
            .unwrap();
    assert_eq!(
        reloaded
            .profiles
            .get("default")
            .and_then(|p| p.get("display_name"))
            .map(String::as_str),
        Some("Keep Intact")
    );
    assert_eq!(state.keybag.mode(), KeybagMode::MasterPassphrase);
    assert!(!state.keybag.has_cached_kek());
}

#[tokio::test]
async fn m2_sync_db_backend_filters_masked_db_dsn_and_validates_postgres_url_alias() {
    let ws = TestWorkspace::new("keybag_m2_alias");
    let ks = MockKeybagKeystore::default();
    let state = AppState::new_locked_for_test_with_keybag(
        ws.path_buf(),
        Arc::new(StaticOsAuthenticator::always_ok()),
        Arc::new(ks),
    )
    .await;
    unlock_workspace_inner(&state, None).await.unwrap();
    let ep = state.current_auth_epoch();

    // Negative: masked db_dsn must fall through to postgres_url and reject invalid scheme.
    let mut bad_map = HashMap::new();
    bad_map.insert("db_backend".into(), "postgres".into());
    bad_map.insert("db_dsn".into(), "********".into());
    bad_map.insert("postgres_url".into(), "http://invalid.example.test".into());
    let err = state
        .sync_db_backend_for_state_at_epoch_async(state.workspace_dir.clone(), bad_map, Some(ep))
        .await
        .unwrap_err();
    assert!(err.contains("postgres://"), "got: {err}");
    assert!(!state.workspace_dir.join("db_backend.json").exists());

    // Positive: masked db_dsn must fall through to valid postgres_url and persist it in keybag.
    let valid_alias_dsn = [
        "post",
        "gres://",
        "soc_user:",
        "sample-",
        "alias-01",
        "@db.example.test:5432/soclens?sslmode=require",
    ]
    .concat();
    let mut ok_map = HashMap::new();
    ok_map.insert("db_backend".into(), "postgres".into());
    ok_map.insert("db_dsn".into(), "********".into());
    ok_map.insert("postgres_url".into(), valid_alias_dsn.clone());
    state
        .sync_db_backend_for_state_at_epoch_async(state.workspace_dir.clone(), ok_map, Some(ep))
        .await
        .unwrap();
    assert_eq!(
        state
            .keybag
            .get(KEY_POSTGRES_DB_DSN)
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some(valid_alias_dsn.as_str())
    );
    assert_eq!(
        crate::state::read_db_backend_kind(&state.workspace_dir).as_deref(),
        Some("postgres")
    );
}
