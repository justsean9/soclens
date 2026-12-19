//! Single-KEK keybag session cache, constant-time write dedup, and one-time prior migration.

#[cfg(test)]
#[path = "session_tests.rs"]
mod session_tests;

use super::{KeybagStore, KEY_ADMIN_SETTINGS_KEY, KEY_POSTGRES_DB_DSN, KEY_VAULT_MASTER};
use crate::local_vault::load_from_os_keyring_zeroizing_result;
use crate::settings_store::keystore::{KeystoreProvider, SystemKeystoreProvider};
use crate::settings_store::{
    load_settings_from_path_with_provider, save_settings_to_path_with_provider,
    KeystoreFallbackPolicy, SettingsStore, DEFAULT_KEYCHAIN_ACCOUNT, KEYCHAIN_SERVICE_NAME,
};
use crate::SecretError;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const PRIOR_KEYRING_SERVICE: &str = "soclens";
pub const PRIOR_MIGRATION_KEYS: &[&str] = &[
    KEY_VAULT_MASTER,
    KEY_POSTGRES_DB_DSN,
    KEY_ADMIN_SETTINGS_KEY,
];
const MAX_RANDOM_HEX_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeybagMode {
    Locked,
    OsNative,
    MasterPassphrase,
}

pub trait KeybagKeystore: Send + Sync {
    fn platform_type(&self) -> &'static str;
    fn fetch_root_kek(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, SecretError>;
    fn get_or_create_root_kek(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<[u8; 32]>, SecretError>;
    fn load_prior_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<String>>, SecretError>;
}

pub struct SystemKeybagKeystore;

impl KeybagKeystore for SystemKeybagKeystore {
    fn platform_type(&self) -> &'static str {
        SystemKeystoreProvider.platform_type()
    }

    fn fetch_root_kek(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, SecretError> {
        let Some(hex_str) = load_from_os_keyring_zeroizing_result(service, account)? else {
            return Ok(None);
        };
        decode_hex_kek(hex_str).map(Some)
    }

    fn get_or_create_root_kek(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<[u8; 32]>, SecretError> {
        let raw = SystemKeystoreProvider.get_or_create_kek(service, account)?;
        kek_vec_to_array(raw)
    }

    fn load_prior_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<String>>, SecretError> {
        load_from_os_keyring_zeroizing_result(service, account)
    }
}

pub struct DisabledKeybagKeystore;

impl KeybagKeystore for DisabledKeybagKeystore {
    fn platform_type(&self) -> &'static str {
        "disabled"
    }

    fn fetch_root_kek(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, SecretError> {
        Err(SecretError::Crypto(
            "OS keyring disabled in unit tests".into(),
        ))
    }

    fn get_or_create_root_kek(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<Zeroizing<[u8; 32]>, SecretError> {
        Err(SecretError::Crypto(
            "OS keyring disabled in unit tests".into(),
        ))
    }

    fn load_prior_secret(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<Option<Zeroizing<String>>, SecretError> {
        Ok(None)
    }
}

fn kek_vec_to_array(bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>, SecretError> {
    if bytes.len() != 32 {
        return Err(SecretError::LockedOrInvalidKey);
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(bytes.as_slice());
    Ok(arr)
}

fn decode_hex_kek(hex_str: Zeroizing<String>) -> Result<Zeroizing<[u8; 32]>, SecretError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err(SecretError::LockedOrInvalidKey);
    }
    let decoded =
        Zeroizing::new(hex::decode(trimmed).map_err(|_| SecretError::LockedOrInvalidKey)?);
    kek_vec_to_array(decoded)
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn entries_constant_time_eq(
    a: &BTreeMap<String, Zeroizing<String>>,
    b: &BTreeMap<String, Zeroizing<String>>,
) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().all(|(k, v)| {
        b.get(k)
            .is_some_and(|other| ct_eq_bytes(v.as_bytes(), other.as_bytes()))
    })
}

struct SessionState {
    mode: KeybagMode,
    root_kek: Option<Zeroizing<[u8; 32]>>,
    entries: BTreeMap<String, Zeroizing<String>>,
    probed_absent: HashSet<String>,
    loaded: bool,
    migration_pending: bool,
    generation: u64,
}

impl Default for SessionState {
    fn default() -> Self {
        Self {
            mode: KeybagMode::Locked,
            root_kek: None,
            entries: BTreeMap::new(),
            probed_absent: HashSet::new(),
            loaded: false,
            migration_pending: false,
            generation: 0,
        }
    }
}

impl SessionState {
    fn clear_secrets(&mut self) {
        self.root_kek = None;
        self.entries.clear();
        self.probed_absent.clear();
        self.loaded = false;
        self.migration_pending = false;
    }
}

struct KeybagSessionInner {
    store: KeybagStore,
    keystore: Arc<dyn KeybagKeystore>,
    wipe_counter: AtomicU64,
    io_lock: Mutex<()>,
    state: Mutex<SessionState>,
}

#[derive(Clone)]
pub struct KeybagSession {
    inner: Arc<KeybagSessionInner>,
}

impl KeybagSession {
    pub fn new(path: PathBuf, keystore: Arc<dyn KeybagKeystore>) -> Result<Self, SecretError> {
        let store = KeybagStore::new(path)?;
        Ok(Self {
            inner: Arc::new(KeybagSessionInner {
                store,
                keystore,
                wipe_counter: AtomicU64::new(0),
                io_lock: Mutex::new(()),
                state: Mutex::new(SessionState::default()),
            }),
        })
    }

    pub fn path(&self) -> &Path {
        self.inner.store.path()
    }

    pub fn mode(&self) -> KeybagMode {
        self.inner
            .state
            .lock()
            .map(|st| st.mode)
            .unwrap_or(KeybagMode::Locked)
    }

    pub fn is_unlocked(&self) -> bool {
        self.inner
            .state
            .lock()
            .map(|st| match st.mode {
                KeybagMode::Locked => false,
                KeybagMode::MasterPassphrase => true,
                KeybagMode::OsNative => st.loaded && st.root_kek.is_some(),
            })
            .unwrap_or(false)
    }

    pub fn has_cached_kek(&self) -> bool {
        self.inner
            .state
            .lock()
            .map(|st| st.root_kek.is_some())
            .unwrap_or(false)
    }

    pub fn generation(&self) -> u64 {
        self.inner.state.lock().map(|st| st.generation).unwrap_or(0)
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, SessionState>, SecretError> {
        self.inner
            .state
            .lock()
            .map_err(|_| SecretError::LockedOrInvalidKey)
    }

    fn lock_io(&self) -> Result<MutexGuard<'_, ()>, SecretError> {
        self.inner
            .io_lock
            .lock()
            .map_err(|_| SecretError::Crypto("Keybag I/O lock poisoned".into()))
    }

    fn ensure_not_wiped(&self, start_wipe: u64) -> Result<(), SecretError> {
        if self.inner.wipe_counter.load(Ordering::SeqCst) != start_wipe {
            return Err(SecretError::LockedOrInvalidKey);
        }
        Ok(())
    }

    fn invalidate_after_failed_guard(&self, start_wipe: u64) {
        let mut st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.inner.wipe_counter.load(Ordering::SeqCst) == start_wipe {
            self.inner.wipe_counter.fetch_add(1, Ordering::SeqCst);
            st.clear_secrets();
            st.mode = KeybagMode::Locked;
            st.generation = st.generation.wrapping_add(1);
        }
    }

    pub fn unlock_master_passphrase(&self) {
        self.inner.wipe_counter.fetch_add(1, Ordering::SeqCst);
        let mut st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.clear_secrets();
        st.mode = KeybagMode::MasterPassphrase;
        st.generation = st.generation.wrapping_add(1);
    }

    pub fn unlock_os_native(&self, allow_prior_migration: bool) -> Result<u64, SecretError> {
        self.unlock_os_native_if(allow_prior_migration, || true)
    }

    pub fn unlock_os_native_if<F: Fn() -> bool>(
        &self,
        allow_prior_migration: bool,
        guard: F,
    ) -> Result<u64, SecretError> {
        let start_wipe = self.inner.wipe_counter.load(Ordering::SeqCst);
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        let _io_guard = self.lock_io()?;
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        self.ensure_not_wiped(start_wipe)?;

        let (fast_gen, cached_kek) = {
            let st = self.lock_state()?;
            if st.mode == KeybagMode::OsNative
                && st.loaded
                && st.root_kek.is_some()
                && (!allow_prior_migration || !st.migration_pending)
            {
                (Some(st.generation), None)
            } else if st.mode == KeybagMode::OsNative && st.loaded {
                (None, st.root_kek.as_ref().map(|k| Zeroizing::new(**k)))
            } else {
                (None, None)
            }
        };
        if let Some(fast_gen) = fast_gen {
            if !guard() {
                return Err(SecretError::LockedOrInvalidKey);
            }
            self.ensure_not_wiped(start_wipe)?;
            return Ok(fast_gen);
        }

        let kek = if let Some(existing) = cached_kek {
            existing
        } else if self.inner.store.exists() {
            self.inner
                .keystore
                .fetch_root_kek(KEYCHAIN_SERVICE_NAME, DEFAULT_KEYCHAIN_ACCOUNT)?
                .ok_or(SecretError::LockedOrInvalidKey)?
        } else {
            self.inner
                .keystore
                .get_or_create_root_kek(KEYCHAIN_SERVICE_NAME, DEFAULT_KEYCHAIN_ACCOUNT)?
        };
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        self.ensure_not_wiped(start_wipe)?;

        let loaded = self.inner.store.load(&kek)?;
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        self.ensure_not_wiped(start_wipe)?;

        let (entries, migration_pending) = match loaded {
            Some(existing) => (existing, false),
            None if allow_prior_migration => {
                let mut migrated = BTreeMap::new();
                for &key in PRIOR_MIGRATION_KEYS {
                    if !guard() {
                        return Err(SecretError::LockedOrInvalidKey);
                    }
                    self.ensure_not_wiped(start_wipe)?;
                    if let Some(val) = self
                        .inner
                        .keystore
                        .load_prior_secret(PRIOR_KEYRING_SERVICE, key)?
                    {
                        let trimmed = val.trim();
                        if !trimmed.is_empty() && trimmed != "********" {
                            migrated.insert(key.to_string(), val);
                        }
                    }
                }
                if !guard() {
                    return Err(SecretError::LockedOrInvalidKey);
                }
                self.ensure_not_wiped(start_wipe)?;
                let created = self.inner.store.save_if_absent(&kek, &migrated)?;
                if !guard() {
                    return Err(SecretError::LockedOrInvalidKey);
                }
                self.ensure_not_wiped(start_wipe)?;
                let resolved = if created {
                    let readback = self.inner.store.load(&kek)?.ok_or_else(|| {
                        SecretError::Crypto("Keybag migration verification failed".into())
                    })?;
                    if !entries_constant_time_eq(&migrated, &readback) {
                        return Err(SecretError::Crypto(
                            "Keybag migration verification failed".into(),
                        ));
                    }
                    migrated
                } else {
                    self.inner
                        .store
                        .load(&kek)?
                        .ok_or(SecretError::LockedOrInvalidKey)?
                };
                (resolved, false)
            }
            None => (BTreeMap::new(), true),
        };

        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        let next_gen = {
            let mut st = self.lock_state()?;
            self.ensure_not_wiped(start_wipe)?;
            st.clear_secrets();
            st.mode = KeybagMode::OsNative;
            st.root_kek = Some(kek);
            if !migration_pending {
                for &key in PRIOR_MIGRATION_KEYS {
                    if !entries.contains_key(key) {
                        st.probed_absent.insert(key.to_string());
                    }
                }
            }
            st.entries = entries;
            st.loaded = true;
            st.migration_pending = migration_pending;
            st.generation = st.generation.wrapping_add(1);
            st.generation
        };
        if !guard() {
            self.invalidate_after_failed_guard(start_wipe);
            return Err(SecretError::LockedOrInvalidKey);
        }
        Ok(next_gen)
    }

    pub async fn unlock_os_native_async(
        &self,
        allow_prior_migration: bool,
    ) -> Result<u64, SecretError> {
        self.unlock_os_native_if_async(allow_prior_migration, || true)
            .await
    }

    pub async fn unlock_os_native_if_async<F: Fn() -> bool + Send + 'static>(
        &self,
        allow_prior_migration: bool,
        guard: F,
    ) -> Result<u64, SecretError> {
        let session = self.clone();
        tokio::task::spawn_blocking(move || {
            session.unlock_os_native_if(allow_prior_migration, guard)
        })
        .await
        .map_err(|_| SecretError::Crypto("Keybag unlock task failed".into()))?
    }

    pub fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, SecretError> {
        let mut st = self.lock_state()?;
        match st.mode {
            KeybagMode::Locked => Err(SecretError::LockedOrInvalidKey),
            KeybagMode::MasterPassphrase => Ok(None),
            KeybagMode::OsNative => {
                if !st.loaded || st.root_kek.is_none() {
                    return Err(SecretError::LockedOrInvalidKey);
                }
                if let Some(val) = st.entries.get(key) {
                    Ok(Some(val.clone()))
                } else {
                    st.probed_absent.insert(key.to_string());
                    Ok(None)
                }
            }
        }
    }

    pub async fn get_async(&self, key: String) -> Result<Option<Zeroizing<String>>, SecretError> {
        self.get(&key)
    }

    pub fn set(&self, key: &str, value: &str) -> Result<bool, SecretError> {
        self.set_if(key, value, || true)
    }

    pub fn set_if<F>(&self, key: &str, value: &str, guard: F) -> Result<bool, SecretError>
    where
        F: Fn() -> bool,
    {
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        let start_wipe = self.inner.wipe_counter.load(Ordering::SeqCst);
        let _io_guard = self.lock_io()?;
        self.set_if_locked(key, value, start_wipe, &guard)
    }

    fn set_if_locked<F>(
        &self,
        key: &str,
        value: &str,
        start_wipe: u64,
        guard: &F,
    ) -> Result<bool, SecretError>
    where
        F: Fn() -> bool,
    {
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        self.ensure_not_wiped(start_wipe)?;

        let (kek, mut next_entries, start_gen) = {
            let st = self.lock_state()?;
            match st.mode {
                KeybagMode::Locked => return Err(SecretError::LockedOrInvalidKey),
                KeybagMode::MasterPassphrase => return Ok(false),
                KeybagMode::OsNative => {
                    if !st.loaded {
                        return Err(SecretError::LockedOrInvalidKey);
                    }
                    let kek = st
                        .root_kek
                        .as_ref()
                        .map(|k| Zeroizing::new(**k))
                        .ok_or(SecretError::LockedOrInvalidKey)?;
                    if let Some(existing) = st.entries.get(key) {
                        if ct_eq_bytes(existing.as_bytes(), value.as_bytes()) {
                            return Ok(false);
                        }
                    }
                    (kek, st.entries.clone(), st.generation)
                }
            }
        };

        next_entries.insert(key.to_string(), Zeroizing::new(value.to_string()));
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        self.ensure_not_wiped(start_wipe)?;
        self.inner.store.save(&kek, &next_entries)?;

        if !guard() || self.inner.wipe_counter.load(Ordering::SeqCst) != start_wipe {
            self.invalidate_after_failed_guard(start_wipe);
            return Err(SecretError::LockedOrInvalidKey);
        }
        let mut st = self.lock_state()?;
        if st.mode != KeybagMode::OsNative
            || !st.loaded
            || st.generation != start_gen
            || self.inner.wipe_counter.load(Ordering::SeqCst) != start_wipe
        {
            return Err(SecretError::LockedOrInvalidKey);
        }
        st.entries = next_entries;
        st.probed_absent.remove(key);
        st.migration_pending = false;
        Ok(true)
    }

    pub async fn set_if_async<F>(
        &self,
        key: String,
        value: Zeroizing<String>,
        guard: F,
    ) -> Result<bool, SecretError>
    where
        F: Fn() -> bool + Send + 'static,
    {
        let session = self.clone();
        tokio::task::spawn_blocking(move || session.set_if(&key, value.as_str(), guard))
            .await
            .map_err(|_| SecretError::Crypto("Keybag write task failed".into()))?
    }

    pub fn delete(&self, key: &str) -> Result<bool, SecretError> {
        self.delete_if(key, || true)
    }

    pub fn delete_if<F>(&self, key: &str, guard: F) -> Result<bool, SecretError>
    where
        F: Fn() -> bool,
    {
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        let start_wipe = self.inner.wipe_counter.load(Ordering::SeqCst);
        let _io_guard = self.lock_io()?;
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        self.ensure_not_wiped(start_wipe)?;

        let (kek, mut next_entries, start_gen) = {
            let mut st = self.lock_state()?;
            match st.mode {
                KeybagMode::Locked => return Err(SecretError::LockedOrInvalidKey),
                KeybagMode::MasterPassphrase => return Ok(false),
                KeybagMode::OsNative => {
                    if !st.loaded {
                        return Err(SecretError::LockedOrInvalidKey);
                    }
                    let kek = st
                        .root_kek
                        .as_ref()
                        .map(|k| Zeroizing::new(**k))
                        .ok_or(SecretError::LockedOrInvalidKey)?;
                    if !st.entries.contains_key(key) {
                        st.probed_absent.insert(key.to_string());
                        return Ok(false);
                    }
                    (kek, st.entries.clone(), st.generation)
                }
            }
        };

        next_entries.remove(key);
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        self.ensure_not_wiped(start_wipe)?;
        self.inner.store.save(&kek, &next_entries)?;

        if !guard() || self.inner.wipe_counter.load(Ordering::SeqCst) != start_wipe {
            self.invalidate_after_failed_guard(start_wipe);
            return Err(SecretError::LockedOrInvalidKey);
        }
        let mut st = self.lock_state()?;
        if st.mode != KeybagMode::OsNative
            || !st.loaded
            || st.generation != start_gen
            || self.inner.wipe_counter.load(Ordering::SeqCst) != start_wipe
        {
            return Err(SecretError::LockedOrInvalidKey);
        }
        st.entries = next_entries;
        st.probed_absent.insert(key.to_string());
        Ok(true)
    }

    pub async fn delete_if_async<F>(&self, key: String, guard: F) -> Result<bool, SecretError>
    where
        F: Fn() -> bool + Send + 'static,
    {
        let session = self.clone();
        tokio::task::spawn_blocking(move || session.delete_if(&key, guard))
            .await
            .map_err(|_| SecretError::Crypto("Keybag delete task failed".into()))?
    }

    pub fn get_or_create_random_hex_if<F>(
        &self,
        key: &str,
        byte_len: usize,
        guard: F,
    ) -> Result<Zeroizing<String>, SecretError>
    where
        F: Fn() -> bool,
    {
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        if byte_len == 0 || byte_len > MAX_RANDOM_HEX_BYTES {
            return Err(SecretError::Crypto(format!(
                "Random key byte_len must be between 1 and {MAX_RANDOM_HEX_BYTES}"
            )));
        }
        let start_wipe = self.inner.wipe_counter.load(Ordering::SeqCst);
        let _io_guard = self.lock_io()?;
        if !guard() {
            return Err(SecretError::LockedOrInvalidKey);
        }
        self.ensure_not_wiped(start_wipe)?;

        {
            let st = self.lock_state()?;
            if st.mode != KeybagMode::OsNative || !st.loaded || st.root_kek.is_none() {
                return Err(SecretError::LockedOrInvalidKey);
            }
            if let Some(existing) = st.entries.get(key) {
                return Ok(existing.clone());
            }
        }

        let mut raw = Zeroizing::new(vec![0u8; byte_len]);
        crate::fill_os_random(raw.as_mut_slice())?;
        let candidate = Zeroizing::new(hex::encode(raw.as_slice()));
        let persisted = self.set_if_locked(key, candidate.as_str(), start_wipe, &guard)?;
        if !persisted {
            return Err(SecretError::LockedOrInvalidKey);
        }
        Ok(candidate)
    }

    pub fn wipe(&self) {
        self.inner.wipe_counter.fetch_add(1, Ordering::SeqCst);
        let mut st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.clear_secrets();
        st.mode = KeybagMode::Locked;
        st.generation = st.generation.wrapping_add(1);
    }

    pub fn load_settings_from_path(
        &self,
        path: &Path,
        keyfile_path: &Path,
        passphrase: Option<&str>,
    ) -> Result<(SettingsStore, String), SecretError> {
        let adapter = CachedKekKeystoreProvider { session: self };
        load_settings_from_path_with_provider(path, keyfile_path, passphrase, &adapter)
    }

    pub async fn load_settings_from_path_async(
        &self,
        path: PathBuf,
        keyfile_path: PathBuf,
        passphrase: Option<Zeroizing<String>>,
    ) -> Result<(SettingsStore, String), SecretError> {
        let session = self.clone();
        tokio::task::spawn_blocking(move || {
            session.load_settings_from_path(
                &path,
                &keyfile_path,
                passphrase.as_deref().map(String::as_str),
            )
        })
        .await
        .map_err(|_| SecretError::Crypto("Settings load task failed".into()))?
    }

    pub fn save_settings_to_path(
        &self,
        store: &SettingsStore,
        path: &Path,
        keyfile_path: &Path,
        policy: KeystoreFallbackPolicy,
    ) -> Result<String, SecretError> {
        let start_wipe = self.inner.wipe_counter.load(Ordering::SeqCst);
        {
            let st = self.lock_state()?;
            if st.mode != KeybagMode::OsNative || !st.loaded || st.root_kek.is_none() {
                return Err(SecretError::LockedOrInvalidKey);
            }
        }
        self.ensure_not_wiped(start_wipe)?;
        let adapter = CachedKekKeystoreProvider { session: self };
        save_settings_to_path_with_provider(store, path, keyfile_path, policy, &adapter)
    }

    pub async fn save_settings_to_path_async(
        &self,
        store: SettingsStore,
        path: PathBuf,
        keyfile_path: PathBuf,
        policy: KeystoreFallbackPolicy,
    ) -> Result<String, SecretError> {
        let session = self.clone();
        tokio::task::spawn_blocking(move || {
            session.save_settings_to_path(&store, &path, &keyfile_path, policy)
        })
        .await
        .map_err(|_| SecretError::Crypto("Settings save task failed".into()))?
    }

    #[cfg(test)]
    pub(crate) fn is_probed_absent(&self, key: &str) -> bool {
        self.inner
            .state
            .lock()
            .map(|st| st.probed_absent.contains(key))
            .unwrap_or(false)
    }
}

struct CachedKekKeystoreProvider<'a> {
    session: &'a KeybagSession,
}

impl CachedKekKeystoreProvider<'_> {
    fn cached_kek(&self, service: &str, account: &str) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        if service != KEYCHAIN_SERVICE_NAME || account != DEFAULT_KEYCHAIN_ACCOUNT {
            return Err(SecretError::Crypto(
                "Untrusted keystore identity rejected; must match pinned service and account"
                    .into(),
            ));
        }
        let st = self.session.lock_state()?;
        if st.mode != KeybagMode::OsNative || !st.loaded {
            return Err(SecretError::LockedOrInvalidKey);
        }
        st.root_kek
            .as_ref()
            .map(|kek| Zeroizing::new(kek.to_vec()))
            .ok_or(SecretError::LockedOrInvalidKey)
    }
}

impl KeystoreProvider for CachedKekKeystoreProvider<'_> {
    fn platform_type(&self) -> &'static str {
        self.session.inner.keystore.platform_type()
    }

    fn fetch_kek(&self, service: &str, account: &str) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        self.cached_kek(service, account)
    }

    fn get_or_create_kek(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        self.cached_kek(service, account)
    }
}
