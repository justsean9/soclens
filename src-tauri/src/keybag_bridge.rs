//! Single-KEK `KeybagSession` bridge methods on `AppState` and fail-closed drop guards.

use crate::auth_state::UnlockMode;
use crate::state::AppState;
use crate::state_persistence::{
    format_db_dsn_keyring_error, lookup_ci, validate_postgres_dsn, write_db_backend_kind_async,
    ADMIN_KEYRING_ACCOUNT, DB_DSN_KEYRING_ACCOUNT,
};
use soclens_core::redaction::redact_secrets;
use soclens_secrets::keybag::{
    KeybagMode, KeybagSession, KEY_ADMIN_SETTINGS_KEY, KEY_POSTGRES_DB_DSN, KEY_VAULT_MASTER,
};
use soclens_secrets::settings_store::{default_local_keyfile_path, SettingsStore};
use soclens_secrets::SecretError;
use soclens_storage::AdminSettingsKey;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use zeroize::Zeroizing;

pub(crate) struct WipeKeybagOnDrop<'a> {
    keybag: &'a KeybagSession,
    armed: bool,
}

impl<'a> WipeKeybagOnDrop<'a> {
    pub(crate) fn new(keybag: &'a KeybagSession) -> Self {
        Self {
            keybag,
            armed: false,
        }
    }
    pub(crate) fn arm(&mut self) {
        self.armed = true;
    }
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WipeKeybagOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.keybag.wipe();
        }
    }
}

pub(crate) struct RollbackKeybagToPassphraseOnDrop<'a> {
    keybag: &'a KeybagSession,
    epoch: &'a Arc<AtomicU64>,
    expected_epoch: u64,
    armed: bool,
}

impl<'a> RollbackKeybagToPassphraseOnDrop<'a> {
    pub(crate) fn armed(
        keybag: &'a KeybagSession,
        epoch: &'a Arc<AtomicU64>,
        expected_epoch: u64,
    ) -> Self {
        Self {
            keybag,
            epoch,
            expected_epoch,
            armed: true,
        }
    }
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RollbackKeybagToPassphraseOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed && self.epoch.load(Ordering::SeqCst) == self.expected_epoch {
            self.keybag.unlock_master_passphrase();
        }
    }
}

pub(crate) fn format_keybag_unavailable_error(e: SecretError) -> String {
    let msg = redact_secrets(&e.to_string());
    format!("OS keyring is unavailable ({msg}); provide an explicit master passphrase to encrypt secrets.")
}

fn redacted_err(label: &str, e: impl std::fmt::Display) -> String {
    format!("{label}: {}", redact_secrets(&e.to_string()))
}

impl AppState {
    /// Returns true when `state.auth.unlock_mode` is `OsNative` (never hold keybag locks).
    pub(crate) fn is_auth_os_native(&self) -> bool {
        self.auth
            .lock()
            .is_ok_and(|a| a.unlock_mode == UnlockMode::OsNative)
    }

    /// Pure read-only lock-free epoch predicate safe to pass into `KeybagSession` guards.
    pub(crate) fn keybag_epoch_guard(
        &self,
        expected_epoch: u64,
    ) -> impl Fn() -> bool + Send + Sync + 'static {
        let epoch = Arc::clone(&self.auth_epoch);
        move || epoch.load(Ordering::SeqCst) == expected_epoch
    }

    pub(crate) fn should_persist_to_keybag(&self) -> bool {
        self.is_auth_os_native() && self.keybag.mode() == KeybagMode::OsNative
    }

    fn cached_vault_key(&self) -> Option<Zeroizing<String>> {
        self.vault_master_key
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .filter(|k| !k.trim().is_empty())
    }

    fn store_vault_key_mem_at_epoch(
        &self,
        val: &Zeroizing<String>,
        expected_epoch: Option<u64>,
    ) -> Result<(), String> {
        let mut g = self
            .vault_master_key
            .lock()
            .map_err(|e| format!("Vault master key lock poisoned: {e}"))?;
        if expected_epoch.is_some_and(|ep| !self.is_unlocked_at_epoch(ep)) {
            return Err("Permission denied: workspace locked during vault save.".into());
        }
        *g = Some(val.clone());
        Ok(())
    }

    async fn set_keybag_entry_at_epoch(
        &self,
        key: &str,
        val: Zeroizing<String>,
        expected_epoch: u64,
        label: &str,
    ) -> Result<(), String> {
        let guard = self.keybag_epoch_guard(expected_epoch);
        self.keybag
            .set_if_async(key.to_string(), val, guard)
            .await
            .map(|_| ())
            .map_err(|e| redacted_err(label, e))
    }

    pub(crate) async fn load_settings_for_state_async(
        &self,
        path: PathBuf,
    ) -> Result<(SettingsStore, String), String> {
        let (mode, pass) = {
            let a = self.auth.lock().map_err(|e| e.to_string())?;
            (a.unlock_mode, a.settings_passphrase.clone())
        };
        let pass = (mode == UnlockMode::MasterPassphrase)
            .then_some(pass)
            .flatten();
        let kf = default_local_keyfile_path();
        self.keybag
            .load_settings_from_path_async(path, kf, pass)
            .await
            .map_err(|e| redact_secrets(&e.to_string()))
    }

    /// Load or generate a 32-byte hex vault key directly inside `keybag.enc.json`
    /// without reusing `self.vault_master_key` (prevents laundering a retired passphrase).
    pub(crate) async fn provision_os_native_vault_key_at_epoch_async(
        &self,
        expected_epoch: u64,
    ) -> Result<Zeroizing<String>, String> {
        let (kb, g) = (self.keybag.clone(), self.keybag_epoch_guard(expected_epoch));
        tokio::task::spawn_blocking(move || kb.get_or_create_random_hex_if(KEY_VAULT_MASTER, 32, g))
            .await
            .map_err(|e| format!("Vault key task failed: {e}"))?
            .map_err(format_keybag_unavailable_error)
    }

    pub(crate) async fn load_db_dsn_from_keybag_async(
        &self,
        mode: UnlockMode,
    ) -> Option<Zeroizing<String>> {
        self.load_db_dsn_from_keybag_result_async(mode)
            .await
            .ok()
            .flatten()
    }

    pub(crate) async fn load_db_dsn_from_keybag_result_async(
        &self,
        unlock_mode: UnlockMode,
    ) -> Result<Option<Zeroizing<String>>, String> {
        if unlock_mode != UnlockMode::OsNative {
            return Ok(None);
        }
        self.keybag
            .get(KEY_POSTGRES_DB_DSN)
            .map(|o| o.filter(|u| !u.trim().is_empty() && u.trim() != "********"))
            .map_err(|e| redact_secrets(&e.to_string()))
    }

    pub(crate) async fn store_db_dsn_in_keybag_at_epoch_async(
        &self,
        dsn: Zeroizing<String>,
        unlock_mode: UnlockMode,
        expected_epoch: u64,
    ) -> Result<(), String> {
        if self.auth_epoch.load(Ordering::SeqCst) != expected_epoch {
            return Err("Permission denied: workspace locked during DSN save.".into());
        }
        let trimmed = Zeroizing::new(dsn.trim().to_string());
        if trimmed.is_empty() || unlock_mode != UnlockMode::OsNative {
            return Ok(());
        }
        let guard = self.keybag_epoch_guard(expected_epoch);
        self.keybag
            .set_if_async(DB_DSN_KEYRING_ACCOUNT.into(), trimmed.clone(), guard)
            .await
            .map(|_| ())
            .map_err(|e| format_db_dsn_keyring_error(&e.to_string(), &trimmed))
    }

    pub(crate) async fn delete_db_dsn_in_keybag_at_epoch_async(
        &self,
        unlock_mode: UnlockMode,
        expected_epoch: u64,
    ) -> Result<(), String> {
        if self.auth_epoch.load(Ordering::SeqCst) != expected_epoch {
            return Err("Permission denied: workspace locked during DSN delete.".into());
        }
        if unlock_mode != UnlockMode::OsNative {
            return Ok(());
        }
        let guard = self.keybag_epoch_guard(expected_epoch);
        self.keybag
            .delete_if_async(DB_DSN_KEYRING_ACCOUNT.into(), guard)
            .await
            .map(|_| ())
            .map_err(|e| redact_secrets(&e.to_string()))
    }

    pub(crate) async fn persist_admin_settings_key_in_keybag_at_epoch_async(
        &self,
        key: &AdminSettingsKey,
        expected_epoch: u64,
    ) -> Result<(), String> {
        if !self.is_unlocked_at_epoch(expected_epoch) {
            return Err("Permission denied: workspace locked during key import.".into());
        }
        if !self.should_persist_to_keybag() {
            return Ok(());
        }
        self.set_keybag_entry_at_epoch(
            ADMIN_KEYRING_ACCOUNT,
            key.to_base64(),
            expected_epoch,
            "Failed to store AdminSettingsKey in keybag",
        )
        .await
    }

    pub(crate) async fn onboarding_persist_keybag_admin_key_at_epoch(
        &self,
        key: &AdminSettingsKey,
        unlock_mode: UnlockMode,
        ob_epoch: u64,
    ) -> Result<(), String> {
        if unlock_mode != UnlockMode::OsNative {
            return Ok(());
        }
        self.set_keybag_entry_at_epoch(
            KEY_ADMIN_SETTINGS_KEY,
            key.to_base64(),
            ob_epoch,
            "Failed to store AdminSettingsKey in keybag",
        )
        .await
    }

    pub(crate) async fn sync_db_backend_for_state_at_epoch_async(
        &self,
        workspace_dir: PathBuf,
        profile_map: HashMap<String, String>,
        expected_epoch: Option<u64>,
    ) -> Result<(), String> {
        let backend = lookup_ci(&profile_map, "db_backend")
            .map(str::to_lowercase)
            .unwrap_or_default();
        if backend.is_empty() {
            return Ok(());
        }
        if backend == "postgres" {
            let is_real_dsn = |v: &&str| {
                let t = v.trim();
                !t.is_empty() && t != "********"
            };
            let dsn = lookup_ci(&profile_map, "db_dsn")
                .filter(is_real_dsn)
                .or_else(|| lookup_ci(&profile_map, "postgres_url").filter(is_real_dsn));
            if let Some(raw) = dsn {
                let valid = Zeroizing::new(validate_postgres_dsn(raw)?);
                let mode = self
                    .auth
                    .lock()
                    .map(|a| a.unlock_mode)
                    .map_err(|e| e.to_string())?;
                if mode == UnlockMode::OsNative {
                    let ep = expected_epoch.unwrap_or_else(|| self.current_auth_epoch());
                    self.store_db_dsn_in_keybag_at_epoch_async(valid, mode, ep)
                        .await?;
                }
            }
        }
        if let Some(e) = expected_epoch {
            crate::commands::auth::ensure_still_unlocked_at_epoch(self, e)?;
        }
        let kind = if backend == "postgres" {
            "postgres"
        } else {
            "sqlite"
        };
        write_db_backend_kind_async(workspace_dir, kind.into()).await
    }

    async fn persist_vault_key_if_os_native(
        &self,
        pass: &Zeroizing<String>,
        expected_epoch: Option<u64>,
    ) -> Result<(), String> {
        if !self.should_persist_to_keybag() {
            return Ok(());
        }
        match expected_epoch {
            Some(ep) => {
                self.set_keybag_entry_at_epoch(
                    KEY_VAULT_MASTER,
                    pass.clone(),
                    ep,
                    "Failed to store vault key in keybag",
                )
                .await
            }
            None => {
                let _ = self
                    .keybag
                    .set_if_async(KEY_VAULT_MASTER.into(), pass.clone(), || true)
                    .await;
                Ok(())
            }
        }
    }

    pub fn vault_master_key_for_read(&self) -> Option<Zeroizing<String>> {
        self.cached_vault_key().or_else(|| {
            self.should_persist_to_keybag()
                .then(|| self.keybag.get(KEY_VAULT_MASTER).ok().flatten())
                .flatten()
                .filter(|k| !k.trim().is_empty())
        })
    }

    pub async fn vault_master_key_for_read_async(&self) -> Option<Zeroizing<String>> {
        self.vault_master_key_for_read()
    }

    pub fn peek_vault_master_key_for_new_vault(
        &self,
        explicit_passphrase: Option<&str>,
    ) -> Result<(Zeroizing<String>, bool), String> {
        if let Some(raw) = explicit_passphrase.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok((Zeroizing::new(raw.to_string()), true));
        }
        if let Some(c) = self.cached_vault_key() {
            return Ok((c, false));
        }
        self.keybag
            .get_or_create_random_hex_if(KEY_VAULT_MASTER, 32, || true)
            .map(|k| (k, false))
            .map_err(format_keybag_unavailable_error)
    }

    pub async fn peek_vault_master_key_for_new_vault_async(
        &self,
        explicit_passphrase: Option<String>,
    ) -> Result<(Zeroizing<String>, bool), String> {
        if let Some(raw) = explicit_passphrase
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok((Zeroizing::new(raw.to_string()), true));
        }
        if let Some(c) = self.cached_vault_key() {
            return Ok((c, false));
        }
        self.provision_os_native_vault_key_at_epoch_async(self.current_auth_epoch())
            .await
            .map(|k| (k, false))
    }

    pub fn commit_vault_master_key(&self, pass: &Zeroizing<String>, persist_keyring: bool) {
        if persist_keyring && self.should_persist_to_keybag() {
            let _ = self.keybag.set(KEY_VAULT_MASTER, pass.as_str());
        }
        let _ = self.store_vault_key_mem_at_epoch(pass, None);
    }

    pub async fn commit_vault_master_key_async(
        &self,
        pass: &Zeroizing<String>,
        persist_keyring: bool,
    ) {
        if persist_keyring {
            let _ = self.persist_vault_key_if_os_native(pass, None).await;
        }
        let _ = self.store_vault_key_mem_at_epoch(pass, None);
    }

    pub async fn commit_vault_master_key_at_epoch_async(
        &self,
        pass: &Zeroizing<String>,
        persist_keyring: bool,
        expected_epoch: u64,
    ) -> Result<(), String> {
        if !self.is_unlocked_at_epoch(expected_epoch) {
            return Err("Permission denied: workspace locked during vault save.".into());
        }
        if persist_keyring {
            self.persist_vault_key_if_os_native(pass, Some(expected_epoch))
                .await?;
        }
        self.store_vault_key_mem_at_epoch(pass, Some(expected_epoch))
    }

    pub fn resolve_vault_master_key_for_write(
        &self,
        explicit_passphrase: Option<&str>,
    ) -> Result<Zeroizing<String>, String> {
        let (resolved, persist) = self.peek_vault_master_key_for_new_vault(explicit_passphrase)?;
        self.commit_vault_master_key(&resolved, persist);
        Ok(resolved)
    }

    pub async fn resolve_vault_master_key_for_write_async(
        &self,
        explicit_passphrase: Option<String>,
    ) -> Result<Zeroizing<String>, String> {
        self.resolve_vault_master_key_for_write_at_epoch_async(explicit_passphrase, None)
            .await
    }

    pub async fn resolve_vault_master_key_for_write_at_epoch_async(
        &self,
        explicit_passphrase: Option<String>,
        expected_epoch: Option<u64>,
    ) -> Result<Zeroizing<String>, String> {
        if expected_epoch.is_some_and(|ep| !self.is_unlocked_at_epoch(ep)) {
            return Err("Permission denied: workspace locked during vault save.".into());
        }
        let trimmed = explicit_passphrase
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (resolved, persist) = match (trimmed, expected_epoch) {
            (Some(raw), _) => (Zeroizing::new(raw.to_string()), true),
            (None, Some(ep)) => match self.cached_vault_key() {
                Some(c) => (c, false),
                None => (
                    self.provision_os_native_vault_key_at_epoch_async(ep)
                        .await?,
                    false,
                ),
            },
            (None, None) => self.peek_vault_master_key_for_new_vault_async(None).await?,
        };
        if persist {
            self.persist_vault_key_if_os_native(&resolved, expected_epoch)
                .await?;
        }
        self.store_vault_key_mem_at_epoch(&resolved, expected_epoch)?;
        Ok(resolved)
    }
}
