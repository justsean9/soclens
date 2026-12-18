//! Authentication phase, onboarding state persistence, rate limiting, and
//! runtime auth state for SOCLens v4.0 native desktop security.

use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use soclens_secrets::fs_secure::write_private_atomic;
#[cfg(windows)]
use soclens_secrets::settings_store as ss;
use soclens_secrets::settings_store::resolve_default_settings_path;
use soclens_secrets::{inspect_settings_protection_mode, SettingsProtectionMode};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const ONBOARDING_STATE_FILENAME: &str = "onboarding_state.json";
pub const ONBOARDING_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_IDLE_AUTO_LOCK_MINUTES: u64 = 15;
pub const MAX_IDLE_AUTO_LOCK_MINUTES: u64 = 480;
pub const RATE_LIMIT_MAX_FAILURES: u32 = 5;
pub const RATE_LIMIT_LOCKOUT_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthPhase {
    OnboardingRequired,
    Locked,
    Unlocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockMode {
    #[default]
    OsNative,
    MasterPassphrase,
}

/// Non-secret onboarding completion marker persisted to `workspace_dir/onboarding_state.json` (`0600`).
/// Never stores passphrases, DSNs, keys, or role password hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingStateFile {
    pub schema_version: u32,
    pub completed: bool,
    pub completed_at: String,
    pub unlock_mode: UnlockMode,
    pub setup_mode: String,
}

impl OnboardingStateFile {
    pub fn new(unlock_mode: UnlockMode, setup_mode: &str) -> Result<Self, String> {
        let normalized = setup_mode.trim().to_ascii_lowercase();
        if !matches!(
            normalized.as_str(),
            "team_join" | "team_admin" | "local_sqlite"
        ) {
            return Err(format!(
                "Invalid setup_mode '{setup_mode}'; expected team_join, team_admin, or local_sqlite."
            ));
        }
        Ok(Self {
            schema_version: ONBOARDING_SCHEMA_VERSION,
            completed: true,
            completed_at: chrono::Utc::now().to_rfc3339(),
            unlock_mode,
            setup_mode: normalized,
        })
    }
}

pub fn onboarding_state_path(workspace_dir: &Path) -> PathBuf {
    workspace_dir.join(ONBOARDING_STATE_FILENAME)
}

pub fn load_onboarding_state(workspace_dir: &Path) -> Option<OnboardingStateFile> {
    let raw = std::fs::read_to_string(onboarding_state_path(workspace_dir)).ok()?;
    serde_json::from_str::<OnboardingStateFile>(&raw).ok()
}

pub fn save_onboarding_state(
    workspace_dir: &Path,
    state: &OnboardingStateFile,
) -> Result<(), String> {
    let serialized = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    write_private_atomic(&onboarding_state_path(workspace_dir), serialized.as_bytes())
        .map_err(|e| redact_secrets(&e.to_string()))
}

#[derive(Debug, Clone, Default)]
struct RateLimitBucket {
    failures: u32,
    locked_until: Option<Instant>,
}

/// In-memory sliding failure counter enforcing a 60s lockout after 5 consecutive failures.
#[derive(Debug, Clone, Default)]
pub struct RoleRateLimiter {
    buckets: HashMap<String, RateLimitBucket>,
}

impl RoleRateLimiter {
    pub fn check(&mut self, scope: &str) -> Result<(), u64> {
        let now = Instant::now();
        let Some(bucket) = self.buckets.get_mut(scope) else {
            return Ok(());
        };
        if let Some(until) = bucket.locked_until {
            if now < until {
                let remaining = until.saturating_duration_since(now).as_secs().max(1);
                return Err(remaining);
            }
            bucket.locked_until = None;
            bucket.failures = 0;
        }
        Ok(())
    }

    pub fn record_failure(&mut self, scope: &str) -> Option<u64> {
        let bucket = self.buckets.entry(scope.to_string()).or_default();
        bucket.failures = bucket.failures.saturating_add(1);
        if bucket.failures >= RATE_LIMIT_MAX_FAILURES {
            bucket.failures = 0;
            bucket.locked_until =
                Some(Instant::now() + Duration::from_secs(RATE_LIMIT_LOCKOUT_SECS));
            Some(RATE_LIMIT_LOCKOUT_SECS)
        } else {
            None
        }
    }

    pub fn reset(&mut self, scope: &str) {
        self.buckets.remove(scope);
    }
}

pub struct AuthRuntimeState {
    pub phase: AuthPhase,
    pub unlock_mode: UnlockMode,
    pub last_activity_at: Instant,
    pub settings_passphrase: Option<Zeroizing<String>>,
    pub role_rate_limiter: RoleRateLimiter,
    pub db_connection_error: Option<String>,
}

impl AuthRuntimeState {
    pub fn new(phase: AuthPhase, unlock_mode: UnlockMode) -> Self {
        Self {
            phase,
            unlock_mode,
            last_activity_at: Instant::now(),
            settings_passphrase: None,
            role_rate_limiter: RoleRateLimiter::default(),
            db_connection_error: None,
        }
    }

    pub fn wipe_secrets_and_lock(&mut self) {
        self.settings_passphrase = None;
        self.db_connection_error = None;
        self.phase = AuthPhase::Locked;
    }

    pub fn touch_activity(&mut self) {
        self.last_activity_at = Instant::now();
    }
}

/// Returns `AuthPhase::OnboardingRequired` ONLY if `onboarding_state.json` is absent AND
/// `settings.json`, `vault.enc.json`, and `db_backend.json` are all absent; otherwise `Locked`.
pub fn detect_initial_auth_phase(workspace_dir: &Path, settings_path: &Path) -> AuthPhase {
    let onboarding_exists = onboarding_state_path(workspace_dir).is_file();
    let settings_exists = settings_path.is_file();
    let vault_exists = workspace_dir.join("vault.enc.json").is_file();
    let db_backend_exists = workspace_dir.join("db_backend.json").is_file();

    if !onboarding_exists && !settings_exists && !vault_exists && !db_backend_exists {
        AuthPhase::OnboardingRequired
    } else {
        AuthPhase::Locked
    }
}

/// Determine the initial `UnlockMode` from non-secret metadata without touching the OS keyring.
pub fn detect_initial_unlock_mode(workspace_dir: &Path, settings_path: &Path) -> UnlockMode {
    if let Some(onboarding) = load_onboarding_state(workspace_dir) {
        return onboarding.unlock_mode;
    }
    match inspect_settings_protection_mode(settings_path) {
        SettingsProtectionMode::Passphrase => UnlockMode::MasterPassphrase,
        _ => UnlockMode::OsNative,
    }
}

const SETTINGS_LOAD_ERROR_POISON_MSG: &str =
    "Settings load error state unavailable; restart SOCLens to recover.";

fn is_regular_settings_file(settings_path: &Path) -> bool {
    std::fs::symlink_metadata(settings_path)
        .map(|meta| meta.is_file())
        .unwrap_or(false)
}

/// Fail closed when `settings_load_error` is set and `settings_path` is not an existing regular
/// file (including missing files, directories, and symlinks/dangling symlinks). When a regular
/// file exists at `settings_path`, allows unlock to attempt reloading and recovery.
pub fn check_settings_load_error_blocks_unlock(
    lock: &Mutex<Option<String>>,
    settings_path: &Path,
) -> Result<(), String> {
    let guard = lock
        .lock()
        .map_err(|_| SETTINGS_LOAD_ERROR_POISON_MSG.to_string())?;
    if let Some(ref err) = *guard {
        if !is_regular_settings_file(settings_path) {
            return Err(err.clone());
        }
    }
    Ok(())
}

/// Update `settings_load_error`, refusing to clear an existing `Some(...)` to `None` unless
/// `settings_path` is an existing regular file.
pub fn commit_settings_load_error(
    lock: &Mutex<Option<String>>,
    settings_path: &Path,
    next: Option<String>,
) {
    let Ok(mut guard) = lock.lock() else {
        return;
    };
    if next.is_some() || guard.is_none() || is_regular_settings_file(settings_path) {
        *guard = next;
    }
}

/// Read a cloned copy of `settings_load_error`, failing closed if the mutex is poisoned.
pub fn read_settings_load_error(lock: &Mutex<Option<String>>) -> Option<String> {
    match lock.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => Some(SETTINGS_LOAD_ERROR_POISON_MSG.to_string()),
    }
}

/// Resolve the pinned default settings path, run one-time Windows roaming migration if
/// applicable, and compute the fail-closed initial `(phase, unlock_mode)` at cold boot.
pub fn resolve_boot_settings_and_auth_phase(
    workspace_dir: &Path,
) -> Result<(PathBuf, Option<String>, AuthPhase, UnlockMode), String> {
    let settings_path = resolve_default_settings_path().map_err(|e| e.to_string())?;
    #[cfg(not(windows))]
    let initial_error: Option<String> = None;
    #[cfg(windows)]
    let initial_error = ss::roaming_windows_settings_path().and_then(|old| {
        let res = ss::migrate_roaming_windows_settings_if_needed(&settings_path, &old);
        ss::finish_roaming_windows_migration(res)
    });
    let phase = if initial_error.is_some() {
        AuthPhase::Locked
    } else {
        detect_initial_auth_phase(workspace_dir, &settings_path)
    };
    let unlock_mode = detect_initial_unlock_mode(workspace_dir, &settings_path);
    Ok((settings_path, initial_error, phase, unlock_mode))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_initial_auth_phase_only_onboarding_when_all_four_absent() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("workspace");
        std::fs::create_dir_all(&ws).unwrap();
        let settings_path = dir.path().join("settings.json");

        assert_eq!(
            detect_initial_auth_phase(&ws, &settings_path),
            AuthPhase::OnboardingRequired
        );

        std::fs::write(&settings_path, "{}").unwrap();
        assert_eq!(
            detect_initial_auth_phase(&ws, &settings_path),
            AuthPhase::Locked
        );
        std::fs::remove_file(&settings_path).unwrap();

        std::fs::write(ws.join("vault.enc.json"), "{}").unwrap();
        assert_eq!(
            detect_initial_auth_phase(&ws, &settings_path),
            AuthPhase::Locked
        );
        std::fs::remove_file(ws.join("vault.enc.json")).unwrap();

        std::fs::write(ws.join("db_backend.json"), "{}").unwrap();
        assert_eq!(
            detect_initial_auth_phase(&ws, &settings_path),
            AuthPhase::Locked
        );
        std::fs::remove_file(ws.join("db_backend.json")).unwrap();

        let ob = OnboardingStateFile::new(UnlockMode::OsNative, "local_sqlite").unwrap();
        save_onboarding_state(&ws, &ob).unwrap();
        assert_eq!(
            detect_initial_auth_phase(&ws, &settings_path),
            AuthPhase::Locked
        );
    }

    #[test]
    fn rate_limiter_locks_out_after_five_failures() {
        let mut limiter = RoleRateLimiter::default();
        for _ in 0..4 {
            assert!(limiter.check("admin").is_ok());
            assert!(limiter.record_failure("admin").is_none());
        }
        assert!(limiter.check("admin").is_ok());
        assert_eq!(limiter.record_failure("admin"), Some(60));
        assert!(limiter.check("admin").is_err());
    }

    #[test]
    fn settings_load_error_helpers_fail_closed_unless_regular_file_exists() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("settings.json");
        let subdir = dir.path().join("settings_dir");
        std::fs::create_dir(&subdir).unwrap();
        let regular = dir.path().join("regular_settings.json");
        std::fs::write(&regular, "{}").unwrap();

        let lock: Mutex<Option<String>> = Mutex::new(None);
        assert!(check_settings_load_error_blocks_unlock(&lock, &missing).is_ok());
        assert_eq!(read_settings_load_error(&lock), None);

        commit_settings_load_error(&lock, &missing, Some("initial err".into()));
        assert_eq!(
            read_settings_load_error(&lock).as_deref(),
            Some("initial err")
        );
        assert_eq!(
            check_settings_load_error_blocks_unlock(&lock, &missing)
                .unwrap_err()
                .as_str(),
            "initial err"
        );
        assert!(check_settings_load_error_blocks_unlock(&lock, &subdir).is_err());

        #[cfg(unix)]
        {
            let dangling = dir.path().join("dangling.json");
            std::os::unix::fs::symlink(dir.path().join("no_such_target.json"), &dangling).unwrap();
            assert!(check_settings_load_error_blocks_unlock(&lock, &dangling).is_err());
            commit_settings_load_error(&lock, &dangling, None);
            assert_eq!(
                read_settings_load_error(&lock).as_deref(),
                Some("initial err")
            );
        }

        // Cannot wipe Some -> None while missing or non-regular, but can replace with a new Some.
        commit_settings_load_error(&lock, &missing, None);
        assert_eq!(
            read_settings_load_error(&lock).as_deref(),
            Some("initial err")
        );
        commit_settings_load_error(&lock, &missing, Some("newer err".into()));
        assert_eq!(
            read_settings_load_error(&lock).as_deref(),
            Some("newer err")
        );

        // Regular file allows unlock check and clearing to None.
        assert!(check_settings_load_error_blocks_unlock(&lock, &regular).is_ok());
        commit_settings_load_error(&lock, &regular, None);
        assert_eq!(read_settings_load_error(&lock), None);
    }

    #[test]
    fn settings_load_error_helpers_fail_closed_on_poisoned_mutex() {
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("settings.json");
        std::fs::write(&regular, "{}").unwrap();
        let lock: std::sync::Arc<Mutex<Option<String>>> = std::sync::Arc::new(Mutex::new(None));
        let poisoned_ref = std::sync::Arc::clone(&lock);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned_ref.lock().unwrap();
            panic!("poison settings_load_error mutex");
        })
        .join();

        assert_eq!(
            check_settings_load_error_blocks_unlock(&lock, &regular)
                .unwrap_err()
                .as_str(),
            SETTINGS_LOAD_ERROR_POISON_MSG
        );
        commit_settings_load_error(&lock, &regular, None);
        assert_eq!(
            read_settings_load_error(&lock).as_deref(),
            Some(SETTINGS_LOAD_ERROR_POISON_MSG)
        );
    }
}
