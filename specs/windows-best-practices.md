# SOCLens Windows Best-Practices Hardening Design

**Date:** 2026-12-17
**Updated:** 2026-12-18
**Status:** Implemented
**Scope:** Windows runtime UX, filesystem security, async I/O hygiene, browser launching, path containment, storage layout, OS identity, system tray, keyring error surfacing, and redundant settings writes.

---

## 1. Intent & Why

On Windows release builds (`#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]`), saving any setting currently flashes 4–12 visible Command Prompt windows (`icacls.exe`) open and closed. Root-cause investigation revealed that this is part of a broader cluster of Windows non-best-practice patterns across `soclens-secrets`, `soclens-core`, `soclens-sigma`, `src-tauri`, and `ui`.

This design brings SOCLens's Windows desktop runtime up to modern Rust + Tauri v2 + Windows security and UX best practices while strictly preserving SOCLens's existing security invariants:
- `unsafe_code = "forbid"` across all workspace crates ([Cargo.toml](../Cargo.toml))
- Zero Tauri webview opener/shell/fs plugins (`tauri-plugin-opener`, `tauri-plugin-shell`, `tauri-plugin-fs` remain banned in [fitness/tauri.rs](../crates/soclens-arch-tests/tests/fitness/tauri.rs#L63-L77))
- Zero regressions on Linux and macOS, and seamless non-destructive upgrades for existing Windows installs.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. **Zero child process spawns in the Windows desktop runtime** — completely remove `icacls.exe` (by pinning Windows storage strictly inside `%LOCALAPPDATA%\soclens` via `SHGetKnownFolderPath`) and completely remove `rundll32.exe` (via `opener = 0.9`, native Win32 `ShellExecuteW`). Zero Command Prompt flashes and zero EDR/LOLBin noise.
2. **Zero blocking disk/KDF/subprocess calls on Tokio async worker threads** in settings persistence and hydration paths.
3. **Accurate Windows path containment** in `fs_guard.rs` so legitimate paths like `C:\Users\<user>\Documents\sigma\rules\windows` are not falsely rejected as OS system directories.
4. **Unified, pinned local Windows storage** (`%LOCALAPPDATA%\soclens` — removing `SOCLENS_SETTINGS_FILE`/`SOCLENS_SETTINGS_KEY_FILE` env-var overrides and `"."` fallbacks) with non-destructive migration from legacy `%APPDATA%\soclens\settings.json`.
5. **Defender/AV-resilient atomic writes** on Windows and CSPRNG temp files in `savedsearches.rs`.
6. **OS-native analyst identity** (`whoami::username()`, calling Win32 `GetUserNameW` / Unix `getpwuid_r` in-process with zero subprocesses) instead of trusting spoofable `USERNAME`/`USER` environment variables alone.
7. **Eliminate redundant double-writes** when saving Database settings from the UI.
8. **Declare `bundle.windows.minimumWebview2Version`** (`"114.0.1823.37"`) in `src-tauri/tauri.conf.json` so NSIS installers ensure modern WebView2 support (`@container`, native `popover="auto"`).
9. **Mechanical fitness tests** in `soclens-arch-tests` forbidding `Command::new`, `tokio::process`, `process::Command`/glob/alias, `std::process` (except `exit`/`ExitCode`), `icacls`, `open_browser`, and `rundll32` (outside the 3 verified data-only detection/demo files) in desktop runtime production crates (outside CLI-only `leak_scanner`), forbidding `leak_scanner` references inside `src-tauri/src/`, and forbidding settings-path env overrides or CWD fallbacks.

### Non-Goals
- Enabling `tauri-plugin-opener`, `tauri-plugin-shell`, or `tauri-plugin-fs` in Tauri capabilities.
- Relaxing workspace-wide `unsafe_code = "forbid"` to hand-write raw Win32 FFI inside SOCLens crates.
- Changing SQLite's schema, WAL configuration, or adding per-query Windows ACL work on SQLite files (SQLite lives inside `%LOCALAPPDATA%\soclens`, which already inherits user-private NTFS ACLs).
- Refactoring the CLI/CI-only `git` invocations in `soclens-core/src/leak_scanner.rs`.

### Anti-Goals
- **No data loss on upgrade:** Existing Windows installations with `%APPDATA%\soclens\settings.json` must seamlessly migrate without re-onboarding or losing encrypted profiles.
- **No abandoned dependencies:** Reject stale/unmaintained crates (e.g., `windows-acl` 0.3.0 and `windows-permissions` 0.2.4, both untouched since 2021 on legacy `winapi 0.3`).
- **No `powershell.exe` / `cmd.exe` / `rundll32.exe` browser launchers:** Specifically reject `Byron/open-rs` (`open` crate) because its Windows backend spawns `powershell.exe -NoProfile -NonInteractive -Command ...`, which creates worse EDR noise in SOC environments than `rundll32.exe`.

---

## 3. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **Option A (Selected): Pin `%LOCALAPPDATA%` + Vetted Safe Rust Crates (Zero Subprocesses on Windows)** | Pin Windows app storage strictly to `%LOCALAPPDATA%\soclens` (removing unused `SOCLENS_SETTINGS_FILE` / `SOCLENS_SETTINGS_KEY_FILE` env overrides) so Windows' built-in owner-only `%LOCALAPPDATA%` NTFS DACL protects all local files and `icacls.exe` is deleted entirely; use `opener` (`0.9.0`, `default-features = false`, calls Win32 `ShellExecuteW` directly via `opener::open`) for URL opening; promote existing `whoami` (`2.1.3`, `default-features = false, features = ["std"]`, already in `Cargo.lock`, calls Win32 `GetUserNameW`) for OS identity; reuse existing `tempfile` (`3.15` workspace req, `3.27.0` locked) for atomic writes; pin `minimumWebview2Version` in `tauri.conf.json`. | Preserves `unsafe_code = "forbid"` and zero frontend opener capability; adds 2 newly locked crates (`opener` 0.9.0 + Windows-only `normpath` 1.5.2, both MIT/Apache-2.0, 0 OSV vulns, no `zbus`); achieves **literally zero subprocess spawns (`icacls.exe`, `rundll32.exe`, `powershell.exe`, `cmd.exe`) anywhere in the Windows desktop runtime** and closes the env-var settings-path hijack vector. | **Selected by user** |
| **Option B: Zero New Dependencies** | Keep `rundll32.exe` (qualified via verified `SystemRoot`), keep env-var `USERNAME` identity, add `CREATE_NO_WINDOW` to `icacls.exe`. | Zero dependency diff, but keeps `rundll32.exe` EDR LOLBin triggers and spoofable env-var identity. | Rejected |
| **Option C: Custom Win32 FFI Sub-Crate (`unsafe` Carve-out)** | Carve out a dedicated `soclens-win32` crate with `#![allow(unsafe_code)]` calling `SetNamedSecurityInfoW`, `ShellExecuteW`, `GetUserNameExW` directly. | Zero subprocesses even for custom-path ACLs, but weakens workspace-wide `unsafe_code = "forbid"` and requires maintaining audited raw Win32 FFI memory management (`LocalFree`, `CloseHandle`, wide pointers). | Rejected |

---

## 4. Detailed Component Design

### 4.1 Remove `icacls.exe` Subprocesses Completely (`crates/soclens-secrets/src/fs_secure.rs`)
- **Problem today:** `tighten_windows_acl_best_effort()` spawns `icacls.exe` without `CREATE_NO_WINDOW`, runs twice per `write_private_atomic()` (once on parent dir, once on temp file), reads `USERNAME` env var, skips usernames with spaces, omits `(OI)(CI)` inheritance on directories, strips `SYSTEM`/`Administrators`, and discards exit status.
- **Why removing `icacls.exe` is cleaner and more secure:**
  - All Windows settings/vault/DB/preference files are pinned to `%LOCALAPPDATA%\soclens` via `dirs::data_local_dir()` (which calls Win32 `SHGetKnownFolderPath(FOLDERID_LocalAppData)` — unaffected by environment variable tampering).
  - Windows creates every user's `%LOCALAPPDATA%` directory with a protected NTFS DACL granting access **only to the user, `SYSTEM`, and `Administrators`** (standard non-admin local users cannot read or traverse another user's profile), and all sensitive files (`settings.json`, `vault.enc.json`) are additionally AES-256-GCM-SIV encrypted with keys protected by DPAPI-backed Windows Credential Manager or Argon2id passphrase.
  - Neither `SOCLENS_SETTINGS_FILE` nor `SOCLENS_SETTINGS_KEY_FILE` is used in any UI, doc, CI workflow, or test (tests pass custom `TempDir` paths directly via `save_settings_to_path` / `AppState::new_for_test`). Removing those env-var overrides ensures production desktop data can never be redirected out of `%LOCALAPPDATA%\soclens` into a shared/world-readable folder.
- **Design:**
  1. Delete `tighten_windows_acl_best_effort()`, `resolve_verified_windows_system_binary()`, and `validate_windows_system_root()` (and its now-obsolete unit test) from `crates/soclens-secrets/src/fs_secure.rs`.
  2. Keep Unix `0700` directory and `0600` file enforcement (`std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt}`), symlink rejection, root/temp-dir rejection, and atomic write-sync-rename intact.
  3. **Result:** Zero `icacls.exe` spawns ever on Windows, zero console flashes, zero `unsafe` code, and zero extra dependencies.

### 4.2 Atomic File Writes & Windows Defender Rename Resilience
- **`crates/soclens-secrets/src/fs_secure.rs` (`write_private_atomic`):**
  - Keep `OsRng`-randomized temp filename, `create_new(true)`, `0600` on Unix, `flush()` + `sync_all()`, and explicit `drop(file)` before rename. Reject empty paths (`""`) and bare relative filenames (when `parent()` is `None` or empty) with `InvalidInput` instead of falling back to `Path::new(".")` (same fail-closed guard applied to `get_or_create_local_kek` in `crates/soclens-secrets/src/settings_store/keystore.rs`).
  - Shared `soclens_core::rename_with_windows_retry(from: &Path, to: &Path) -> io::Result<()>` helper in `crates/soclens-core/src/lib.rs`:
    - On non-Windows: direct `fs::rename(from, to)`.
    - On Windows: retry `fs::rename(from, to)` up to 5 attempts with backoff `[10, 20, 40, 80, 160]` ms when the error is `ErrorKind::PermissionDenied` or raw OS error `5` (`ERROR_ACCESS_DENIED`) / `32` (`ERROR_SHARING_VIOLATION`) (common when Windows Defender / EDR scans a freshly flushed temp file).
- **`crates/soclens-sigma/src/savedsearches.rs` (`write_file_no_symlink_atomic`):**
  - Replaced predictable `.{filename}.tmp.{pid}.{seq}` with `tempfile::Builder::new().prefix(&format!(".{filename}.")).suffix(".tmp").tempfile_in(canonical_dir)` (CSPRNG-backed, `0600` on Unix by default via `tempfile`), `write_all` + `sync_all`, `into_temp_path()`, post-write `symlink_metadata` check on `out_path` (before `keep()`, so `TempPath::drop` unlinks on rejection), `keep()`, and `soclens_core::rename_with_windows_retry` with explicit `fs::remove_file` cleanup on error.
  - Replaced `fs::canonicalize` with `dunce::canonicalize` in `export_directory_to_splunk`.

### 4.3 Native Browser URL Launching (`src-tauri/src/commands/queue_event_link.rs`)
- **Dependency:** Add `opener = { version = "0.9", default-features = false }` to workspace `[workspace.dependencies]` and `src-tauri/Cargo.toml`.
  - Pre-verified supply-chain metadata: crates.io `opener@0.9.0`, repo `https://github.com/Seeker14491/opener`, 51M total / 16M recent downloads, released `2026-09-29`, license `MIT OR Apache-2.0` (allowed by `deny.toml`), `0` OSV advisories; `Cargo.lock` adds `opener 0.9.0` plus Windows-only `normpath 1.5.2` (`MIT OR Apache-2.0`); `default-features = false` omits `zbus` on Linux; Windows implementation directly invokes `windows_sys::Win32::UI::Shell::ShellExecuteW` for `http`/`https` URLs.
- **Implementation:**
  - `verify_browser_url(raw_url)` rejects raw `char::is_control` and `soclens_connectors::http_guards::contains_forbidden_invisible_char` (invisible/BiDi Unicode) prior to `validate_event_deep_link(raw_url)` and the explicit `https://` / `http://` scheme guard as the mandatory fail-closed gate.
  - Replaced the `#[cfg(target_os = ...)] Command::new(...)` blocks (including bare `"rundll32.exe"` and the `std::thread::spawn` reaper) with **`opener::open(&verified)`** (via private `dispatch_os_open`). `opener::open_browser` is intentionally **not** used (and is banned by `zero_desktop_runtime_subprocess_spawns`) because it inspects the `BROWSER` env var on all OSes and spawns `Command::new(&browser_var)` detached (introducing Windows CWD binary-hijack risk, breaking POSIX `:`-separated `BROWSER` values, and violating the zero-subprocess goal), whereas `opener::open` gives identical `http`/`https` handling via `ShellExecuteW` / `open` / `xdg-open` (they only differ for `file:` URLs).
  - In `open_alert_event_url_inner()` and `open_osint_external_url_inner()` ([studios_osint.rs](../src-tauri/src/commands/studios_osint.rs)), `launch_verified_browser_url_async` validates synchronously fail-closed and offloads `opener::open` via `tokio::task::spawn_blocking` (mapping `JoinError` to a redacted string). Both commands capture `require_unlocked_epoch` before the first `.await` and re-check `ensure_still_unlocked_at_epoch` immediately before launching, preserving synchronous `*_with_opener` test seams.
  - Keep `tauri-plugin-opener` banned in `crates/soclens-arch-tests/tests/fitness/tauri.rs` (note: `tauri.rs` checks for `"tauri-plugin-opener"` and `"tauri_plugin_opener"`, which does not collide with the Rust crate `opener`).

### 4.4 Eliminate Blocking Disk I/O & Argon2id KDF on Async Workers
- Add async `spawn_blocking` wrappers in [src-tauri/src/state_persistence.rs](../src-tauri/src/state_persistence.rs):
  - `save_local_preferences_async(workspace_dir: PathBuf, prefs: AppPreferences) -> Result<(), String>`
  - `write_db_backend_kind_async(workspace_dir: PathBuf, backend_kind: String) -> Result<(), String>`
- Updated all `async fn` callers to use async wrappers (and guarded newly introduced `.await` points with atomic `require_unlocked_epoch` / `ensure_still_unlocked_at_epoch` re-checks, keeping `encryption_summary` updated atomically inside the `settings_store` lock in `save.rs` and zero `std::sync` lock guards held across `.await`):
  - [hydration_commit.rs](../src-tauri/src/hydration_commit.rs) (`persist_kv_snapshot`) → `save_local_preferences_async` (plus epoch re-checks before `save_settings_store_for_state` and `sync_db_backend_file_async`)
  - [settings_db/save.rs](../src-tauri/src/commands/settings_db/save.rs) (`save_settings_inner`) → `save_local_preferences_async` (plus epoch re-checks after `refresh_active_db_admin_rows`, before vault key lookup/load/save, before/after `save_local_preferences_async`, and before KV/emit/TLS continuation)
  - [state.rs](../src-tauri/src/state.rs) (`persist_runtime_settings_kv`) → `save_local_preferences_async`
  - [settings_db/backend.rs](../src-tauri/src/commands/settings_db/backend.rs) (`configure_database_backend_inner` / `commit_database_backend_switch`) and [onboarding.rs](../src-tauri/src/commands/onboarding.rs) → `write_db_backend_kind_async`
  - [settings_store.rs](../src-tauri/src/commands/settings_store.rs) (all 4 callers: `get_structured_settings_inner`, `save_structured_settings_inner`, `switch_or_create_profile_inner`, `import_settings_from_path_inner`) and [admin_settings.rs](../src-tauri/src/commands/admin_settings.rs) (`rehydrate_settings_inner`) → switched from sync `resolve_vault_baseline()` to `resolve_vault_baseline_async()`; dead sync `resolve_vault_baseline()` was removed.

### 4.5 Fix Windows Path Containment False Positive (`src-tauri/src/commands/fs_guard.rs`)
- **Problem today:** `is_forbidden_system_or_sensitive_path()` runs `lower.contains("/windows")` on Windows, which falsely blocks `C:\Users\<user>\Documents\sigma\rules\windows\...`.
- **Design:**
  - Extracted a cross-platform pure helper `is_forbidden_windows_path(norm_lower: &str, system_root_lower: Option<&str>) -> bool` called under `#[cfg(windows)]` (and unit-tested on all platforms):
    1. Normalizes `\` → `/` and ASCII-lowercases internally; fails closed on empty/NUL/control chars, NTFS alternate data streams (`:`) after drive root, `..` segments, Win32 device namespace (`//./`), and NT object namespace (`\??\`).
    2. Strips optional verbatim prefix `//?/` once for drive paths; rejects UNC network paths (`//` or `//?/unc/`).
    3. Requires a Windows drive prefix `<ascii_alpha>:/` (rejecting bare `c:` and drive-relative `c:foo`) and collapses repeated `/` and `.` segments.
    4. Rejects if the drive-relative remainder is empty (drive root like `C:\`) or its first segment (trimming trailing `.` and spaces) matches:
       - `windows`
       - `winnt`
       - `program files`
       - `program files (x86)`
       - `programdata`
       - `system volume information`
       - `$recycle.bin`
    5. Also checks normalized, drive-matched `system_root_lower` (`SystemRoot` env var, canonicalized with `dunce` when resolvable, multi-segment and boundary-safe) so non-standard Windows directories (e.g. `D:\WINNT`) are blocked too.
  - Added `pub(crate) fn is_path_contained_in(candidate: &Path, root: &Path) -> bool` (delegating to `windows_path_starts_with_ci` on Windows and `Path::starts_with` elsewhere), reused by `is_contained_in_roots` and `studios.rs` export verification; tightened the non-macOS `is_macos_user_temp_dir` stub gate to `#[cfg(all(unix, not(target_os = "macos")))]` to avoid Windows `dead_code` warnings under `-D warnings`.
  - Kept existing `SENSITIVE_COMPONENTS` (`.ssh`, `.aws`, `.gnupg`, etc.) check intact.

### 4.6 Pinned Windows `%LOCALAPPDATA%` Storage + Non-Destructive Migration + Fail-Closed Dir Resolution
- **Pinned Windows path (`crates/soclens-secrets/src/settings_store/mod.rs`):**
  - Remove the unused `SOCLENS_SETTINGS_FILE` and `SOCLENS_SETTINGS_KEY_FILE` environment variable overrides so desktop installs cannot be redirected outside the OS-protected user application data directory.
  - Change Windows `default_settings_path()` from `dirs::config_dir()` (`%APPDATA%`, Roaming) to `dirs::data_local_dir()` (`%LOCALAPPDATA%\soclens\settings.json`), matching `default_local_keyfile_path()` and `AppState`'s `workspace_dir` (`%LOCALAPPDATA%\soclens`).
  - Kept macOS (`~/Library/Application Support/soclens/settings.json`) and Linux (`$XDG_CONFIG_HOME/soclens/settings.json` / `~/.config/soclens/settings.json`, requiring `Path::is_absolute()` on `XDG_*_HOME` so empty/relative values fall back to `home_dir`) unchanged.
- **Non-destructive roaming Windows migration** *(named `roaming_*` in live code to satisfy `zero_banned_old_code_terminology_in_workspace` and `zero_unsafe_blocks_in_production_crates`)*:
  - Added `MAX_ROAMING_MIGRATION_BYTES` (`2 MiB`), `roaming_windows_settings_path() -> Option<PathBuf>`, `RoamingMigrationOutcome::{NotNeeded, Migrated, RejectedPolicy(String)}`, `migrate_roaming_windows_settings_if_needed(target: &Path, roaming: &Path) -> Result<RoamingMigrationOutcome, SecretError>`, and `finish_roaming_windows_migration(...)` (called on Windows during `AppState::init` before detecting initial auth phase):
    - If `target == roaming` or `fs::symlink_metadata(target)` succeeds (so dangling symlinks at `target` are not treated as absent), returns `Ok(NotNeeded)`. Rejects empty paths and symlinked/non-directory immediate parents on both `target` and `roaming`.
    - If `roaming` (`%APPDATA%\soclens\settings.json`) exists, verifies via `fs::symlink_metadata(roaming)` that it is a regular non-symlink file (`<= MAX_ROAMING_MIGRATION_BYTES`), opens via `OpenOptions` with `FILE_FLAG_OPEN_REPARSE_POINT` (`0x0020_0000`) on Windows, re-checks `file.metadata()` (`!is_symlink() && is_file()`, size cap, and Unix `(dev, ino)` match via `MetadataExt`), performs a bounded `take(MAX_ROAMING_MIGRATION_BYTES + 1)` read into `Zeroizing<Vec<u8>>`, and writes atomically to `target` via `write_private_atomic(target, &bytes)` (leaving the roaming file intact as a backup).
    - Keeps `dirs::config_dir().join("soclens")` in `fs_guard.rs` `include_settings_dirs` so manual import from prior locations still works.
  - **Migration error handling & fail-closed unlock recovery:** `AppState::init()` never panics on a migration error (a panic under `windows_subsystem = "windows"` exits silently with no UI). Instead:
    - **Policy rejection** (`RejectedPolicy`: symlink/reparse point, non-regular file, or `> 2 MiB`): refuses to copy, logs a redacted warning to `stderr`, and continues normal startup (a hostile symlink cannot DoS launch).
    - **Transient/unexpected I/O error** (e.g., Roaming profile / AV lock): records the redacted error in `state.settings_load_error = Some(...)` and forces initial auth phase to `AuthPhase::Locked` (never fresh onboarding).
    - **Unlock-screen surfacing & fail-closed unlock guard:** `AuthStatusPayload` ([auth_preferences.rs](../src-tauri/src/commands/auth_preferences.rs) and [ui/src/authTypes.ts](../ui/src/authTypes.ts)) exposes `settings_load_error: Option<String>`, rendered as a plain-JSX `role="alert"` banner with restart/recovery guidance in [LockScreen.tsx](../ui/src/views/auth/LockScreen.tsx). `unlock_workspace_inner` enforces `check_settings_load_error_blocks_unlock` (both before auth and again after the `unlock_mode` match) and `commit_settings_load_error` (in [auth_state.rs](../src-tauri/src/auth_state.rs)) using `symlink_metadata`, so unlocking while `settings_load_error` is `Some(...)` and no regular `settings.json` exists fails closed and never clears `settings_load_error` to `None`. Once a regular file exists at `settings.json`, unlock can load and clear it.
- **Fail-closed directory resolution (no silent `"."` fallback):**
  - In [`AppState::init()`](../src-tauri/src/state.rs): replaced `dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."))` with a fail-closed `Err("Cannot resolve local application data directory (LOCALAPPDATA / XDG_DATA_HOME unavailable)")`, and resolved `settings_path_buf` via `resolve_default_settings_path()`.
  - In [`settings_store/mod.rs`](../crates/soclens-secrets/src/settings_store/mod.rs): added fallible `resolve_default_settings_path() -> Result<PathBuf, SecretError>` and `resolve_default_local_keyfile_path() -> Result<PathBuf, SecretError>` (backed by pure `resolve_path_from_dirs` / `PathPlatform`), used by `load_settings_store`, `try_load_settings_store`, `save_settings_store`, and `AppState::init`. `default_settings_path()` and `default_local_keyfile_path()` retain their `PathBuf` signatures via `.unwrap_or_default()` (empty `PathBuf`, never `"."`), and both `write_private_atomic` and `get_or_create_local_kek` fail closed on empty and bare-relative paths.

### 4.7 Native OS Identity (`crates/soclens-core/src/identity.rs`)
- Promoted `whoami = { version = "2.1.3", default-features = false, features = ["std"] }` (matching `sqlx-postgres` so no unused WASI crates are added to `Cargo.lock`; Apache-2.0/MIT/BSL-1.0, 0 OSV vulns) to `[workspace.dependencies]` and `crates/soclens-core/Cargo.toml`.
- Add `pub fn os_username() -> Option<String>` backed by `whoami::username().ok()` (trimmed, non-empty), with fallback to `USERNAME`/`USER`/`LOGNAME` env vars only if `whoami::username()` fails.
- Update `resolve_analyst_identity()` to use `os_username()` first (still honoring explicit `manual_override` when configured, and keeping `USERDOMAIN` prefixing on Windows when non-empty and distinct from username).

### 4.8 Eliminate Redundant Double-Writes on Database Settings Save (`ui/src/views/settings/DatabaseSettingsSection.tsx`)
- Currently `handleSaveAndApplyDsn()` in [DatabaseSettingsSection.tsx:110-154](../ui/src/views/settings/DatabaseSettingsSection.tsx#L110-L154) calls `soclensApi.configureDatabaseBackend(...)` and then unconditionally calls `soclensApi.saveStructuredSettings(targetProfile, updates, dbClearKeys)` (writing `settings.json` and `local_preferences.json` twice in one click).
- **Profile-aware skip rule *(design call)*:** Pass `activeProfile` (already present on `StructuredSettingsPayload.active_profile`) into `DatabaseSettingsSection` (defaulting to `targetProfile` if omitted so existing callers/tests stay compatible) and keep the Rust `configure_database_backend` IPC contract untouched:
  - When `configureDatabaseBackend` actually ran **and** `targetProfile === activeProfile` **and** `!clearDsn` (the standard active-profile save), skip the redundant `saveStructuredSettings` call and instead fetch the refreshed `BootstrapState` via `soclensApi.getBootstrapState()` before calling `onApplied(next, applyMsg)`.
  - When editing a **non-active** `targetProfile !== activeProfile` (or when `clearDsn` is true, or when `configureDatabaseBackend` was skipped because an existing masked DSN was preserved), keep calling `saveStructuredSettings(targetProfile, updates, dbClearKeys)` so cross-profile writes, profile switching, and `locked_for_analysts` enforcement remain intact.
  - Update `DatabaseSettingsSection.test.tsx` to cover both the active-profile single-write path and the non-active-profile `saveStructuredSettings` path.

### 4.9 Additional Windows Runtime & UX Hardening
1. **System Tray Left-Click Fix (`src-tauri/src/tray.rs`):** Add `.show_menu_on_left_click(false)` to `TrayIconBuilder` so left-clicking the Windows tray icon restores/focuses SOCLens without simultaneously popping up the right-click context menu on top of the window.
2. **Cross-Platform Root Directory Guard (`crates/soclens-core/src/lib.rs`):** `ensure_private_dir()` rejects any path containing `Component::ParentDir` (`..`) with `InvalidInput` before root checks, metadata lookup, creation, or `set_permissions` (preventing missing-subdir `..` traversals from modifying parent directories). `is_shared_root_path()` checks `dir.parent().is_none()`, `std::env::temp_dir()`, Windows drive/UNC roots (`C:\`, `D:/`, `\\?\C:\`, `\\.\C:\`, `\\server\share`, `\\?\UNC\server\share`), and canonicalized equivalents (`parent().is_none()`, Windows drive/UNC roots, and canonical `temp_dir`).
3. **Clean Canonical Paths via `dunce` (`src-tauri/src/commands/fs_guard.rs`, `src-tauri/src/commands/studios.rs`, `crates/soclens-sigma/src/savedsearches.rs`):** Promoted `dunce = "1.0.5"` (already in `Cargo.lock`, CC0-1.0/MIT-0/Apache-2.0, 0 new transitive deps) to `[workspace.dependencies]`, `src-tauri/Cargo.toml`, and `crates/soclens-sigma/Cargo.toml`, replacing `std::fs::canonicalize()` with `dunce::canonicalize()` so Windows `\\?\` extended verbatim prefixes do not leak into UI export reports or path comparisons (while preserving `\\?\` automatically when `>260` chars or required).
4. **Case-Insensitive Windows Containment Check (`src-tauri/src/commands/fs_guard.rs`):** `is_contained_in_roots()` and `studios.rs` export verification use `is_path_contained_in()` (backed by segment-safe `windows_path_starts_with_ci` on Windows), normalizing separators, unifying `\\?\` prefixes with short roots (`>260`-char export paths), verifying matching prefix kind, rejecting `..`/device/incomplete-UNC/non-UTF-8 paths, and comparing case-insensitively.
5. **Offload Sigma Folder Scan & Bulk Export (`src-tauri/src/commands/studios.rs`):** `scan_sigma_directory` (in `scan_sigma_folder_inner`) and `export_directory_to_splunk` plus generated-file `dunce::canonicalize` + `fs_guard::is_path_contained_in` verification (in `export_sigma_bulk_inner`) run inside `tokio::task::spawn_blocking` (with `validate_existing_dir_contained` / `validate_output_dir_contained` running synchronously prior to `spawn_blocking` because `AppState` is not `Clone`), gated by `require_unlocked_epoch` before and `ensure_still_unlocked_at_epoch` after `.await`.
6. **Surface Keyring Write Errors on Postgres DSN Save (`src-tauri/src/state_persistence.rs`, `src-tauri/src/commands/settings_db/backend.rs`):** `store_db_dsn_in_keyring_async()` returns `Result<(), String>` (with `format_db_dsn_keyring_error` scrubbing the exact DSN plus raw and percent-decoded URL password when `len >= 4` in `Zeroizing` buffers before `redact_secrets`; returns `Ok(())` under `#[cfg(test)]`). `commit_database_backend_switch` skips OS keyring DSN writes in `UnlockMode::MasterPassphrase` (matching `onboarding.rs`), and in `UnlockMode::OsNative` writes the keyring **before** `swap_storage_at_epoch` (shutting down `new_engine` on keyring error or post-keyring epoch mismatch so live/disk split-brain cannot occur, and testing via a per-call closure seam). `onboarding.rs` and `auth.rs` log redacted warnings on keyring mirror errors without aborting.
7. **Pin Minimum Windows WebView2 Runtime Version (`src-tauri/tauri.conf.json`):** Add `"windows": { "minimumWebview2Version": "114.0.1823.37" }` under `bundle` so the NSIS installer guarantees WebView2 supports CSS `@container` queries and native `popover="auto"` required by SOCLens's UI contract.

---

## 5. Threat Model & Executable Acceptance Criteria (STRIDE)

| Threat ID | Boundary & Attack Vector | Fail-Closed Control | Negative Security Test | AST / CI Invariant |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | Process env var (`SOCLENS_SETTINGS_FILE` / `SOCLENS_SETTINGS_KEY_FILE`) redirects settings/keyfile outside `%LOCALAPPDATA%` into a world-readable or attacker-controlled directory | Remove env-var overrides; resolve strictly via OS Known Folders (`dirs::data_local_dir()` → `SHGetKnownFolderPath(FOLDERID_LocalAppData)`) | `settings_store::tests::resolve_paths_ignore_path_env_overrides` | `no_settings_path_env_override_or_cwd_fallback` forbids `SOCLENS_SETTINGS_FILE` / `SOCLENS_SETTINGS_KEY_FILE` across all production Rust files |
| **T-02** | Symlink/reparse-point placed at prior `%APPDATA%\soclens\settings.json` tricks migration into exfiltrating arbitrary host file into `%LOCALAPPDATA%` (or migration I/O error wipes settings on unlock) | `migrate_roaming_windows_settings_if_needed` checks `fs::symlink_metadata()` (`!is_symlink() && is_file()`), immediate parent dirs, `FILE_FLAG_OPEN_REPARSE_POINT` on Windows, Unix `(dev, ino)`, and `MAX_ROAMING_MIGRATION_BYTES` (`2 MiB`) before `write_private_atomic`; `check_settings_load_error_blocks_unlock` blocks unlock while `settings_load_error` is `Some` and no regular file exists | `settings_store::tests::roaming_migration_rejects_symlink_and_oversized_file`, `auth_security_tests::t21`/`t22` | `write_private_atomic` symlink rejection |
| **T-03** | Webview XSS, untrusted alert payload, or `BROWSER` env var tries to open `file://`, `javascript:`, `smb://`, `ms-msdt:`, or arbitrary executable via OS opener | `tauri-plugin-opener` remains banned; `verify_browser_url()` enforces control-char + invisible/BiDi rejection + `validate_event_deep_link` + `http://`/`https://` allowlist before calling `opener::open` (not `open_browser`) via `spawn_blocking`, with `ensure_still_unlocked_at_epoch` re-check | `queue_event_link::tests::launch_verified_browser_url_and_async_reject_disallowed_urls_before_spawning`, `open_alert_event_url_blocks_mid_flight_lock_and_stale_epoch`, `studios_osint_tests` | `fitness/tauri.rs` bans `tauri-plugin-opener`; `zero_desktop_runtime_subprocess_spawns` bans `Command::new` / `open_browser` / `rundll32` / `icacls` in desktop runtime |
| **T-04** | User-supplied path accesses `C:\Windows\System32`, `\\?\C:\ProgramData`, NTFS ADS, device paths, or UNC share `\\attacker\share` via Sigma/import IPC | Drive-root anchored `is_forbidden_windows_path()` strips `//?/` prefix, rejects UNC/device/drive-relative/ADS/`..`/trailing-dot-or-space paths, drive roots, `windows`/`winnt`/`program files`/`programdata`, and `SystemRoot` | `fs_guard::tests::windows_path_guard_blocks_system_roots_and_allows_sigma_windows_rules` | Unit tests in `src-tauri` |
| **T-05** | Missing `LOCALAPPDATA`/`HOME` or bare relative filename causes app to write encrypted settings or SQLite DB into CWD (`"."`, e.g., `C:\Program Files\SOCLens` or `C:\Windows\System32`) | Fail closed with explicit error instead of falling back to `PathBuf::from(".")` or `Path::new(".")` in `AppState::init`, settings store resolvers, `write_private_atomic`, and `get_or_create_local_kek` | `settings_store::tests::resolve_paths_fail_closed_when_dirs_unavailable`, `fs_secure::tests::refuses_bare_relative_filename_without_touching_cwd`, `settings_store::tests::get_or_create_local_kek_refuses_bare_relative_filename_without_touching_cwd` | `no_settings_path_env_override_or_cwd_fallback` forbids `PathBuf::from(".")`, `Path::new(".")`, and `current_dir(` across `settings_store/**`, `fs_secure.rs`, and `src-tauri/src/state*.rs` |
| **T-06** | Predictable temp filename in `savedsearches.rs` enables local symlink pre-creation race | Use CSPRNG `tempfile::Builder::tempfile_in(canonical_dir)` (`O_EXCL`/`CREATE_NEW`, `0600` on Unix) + symlink check on target before `keep()` + `rename_with_windows_retry` with explicit remove on error | `savedsearches::tests::export_rejects_symlink_and_leaves_no_temp_files`, `export_atomic_write_cleans_up_temp_file_on_rename_failure` | `cargo test -p soclens-sigma` |
| **T-07** | Regression re-introduces `Command::new`, `std::process`/`tokio::process`, `open_browser`, `icacls.exe`, `rundll32.exe`, or `leak_scanner` in desktop runtime production crates | Regex-based fitness test forbids subprocess tokens (allowing only `std::process::exit`/`ExitCode`), `open_browser`, `icacls`, `rundll32` (outside 3 verified data-only detection/demo files), and `leak_scanner` references in `src-tauri/src/` | `soclens-arch-tests` `zero_desktop_runtime_subprocess_spawns` (with synthetic positive/negative matcher assertions) | `cargo test -p soclens-arch-tests` |

---

## 6. Implementation Notes

Implemented on `parallel_slices_swarm` in commits `fac6ff3` (Wave 1), `9012fc0` (Wave 2), `3060ef9` (Wave 3), and `0476872` (Wave 4):
- `rename_with_windows_retry` lives in `soclens-core` and is shared by `soclens-secrets` and `soclens-sigma`.
- `DatabaseSettingsSection.tsx` keeps `configure_database_backend`'s `String` return type and `ipc_contract.test.ts` intact, refreshing via `soclensApi.getBootstrapState()` when `configuredLiveBackend && targetProfile === effectiveActiveProfile && !clearDsn`.
- `opener::open` (rather than `opener::open_browser`) was selected during security review to eliminate `BROWSER` env-var subprocess dispatch and Windows CWD binary-hijack risk.
- `whoami` uses `default-features = false, features = ["std"]` to avoid pulling unused WASI crates into `Cargo.lock`.
