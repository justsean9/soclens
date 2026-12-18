# SOCLens Windows Best-Practices Hardening Design

**Date:** 2026-12-17
**Status:** Approved
**Scope:** Windows runtime UX, filesystem security, async I/O hygiene, browser launching, path containment, storage layout, OS identity, system tray, keyring error surfacing, and redundant settings writes.

---

## 1. Intent & Why

On Windows release builds (`#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]`), saving any setting currently flashes 4–12 visible Command Prompt windows (`icacls.exe`) open and closed. Root-cause investigation revealed that this is part of a broader cluster of Windows non-best-practice patterns across `soclens-secrets`, `soclens-core`, `soclens-sigma`, `src-tauri`, and `ui`.

This design brings SOCLens's Windows desktop runtime up to modern Rust + Tauri v2 + Windows security and UX best practices while strictly preserving SOCLens's existing security invariants:
- `unsafe_code = "forbid"` across all workspace crates ([Cargo.toml](../Cargo.toml#L54))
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
9. **Mechanical fitness tests** in `soclens-arch-tests` forbidding any `Command::new` / `icacls` / `rundll32` in desktop runtime production crates (outside CLI-only `leak_scanner`).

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
| **Option A (Selected): Pin `%LOCALAPPDATA%` + Vetted Safe Rust Crates (Zero Subprocesses on Windows)** | Pin Windows app storage strictly to `%LOCALAPPDATA%\soclens` (removing unused `SOCLENS_SETTINGS_FILE` / `SOCLENS_SETTINGS_KEY_FILE` env overrides) so Windows' built-in owner-only `%LOCALAPPDATA%` NTFS DACL protects all local files and `icacls.exe` is deleted entirely; use `opener` (`0.9.0`, `default-features = false`, calls Win32 `ShellExecuteW` directly) for URL opening; promote existing `whoami` (`2.1.3`, already in `Cargo.lock`, calls Win32 `GetUserNameW`) for OS identity; reuse existing `tempfile` (`3.15`) for atomic writes; pin `minimumWebview2Version` in `tauri.conf.json`. | Preserves `unsafe_code = "forbid"` and zero frontend opener capability; adds only 1 new crate (`opener` 0.9.0, 51M downloads, MIT/Apache-2.0, 0 OSV vulns, no `zbus`); achieves **literally zero subprocess spawns (`icacls.exe`, `rundll32.exe`, `powershell.exe`, `cmd.exe`) anywhere in the Windows desktop runtime** and closes the env-var settings-path hijack vector. | **Selected by user** |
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
  - Keep `OsRng`-randomized temp filename, `create_new(true)`, `0600` on Unix, `flush()` + `sync_all()`, and explicit `drop(file)` before rename.
  - Extract a small `rename_with_windows_retry(from: &Path, to: &Path) -> io::Result<()>` helper:
    - On non-Windows: direct `fs::rename(from, to)`.
    - On Windows: retry `fs::rename(from, to)` up to 5 attempts with backoff `[10, 20, 40, 80, 160]` ms when the error is `ErrorKind::PermissionDenied` or raw OS error `5` (`ERROR_ACCESS_DENIED`) / `32` (`ERROR_SHARING_VIOLATION`) (common when Windows Defender / EDR scans a freshly flushed temp file).
- **`crates/soclens-sigma/src/savedsearches.rs` (`write_file_no_symlink_atomic`):**
  - Replace predictable `.{filename}.tmp.{pid}.{seq}` with `tempfile::Builder::new().prefix(&format!(".{filename}.")).suffix(".tmp").tempfile_in(canonical_dir)` (CSPRNG-backed, `0600` on Unix by default via `tempfile`), `write_all` + `sync_all`, symlink re-check on `out_path`, and `persist` (or close + Windows retry rename so Defender locks are handled identically and temp file cleanup is automatic on error).
  - *Builder discretion:* whether to use `NamedTempFile::persist` directly or close + `rename_with_windows_retry` (note `NamedTempFile::persist` on Windows already handles existing-target replacement; adding a bounded retry on `PersistError` with `PermissionDenied`/`SHARING_VIOLATION` covers Defender locks cleanly).

### 4.3 Native Browser URL Launching (`src-tauri/src/commands/queue_event_link.rs`)
- **Dependency:** Add `opener = { version = "0.9", default-features = false }` to workspace `[workspace.dependencies]` and `src-tauri/Cargo.toml`.
  - Pre-verified supply-chain metadata: crates.io `opener@0.9.0`, repo `https://github.com/Seeker14491/opener`, 51M total / 16M recent downloads, released `2026-09-29`, license `MIT OR Apache-2.0` (allowed by `deny.toml`), `0` OSV advisories, Windows implementation directly invokes `windows_sys::Win32::UI::Shell::ShellExecuteW` for `http`/`https` URLs, `default-features = false` omits `zbus` on Linux.
- **Implementation:**
  - Keep `validate_event_deep_link(raw_url)` and the explicit `https://` / `http://` scheme guard as the mandatory fail-closed gate in `launch_verified_browser_url()`.
  - Replace the `#[cfg(target_os = ...)] Command::new(...)` blocks (including bare `"rundll32.exe"` and the `std::thread::spawn` reaper) with `opener::open_browser(&verified)`.
  - In `open_alert_event_url_inner()` and `open_osint_external_url()` ([studios_osint.rs:90](../src-tauri/src/commands/studios_osint.rs#L90)), invoke `launch_verified_browser_url` via `tokio::task::spawn_blocking` so `ShellExecuteW` / desktop portal calls never block Tokio worker threads.
  - Keep `tauri-plugin-opener` banned in `crates/soclens-arch-tests/tests/fitness/tauri.rs` (note: `tauri.rs` checks for `"tauri-plugin-opener"` and `"tauri_plugin_opener"`, which does not collide with the Rust crate `opener`).

### 4.4 Eliminate Blocking Disk I/O & Argon2id KDF on Async Workers
- Add async `spawn_blocking` wrappers in [src-tauri/src/state_persistence.rs](../src-tauri/src/state_persistence.rs):
  - `save_local_preferences_async(workspace_dir: PathBuf, prefs: AppPreferences) -> Result<(), String>`
  - `write_db_backend_kind_async(workspace_dir: PathBuf, backend_kind: String) -> Result<(), String>`
- Update all `async fn` callers to use async wrappers:
  - [hydration_commit.rs:140](../src-tauri/src/hydration_commit.rs#L140) (`persist_kv_snapshot`) → `save_local_preferences_async`
  - [settings_db/save.rs:684](../src-tauri/src/commands/settings_db/save.rs#L684) (`save_settings_inner`) → `save_local_preferences_async`
  - [state.rs:905](../src-tauri/src/state.rs#L905) (`persist_runtime_settings_kv`) → `save_local_preferences_async`
  - [settings_db/backend.rs:232](../src-tauri/src/commands/settings_db/backend.rs#L232) (`configure_database_backend_inner`) → `write_db_backend_kind_async`
  - [settings_store.rs:120](../src-tauri/src/commands/settings_store.rs#L120), [settings_store.rs:546](../src-tauri/src/commands/settings_store.rs#L546), [settings_store.rs:756](../src-tauri/src/commands/settings_store.rs#L756) → switch from sync `resolve_vault_baseline()` to existing `resolve_vault_baseline_async()` (and remove dead sync `resolve_vault_baseline()` if no sync callers remain).

### 4.5 Fix Windows Path Containment False Positive (`src-tauri/src/commands/fs_guard.rs`)
- **Problem today:** `is_forbidden_system_or_sensitive_path()` runs `lower.contains("/windows")` on Windows, which falsely blocks `C:\Users\<user>\Documents\sigma\rules\windows\...`.
- **Design:**
  - Extract a cross-platform pure helper `is_forbidden_windows_path(norm_lower: &str) -> bool` called under `#[cfg(windows)]` (and unit-tested on all platforms):
    1. Strip optional verbatim prefix `//?/` (or `//./`).
    2. Reject UNC network paths (`//` or `unc/` after verbatim strip) as untrusted remote shares.
    3. Match a Windows drive prefix `<ascii_alpha>:/` and extract the drive-relative remainder `rel`.
    4. Reject if `rel` is empty (drive root like `C:\`) or equals / starts with (`"{root}/"`):
       - `windows`
       - `winnt`
       - `program files`
       - `program files (x86)`
       - `programdata`
       - `system volume information`
       - `$recycle.bin`
    5. Also check `SystemRoot` env var if set (canonicalized/normalized) so non-standard Windows directories (e.g. `D:\WINNT`) are blocked too.
  - Keep existing `SENSITIVE_COMPONENTS` (`.ssh`, `.aws`, `.gnupg`, etc.) check intact.

### 4.6 Pinned Windows `%LOCALAPPDATA%` Storage + Non-Destructive Migration + Fail-Closed Dir Resolution
- **Pinned Windows path (`crates/soclens-secrets/src/settings_store/mod.rs`):**
  - Remove the unused `SOCLENS_SETTINGS_FILE` and `SOCLENS_SETTINGS_KEY_FILE` environment variable overrides so desktop installs cannot be redirected outside the OS-protected user application data directory.
  - Change Windows `default_settings_path()` from `dirs::config_dir()` (`%APPDATA%`, Roaming) to `dirs::data_local_dir()` (`%LOCALAPPDATA%\soclens\settings.json`), matching `default_local_keyfile_path()` and `AppState`'s `workspace_dir` (`%LOCALAPPDATA%\soclens`).
  - Keep macOS (`~/Library/Application Support/soclens/settings.json`) and Linux (`$XDG_CONFIG_HOME/soclens/settings.json` / `~/.config/soclens/settings.json`) unchanged.
- **Non-destructive legacy Windows migration:**
  - Add a helper `migrate_legacy_windows_settings_if_needed(target: &Path, legacy: &Path) -> Result<bool, SecretError>` (pure & unit-testable on all OSes with temp dirs, called on Windows during `AppState::init` before loading settings):
    - If `target` already exists, do nothing (`Ok(false)`).
    - If `legacy` (`%APPDATA%\soclens\settings.json`) exists, verify via `fs::symlink_metadata(legacy)` that it is a regular non-symlink file (`<= MAX_SETTINGS_FILE_BYTES`), read its bytes, and write atomically to `target` via `write_private_atomic(target, &bytes)` (leaving `legacy` untouched as a safe backup).
    - Keep `dirs::config_dir().join("soclens")` in `fs_guard.rs` `include_settings_dirs` so manual import from legacy locations still works.
  - **Migration error handling in `AppState::init()` *(design call)*:** Never panic `AppState::init()` on a migration error (a panic under `windows_subsystem = "windows"` exits silently with no UI). Instead, distinguish the two failure classes:
    - **Security rejection** (legacy path is a symlink/reparse point or exceeds `MAX_SETTINGS_FILE_BYTES`): refuse to copy, log a redacted warning to `stderr`, and continue normal startup (a hostile symlink at the legacy path must not DoS launch).
    - **Transient/unexpected I/O error** (legacy path is a regular file within size limits, but reading it or writing `target` failed — e.g., Roaming profile / AV lock): record the redacted error in `state.settings_load_error = Some(...)` and force initial auth phase to `AuthPhase::Locked` (never fresh onboarding). This leverages the existing fail-closed guard in `hydration_commit.rs:158` (refusing to overwrite settings while `settings_load_error` is `Some`) and surfaces the existing error + Retry UI in `SettingsView.tsx` so no profile data is lost.
- **Fail-closed directory resolution (no silent `"."` fallback):**
  - In [`AppState::init()`](../src-tauri/src/state.rs#L932): replace `dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."))` with a fail-closed `Err("Cannot resolve local application data directory (LOCALAPPDATA / XDG_DATA_HOME unavailable)".into())`.
  - In [`settings_store/mod.rs`](../crates/soclens-secrets/src/settings_store/mod.rs#L147-L201): add fallible `resolve_default_settings_path() -> Result<PathBuf, SecretError>` and `resolve_default_local_keyfile_path() -> Result<PathBuf, SecretError>` that fail closed instead of falling back to `"."`, and use them in `save_settings_store` / `load_settings_store` / `AppState::init` (keeping the infallible `default_*_path()` functions delegating with a non-CWD fallback or deprecating their `"."` fallback where callers expect `PathBuf` — builder may choose exact signature ergonomics as long as no production save/init path can write into CWD `"."`).

### 4.7 Native OS Identity (`crates/soclens-core/src/identity.rs`)
- Promote `whoami = "2.1.3"` (already present in `Cargo.lock` at `2.1.3`, Apache-2.0/MIT/BSL-1.0, 0 OSV vulns) to `[workspace.dependencies]` and `crates/soclens-core/Cargo.toml`.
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
2. **Cross-Platform Root Directory Guard (`crates/soclens-core/src/lib.rs`):** Update `ensure_private_dir()` line 38 so `is_shared_root` checks `dir.parent().is_none()` (catching `/` on Unix **and** Windows drive roots like `C:\` / `D:\` and UNC share roots) in addition to `std::env::temp_dir()` (canonicalized comparison where resolvable).
3. **Clean Canonical Paths via `dunce` (`src-tauri/src/commands/fs_guard.rs`, `src-tauri/src/commands/studios.rs`, `crates/soclens-sigma/src/savedsearches.rs`):** Promote `dunce = "1.0.5"` (already in `Cargo.lock`, CC0-1.0/MIT-0/Apache-2.0, 0 new transitive deps) to `[workspace.dependencies]`, `src-tauri/Cargo.toml`, and `crates/soclens-sigma/Cargo.toml`, replacing `std::fs::canonicalize()` with `dunce::canonicalize()` so Windows `\\?\` extended verbatim prefixes do not leak into UI export reports or path comparisons (while preserving `\\?\` automatically when >260 chars or required).
4. **Case-Insensitive Windows Containment Check (`src-tauri/src/commands/fs_guard.rs`):** Update `is_contained_in_roots()` so Windows path containment normalizes separators and compares case-insensitively (preventing false denials from `c:\` vs `C:\` or uncanonicalized tail-segment casing).
5. **Offload Sigma Folder Scan & Bulk Export (`src-tauri/src/commands/studios.rs`):** Wrap `validate_existing_dir_contained` + `scan_sigma_directory` in `scan_sigma_folder_inner` and `validate_*_dir_contained` + `export_directory_to_splunk` + generated-file verification in `export_sigma_bulk_inner` inside `tokio::task::spawn_blocking` so Windows Defender file-scan latency never stalls Tokio async workers.
6. **Surface Keyring Write Errors on Postgres DSN Save (`src-tauri/src/state_persistence.rs`, `src-tauri/src/commands/settings_db/backend.rs`):** Have `store_db_dsn_in_keyring_async()` return `Result<(), String>` (logging a redacted warning in non-critical callers; returning a clear redacted error when `configure_database_backend_inner` fails to store a Postgres DSN in Windows Credential Manager, e.g., due to policy locks or the 2,560-byte UTF-16LE limit — note: unit tests under `#[cfg(test)]` where OS keyring is disabled continue to allow testing via existing test cfg).
7. **Pin Minimum Windows WebView2 Runtime Version (`src-tauri/tauri.conf.json`):** Add `"windows": { "minimumWebview2Version": "114.0.1823.37" }` under `bundle` so the NSIS installer guarantees WebView2 supports CSS `@container` queries and native `popover="auto"` required by SOCLens's UI contract.

---

## 5. Threat Model & Executable Acceptance Criteria (STRIDE)

| Threat ID | Boundary & Attack Vector | Fail-Closed Control | Negative Security Test | AST / CI Invariant |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | Process env var (`SOCLENS_SETTINGS_FILE` / `SOCLENS_SETTINGS_KEY_FILE`) redirects settings/keyfile outside `%LOCALAPPDATA%` into a world-readable or attacker-controlled directory | Remove env-var overrides; resolve strictly via OS Known Folders (`dirs::data_local_dir()` → `SHGetKnownFolderPath(FOLDERID_LocalAppData)`) | `settings_store::tests::default_paths_ignore_env_overrides` | `soclens-arch-tests` forbids `SOCLENS_SETTINGS_FILE` / `SOCLENS_SETTINGS_KEY_FILE` |
| **T-02** | Symlink/reparse-point placed at legacy `%APPDATA%\soclens\settings.json` tricks migration into exfiltrating arbitrary host file into `%LOCALAPPDATA%` | `migrate_legacy_windows_settings_if_needed` checks `fs::symlink_metadata()` (`!is_symlink() && is_file()`) and caps size at `MAX_SETTINGS_FILE_BYTES` before copying via `write_private_atomic` | `settings_store::tests::legacy_migration_rejects_symlink_and_oversized_file` | `write_private_atomic` symlink rejection |
| **T-03** | Webview XSS or untrusted alert payload tries to open `file://`, `javascript:`, `smb://`, `ms-msdt:`, or arbitrary URLs via OS opener | `tauri-plugin-opener` remains banned; `launch_verified_browser_url()` enforces `validate_event_deep_link` + `http://`/`https://` allowlist before calling `opener::open_browser` | Existing `queue_event_link::tests::returns_none_when_connector_unconfigured_and_blocks_bad_schemes` + `studios_osint_tests` | `fitness/tauri.rs` bans `tauri-plugin-opener`; new fitness test bans `Command::new` / `rundll32` / `icacls` in desktop runtime |
| **T-04** | User-supplied path accesses `C:\Windows\System32`, `\\?\C:\ProgramData`, or UNC share `\\attacker\share` via Sigma/import IPC | Drive-root anchored `is_forbidden_windows_path()` strips `//?/` prefix, rejects UNC shares, rejects drive roots and `windows`/`winnt`/`program files`/`programdata` | `fs_guard::tests::windows_path_guard_blocks_system_roots_and_allows_sigma_windows_rules` | Unit tests in `src-tauri` |
| **T-05** | Missing `LOCALAPPDATA`/`HOME` causes app to write encrypted settings or SQLite DB into CWD (`"."`, e.g., `C:\Program Files\SOCLens` or `C:\Windows\System32`) | Fail closed with explicit error instead of falling back to `PathBuf::from(".")` in `AppState::init` and settings store save/load | `settings_store::tests::resolve_paths_fail_closed_when_dirs_unavailable` | No `unwrap_or_else(\|\| PathBuf::from("."))` in production storage/settings init |
| **T-06** | Predictable temp filename in `savedsearches.rs` enables local symlink pre-creation race | Use CSPRNG `tempfile::Builder::tempfile_in(canonical_dir)` (`O_EXCL`/`CREATE_NEW`, `0600` on Unix) + symlink check on target | `savedsearches::tests::export_rejects_symlink_and_leaves_no_temp_files` | `cargo test -p soclens-sigma` |
| **T-07** | Regression re-introduces `Command::new(...)`, `icacls.exe`, or `rundll32.exe` in desktop runtime production crates | AST/source fitness test forbids `Command::new`, `icacls`, and `rundll32` across all production crates except CLI-only `soclens-core/src/leak_scanner` | `soclens-arch-tests` `zero_desktop_runtime_subprocess_spawns` test | `cargo test -p soclens-arch-tests` |

---

## 6. What Is Left to the Builder

- Exact placement of `rename_with_windows_retry` (e.g., in `soclens-core` for reuse by both `soclens-secrets` and `soclens-sigma`, or locally in each crate).
- Exact ergonomics of `DatabaseSettingsSection.tsx` bootstrap refresh after `configureDatabaseBackend` (keeping `configure_database_backend`'s `String` return type and `ipc_contract.test.ts` intact, using `soclensApi.getBootstrapState()`).
- Exact verification commands (must run full workspace verification suite from `AGENTS.md` plus `cargo deny check`, `cargo audit`, and a fresh-context `security-reviewer` subagent pass before declaring complete).
