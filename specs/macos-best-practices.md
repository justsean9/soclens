# SOCLens macOS Best-Practices Hardening Design

**Date:** 2026-12-19
**Updated:** 2026-12-19
**Status:** Implemented
**Scope:** Single-KEK encrypted keybag consolidation, APFS path containment and sensitive `Library` denylist, macOS template menu bar tray and native app menu, frontend macOS shortcuts and WebKit polish, macOS bundle metadata, `tauri-plugin-single-instance` removal on macOS, and architecture/security fitness invariants.

---

## 1. Intent & Why

Prior to this work, SOCLens stored secrets across separate OS Keychain items (`vault_master`, `postgres_db_dsn`, `admin_settings_key`, plus settings keystore access), triggering 5–6+ OS Keychain reads per unlock and repeated authorization prompts on unsigned macOS builds. In addition, the desktop shell used Linux/Windows-oriented defaults for `fs_guard` containment, tray icon rendering, keyboard shortcut matching, and `tauri-plugin-single-instance` (which creates a predictable `/tmp/com_justsean9_soclens_si.sock` socket on macOS instead of relying on native LaunchServices).

This design consolidates OS Keychain access behind a single Root KEK and encrypted local keybag (`keybag.enc.json`), hardens macOS APFS and `~/Library` containment, aligns the native menu bar tray, app menu, and frontend shortcuts with macOS conventions, declares non-signing macOS bundle metadata, and excludes `tauri-plugin-single-instance` on macOS — while preserving SOCLens's workspace invariants:
- `unsafe_code = "forbid"` across all workspace crates ([Cargo.toml](../Cargo.toml))
- Zero desktop runtime subprocess spawns and zero Tauri `opener`/`shell`/`fs` plugins
- Zero CWD fallbacks or settings-path env overrides
- `src-tauri/src/commands/auth.rs` and `src-tauri/src/commands/auth_preferences.rs` strictly `<= 500` LOC (`t10_auth_modules_stay_within_500_loc_discipline`)
- `ui/src/App.tsx` untouched (`<= 1,100` LOC hard ceiling)

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. **Single-KEK OS Keychain consolidation:** Reduce per-unlock OS Keychain accesses from 5–6+ calls across 4 entries down to at most 1 Root KEK read per unlocked session in `OsNative` mode, and 0 OS keystore calls in `MasterPassphrase` mode.
2. **Non-destructive upgrade:** Migrate prior per-secret OS Keychain entries (`soclens/vault_master`, `soclens/postgres_db_dsn`, `soclens/admin_settings_key`) once into `keybag.enc.json` without deleting prior entries until the new keybag is atomically persisted and verified.
3. **Zero-deadlock, epoch-guarded keybag lifecycle:** Wipe the cached Root KEK in memory on workspace lock, enforce strict `auth -> io_lock -> keybag.state` lock ordering (never invoking caller `guard()` closures while holding `keybag.state`), and reject stale-epoch writes and unlocks fail-closed.
4. **APFS case-insensitive containment & sensitive `Library` denylist:** Handle APFS case variants in `fs_guard.rs` while rejecting traversal, sibling-prefix escapes, invisible/BiDi/control characters, and sensitive `~/Library` subpaths (allowing `Library/Application Support/soclens`).
5. **Native macOS tray, app menu & safe quit cleanup:** Use a monochrome template tray icon (`icon_templated`), left-click menu bar behavior on macOS, synchronized/serialized AI Kill Switch `CheckMenuItem`, safe quit cleanup, and a native macOS menu bar (`SOCLens`, `Edit`, `Window`).
6. **macOS frontend shortcuts & WebKit polish:** Route `Option+1..6` via physical `e.code` (`Digit1`..`Digit6`), handle `Cmd+,` Settings and `app:open-settings`, fix the `HuntHeaderBar` shortcut copy (`Alt+4`), share platform helpers from `ui/src/lib/keyboard.ts`, and disable WebKit rubber-band bounce (`overscroll-behavior: none`).
7. **Bundle metadata & `single-instance` removal on macOS:** Declare `bundle.category` (`"DeveloperTool"`) and `bundle.macOS.minimumSystemVersion` (`"14.0"`) in `src-tauri/tauri.conf.json`, exclude `tauri-plugin-single-instance` on `target_os = "macos"`, and enforce both via `soclens-arch-tests`.

### Non-Goals
- macOS code signing (self-signed `.p12`, Developer ID Application, `Entitlements.plist`, `hardenedRuntime`), Apple notarization, or CI workflow signing changes.
- Data Protection Keychain (`apple-native-keyring-store` `protected` entitlement).
- macOS sleep/screen-lock observers or Touch ID availability probes requiring `unsafe` Objective-C FFI.
- Time Machine exclusion xattrs (`NSURLIsExcludedFromBackupKey`).
- Intel (`x86_64`) universal macOS binaries or macOS PR CI jobs.

### Anti-Goals
- **No silent fallback on missing/locked OS keystore:** Fail closed with `SecretError::LockedOrInvalidKey` rather than falling back to local keyfiles or silently laundering a retired passphrase.
- **No destructive migration:** Prior per-secret Keychain entries remain untouched on disk/Keychain during one-time migration so rollback remains possible.
- **No signing fields in `tauri.conf.json`:** `macos_bundle_metadata_declared` forbids `signingIdentity`, `entitlements`, and `providerShortName` under `bundle.macOS`.

---

## 3. Detailed Component Design

### 3.1 Encrypted 1-KEK Keybag Envelope (`crates/soclens-secrets/src/keybag/mod.rs`)
- **Format & Cryptography:**
  - `KeybagStore` seals a `BTreeMap<String, Zeroizing<String>>` inside `KeybagEnvelope` (`#[serde(deny_unknown_fields)]`) with `KEYBAG_SCHEMA_VERSION` (`1`), `KEYBAG_FORMAT` (`soclens-keybag-v1`), and `KEYBAG_CIPHER` (`AES-256-GCM-SIV`).
  - `derive_keybag_subkey(root_kek)` derives a domain-separated 256-bit subkey via HKDF-SHA512 (`KEYBAG_HKDF_SALT` `soclens-keybag-hkdf-salt-v1`, `KEYBAG_HKDF_INFO` `soclens-keybag-v1`).
  - Canonical JSON versioned AAD binds `cipher`, `format`, and `schema_version`; nonces use CSPRNG (`KEYBAG_NONCE_LEN = 12`); authentication tags enforce `KEYBAG_TAG_LEN = 16`.
  - Canonical entry keys: `KEY_VAULT_MASTER` (`"vault_master"`), `KEY_POSTGRES_DB_DSN` (`"postgres_db_dsn"`), and `KEY_ADMIN_SETTINGS_KEY` (`"admin_settings_key"`).
- **Bounded Memory & Atomic Storage:**
  - `MAX_KEYBAG_FILE_BYTES = 256 * 1024` (256 KiB) enforced on both seal (via pre-allocated `BoundedZeroizingWriter`) and open.
  - Validates paths are absolute (`is_absolute()`), reject `Component::ParentDir`, reject symlinks/reparse points (`is_symlink_or_reparse_point`), and re-check parent `(dev, ino)` to mitigate TOCTOU swaps.
  - Writes atomically with `0600` Unix permissions via `write_private_atomic` and `write_private_atomic_if_absent` (`save_if_absent`) from `fs_secure`, returning static/sanitized `SecretError` strings with zero secret leakage and zero CWD fallback.

### 3.2 Single-KEK `KeybagSession` (`crates/soclens-secrets/src/keybag/session.rs` & `settings_store/keystore.rs`)
- **Session State & Keystore Abstraction:**
  - `KeybagMode::{Locked, OsNative, MasterPassphrase}` tracks active unlock mode; `KeybagKeystore` abstracts `SystemKeybagKeystore` (production) and `DisabledKeybagKeystore` (fail-closed locked/onboarding test states).
  - `unlock_os_native_if` / `unlock_os_native_if_async` (with `unlock_os_native*` delegating with `|| true`) cache the `Zeroizing<[u8; 32]>` Root KEK and decrypted entries in memory, reading at most 1 OS keystore Root KEK per unlocked session.
  - **Zero-deadlock lock ordering:** Enforces strict `auth -> io_lock -> keybag.state`. `unlock_os_native_if` captures `start_wipe` first, checks `guard()` outside `self.inner.state` across every I/O step (before/after `lock_io`, after fast-path state read, after OS keystore read, after `store.load`, inside the `PRIOR_MIGRATION_KEYS` loop, before/after `save_if_absent`, and before commit), checks `ensure_not_wiped(start_wipe)` inside `lock_state`, drops `st`, and re-checks `guard()` calling `invalidate_after_failed_guard(start_wipe)` on failure so concurrent `wipe()` + `unlock_master_passphrase()` is never clobbered.
- **Dedup, Probed-Absent Cache & One-Time Migration:**
  - `set_if` / `set_if_async` compares existing values in constant time (`subtle::ConstantTimeEq`) and treats unchanged writes as strict no-ops.
  - Missing entries are recorded in `probed_absent` to avoid redundant re-probes.
  - When `allow_prior_migration` is true and no `keybag.enc.json` exists yet, `PRIOR_MIGRATION_KEYS` (`vault_master`, `postgres_db_dsn`, `admin_settings_key`) under `PRIOR_KEYRING_SERVICE` (`"soclens"`) are copied non-destructively via `save_if_absent` and verified by readback comparison (`entries_constant_time_eq`).
  - `MasterPassphrase` mode performs zero OS keystore calls (`get` returns `Ok(None)`, `set_if` / `delete_if` return `Ok(false)`).
  - `wipe()` increments `wipe_counter`, zeroes the cached Root KEK and entries, resets mode to `Locked`, and advances `generation`.
  - `load_settings_from_path_async` and `save_settings_to_path_async` reuse the cached KEK via `CachedKekKeystoreProvider` (verifying pinned service/account).
  - [keystore.rs](../crates/soclens-secrets/src/settings_store/keystore.rs) short-circuits `SecretError::LockedOrInvalidKey` before local-keyfile fallback.

### 3.3 Runtime Auth, State & Persistence Integration (`src-tauri/src/`)
- **Keybag Bridge ([keybag_bridge.rs](../src-tauri/src/keybag_bridge.rs)):** Extracts `AppState` keybag helpers (`keybag_epoch_guard`, `load_settings_for_state_async`, `provision_os_native_vault_key_at_epoch_async`, `load_db_dsn_from_keybag_result_async`, `store_db_dsn_in_keybag_at_epoch_async`, `delete_db_dsn_in_keybag_at_epoch_async`, `persist_admin_settings_key_in_keybag_at_epoch_async`, `onboarding_persist_keybag_admin_key_at_epoch`, `sync_db_backend_for_state_at_epoch_async`) plus fail-closed drop guards `WipeKeybagOnDrop` and `RollbackKeybagToPassphraseOnDrop`.
- **Separate DSN & Alias Filtering:** `sync_db_backend_for_state_at_epoch_async` filters `db_dsn` and `postgres_url` separately via `is_real_dsn` (rejecting trimmed empty strings and `"********"`) so a masked `db_dsn` falls back to `postgres_url`, and invalid `postgres_url` values fail closed before writing `db_backend.json`.
- **Epoch-Guarded & Vault-Key-First Mode Switch ([auth_preferences.rs](../src-tauri/src/commands/auth_preferences.rs), [auth_preferences_commit.rs](../src-tauri/src/commands/auth_preferences_commit.rs), [onboarding.rs](../src-tauri/src/commands/onboarding.rs)):**
  - `MasterPassphrase -> OsNative` calls `state.keybag.unlock_os_native_if_async(false, state.keybag_epoch_guard(start_epoch))` and provisions the fresh OS-native vault key (`provision_os_native_vault_key_at_epoch_async`) + `ensure_still_unlocked_at_epoch` **before** overwriting `settings.json` (and re-checks epoch before writing `vault.enc.json`).
  - `unlock_master_passphrase()` executes inside the `state.auth.lock()` critical section in both `onboarding.rs` and `auth_preferences_commit.rs` (obeying `auth -> keybag.state` lock ordering).
- **Wired Runtime Call Sites:** `auth.rs`, `hydration_commit.rs`, `state.rs`, `state_persistence.rs`, `admin_settings.rs`, `role_elevation.rs`, `settings_db/backend.rs`, `settings_store.rs`, and `settings_store_guard/runtime_sync.rs` route key/DSN persistence through `KeybagSession` with redacted errors and `Zeroizing` buffers while preserving `auth.rs <= 500` LOC and `auth_preferences.rs <= 500` LOC.
- **Test Fixture Alignment (`src-tauri/src/state.rs`):** `#[cfg(test)] EphemeralTestKeybagKeystore` backs `AppState::new_for_test` (unlocked `OsNative`, zero host OS keyring calls, zero production `#[cfg(test)]` bypasses), while `new_locked_for_test` and `new_onboarding_for_test` remain fail-closed on `DisabledKeybagKeystore`.

### 3.4 macOS APFS Containment & Sensitive `Library` Denylist (`src-tauri/src/commands/fs_guard.rs`)
- `macos_path_starts_with_ci(candidate, root)` enforces segment-wise case-insensitive APFS containment for absolute Unix paths, rejecting relative roots, `..` traversal, sibling-prefix escapes (e.g., `.../rules` vs `.../rules-evil`), non-UTF-8 paths, and forbidden invisible/BiDi/control characters.
- `macos_fold_lower` folds `U+017F` (Latin small letter long s) to `'s'` alongside Unicode lowercasing.
- `is_forbidden_macos_sensitive_library_path(path)` blocks 15 `MACOS_SENSITIVE_LIBRARY_DIRS` (`keychains`, `cookies`, `safari`, `mail`, `messages`, `group containers`, `containers`, `accounts`, `httpstorages`, `preferences`, `calendars`, `contacts`, `biome`, `identityservices`, `webkit`) plus `library/application support/com.apple.tcc`, while permitting SOCLens's own `Library/Application Support/soclens` directory.
- `is_forbidden_macos_char` rejects `\0`, control chars, `U+200B..=U+200D`, `U+2060`, `U+FEFF`, BiDi overrides `U+202A..=U+202E` / `U+2066..=U+2069`, and tag chars `U+E0000..=U+E007F`.

### 3.5 macOS Template Tray Icon, Quit Cleanup & Native App Menu (`src-tauri/src/tray.rs`, `src-tauri/src/lib.rs`)
- Added monochrome RGBA8 template icon [tray-icon-template.png](../src-tauri/icons/tray-icon-template.png), applied via `builder.icon_templated(icon)` on `#[cfg(target_os = "macos")]`.
- Sets `.show_menu_on_left_click(cfg!(target_os = "macos"))` (opening menu bar popover on left click on macOS, restoring window on Windows/Linux).
- Displays AI Kill Switch state as a `CheckMenuItem` synchronized via `TRAY_KILL_SWITCH_ITEM` and serialized across concurrent clicks via `TRAY_TOGGLE_GATE`, with redacted error logs.
- `perform_tray_quit_cleanup(state)` clears PAM secrets, calls `swarm_supervisor.shutdown_all_for_exit()`, and locks the workspace before exit.
- `build_macos_app_menu` installs `SOCLens` (`About`, `Settings… CmdOrCtrl+,`, `Lock Workspace CmdOrCtrl+Shift+L`, `Services`, `Hide`, `Hide Others`, `Show All`, `Quit`), `Edit` (`Undo`, `Redo`, `Cut`, `Copy`, `Paste`, `Select All`), and `Window` (`Minimize`, `Maximize`, `Close Window`) submenus on macOS; `handle_app_menu_event` gates `app:open-settings` emission on `require_unlocked`.
- In [tray_tests.rs](../src-tauri/src/tray_tests.rs), `build_macos_app_menu_compiles_and_populates_submenus` keeps the signature/compile check unconditional across all platforms while skipping `tauri::test::mock_app()` menu instantiation on macOS worker threads because AppKit/`muda` requires main-thread `NSMenuItem` creation (production invokes it inside Tauri `setup()` on the main thread).

### 3.6 Frontend macOS Shortcuts & WebKit Polish (`ui/src/`)
- [keyboard.ts](../ui/src/lib/keyboard.ts): Added `isMacPlatform()`, `formatSubmitShortcut()` (`"⌘↵"` / `"Ctrl+↵"`), and `resolveViewShortcutDigit(e)` resolving physical `e.code` (`Digit1`..`Digit6`) before `e.key` so macOS `Option+1..6` accented/dead-key outputs (`¡`, `™`, `£`, `¢`, `∞`, `§`) still switch views.
- [useAppKeyboardShortcuts.ts](../ui/src/hooks/useAppKeyboardShortcuts.ts): Routes `Option+1..6` via `resolveViewShortcutDigit`, opens Settings on `Cmd+,` (ignoring non-Settings modifier combos in text inputs), and listens for Tauri `"app:open-settings"` events without modifying `ui/src/App.tsx`.
- [AppSidebar.tsx](../ui/src/components/shell/AppSidebar.tsx), [Topbar.tsx](../ui/src/components/shell/Topbar.tsx), and [QueueCloseoutDialog.tsx](../ui/src/views/queue/QueueCloseoutDialog.tsx): Reuse shared `isMacPlatform()` / `formatSubmitShortcut()` helpers from `keyboard.ts`.
- [HuntHeaderBar.tsx](../ui/src/views/chat/HuntHeaderBar.tsx): Corrected stale `"Sigma Studio (Alt+6)"` label to `"Sigma Studio (Alt+4)"`.
- [index.css](../ui/src/index.css): Added `overscroll-behavior: none` on `html, body` to suppress WebKit rubber-band bounce.

### 3.7 Bundle Metadata, `single-instance` Removal & Fitness Tests
- [tauri.conf.json](../src-tauri/tauri.conf.json): Added `bundle.category = "DeveloperTool"` and `bundle.macOS.minimumSystemVersion = "14.0"` with zero signing fields (`signingIdentity`, `entitlements`, `providerShortName`).
- [Cargo.toml](../src-tauri/Cargo.toml) & [lib.rs](../src-tauri/src/lib.rs): Moved `tauri-plugin-single-instance = "2"` under `[target.'cfg(not(target_os = "macos"))'.dependencies]` and guarded plugin initialization with `#[cfg(not(target_os = "macos"))]` so macOS relies on native LaunchServices.
- [macos.rs](../crates/soclens-arch-tests/tests/fitness/macos.rs) & [workspace.rs](../crates/soclens-arch-tests/tests/fitness/workspace.rs): Added `macos_bundle_metadata_declared`, hardened `single_instance_disabled_on_macos` (rejecting unguarded sections, dotted subtables, and renamed `package = "tauri-plugin-single-instance"` declarations outside `[target.'cfg(not(target_os = "macos"))'.dependencies]`), and extended CWD-fallback checks to cover `crates/soclens-secrets/src/keybag/`.

---

## 4. Threat Model & Verification Matrix

| Threat ID | Boundary & Attack Vector | Fail-Closed Control | Negative Security Test | Fitness / CI Invariant |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | Tampered, wrong-KEK, symlink-swapped, or oversized `keybag.enc.json` | `AES-256-GCM-SIV` + HKDF-SHA512 subkey (`soclens-keybag-v1`), versioned AAD, 12-byte nonce, 256 KiB cap, `0600` atomic write, `is_absolute()` + `ParentDir` + symlink + parent `(dev, ino)` checks | [tests.rs](../crates/soclens-secrets/src/keybag/tests.rs) | `zero_unsafe_blocks_in_production_crates`, `no_settings_path_env_override_or_cwd_fallback` |
| **T-02** | Stale Root KEK retained after lock, concurrent lock/mode-switch race, or keybag failure leaving `settings.json` overwritten | `Zeroizing<[u8; 32]>` wiped on lock, `unlock_os_native_if` outside-lock guard + `start_wipe` post-drop invalidation, vault-key-first `MasterPassphrase -> OsNative` switch, `unlock_master_passphrase()` inside `auth` lock, 0 keystore calls in `MasterPassphrase` mode | [session_tests.rs](../crates/soclens-secrets/src/keybag/session_tests.rs), [macos_keybag_integration_tests.rs](../src-tauri/src/commands/macos_keybag_integration_tests.rs) | `t10_auth_modules_stay_within_500_loc_discipline`, `all_non_public_commands_require_unlocked_workspace` |
| **T-03** | APFS case-variant escape, sibling prefix, BiDi/invisible char, or sensitive `~/Library` read | `macos_path_starts_with_ci`, `U+017F` folding, invisible/BiDi/control rejection, 15 `MACOS_SENSITIVE_LIBRARY_DIRS` + `com.apple.tcc` denylist | [fs_guard_macos_tests.rs](../src-tauri/src/commands/fs_guard_macos_tests.rs) | `zero_desktop_runtime_subprocess_spawns`, `tauri_capabilities_least_privilege_and_csp_hardened` |
| **T-04** | Multi-user socket hijack / DoS via `tauri-plugin-single-instance` on macOS | Excluded from macOS target deps and `lib.rs` plugin registration | [macos.rs](../crates/soclens-arch-tests/tests/fitness/macos.rs) synthetic dotted-subtable & renamed-`package` fixtures | `single_instance_disabled_on_macos`, `macos_bundle_metadata_declared` |

---

## 5. Follow-Ups (Out of Scope)

- macOS code signing in GitHub Actions (self-signed `.p12` / ad-hoc bundle sealing via an isolated signing job + minimal `Entitlements.plist`, or Developer ID Application signing + notarization + Data Protection Keychain via `apple-native-keyring-store` `protected` feature).
- macOS sleep and screen-lock auto-lock observer (`NSWorkspaceWillSleepNotification` / `com.apple.screenIsLocked`) plus non-prompting Touch ID availability probe once a zero-`unsafe` Rust crate is vetted.
- Time Machine backup exclusion xattrs (`NSURLIsExcludedFromBackupKey`) on `soclens.db*` and `keybag.enc.json` after vetting a zero-`unsafe` crate with `>= 7`-day release cooldown.
- macOS CI verification job on `dev` pull requests in `.github/workflows/ci.yml` and optional `universal-apple-darwin` build if Intel Mac support is requested.
- Non-blocking hardening notes from Wave 3 security review: lock `state.auth` inside `RollbackKeybagToPassphraseOnDrop::drop`, migrate `macos.rs` single-instance validator from line scanning to the `toml`/`syn` dev-deps, add epoch guard / rollback for `save_settings_to_path_async` during mode switch, extract helpers from `src-tauri/src/commands/onboarding.rs` (`1,083/1,100` LOC) on its next edit, and clean up the 2 pre-existing `#[cfg(not(target_os = "macos"))]` warnings in `crates/soclens-secrets/src/os_auth.rs`.
