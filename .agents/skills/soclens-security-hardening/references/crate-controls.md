# SOCLens Detailed Per-Crate Controls & Arch-Test Invariants

## 1. Secrets, Cryptography & Local Storage (`soclens-secrets`, `src-tauri`)
- **Fail-Closed Master Key:** Never use hardcoded fallback passphrases, default keys, or static literals. Retrieve a random 256-bit key via OS keyring; if unavailable, fail closed and require an explicit user Master Passphrase.
- **KDF & Memory Hygiene:** Explicit Argon2id params (e.g., `m = 131072 KiB`, `t = 4`, `p = 4`); validate/cap untrusted KDF params from files before derivation. Use `AES-256-GCM-SIV` with context-bound AAD, validate `nonce.len() == 12`, derive `key_id` randomly or via domain-separated hash (never raw KEK prefix). Wrap keys/passphrases/plaintext in `zeroize::Zeroizing`.
- **Permissions & Atomic Writes:** `0700` dirs, `0600` files (`vault.enc.json`, `settings.json`, keyfiles, SQLite DBs) via atomic temp-write + rename.
- **No Plaintext Credentials:** `db_backend.json` stores non-secret metadata only (`db_dsn` in encrypted storage/keyring). PAM-hydrated credentials stay strictly in memory with TTL/clear-on-lock. Encrypt sensitive org values in shared Postgres (`admin_controlled_settings`) or store PAM reference paths only.
- **Safe Parsing:** Use direct `.get(...)` map lookups instead of JSON Pointer on untrusted keys; avoid bare `PATH` shell lookups with untrusted args.

## 2. Tauri v2 IPC RBAC, PostgreSQL & Filesystem Containment (`src-tauri`, `soclens-storage`)
- **RBAC & Audit:** Enforce admin/role checks on `upsert_admin_controlled_setting`, `delete_admin_controlled_setting`, `set_kill_switch`, `save_settings` (locked/org policies), `upsert_persona`, `review_knowledge_item`. Back desktop RBAC with Postgres `GRANT`/role separation. Sync Global AI Kill Switch across `AppState`, tray, and policy state. Record redacted `ForensicAuditLog` (`actor`, `target`, `detail`).
- **Identity & Shared Mode:** Keep `app_preferences` local-only. Derive analyst identity from OS/DB session or IdP claims in shared-DB mode; block non-admin deletion/sharing of `system`-owned channels.
- **Postgres TLS & Cleanup:** Enforce `PgSslMode::VerifyFull` (or `Require` for non-loopback) and drop `PgListener` handles cleanly after connection tests.
- **Filesystem Containment:** Canonicalize IPC paths (`scan_sigma_folder`, `export_sigma_bulk`, `import_settings_from_path`), prefer OS picker (`tauri-plugin-dialog`), cap `WalkDir` depth/file size, restrict output filenames to `[A-Za-z0-9_-]+`, and verify canonical `starts_with` containment.
- **Capabilities & CSP:** Minimal `src-tauri/capabilities/*.json` (no shell, no broad fs, no unused opener). Strict CSP in `tauri.conf.json`: `default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; frame-src 'none'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src ipc: http://ipc.localhost`.

## 3. Hardened Outbound HTTP & TLS (`soclens-connectors`, `soclens-ai`, `soclens-secrets`)
- Single centralized `reqwest` (`rustls-tls`) builder enforcing `redirect::Policy::none()`, `TLS_1_2` minimum, `verify_ssl = true` default, HTTPS scheme enforcement (explicit loopback opt-in only), `ca_bundle`/`https_proxy` wiring, explicit timeouts, and bounded streaming line buffers.
- Never attach stored API keys/tokens to an arbitrary `base_url` outside the saved/allowlisted provider origin.
- Validate & percent-encode all interpolated URL path segments (reject `/`, `\`, `..`, `?`, `#`, control chars). Block RFC 1918, loopback, link-local, and CGNAT IPs from external OSINT lookups.

## 4. Query, Sigma & Parser Defenses (`soclens-connectors`, `soclens-sigma`)
- Strip Splunk inline comments (including triple-backtick blocks) before lexical tokenization; enforce read-only SPL allowlist/blocklist plus length and time-window bounds.
- Validate Sigma field names (`^[A-Za-z0-9_.\-]+$`), escape `\` before `"` in S1QL, sanitize all `savedsearches.conf` INI titles/values (strip `\r`, `\n`, `[`, `]`, control chars), cap YAML size & condition AST recursion depth (`<= 64`), and avoid deprecated YAML crates.

## 5. Remediation-Gated Architecture Fitness Invariants (`crates/soclens-arch-tests`)
Activate in `crates/soclens-arch-tests/tests/architecture.rs` as milestones land (never disable passing tests):
1. `zero_hardcoded_fallback_vault_passphrases`
2. `zero_raw_reqwest_client_new`
3. `verify_ssl_defaults_to_true`
4. `zero_plaintext_dsn_persistence`
5. `tauri_capabilities_least_privilege`
6. `zero_host_user_paths_in_tracked_files`
7. `zero_deprecated_yaml_crate_in_workspace`
8. `privileged_ipc_commands_require_rbac_and_audit`
