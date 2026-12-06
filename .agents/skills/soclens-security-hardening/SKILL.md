---
name: soclens-security-hardening
description: Proactive v4.0 Rust + Tauri v2 + React security hardening playbook covering crypto/keyring/zeroize, IPC RBAC & audit logging, hardened outbound HTTP, SPL/Sigma injection defenses, AI safety/redaction, and remediation-gated architecture fitness invariants.
---

# SOCLens v4.0 Security Hardening Playbook

Use this skill when designing, implementing, or hardening security controls across SOCLens's 9 Rust workspace crates, Tauri v2 shell, and React 19 UI.

## 1. Secrets, Cryptography & Local Storage (`soclens-secrets`, `src-tauri`)

- **Fail-Closed Master Key Handling:** Never use hardcoded fallback passphrases, default keys, or static salt/key literals. Derive or retrieve a random 256-bit key exclusively via OS keyring (`keyring` crate across macOS Keychain, Windows Credential Manager/DPAPI, Linux Secret Service); if OS keyring is unavailable, fail closed and require an explicit user Master Passphrase.
- **Strong KDF & Memory Hygiene:**
  - Use explicit **Argon2id** parameters (e.g., `m = 131072 KiB`, `t = 4`, `p = 4`) rather than weak defaults; validate and cap untrusted KDF parameters read from files before executing key derivation (preventing OOM/CPU DoS).
  - Use `AES-256-GCM-SIV` with context-bound AAD, validate `nonce.len() == 12` before slicing, and derive `key_id` randomly or via domain-separated hashing (never from raw KEK prefix bytes).
  - Wrap all keys, passphrases, and plaintext secret buffers in `zeroize::Zeroizing` so sensitive material is scrubbed on drop.
- **Filesystem Permissions & Atomic Writes:** Create secret directories with `0700` and secret/DB files (`vault.enc.json`, `settings.json`, keyfiles, SQLite DBs) with `0600` (or equivalent restrictive Windows ACLs) using atomic write-to-temp + rename.
- **No Plaintext Credentials at Rest or in Shared DB:**
  - Never write plaintext PostgreSQL DSNs or passwords to unencrypted files (`db_backend.json` may store only non-secret backend metadata; keep `db_dsn` strictly in encrypted storage / OS keyring).
  - Keep PAM-hydrated credentials strictly in process memory with TTL/clear-on-lock — never persist PAM tokens to `vault.enc.json` or `settings.json`.
  - Encrypt sensitive org-wide values in shared PostgreSQL (`admin_controlled_settings`) via envelope encryption or store PAM reference paths only.
- **Safe Structured Parsing:** Replace JSON Pointer lookups on untrusted keys with direct `.get(...)` map lookups; avoid invoking external shell utilities via bare `PATH` lookups with untrusted arguments.

## 2. Tauri v2 IPC RBAC, Shared PostgreSQL & Filesystem Containment (`src-tauri`, `soclens-storage`)

- **Fail-Closed Authorization & Audit Logging:**
  - Enforce explicit role/admin verification on every privileged IPC command (`upsert_admin_controlled_setting`, `delete_admin_controlled_setting`, `set_kill_switch`, `save_settings` for locked/org policies, `upsert_persona`, `review_knowledge_item`).
  - Back desktop RBAC with PostgreSQL `GRANT` / role separation (e.g., read-only analyst role on `admin_controlled_settings`, `personas`, and `ai_policy` vs dedicated admin role).
  - Sync Global AI Kill Switch consistently across `AppState`, tray menu, and persistent policy state.
  - Record redacted `ForensicAuditLog` entries (`actor`, `target`, and `detail` all redacted) for every privileged mutation, AI tool call, and Splunk dry-run.
- **Identity & Preference Isolation in Shared Mode:**
  - Keep per-user `app_preferences` strictly local (never overwrite global shared `app_kv_settings` in PostgreSQL).
  - Derive verified analyst identity from OS/DB session identity or IdP claims in shared-DB mode rather than user-editable settings strings, and block non-admin deletion or sharing of `system`-owned channels.
- **PostgreSQL TLS & Resource Hygiene:** Enforce `PgSslMode::VerifyFull` (or `Require` for non-loopback hosts) on PostgreSQL connections and clean up `PgListener` handles cleanly after connection tests.
- **Canonical Filesystem Containment:**
  - Validate and canonicalize all filesystem paths passed over IPC (`scan_sigma_folder`, `export_sigma_bulk`, `import_settings_from_path`); prefer OS-picker-scoped paths (`tauri-plugin-dialog`), cap `WalkDir` depth and file sizes, sanitize output filename components strictly to `[A-Za-z0-9_-]+`, and verify resolved targets stay within canonical output roots (`starts_with`).
- **Tauri Least-Privilege Capabilities & CSP:**
  - Grant only strictly required permissions in `src-tauri/capabilities/*.json`; remove unused plugins (no `shell`, no broad `fs`, no unused `opener`).
  - Enforce strict CSP in `src-tauri/tauri.conf.json`: `default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; frame-src 'none'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src ipc: http://ipc.localhost`.

## 3. Centralized Hardened Outbound HTTP & TLS (`soclens-connectors`, `soclens-ai`, `soclens-secrets`)

- Route **all** outbound HTTP clients (SIEM, EDR, TI, OSINT, LLMs, Copilot, PAM) through one centralized builder enforcing:
  - `redirect::Policy::none()` (preventing custom auth headers like `Authorization`, `X-RFToken`, `X-Vault-Token`, `x-api-key`, `x-goog-api-key` from leaking across 3xx redirects).
  - `min_tls_version(reqwest::tls::Version::TLS_1_2)` (preferring TLS 1.3 via `rustls-tls`) and `verify_ssl = true` by default everywhere (including Splunk).
  - Explicit HTTPS scheme enforcement on remote endpoints (loopback exemption only when explicitly configured), custom `ca_bundle` and `https_proxy` wiring, explicit connect/request timeouts, and bounded streaming line buffers (preventing newline-free OOM DoS).
- **Origin-Bound Credentials & Path Encoding:**
  - Never attach stored API keys/tokens to an arbitrary caller-supplied `base_url` that does not match the saved/allowlisted provider origin.
  - Validate and percent-encode all interpolated URL path segments (rejecting `/`, `\`, `..`, `?`, `#`, control chars).
  - Filter out RFC 1918, loopback, link-local, and CGNAT IP addresses before external OSINT lookups.

## 4. Query, Sigma Compiler & Parser Defenses (`soclens-connectors`, `soclens-sigma`)

- **Read-Only SPL Guard:** Strip Splunk inline comments (including triple-backtick comment blocks) before lexical tokenization; enforce a strict read-only SPL command allowlist (or hardened blocklist covering alerting, scripting, dynamic execution, REST mutation, summary indexing, output writers, and non-allowlisted backtick macros) plus query length and time-window bounds.
- **Sigma Compiler Injection & DoS Defenses:**
  - Validate Sigma field names against strict identifier rules (`^[A-Za-z0-9_.\-]+$`) before SPL/CIM interpolation.
  - Escape `\` before `"` in all S1QL literal and keyword emissions.
  - Sanitize all `savedsearches.conf` INI stanza titles and values (strip `\r`, `\n`, `[`, `]`, control chars across all fields including suppression fields).
  - Enforce maximum YAML document size and condition AST recursion depth (e.g., `<= 64`), migrate off deprecated/unmaintained YAML crates, and add `cargo-fuzz` targets for untrusted YAML/condition/SPL/redactor inputs.

## 5. AI Safety, Redaction & Anti-Leak Hygiene (`soclens-ai`, `soclens-core`)

- Redact outbound user/system prompts unconditionally at both orchestrator entry and provider egress boundaries.
- Maintain PEM block state and token-aware tail windows in `StreamingSecretRedactor` so long tokens (JWTs, OAuth tokens) and multi-line PEM blocks cannot leak across stream boundaries.
- Wrap all untrusted telemetry/tool payloads in explicit structural delimiters; enforce `max_identical_tool_calls` and `max_same_tool_failures`; isolate all local queue/alert/knowledge tools strictly by `tenant_id`.
- Expand `leak_scanner` coverage to scan git diffs, detect host user paths (`/home/<user>/`, `/Users/<user>/`, `C:\Users\<user>\`), and catch `.pem`/`.p12`/`.pfx`/`.env.*` and modern token formats without printing secret prefixes to logs.

## 6. Remediation-Gated Architecture Fitness Invariants (`crates/soclens-arch-tests`)

Activate these additional mechanical tests in `crates/soclens-arch-tests/tests/architecture.rs` as each hardening milestone lands (never disable existing passing tests):

1. `zero_hardcoded_fallback_vault_passphrases`: Assert no production Rust crate contains static fallback passphrase/key literals inside keyring `unwrap_or` / `unwrap_or_else` branches.
2. `zero_raw_reqwest_client_new`: Assert all production crates build HTTP clients via the centralized hardened HTTP factory (banning bare `reqwest::Client::new()` and unhardened `ClientBuilder` defaults without `redirect::Policy::none()`).
3. `verify_ssl_defaults_to_true`: Assert all connector/settings defaults keep TLS certificate verification enabled (`true`) and ban `danger_accept_invalid_certs(true)` outside the single audited opt-in helper.
4. `zero_plaintext_dsn_persistence`: Assert database backend state helpers never serialize `db_dsn` credentials to unencrypted JSON files.
5. `tauri_capabilities_least_privilege`: Assert `src-tauri/capabilities/*.json` contains only allowlisted minimal permissions (forbidding shell execution, unrestricted filesystem scopes, and unused plugins) and `tauri.conf.json` CSP includes `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, and `frame-ancestors 'none'`.
6. `zero_host_user_paths_in_tracked_files`: Assert tracked source and script files contain zero hardcoded developer home paths (`/home/<user>/`, `/Users/<user>/`).
7. `zero_deprecated_yaml_crate_in_workspace`: Assert `Cargo.toml` / `Cargo.lock` uses a maintained YAML parser rather than deprecated unmaintained crates.
8. `privileged_ipc_commands_require_rbac_and_audit`: Assert every admin/policy/persona/knowledge-review/kill-switch Tauri command invokes the RBAC authorization guard and appends a redacted forensic audit log.
