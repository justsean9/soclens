# Changelog

All notable changes to **SOCLens (`soclens`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [4.2.0] - 2026-12-18

### Added
- **Tenant-Isolated Chat History, Anchored Context Compaction & `/compact` (`crates/soclens-storage/`, `crates/soclens-ai/src/compaction.rs`, `src-tauri/`, `ui/`):**
  - Added storage migration v6 introducing `tenant_id` on `chat_messages` and tenant-isolated `chat_context_checkpoints` with deterministic `ORDER BY` tie-breakers and cleanup on channel/thread delete or clear.
  - Added anchored context compaction (automatic at 70% context utilization and manual `/compact [focus]`), preserving IOCs, entities, MITRE IDs, and outer untrusted ledger delimiters.
- **Multi-Turn AI Provider History, Ollama Native Tools/Embeddings & Fleet Routing (`crates/soclens-ai/src/providers/`):**
  - Added multi-turn conversation history across OpenAI-compatible, Anthropic, Gemini, Ollama, and Direct Line (via bounded, redacted prior-context digest).
  - Added Ollama native tool-calling and embedding support, vLLM reasoning/thinking sanitization (`thinking_sanitizer.rs`), keyless loopback OpenAI-compatible support, and `llm_bypass_proxy` fleet routing.
- **Multi-Wave Pivot Investigation Swarm & Continuity (`crates/soclens-ai/src/swarm/`, `src-tauri/src/commands/swarm.rs`, `ui/`):**
  - Added Wave 2 coordinator pivot evaluation, domain tool filtering, and `subId` continuity across Swarm kickoff, planning, and launch (alongside canonical `specs/investigation-swarm.md`).
- **Unified Local LLM Hydration Completion (`src-tauri/src/commands/connectors*.rs`, `studios.rs`, `ui/`):**
  - Surfaced sanitized resolved base URL and detected dialect in the LLM Provider health card detail, rendered the Local LLM short label on the collapsed `ChatModelPopover` pill, and memoized `aiItems` in settings to prevent keystroke-triggered probes.
- **Spec-and-Plan Agent Workflow (`AGENTS.md`, `.agents/`, `specs/`):**
  - Migrated active specs to `specs/`, ignored disposable `.planning/` plans, and added `.agents/skills/` (`plan-feature`, `next-slice`, `parallel-slices`, `finish-plan`) with fail-closed auto-commit guards on non-protected branches.
- **Windows Best-Practices Hardening & Subprocess Elimination (`crates/soclens-core/`, `crates/soclens-secrets/`, `crates/soclens-sigma/`, `src-tauri/`, `ui/`, `crates/soclens-arch-tests/`):**
  - Added cross-platform shared-root path guard (`is_shared_root_path`, covering canonical parent traversal and Windows drive/UNC roots), `rename_with_windows_retry` for transient AV/Defender sharing violations, and native `os_username()` via `whoami` 2.1.3.
  - Added mechanical architecture fitness tests `zero_desktop_runtime_subprocess_spawns` and `no_settings_path_env_override_or_cwd_fallback`, and updated canonical `specs/windows-best-practices.md`.
  - Set `minimumWebview2Version` to `114.0.1823.37` in `src-tauri/tauri.conf.json`, disabled tray menu on left-click, and eliminated redundant `saveStructuredSettings` writes after active-profile `configureDatabaseBackend` saves.

### Fixed & Security
- **Windows Subprocess, Storage Pinning, Path Guards & Async I/O (`crates/soclens-secrets/`, `crates/soclens-sigma/`, `src-tauri/`, `ui/`):**
  - Removed `icacls.exe` and `rundll32.exe` subprocesses and `$BROWSER` shell dispatch; switched Sigma `savedsearches.conf` export to CSPRNG `tempfile::Builder` (`0600` on Unix) + `sync_all` + post-write symlink check + `rename_with_windows_retry` + `dunce::canonicalize`, and routed external browser launches through `opener` 0.9.0 (`default-features = false`) inside `spawn_blocking` with unified `verify_browser_url` (invisible/BiDi checks) and pre-launch auth-epoch re-checks.
  - Removed `SOCLENS_SETTINGS_FILE` / `SOCLENS_SETTINGS_KEY_FILE` env overrides and `"."` / `current_dir()` fallbacks; pinned Windows settings/keyfile storage to `%LOCALAPPDATA%` with bounded fail-closed roaming migration (`FILE_FLAG_OPEN_REPARSE_POINT` on Windows), blocked unlock fail-closed when `settings_load_error` is set without a regular settings file, and surfaced `settings_load_error` on `LockScreen`.
  - Rejected `..` traversal in `ensure_private_dir`, hardened `fs_guard` / `studios` with drive-root-anchored `is_forbidden_windows_path` (NTFS ADS, trailing dots/spaces, device/UNC/drive-relative paths), segment-safe `windows_path_starts_with_ci`, `is_path_contained_in`, and `dunce::canonicalize`, and fixed `is_macos_user_temp_dir` `cfg` gate.
  - Offloaded blocking preference, backend-kind, vault-baseline, and Sigma scan/export I/O via `spawn_blocking`; returned `Result<(), String>` from `store_db_dsn_in_keyring_async` with `Zeroizing`-backed raw and percent-decoded URL password scrubbing; restricted PostgreSQL DSN keyring writes to `OsNative` mode before `swap_storage_at_epoch` with auth-epoch re-checks and rollback shutdown on failure.
- **Consolidated Weekly Dependencies & `rand` 0.10 CSPRNG Migration (`Cargo.toml`, `Cargo.lock`, `.github/workflows/`):**
  - Upgraded `chrono` `0.4.45 -> 0.4.46`, `rand` `0.8.8 -> 0.10.4`, `syn` `2.0.119 -> 3.0.10` (`soclens-arch-tests`), and `taiki-e/install-action` `v2.90.18 -> v2.90.19` (supersedes PR #86).
  - Migrated all `OsRng` callsites in `soclens-secrets`, `soclens-storage`, and `soclens-connectors` to `rand::rngs::SysRng` with `TryCryptoRng` bounds, zeroizing buffers and failing closed on OS entropy errors (with negative regression tests).
- **Lock-Epoch TOCTOU & RBAC Hardening (`src-tauri/src/`):**
  - Enforced `require_unlocked_epoch` / `ensure_still_unlocked_at_epoch` across `update_auth_preferences_inner` (`resolve_vault_master_key_for_write_at_epoch_async`, `commit_auth_preferences_at_epoch`), `drop_elevated_role_inner`, `sync_role_policy_flags_into_rbac_guarded`, `swap_storage_at_epoch_impl`, `configure_database_backend_inner`, `apply_kill_switch_state`, and `commit_profile_candidate` / `apply_profile_runtime_and_sync` (webhooks, Grafana, Salesforce).
  - Moved `require_unlocked_epoch` and `require_admin` ahead of DB/snapshot reads and writes in `save_notification_rules_inner`.
  - Enforced DB-admin `is_sensitive` masking on LLM Provider health cards and `list_ai_models_inner` (scrubbing `configured`, `ok`, `detected_dialect`, and `models` when `rf_llm_provider`/`rf_llm_model` is marked sensitive) and authorized custom base URLs before validation to prevent origin/provider oracles.
  - Enforced internal queue tenant binding in `compact_scope_context`, `build_swarm_prior_context`, `/learn`, and Swarm commands, and redacted error strings returned from Swarm plan/start IPC handlers.
- **Global AI Kill Switch, Cancellation & Bounded Streams (`crates/soclens-ai/`, `src-tauri/`):**
  - Switched `KillSwitchController::set_engaged` to `watch::Sender::send_replace` and gated `wait_engaged()` on `is_engaged()` so disengaging with zero active receivers never leaves the watch channel stuck engaged.
  - Threaded `cancel_token` and `kill_switch.wait_engaged()` with `AbortOnDrop` guards, bounded `mpsc` channels, and byte caps through compaction, Swarm planner/discovery/workers (2 MiB output/thinking cap), `/learn`, `/ioc`, and triage `run_one_shot_llm`; cancelled `swarm_cancel_tokens` on kill-switch engagement.
  - Isolated internal compaction, `/learn`, triage, and Swarm planner calls onto ephemeral Direct Line sessions (`session_key = None`), enforced `validate_provider_gateway_base_url` for Gemini/Anthropic, made untrusted delimiter neutralization case-insensitive in compaction and Direct Line digests, and restored the v4.1.0 cross-provider empty `base_url` branch.
- **UI Redaction Parity, Lock-State Scrubbing & Gate Hygiene (`ui/src/`, `.gitleaks.toml`):**
  - Extracted `ui/src/lib/promptRedaction.ts` matching `soclens-core` redaction patterns (Salesforce session tokens, short/malformed/protocol-relative/empty-user/percent-encoded URI credentials, 10-char Slack tokens, 8-char JWT segments, `!` auth tokens, `security_token`/`auth-key`, and Unicode evasion normalization), masked `/swarm` kickoff and coordinator prompts, and scrubbed `swarmKickoffContext`, `callerRbac`, `chatSkills`, and `statusBanner` on lock/idle auto-lock.
  - Replaced fixed sleep in `studios_entities` entity-pruning test with bounded polling, pinned/enabled `Notify::notified()` before spawn in `r7`, and allowlisted gitignored `docs/api_specs/` in `.gitleaks.toml` (tracking/symlinks remain forbidden by `leak_scanner`).

## [4.1.0] - 2026-12-17

### Added
- **Copilot Studio Direct Line v3.1 Tool-Calling Parity (`crates/soclens-ai/src/providers/directline/`, `docs/COPILOT_STUDIO_AGENT_INSTRUCTIONS.md`):**
  - Modularized the Direct Line provider into `session`, `poller`, `activity_parser`, `stream_filters`, `tool_parser`, and `tool_protocol` with full SOCLens read-only tool-calling parity across Hunt Channels and Queue Triage.
  - Added bounded tool-loop execution, structured tool-call envelope parsing, stream filtering, and adversarial + integration test suites (`directline_tools_tests.rs`, `directline_adversarial_tests.rs`).
- **Unified Local LLM (OpenAI-Compatible & Ollama) Hydration & Discovery (`crates/soclens-ai/src/providers/local_llm.rs`, `crates/soclens-connectors/`, `src-tauri/`, `ui/`):**
  - Unified local/LAN OpenAI-compatible and Ollama provider discovery, dialect probing, native tool capability detection, and Settings/Onboarding/Chat model hydration across workstations.
  - Added gateway base URL validation and unified local LLM streaming dispatch (`stream_local_llm`).
- **Supply-Chain Fitness & Dependency Automation (`crates/soclens-arch-tests/tests/fitness/supply_chain.rs`, `.github/dependabot.yml`, `.github/workflows/dependency-health.yml`):**
  - Consolidated Dependabot into a single weekly multi-ecosystem PR and resolved major dependency upgrades (`dirs` 7.0.0, `lucide-react` 1.87.0, `typescript` 7.0.2, `jsdom` 31.0.1, `@testing-library/jest-dom` 8.0.0, and npm minor/patch updates; supersedes PRs #77–#82 and #84).
  - Added automated supply-chain architecture fitness checks in `soclens-arch-tests`.

## [4.0.2] - 2026-12-16

### Changed
- **Windows Portable Release Packaging (`.github/workflows/build-portable.yml`, `.github/workflows/release.yml`):**
  - Bundled the Windows portable executable (`SOCLens.exe`) inside `SOCLens_4.0.2_windows-x86_64-portable.zip` (matching macOS `.app.zip` packaging) with SHA-256 checksums, Cosign signatures, and SLSA provenance.
- **Coordinated Dependency & Toolchain Upgrades (Combining & Fixing PRs #61–#74):**
  - **Rust Cryptography & Encoding (`Cargo.toml`, `crates/soclens-secrets`, `crates/soclens-storage`, `crates/soclens-connectors`):** Upgraded `aes-gcm` `0.11`, `aes-gcm-siv` `0.12`, `argon2` `0.6`, `hkdf` `0.13`, `sha2` `0.11`, and `base64` `0.23` together with v4.0.1 wire-format Known-Answer Tests (`local_vault`, `role_passwords`, `admin_crypto`).
  - **UI Build, Test & Styling (`ui/package.json`, `ui/vite.config.ts`, `ui/src/index.css`):** Migrated to Tailwind CSS `4.3.5` (`@tailwindcss/vite`, CSS-first `@theme` / `@custom-variant dark`), Vite `8.4.2`, `@vitejs/plugin-react` `6.3.1`, Vitest `5.1.2` + `@vitest/coverage-v8` `5.1.2`, and Radix UI `@radix-ui/react-dialog` `1.3.4` / `@radix-ui/react-tabs` `1.2.4`.
  - **GitHub Actions & Dependabot Grouping (`.github/workflows/`, `.github/dependabot.yml`):** Updated `github/codeql-action/*` (`init`, `analyze`, `upload-sarif`) together to `v4.39.6` (`819595899d1cfe1cc8699600736abce75d59edb3`), updated `taiki-e/install-action` to `v2.90.18` (`ddbdb3c12fbe943b2930a6348dda5ca57d70454f`), and added Dependabot `groups:` for `codeql-action`, RustCrypto, Vitest, Vite, Tailwind CSS, and Radix UI.

### Fixed
- **Sigma Property Fuzz Stability (`crates/soclens-arch-tests/tests/fuzz/sigma.rs`):** Constrained valid-YAML title generation in `proptest_sigma_and_studio_compile_valid_yaml_safely` to contain at least one non-whitespace character and added a negative test for whitespace-only titles.
- **Topbar Portal Mount Ordering (`ui/src/views/chat/HuntHeaderBar.tsx`):** Switched `#topbar-view-slot` portal attachment to `useLayoutEffect` so synchronous lazy-cached renders attach before user clicks.

## [4.0.1] - 2026-12-16

### Added
- **Microsoft Copilot Studio Direct Line v3 (`crates/soclens-ai/src/providers/directline.rs`, `src-tauri/`, `ui/`):**
  - Added native Direct Line v3 REST transport supporting Direct Line secret (`ms_copilot_directline_secret`) and Mobile/Web Token Endpoint (`ms_copilot_token_endpoint`) authentication, custom/regional Direct Line base URLs (`ms_copilot_directline_url`), watermark polling, Adaptive Card text extraction, bounded in-memory session caching with automatic token refresh, and live connection probing (`POST /tokens/generate`).
  - Wired `copilot_directline` cleanly into Dual-Chat (Hunt Channels & Queue Triage), Onboarding Wizard, and Settings UI with fail-closed RBAC (`is_privileged_setting_key`), cross-provider key isolation, SSRF/redirect guards, and error scrubbing.
- **Local/LAN Ollama HTTP & HTTPS Base URL Support (`crates/soclens-connectors/src/http_client/url_guards.rs`, `crates/soclens-ai/`, `src-tauri/`):**
  - Added `validate_ollama_base_url` allowing `http://` and `https://` for local and LAN Ollama endpoints while strictly blocking cloud metadata IPs/hosts, link-local/reserved/obfuscated numeric IPs, embedded credentials, and query/fragment smuggling.

### Fixed
- **CI / Dependabot:** Fixed `.github/dependabot.yml` cooldown schema for `github-actions` and enforced 7-day patch cooldown.

## [4.0.0] - 2026-12-16

### Breaking / Architectural Changes
- **Pure Rust + Tauri v2 + React 19 Native Desktop Architecture (`crates/`, `src-tauri/`, `ui/`):**
  - Replaced the prior Python/FastAPI web server with a zero-webserver, zero-listening-port native desktop application (`soclens-core`, `soclens-guards`, `soclens-storage`, `soclens-sigma`, `soclens-secrets`, `soclens-connectors`, `soclens-ai`, `soclens-arch-tests`, `src-tauri`).
  - Enforced strict Tauri v2 CSP (`default-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`), zero external runtime CDN assets, and least-privilege capabilities.

### Added
- **Unified Langdock Shell & OKLCH Theming Engine (`ui/src/`):**
  - Consolidated navigation into a single `AppSidebar` (`#sidebar-view-slot`) and `40px` `#topbar-view-slot` across **AI Threat Hunt**, **Queue & Closeout**, **Investigation Swarm**, **Knowledge**, **Tools**, and **Settings** (including **Expanded Forensic Logs**).
  - Added an OKLCH theming engine with 18 curated presets, a custom 3-seed studio, and zoom/text-scale controls.
- **Multi-Instance Integrations, Onboarding & Dual-Chat / Swarm Parity (`crates/soclens-connectors`, `crates/soclens-ai`, `crates/soclens-sigma`):**
  - Added multi-instance integration routing and health diagnostics across Splunk Core/ES, SentinelOne, Recorded Future, Grafana/Loki, Slack, Jira, Microsoft Teams, and 16 passive OSINT feeds.
  - Added Browserbase-style Onboarding Wizard, Dual-Chat parity across Hunt Channels and Queue Triage Threads, Multi-Swarm mission rail & live board, native Rust Sigma Studio (SPL/KQL/LogQL/S1QL + CIM `tstats` + `savedsearches.conf`), and tenant-isolated SOC Knowledge Base.

### Security & Supply-Chain Hardening
- **Cryptographic Vault, Fail-Closed RBAC & Global TLS Policy (`crates/soclens-secrets`, `crates/soclens-storage`, `src-tauri/`):**
  - Implemented OS keyring + `Argon2id`/`HKDF-SHA512`/`AES-256-GCM-SIV` local vault, 5 PAM connectors (HashiCorp Vault, 1Password Connect, Bitwarden, Delinea, Akeyless), fail-closed RBAC & rate-limited role elevation, and global `allow_insecure_certs` opt-in policy (defaulting to strict TLS verification `false` and admin-lockable).
  - Enforced streaming secret redaction, read-only SPL/LogQL/PromQL query guards, SSRF-validated outbound HTTP, automated `soclens-arch-tests` fitness gates, CycloneDX SBOM, `SHA256SUMS.txt`, keyless Cosign, GitHub Artifact Attestations, SLSA Level 3 provenance, and Immutable Releases.

## [3.1.0] - 2026-12-02

### Added
- **Pluggable Security Connector & AI Provider Frameworks (`soclens.integrations`, `soclens.ai_providers`, `docs/EXTENDING_CONNECTORS_AND_AI.md`)**:
  - Added `BaseSecurityConnector` and `ConnectorRegistry` (`soclens.connectors` entry points) auto-wiring `SettingSpec` encrypted settings, `ReadOnlyToolSpec` AI tools, Unified Queue `fetch_findings()` ingestion, `GET /api/integrations`, `POST /api/integrations/{id}/action`, and `soclens doctor` diagnostics, with built-in Splunk ES, SentinelOne, Recorded Future, and `template_connector.py` implementations.
  - Added `BaseAIProvider` and `AIProviderRegistry` (`soclens.ai_providers` entry points) supporting custom streaming/tool-calling LLM adapters, plus native **Anthropic Claude (`anthropic`)** `/v1/messages` support (`tool_use`, `tool_result`, extended `thinking` blocks, and live model discovery).
- **Dual-Chat Thinking, Step Progress & Persistence Parity (`soclens.llm_runtime`, `soclens.copilot_runtime`, `soclens.agent.orchestrator`)**:
  - Extended live reasoning/thinking streams, tool step progress, human-readable AI audit logs, and persistence parity across OpenAI, Ollama, Gemini, Anthropic, and Microsoft Copilot in both Free-Form Chat and Queue Triage Chats.
- **Analyst Productivity UX, Diagnostics & Native Windows WebView (`soclens/web/static`, `soclens.cli`, `scripts/native/windows_webview.cs`)**:
  - Added Command Palette (`Cmd+K` / `Ctrl+K`), Keyboard Shortcut Cheat Sheet (`?`), Vim-style Queue Triage navigation (`j`/`k`/`x`/`a`/`t`/`c`/`/`), saved queue filter presets, closeout quick-action chips, `soclens doctor` CLI health diagnostics, `/healthz` readiness endpoint, `scripts/dev.py` developer runner, and a zero-SDK C# native Windows desktop window helper.

### Changed & Modularized
- **4-Entrypoint Package Root & Domain-Driven Architecture (`soclens/`, `soclens/web/`, `tests/test_modular_architecture.py`)**:
  - Enforced a clean 4-entrypoint root (`__init__.py`, `__main__.py`, `cli.py`, `app_entry.py`) with automated AST layer-boundary, canonical-import, and LOC ceiling verification.
  - Organized backend, storage, connector, agent, mock-lab, and web code into focused canonical subpackages (`core_config/`, `platform/`, `ops/`, `storage_repos/`, `events/`, `connectors/`, `copilot_runtime/`, `llm_runtime/`, `agent/` + `agent/audit/` + `agent/learning/` + `agent/tools/`, `knowledge/`, `intel_engines/`, `mock_lab/`, `cli_commands/`, `web/runtime/`, `web/workbenches/`, `web/ai_routes/`, `web/settings_routes/`, `web/admin_routes/`) plus modular frontend CSS/JS namespaces under `soclens/web/static/`.
  - Relocated `launch_postgres_mock_lab.sh` into `scripts/launch_postgres_mock_lab.sh`.

### Security & Performance
- **Cryptographic Hardening, Thinking Redaction & Copilot Socket Abort (`soclens.core_config.crypto`, `soclens.web.security`, `soclens.copilot_runtime`)**:
  - Upgraded settings passphrase KDF to `scrypt` (`N=65536`) and single-pass `scrypt_hkdf` v2 key derivation for admin/user auth, added `SOCLENS_KEYFILE_DIR` container secret-mount isolation, hardened Web UI CSP (`frame-src 'none'`, `worker-src 'self'`), fixed split-token thinking stream secret redaction, and ensured Stop/Kill immediately aborts Copilot Direct Line HTTP/SSE sockets.
- **Incremental Queue Hydration, Splunk ES Speedups & Real-Time Sync (`soclens.connectors.splunk_es`, `soclens.web.runtime`, `soclens.storage_repos`, `soclens.web.sse`)**:
  - Added incremental watermark queue polling, closed/hydrated item skip rules, unchanged-item note carry-forward, KVStore bulk notes + endpoint capability memoization + batched SPL fallback, Splunk rate-limit pacing, `AsyncHTTPPool` (`httpx`), SQLite/AI hunt stall elimination, progressive virtual table rendering, 1080p CSS layout/scroll fixes, protected SSE control-plane events (`kill_switch`, `auth_state`, `settings_updated`), and PostgreSQL `GIN` full-text indexes + `LISTEN/NOTIFY` push wakeups (`SCHEMA_VERSION = 2`).

## [3.0.4] - 2026-11-30

### Added
- **Windows `--onedir` Portable ZIP Packaging (`scripts/build_device_apps.py`, `.github/workflows/release.yml`)**:
  - Switched `win_amd64` desktop app packaging to deterministic `--onedir` ZIP archives (`soclens-v3.0.4-app-win_amd64.zip` containing `SOCLens/SOCLens.exe` and `README.txt`) to avoid `%TEMP%` self-extraction SmartScreen/AV false positives.
- **Microsoft Entra ID Copilot Auth, Live Progress & Persistent AI Run Tracking (`soclens.copilot`, `soclens.web`, #35)**:
  - Added MSAL Entra ID authentication (`entra_interactive`, `entra_device_code`, `entra_client_credentials`, `pac_cli`, `az_cli`, `token`) with encrypted token cache support and enterprise M365 Copilot integration.
  - Persisted active AI run tracking across reconnects/tabs with live Copilot progress, dual-chat running banners, and separated thinking traces from final replies without premature Direct Line completion.
- **Individual Setting Resets & Alert Current-State Caching (`soclens.web`, `soclens.alert_cache`, `soclens.cli`)**:
  - Added per-setting, per-API-key, per-field, and per-section reset endpoints and Web UI/CLI controls.
  - Cached alert current-state & note synchronization across Splunk ES, SentinelOne, and Recorded Future.

### Fixed
- **Multi-Profile AI Isolation, Session Identity Scoping & Queue Triage Retention (`soclens.storage`, `soclens.web`, `soclens.event_tracker`)**:
  - Scoped `alert_snapshots` (`PK(profile_name, source)`), `queue_item_chats` (`PK(profile_name, chat_id, event_key)`), `event_ai_panels`, `audit_logs`, `chat_live_states`, `freeform_threads`, `ai_runs`, and `get_live_sync_watermark` by active settings profile, with idempotent SQLite/PostgreSQL/MySQL schema migrations and isolated non-`default` file caches under `.soclens_cache/profiles/`.
  - Isolated per-session analyst identity (`_REQUEST_USER_SESSION` `ContextVar` + worker `copy_context().run`), synced live profile switches via SSE (`settings_updated` / `profile_switched`) across both Free-Form and Queue Triage chats, returned full panel metadata and persisted `chats` in `/api/queue/detail`, and added per-item mutation-epoch guards (`panelMutationEpochByKey`) so slow refreshes cannot clobber in-progress or completed triage results.
- **SentinelOne Multi-Instance Routing, Per-Chat Isolation & Secret Manager Catalogs**:
  - Preserved multi-instance routing and affected-count verification on SentinelOne closeouts, enforced strict per-chat panel isolation, and repaired Secret Manager provider dropdowns, catalog refs, and vault-hydrated token retention.

## [3.0.3] - 2026-11-30

### Changed
- **Temporarily Disabled CI Swift CodeQL & macOS `.dmg` Release Builds (`.github/workflows/codeql.yml`, `.github/workflows/release.yml`, `scripts/build_release_bundles.py`)**:
  - Removed `swift` / `macos-latest` from the CodeQL matrix and `macosx_arm64` `.dmg` packaging from `release.yml` so PRs and releases complete on `ubuntu-latest` and `windows-latest` without `macos-latest` runner queue failures or delays.
  - macOS Apple Silicon remains supported via the `soclens-v3.0.3-offline-macosx_arm64.zip` offline wheelhouse bundle and local `scripts/build_device_apps.py` builds.

### Fixed
- **1080p UI Scaling, Scaled-DPI Responsiveness & Settings Dropdown Expansion (#30)**:
  - Fixed collapsible API key and provider sections (`.settings-dropdown`) collapsing inside flex scroll containers (`#settingsContentScroll`), ensuring full vertical expansion across `1920x1080`, `1536x864` (125% DPI), `1440x900`, `1280x720` (150% DPI), and `1024x768`.
  - Added responsive `@media` rules so topbar navigation tabs, inspector tabs, split panes, filter bars, and Admin Workbench tables fit cleanly without horizontal clipping or vertical crowding on 1080p and scaled screens.
  - Fixed User Settings <-> Admin Settings state sync (`activeCat` fallback and stale DOM cleanup) and Watchlists error/subtab render guards in `soclens.web.static`.
- **Global Insecure SSL Propagation Across All Connectors & AI (`soclens.config`, `soclens.llm`, `soclens.web`)**:
  - Propagated `-k` / `--insecure` (`SOCLENS_INSECURE_SSL`) and `rf_llm_verify_ssl` consistently across Recorded Future, Splunk/ES, SentinelOne, OSINT feeds, secret managers, brand logo sync, and AI/LLM HTTP clients.

## [3.0.2] - 2026-11-30

### Performance
- **Eliminated Remote PostgreSQL RTT Stalls & Lock Contention (`soclens.storage`)**:
  - Released `StorageManager._lock` around non-SQLite database transactions so concurrent UI reads (PAM unlock, `/api/status`, chat presence, dashboard) no longer stall behind background writes on high-latency WAN/Tailscale links.
  - Replaced per-row N+1 loops with batched multi-row `ON CONFLICT` upserts across `upsert_alerts_snapshot`, `upsert_ioc_sighting`, `append_audit_entries`, `push_admin_controlled_settings`, and `upsert_live_chat_state`.
  - Consolidated multi-session readers (status, user profile bundle, cluster status, fast-poll peer lookup), skipped redundant snapshot rewrites when delta refreshes return zero updates while still advancing sync lease timestamps, and avoided blocking unlock modal close on a redundant `/api/status` fetch.
- **Eliminated Queue DB Stalls & N+1 Lookups (`soclens.web`, `soclens.storage`)**:
  - Added batched `event_ai_panels_map` lookup, single-session `get_queue_alias_bundle`, metadata-first snapshot version checks, idle-aware pre-ping on remote DB connections, and skipped redundant 800-row `alerts_history` scans when SentinelOne sites already resolve.
  - Parallelized multi-source queue loads and background notes hydration.

### Added
- **Progressive Live-Load Event Queue (`POST`/`GET /api/queue/live-refresh`, `GET /api/queue?cached_only=1`)**:
  - Queue refreshes now return cached events immediately and run progressive reverse-chronological loading in the background: streaming newest alerts first (`delta` / `last_24h` across sources in parallel) before backfilling older time windows, coalescing `covered_ranges`, and pushing live SSE updates into the Web UI as batches land.

## [3.0.1] - 2026-11-29

### Security & Release Engineering
- **Keyless Code Signing & SLSA Level 3 Provenance (`.github/workflows/release.yml`, `scripts/build_release_bundles.py`)**:
  - Added SLSA Level 3 provenance generation via `slsa-framework/slsa-github-generator` (`generator_generic_slsa3.yml@v2.1.0`), attaching `soclens-v3.0.1-provenance.intoto.jsonl` alongside Sigstore Cosign `*.sigstore.json` bundles and GitHub Artifact Attestations (`actions/attest-build-provenance`) to satisfy OpenSSF Scorecard **Signed-Releases** (`10/10`).
  - Added keyless OIDC Cosign container image signing (`cosign sign`) and registry-pushed SLSA build provenance attestation for `ghcr.io/justsean9/soclens` in `publish-container`.
  - Documented `cosign`, `slsa-verifier`, and `gh attestation verify` verification commands in release notes and `SECURITY.md`.
- **Supply-Chain Hardening & Build Fixes**:
  - Hash-pinned all `pip` / `uv pip` installs across CI, release workflows, `Dockerfile`, and offline installers (`--require-hashes` + `--no-deps`, achieving Scorecard `Pinned-Dependencies` `10/10`).
  - Fixed offline release bundle staging (`_stage_git_head`) to overlay untracked `wheelhouse/*.whl` and refreshed manifests (`WHEELHOUSE_MANIFEST.json`, `requirements.txt`, `requirements-hashes.txt`) synced with `pysigma==2.1.2`.
  - Uploaded multi-language CodeQL SARIF results atomically after matrix completion.

## [3.0.0] - 2026-11-29

### Breaking / Architectural Changes
- **Standalone 6-View Web UI & Compiled Native Desktop Apps (`soclens/web/`, `soclens/app_entry.py`, `scripts/build_device_apps.py`)**:
  - Removed the previous Textual/Rich TUI in favor of the standalone, zero-CDN 6-view Web UI (**AI Threat Hunt** `Alt+1`, **Unified Queue & Closeout** `Alt+2`, **User Settings** `Alt+3`, **Admin Workbench** `Alt+4`, **Expanded Logs & Forensic Audit** `Alt+5`, and **SOC Knowledge Base** `Alt+6`) with **32 WCAG AA themes** (including 6 retro themes) and multi-window `BroadcastChannel` sync.
  - Added portable single-file compiled desktop & CLI executables (`scripts/build_device_apps.py`) with bundled Python runtime for **Windows x64** (`soclens-v3.0.0-app-win_amd64.exe`), **Linux x64** (`soclens-v3.0.0-app-linux_x86_64` with bundled GTK3/WebKitGTK launcher), and **macOS Apple Silicon** (`soclens-v3.0.0-app-macosx_arm64.dmg` containing `SOCLens.app`), plus an always-on headless background scanner container (`Dockerfile` -> `ghcr.io/justsean9/soclens`, defaulting to `soclens web --headless-backend --no-browser`).
- **GNU Affero General Public License v3.0 (`AGPL-3.0-only`, `LICENSE`, `NOTICE`)**:
  - Adopted `AGPL-3.0-only` across source, offline bundles, container metadata, and compiled packages, and moved `wheelhouse/*.whl` builds out of git history into reproducible CI / `scripts/build_wheelhouse.py` generation with Cosign & SLSA provenance signing.

### Added
- **Per-Tenant SOC Knowledge Base, Cross-Tenant Isolation & Environment Map (`soclens.agent_learning`, `soclens.knowledge_ai`, `soclens.web.api_ai`)**:
  - Added **Per-Tenant Knowledge Overview** KPIs (`Tenants`, `Mapped %`, `Global`, `Unmapped`, `Pending`), interactive tenant filter cards, one-click **Map All to Tenants**, **Tab 5: Env Map (Splunk, S1 & Tenants)**, pure factual AI takeaway synthesis (`synthesize_takeaway_lesson`), non-alert `Pending` staging, and strict cross-tenant AI retrieval isolation.
  - Locked Self-Learning Mode, Auto-Learn Splunk/S1 toggles, configurable `env_tenant_fields`, and environment scans behind Admin Mode, and added cooperative **Global AI Kill Switch (`F12`)** abort for in-flight environment scans plus full Knowledge Base reset.
- **DB-Derived Pseudonymized Mock RF & SentinelOne API Lab (`soclens.mock_api`, `soclens.web.api_mock`, `launch_postgres_mock_lab.sh`)**:
  - Added one-command PostgreSQL + pseudonymized mock Recorded Future & SentinelOne HTTP API lab (`Admin Tab 7` and `soclens mock-api`) with AES-256-GCM encrypted mock config storage and strict AI/DB real-data isolation.
- **Unified Queue Closeout, Personal Credentials & Factual Note Grounding (`soclens.web`, `soclens.note_utils`, `soclens.agent_orchestrator`)**:
  - Added top-right Force Refresh button, global keyboard shortcuts, multi-day alert cache, personal credential unlock modal with strict dual-scope token isolation (no global fallback for analyst write actions), deduplicated closeout/platform notes mapped directly to SOCLens user identities, and strict Option A factual note grounding + full multi-tool investigation support for Detailed Reports across both Free-Form Chat and Queue Triage Chats.

### Security & Verification
- Updated `SECURITY.md` for v3.0.0, hardened URL host checks and sensitive-data logging/storage across `soclens.mock_api` and `soclens.cli`, added explicit multi-language **CodeQL** workflow (`.github/workflows/codeql.yml` covering Python, JS/TS, Actions, C/C++, and Swift), refreshed v3.0.0 screenshots (`docs/screenshots/`), and verified the 78-wheel multi-platform offline `wheelhouse/`.

## [2.3.2] - 2026-11-25

### Fixed
- **Multi-Turn Copilot Studio Direct Line Conversations (`soclens.copilot`, `soclens.llm`, `soclens.tui.screens.llm`)**:
  - Persisted Direct Line `conversation_token` and `watermark` per chat window in `LocalLLMPane` and reused them across turns (falling back to the Direct Line Secret directly when resuming an existing conversation without a cached token instead of generating an unrelated new-conversation token), fixing failures after the first chat turn.

## [2.3.1] - 2026-11-25

### Added
- **Native Copilot Studio Direct-to-Engine (`copilot_studio`) `POST` + SSE Transport (`soclens.copilot`, `soclens.llm`, `soclens.tui.screens.llm`)**:
  - Added native `CopilotStudioD2ETransport` for Copilot Studio Native/Mobile App Connection String URLs (`https://<env>.environment.api.powerplatform.com/copilotstudio/.../bots/<schema>/conversations?api-version=...`), using `POST` + `Accept: text/event-stream` SSE streaming and automatic Power Platform token resolution (`az account get-access-token --resource https://api.powerplatform.com` via `az_cli`, or direct Bearer token — zero Entra ID App Registration required).
  - Automatically routes `/copilotstudio/.../conversations` URLs to `CopilotStudioD2ETransport` even when `copilot_directline` is selected, fixing `HTTP 404: does not match any known API routes`.

## [2.3.0] - 2026-11-25

### Added
- **Microsoft Enterprise Copilot Chat, Copilot Studio & Security Copilot Integration (`soclens.copilot`, `soclens.llm`, `soclens llm`)**:
  - Added token-first transports requiring **no Entra ID App Registration**, supporting **Enterprise M365 Copilot Chat** (`m365_copilot` via Microsoft Graph Beta `/copilot/conversations`, `/chat`, and `/chatOverStream` SSE streaming with direct Bearer token or automatic `az_cli` token refresh), **Copilot Studio custom agents** (`copilot_directline` via Mobile/Web Channel Token Endpoint or Direct Line v3 secret with watermark polling and Adaptive Card/citation rendering), and **Microsoft Security Copilot** (`security_copilot` via Graph Beta `workspaces/{id}/sessions` → `prompts` → `evaluations`).
  - Added named multi-agent preset configuration (`ms_copilot_agents_json` / `SOCLENS_MS_COPILOT_AGENTS`), PAM/Vault secret hydration support for `ms_copilot_bearer_token`, `ms_copilot_token_endpoint`, and `ms_copilot_directline_secret`, and CLI support for `--provider m365_copilot|copilot_directline|security_copilot`, `--agent`, `--conversation-id`, and `soclens llm agents`.
- **Multi-Window Concurrent AI Chat Tabs in the TUI (`soclens.tui.screens.llm`, `F7`)**:
  - Upgraded the AI Analyst pane with a **Multi-Chat Session Bar** (`+ New Chat`, `Close Chat`, session switcher) where each chat window maintains independent provider, agent/model, server-side `conversation_id`, scrollback transcript, attached Splunk/S1/RF pivot context, and background worker — enabling concurrent chats with multiple Copilot agents and local LLMs simultaneously.
- **Microsoft Copilot & Offline Install KB Guide (`docs/MICROSOFT_COPILOT_GUIDE.md`)**:
  - Added comprehensive documentation covering licensing/cost selection, obtaining Graph/Copilot tokens without Entra ID App Registration (Azure CLI `az_cli`, Graph Explorer, Azure PowerShell, Copilot Studio Token Endpoint), multi-agent JSON setup, Security Copilot readiness, PAM/Vault storage, air-gapped offline installation, and troubleshooting.

### Removed
- Removed retired `docs/ignore/SOCLENS_MEGA_PROMPT.md`.

## [2.2.0] - 2026-11-25

### Added
- **Akeyless Vault Secret Manager / PAM Provider (`soclens.secret_stores.akeyless`)**:
  - Native `ConfiguredSession()` integration for Akeyless SaaS and self-hosted Gateway supporting `access_key` and `token` authentication modes, static/dynamic/rotated secrets, path-prefix catalog discovery, and Settings UI / dynamic vault dropdown support with zero new runtime dependencies.
- **24-Hour Local Alert Cache, Background Preloading & Human-Readable Inspectors (`soclens.alert_cache`, `soclens.tui`)**:
  - Local 24-hour alert caching and background preloading for Recorded Future alerts, full Playbook Alert details and cached screenshot images, SentinelOne MDR alert defaults, full-line row hover tooltip popups across `DoubleClickDataTable` tables, and structured table formatting for SentinelOne `mitigationStatus` action lists.
- **Global Text Selection Highlighting, Clickable Structured Fields & Right-Click RF/Splunk Search Pivot (`soclens.tui.pivot`, `soclens.tui.screens.base`)**:
  - Added `SelectableRichLog` across all 13 TUI dashboards with high-contrast word-accurate gold selection highlights, clickable cyan/blue structured field search buttons, streamlined right-click menus restricted to Recorded Future and Splunk (`index=* "KEYWORD"`) searches, and transparent/translucent modal overlays that preserve background visibility.
- **Threat Research Search-to-Initial-Thoughts Banner & Opt-in ASCII Art (`soclens.tui.research_art`)**:
  - Live Threat Research status banner that stays hidden while idle, displays search progress (`SCANNING...`) transitioning into initial threat verdict and top RF/OSINT signals, and auto-hides after 10 seconds — with ASCII art disabled by default and optionally unlockable via Settings (`soclens_ascii_art_enabled` / `SOCLENS_ASCII_ART`).

### Fixed
- **SentinelOne Full Cursor Pagination & Newest-First Default Sorting (`soclens.sentinelone`)**:
  - Traversed all cursor pages (`MAX_PAGE_SIZE=100`) with cycle and null guards and default newest-first sorting across API and client fallback.
- **TUI Text Selection & Bottom-Panel Highlighting**:
  - Fixed character offset mapping (`Strip.apply_offsets`) and cell-accurate selection highlighting so only selected words highlight cleanly across all panels.
- **CI & README Hygiene**:
  - Disabled automatic GitHub CI workflow triggers on push/PR (retaining tag-triggered releases) and removed the CI status badge from `README.md`.

## [2.1.0] - 2026-11-25

### Added
- **Unified Recorded Future + 16 Free Passive OSINT Feeds (`soclens.osint`, `soclens.research`, `soclens research osint`)**:
  - Integrated 16 passive, zero-extra-dependency free OSINT modules (18 live feeds) alongside Recorded Future in a single pane of glass across both the **Research** TUI tab (`7`) and CLI:
    - **13 zero-key public feeds**: WHOIS/RDAP (with Newly Registered Domain `<= 30d` alerting), DNS-over-HTTPS (DNS/SPF/DMARC/DNSSEC/PTR), ipwho.is GeoIP, RIPEstat BGP/ASN, Shodan InternetDB, crt.sh Certificate Transparency logs, URLScan.io, SANS DShield, Wayback Machine CDX, AlienVault OTX, GreyNoise Community, CIRCL NSRL Hashlookup, and MITRE CVE + FIRST EPSS + CISA KEV.
    - **3 optional free-tier API key integrations** configurable in **Settings** (`OSINT Free API Keys`): VirusTotal v3, AbuseIPDB v2, and abuse.ch (ThreatFox, URLhaus, MalwareBazaar).
  - Added automatic domain/URL → resolved public hosting IP chaining, Unified Verdict synthesis, Source Coverage badge strip, `OSINTSourcesModal` (`s`), `RF + OSINT` / `OSINT Only` / `RF Only` mode selector, and standalone `soclens research osint` CLI (works even without an RF API token).
- **Encrypted `settings.json` at Rest with AES-256-GCM & Hybrid Keystore (`soclens.settings_crypto`)**:
  - Added authenticated AES-256-GCM encryption (schema v2) for per-user `settings.json` with two key-management modes:
    - `os_keystore` (default, auto-unlock): Windows DPAPI (`CryptProtectData`), macOS Keychain (`/usr/bin/security`), and Linux Secret Service (`secret-tool`) with automatic `0600` keyfile fallback on headless servers/containers.
    - `passphrase` (Master Passphrase): Scrypt KDF (RFC 7914) wrapping a per-file random 256-bit DEK with zero key material stored on disk, supporting interactive TUI unlock modals, CLI prompts, and non-interactive `SOCLENS_SETTINGS_PASSPHRASE` / `SOCLENS_SETTINGS_PASSPHRASE_FILE`.
  - Added CLI encryption management commands, TUI **Settings** encryption controls and unlock modal, updated `SECURITY.md`, and bundled verified offline `cryptography`, `cffi`, and `pycparser` wheels across Python 3.12–3.14 for Windows, Linux, and macOS (75 verified offline wheels total).
- **TUI Screenshots & Headless Screenshot Generator (`scripts/generate_screenshots.py`, `docs/screenshots/`)**:
  - Added SVG screenshots for Threat Research, RF Intel & Alerts, Splunk ES, SentinelOne, Sigma Rules, Local LLM Copilot, and the Admin Dashboard in `README.md`, along with a reproducible headless screenshot generator using sanitized demo data.

### Fixed
- **ProxySG / Edge SWG Compatibility & Proxy 403 Diagnostics (`soclens.client`, `soclens.osint`)**:
  - Appended a ProxySG-safe trailing `/` to Recorded Future Connect v2 domain (`/v2/domain/{id}/`), company-by-domain (`/v2/company/by_domain/{domain}/`), and file/TLD-extension URL and Entity Match lookups (`/v2/url/.../`, `/entity-match/entity/.../`) so Broadcom/Symantec ProxySG does not misclassify `.com`/`.exe`/`.bat`/`.sh` paths as executable downloads (`HTTP 403`).
  - Normalized user-supplied trailing slashes on domain inputs so they are never double-slashed or percent-encoded as `%2F`.
  - Added HTML/ProxySG `403` detection in `classify_403_permission` (`proxy_blocked`) and `OSINTClient._request_json` to clearly distinguish proxy policy blocks from upstream API authentication errors.

## [2.0.0] - 2026-11-25

### Breaking / Behavioral Changes
- **Rebrand to SOCLens (`soclens`)**: Renamed the Python package (`soclens`), CLI (`soclens`), PowerShell launcher (`soclens.ps1`), automation scripts (`scripts/soclens-brand-sync*`), configuration directory, and environment variables (`SOCLENS_*`), removing prior root helper scripts (`main.py`, `bundle.py`, `manage_env.py`, `manage.sh`, `manage.fish`, `scripts/spawn_splunk.*`), `RF.md`, and stale pre-rebrand `bundles/v2.0.0/` archives.
- **User vs. Admin TUI Views (`F2` / `--view` / `--admin`)**: `soclens tui` now defaults to **User View**, displaying the 8 day-to-day analyst & per-user tabs (**RF Intel & Alerts** `4`, **Research** `7` initial tab, **Logs** `8`, **SentinelOne** `9`, **Local LLM** `F7`, **Splunk Search** `F8`, **Splunk ES** `F9`, and **Settings** `0`/`F10`) while hiding admin/configuration tabs (**Dashboard & Diagnostics** `1`, **Watchlists** `2`, **Brand Logos** `3`, **Sigma Rules** `5`, **Splunk & Bundle** `6`) and admin/destructive mutations until toggled via `F2`, the top selector bar, `--view admin` / `--admin`, or `SOCLENS_UI_VIEW=admin` (automatically enabled when specifying an admin `initial_tab`).

### Added
- **Pluggable Secret Manager / PAM Integration & Dynamic TUI Dropdowns (`soclens.secret_stores`, `soclens secrets`)**:
  - Cross-platform `ConfiguredSession()` integrations for **Thycotic / Delinea Secret Server** (password, Delinea Platform client credentials, and token auth with proactive refresh & `401` retry), **HashiCorp Vault KV v2** (Token & AppRole auth), **1Password Connect Server**, and **Bitwarden (`bw serve`)** with zero new third-party runtime dependencies.
  - Strictly persists only `vault_secret_map` references to `settings.json` (`0600`), hydrating secret values in memory via `set_session_overrides(...)` while preserving environment-variable precedence and supporting `rf_llm_api_key`.
  - Added **Secret Manager (PAM / Vault)** (`cat-secrets`) in **Settings** (`0`/`F10`), dynamic `Input <-> Select` vault reference dropdown switching across RF, Splunk, and SentinelOne credential fields, non-blocking TUI startup hydration, `--no-secret-store`, and `soclens secrets` CLI (`test`, `list`, `fields`, `map`, `unmap`, `pull`).
- **Splunk ES 8.6 Mission Control Workbench & Custom Tenant Fields (`soclens.splunk_es`, `F9`)**:
  - Hybrid Mission Control v2 REST primary (`/servicesNS/nobody/missioncontrol/public/v2/...`) with automatic Splunk ES 7.x SPL / `/services/notable_update` fallback, preset and user-saved queue views, item-type pills, timeframe/auto-refresh controls, toggleable summary strip, multi-select bulk triage, 6-tab Finding Inspector (`Overview | Metadata & Custom | Src / Dest | RF Enrichment | Notes & History | Raw JSON`), Markdown notes with optional RF dual-posting, Adaptive Response invocations/dispatch, and Investigations.
  - First-class configurable tenant extraction (`splunk_es_tenant_field`, defaulting to `tenant_id` with configurable aliases), `Group by Tenant` queue rollup, `conf-incident_review` / `conf-log_review` `event_attributes` custom-field auto-discovery, `Custom / Org Fields` Inspector panel, and `splunk_es_custom_fields` pinning/create support.
- **SentinelOne Multi-Site Tier Grouping, Tenant Admin & Exclusion Cloning (`soclens.sentinelone`, `soclens s1`, `9`)**:
  - Added `Global -> Account -> Site -> Group` hierarchy, configurable case-insensitive `s1_tier_rules` (`MDR-*`, `MSSP-*`, `Other`), Tier Filter Pills, searchable multi-site selector, 4 alert grouping modes (`Flat Alert Stream`, `Service Tier`, `Site`, `Tier + File Hash (SHA1)`), and Cloud/STAR alerts.
  - Expanded `SentinelOne` (`9`) across 5 sub-workbenches (`Alerts & Threats`, `Sites Admin`, `Users & RBAC Admin`, `Exclusions & Site-to-Site Cloning`, `Agents & Blocklist`) read-only in User View and strictly gated behind Admin View (`F2`/`--admin`), `ConfirmActionModal` / exact site-name confirmation, `--yes` / `SOCLENS_AUTO_APPROVE`, and `--dry-run`, with `limit <= 100` cursor pagination, `429` backoff, non-empty mutation `filter` guardrails, `<= 15` req/s exclusion cloning with dry-run diff preview, and matching `soclens s1` CLI commands.
- **Cross-Workbench Pivot Bus & Local LLM Copilot (`soclens.tui.pivot`, `soclens.llm`, `F7`)**:
  - Added `s1_site_tenant_map` and regex tier-capture tenant mapping, auto-run scoped read-only pivots (`F9 <-> 9`, `4`, `7`), safe `F8` SPL pre-fill (`auto_run=True` only on `orig_sid`), and bundled `[ES + Tenant + S1 + RF]` attack-chain & closing-note context attached directly into **Local LLM** (`F7`).
- **Per-User Settings UI Tab & CLI (`soclens.settings`, `soclens settings`, `0` / `F10`)**:
  - Cross-platform per-user settings persistence (`settings.json` with `0600` POSIX permissions), named profiles (`default`, `prod`, `lab`, etc.), secret masking, `soclens settings import-env` / `set` / `unset` / `use` / `reset`, and live in-TUI credential/configuration reload across RF Core, Sandbox, ASI, PFI, RiskRecon, Splunk, SentinelOne, and proxy/SSL settings.
- **Splunk Enterprise Search, Splunk ES & Automated RF Enrichment (`soclens.splunk`, `soclens.splunk_es`, `soclens.splunk_rf_enrichment`)**:
  - **Splunk Search** workbench tab (`F8`) and `soclens splunk search/indexes/saved-searches/dispatch` CLI with paginated results, saved-search browser, and **Recorded Future IOC Enrichment** pivot.
  - Automated RF entity/IP/domain/hash/URL enrichment (`soclens splunk es enrich` + **Enrich Selected / All** & **Post RF Comment**).
- **Local LLM Workbench (`soclens.llm`, `soclens llm`, `F7`)**:
  - Native Ollama and OpenAI-compatible REST integration (`RF_LLM_PROVIDER`, `RF_LLM_BASE_URL`, `RF_LLM_MODEL`) with SOC prompt templates, interactive **Local LLM** chat tab (`F7`), and one-click **Explain with Local LLM** pivots from Sigma Rules and RF Intel alerts.
- **Sigma Detection Pipeline, Custom Index Maps & Table Fields (`soclens.sigma`, `5`)**:
  - Configurable pySigma processing pipelines (`splunk_windows`, `splunk_windows_sysmon`, `splunk_cim`, `none`, or `--pipeline-file`), per-logsource index mapping (`--index-map`), custom appended/mapped `| table` & `alert.suppress.fields`, field renames (`--field-map`), `--convert-file` offline conversion, and expandable UI controls in **Sigma Rules**.
- **Cross-Platform Clipboard & Selectable Copyable View (`soclens.tui.clipboard`, `CopyTextModal`)**:
  - Unified clipboard copy across Windows (`clip.exe` + PowerShell UTF-8), macOS (`pbcopy`), Linux (`wl-copy` / `xclip` / `xsel`), and SSH/OSC 52 terminals, plus copy toolbars (`Copy SPL` `c`, `Copy Stanza` `y`, `Copy YAML`, `Copyable View` `v`) across Sigma, RF Intel, Research, Watchlists, Brand Logos, Splunk & Bundle, and Logs.
- **Alerts & Playbook Auto-Enrichment (`soclens.tui.screens.rf_intel`)**:
  - Automatic SOAR/Connect enrichment and severity-sorted triage presentation across Classic Alerts, Playbook Alerts, and Cases.
- **Watchlists Drilldown & Company Entity ID Resolution (`soclens.tui.screens.watchlists`, `soclens.client`)**:
  - Full-width searchable Watchlists browse (`name` + `type`) -> Entity drilldown (`F4` Copy List ID, `Esc`/`Backspace` navigation) and ID-based removal support for non-auto-resolved Recorded Future entities (`Company` etc.).
- **Brand Logos Multi-Column Sorting & Issue Dashboards (`soclens.logos`, `soclens watchlist brand-issues`)**:
  - Interactive sorting (`F6`), right-click domain-scoped sync/validate actions, and dedicated issue filters (`missing_hashes`, `silent_zero_hashes`, `domain_errors`, `image_errors`, `failing_grace`, `duplicate_hashes`).
- **Display Timezone Selection (`soclens.timezone`, `F3`)**:
  - Consistent timestamp formatting across TUI panes with `F3` / `TimezoneModal` selector, `--timezone`, and `SOCLENS_TZ`.
- **Windows-Safe Image Rendering & Native OS Viewer Default (`soclens.tui.image_render`, `--os-image-viewer`)**:
  - Automatic Kitty TGP suppression on Windows / Windows Terminal in favor of true-color half-blocks, right-click screenshot preview actions (`o`), and persistent `OS Image Viewer` default toggle.

### Fixed & Security
- Stabilized lazy-mounted TUI worker races (`watchlists.py` `WorkerCancelled` sequence gating and `rf_intel.py` initial auto-enrichment) and added a 4-tier + Tier 5 offline E2E regression suite.
- Added `settings.json`, `.soclens_settings.json`, and `.soclens_tui_settings.json` to both `soclens.bundler.EXCLUDED_FILE_NAMES` and `scripts/build_release_bundles.py` `FORBIDDEN_EXACT_NAMES`.

## [1.0.2] - 2026-11-24

### Added & Fixed
- **Insecure SSL & Custom CA Bundle Support for Internal / Corporate Proxies**:
  - Added unified SSL configuration in `soclens.config` (`get_rf_verify_ssl`, `parse_ssl_verify`, `suppress_insecure_ssl_warnings`, `format_ssl_verify_status`, and `get_proxy_summary` with credential masking) supporting `RF_VERIFY_SSL`, `RF_INSECURE_SSL`, `SOCLENS_INSECURE_SSL`, and `RF_CA_BUNDLE` (while preserving `REQUESTS_CA_BUNDLE` / `CURL_CA_BUNDLE`).
  - Added global and subcommand-level CLI flags `-k` / `--insecure` / `--no-verify-ssl` and `--ca-bundle <PATH>` across `tui`, `watchlist`, `rf`, `research`, `sigma`, and `validate`.
  - Updated `RecordedFutureClient`, `ExtractorConfig`, `brand_sync`, and `watchlist` to honor insecure SSL / custom CA overrides and fail fast on `SSLError` with clear proxy troubleshooting guidance logged to `logs/rf_api_errors.jsonl`.
  - Added live **Insecure SSL: OFF/ON** toggle button, context-menu action, subtitle status, and masked proxy diagnostics in the TUI **Dashboard & Diagnostics** tab (`soclens tui`).
  - Added `-Insecure` and `-CaBundle` parameters to `scripts/soclens-brand-sync.ps1` and `-k` / `--insecure` / `--ca-bundle` support to `scripts/build_wheelhouse.py`.

## [1.0.1] - 2026-11-24

### Fixed & Changed
- **Windows PowerShell Launchers (`soclens.ps1`, `install_offline.ps1`)**:
  - Added root PowerShell launcher [`soclens.ps1`](soclens.ps1) (pure ASCII, compatible with Windows PowerShell 5.1, PowerShell 7+, and `pwsh`) invoking `python -m soclens.cli`.
  - Updated `install_offline.ps1` with `Install-WindowsPowerShellShims` to install `.venv\Scripts\soclens.ps1`, dot-source `.venv\Scripts\Activate.ps1` in output hints, and launch the TUI directly via `python.exe -m soclens.cli tui`.
  - Hardened `scripts/soclens-brand-sync.ps1` with `try {} catch {}` UTF-8 console setup for non-interactive Task Scheduler sessions plus `SOCLENS_PYTHON` and Windows `py` launcher fallback resolution.
  - Added [`soclens/__main__.py`](soclens/__main__.py) so `python -m soclens` works directly everywhere alongside `python -m soclens.cli`.
  - Updated `soclens/bundler.py` and `scripts/build_release_bundles.py` with PowerShell launcher verification.

## [1.0.0] - 2026-11-24

### Added
- **Unified CLI (`soclens`)**:
  - Cross-platform entrypoints with global `--version` / `-V`, `--dry-run` / `-d`, `--json`, and `--tui` / `-t` flags.
  - Subcommands covering `watchlist`, `rf`, `research`, `sigma`, `validate`, `bundle`, and `tui`.
- **8-Tab Windows-Compatible Textual TUI (`soclens tui`)**:
  - Interactive full-viewport responsive workbench with tabs `1`–`8`: **Dashboard & Diagnostics**, **Watchlists**, **Brand Logos**, **RF Intel & Alerts**, **Sigma Rules**, **Splunk & Bundle**, **Research**, and **Logs**.
  - Centralized `TuiLoggingBridge` and `AppLogStore` capturing all logging, warnings, and print output inside the **Logs** tab without corrupting the terminal UI.
  - Right-click context menus (`ContextMenuModal`), mandatory approval prompts (`ConfirmActionModal`) for destructive operations, Kitty HD + inline terminal image preview, and cross-tab entity pivoting.
- **Recorded Future API Client & Diagnostics (`soclens.client`, `soclens.config`)**:
  - Coverage across 22 documented Recorded Future API families (Lists/Watchlists, Entity Match, Connect API v2 & 3rd-party extensions, SOAR v3, Detection Rules, Playbook Alerts, Alerts v3/v2, Cases, Sandbox v0, Links Graph, Analyst Notes, Threat Maps/Actors, Malware Intelligence, Risk History, Identity Intelligence, Collective Insights, Fusion v3, ATO, STIX/TAXII 2.1, ASI, PFI, and RiskRecon).
  - Exponential backoff retries for HTTP `429 Too Many Requests`, HTTP `403` entitlement vs. privilege classification, and persistent `traceId` diagnostics written to `logs/rf_api_errors.jsonl`.
- **Threat Research Engine & Workbench (`soclens.research`, `soclens research`)**:
  - Multi-API investigation dossiers, token capability probing (`soclens research capabilities`), pivot history navigation, and Markdown/JSON report export.
- **Brand Logo Extraction, Hashing & Continuous Sync (`soclens.logos`)**:
  - Pure-Python image validation (PNG IHDR/CRC-32, magic bytes, dimensions, aspect-ratio gating), JSON-LD/manifest/CSS/SVG/`srcset` extraction, parked/hijacked/bot-gate detection, and SHA-256 delta sync with 3-failure grace protection and lockfile overlap prevention.
  - Unattended continuous sync templates for Linux `systemd` and Windows Task Scheduler / PowerShell.
- **Sigma Rule Cache & Splunk ES Validation (`soclens.sigma`, `soclens.splunk`)**:
  - Insikt Group Sigma rule caching, search, and conversion to Splunk Enterprise Security `savedsearches.conf` stanzas.
  - Concurrent Splunk REST API validator with cross-platform background mode (`--background`).
- **Offline / Air-Gapped Packaging & v1.0.0 Release Bundles**:
  - Self-contained 62-wheel multi-platform `wheelhouse/` supporting Python 3.12, 3.13, and 3.14 on Windows x64 (`win_amd64`), Linux x64 (`manylinux*_x86_64`), and macOS ARM64 (`macosx_*_arm64`) with offline SHA-256 verification (`scripts/build_wheelhouse.py --verify`).
  - Zero-internet installers `install_offline.ps1` (Windows PowerShell 5.1 / PowerShell 7+) and `install_offline.sh` (Bash/Zsh).
  - Pre-built offline release ZIP bundles in `bundles/v1.0.0/` (`all`, `win_amd64`, `linux_x86_64`, `macosx_arm64`) with `SHA256SUMS.txt` and `scripts/build_release_bundles.py`.
