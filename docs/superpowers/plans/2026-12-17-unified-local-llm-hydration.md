# Unified Local / Self-Hosted LLM Auto-Probing & Isolated Provider Hydration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Unify local and LAN self-hosted LLMs (Ollama, LM Studio, vLLM, `llama.cpp`, LocalAI) under a single auto-probing **Local / Self-Hosted LLM** provider (`"ollama"` canonical ID), isolate per-provider base URLs and credentials (`ollama_base_url`, `ollama_api_key`, `openai_base_url`, `anthropic_base_url`, `gemini_base_url`), and restore reliable live model hydration and error surfacing across Onboarding, Settings, Threat Hunt, Queue Triage, and Swarm.

**Architecture:** Extract local dialect normalization, dual-endpoint probing (`/api/tags` <-> `/v1/models`), bounded 64-entry dialect/catalog caches, and local stream routing (`/api/chat` <-> `/v1/chat/completions`) into `crates/soclens-ai/src/providers/local_llm.rs`. Add dedicated per-provider `*_base_url` and `ollama_api_key` specs in `soclens-core` + `src-tauri` with strict SSRF/RBAC validation, route all AI callers through `resolve_provider_base_url`, and update Settings, Onboarding, and Dual-Chat UI surfaces to probe active/draft configurations and surface detected dialects and errors explicitly.

**Tech Stack:** Rust 2021 (`soclens-core`, `soclens-ai`, `soclens-connectors`, `soclens-app` Tauri v2), `reqwest` (`rustls-tls`) + `wiremock` (dev-only), React 19 / TypeScript 5.7 (Vite + Vitest).

**Spec:** `docs/superpowers/specs/2026-12-17-unified-local-llm-hydration-design.md`

## Global Constraints

- Every outbound HTTP request must use centralized `soclens_connectors::http_client` builders (`rustls-tls`, `redirect::Policy::none()`, TLS >= 1.2, `verify_ssl`, `ca_bundle`, `https_proxy` / `llm_bypass_proxy`, `read_bounded_json` / `read_bounded_body`).
- Every Rust and TypeScript module must stay below the `1,100` LOC hard ceiling (`studios.rs` is `1,051` LOC and `onboarding.rs` is `1,038` LOC; keep edits there compact and place new local LLM logic in `crates/soclens-ai/src/providers/local_llm.rs` `<= 500` LOC).
- Zero banned terminology enforced by `zero_banned_old_code_terminology_in_workspace` across `crates/`, `src-tauri/src/`, `ui/src/`, and `docs/` (including `docs/superpowers/`), zero `unsafe` blocks, and zero invisible Unicode / BiDi override characters.
- All tests and docs must use RFC 2606 domains (`*.example.com`, `*.example.test`, `localhost`), RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or loopback `127.0.0.1`, and non-secret placeholder tokens (`demo-local-key`, `demo-openai-key`) so `leak_check` and `gitleaks` pass cleanly.
- Maintain full Dual-Chat parity (`scope_type = "channel"` and `scope_type = "queue"`), outbound `sanitize_llm_request`, inbound `StreamingSecretRedactor`, and admin-only RBAC on all `*_base_url` mutations and non-loopback `Unlocked` draft probes.

## Review Focus

1. **Pasted full endpoint paths on Local LLM URL (`http://127.0.0.1:1234/v1/models`, `http://127.0.0.1:1234/v1/chat/completions`, `http://127.0.0.1:11434/api/tags`):** `resolve_local_probe_plan` must strip redundant endpoint suffixes before probing so requests never hit `/v1/models/models` or `/api/tags/api/tags` (pinned in Task 2).
2. **Prior shared `rf_llm_base_url` bleeding into Cloud OpenAI after switching default provider:** When onboarding sets both `ollama_base_url` and `rf_llm_base_url` to `http://192.0.2.50:11434` and the admin later changes `rf_llm_provider` to `"openai"` with `openai_base_url` empty, `resolve_provider_base_url("openai", ...)` must return `https://api.openai.com/v1` rather than inheriting the `"ollama"` URL (pinned in Task 1 & Task 4).
3. **Cold-start chat turn against LM Studio / vLLM bare root URL (`http://127.0.0.1:1234`) before model discovery:** When the dialect cache is cold and `POST /api/chat` returns HTTP `404` or `405`, `stream_local_llm` must cache `OpenAiCompat` (`http://127.0.0.1:1234/v1`) and transparently stream via `POST /v1/chat/completions` without failing the turn (pinned in Task 3).
4. **Offline local server double-timeout hang:** When `127.0.0.1:<closed_port>` refuses connection or times out on `/api/tags`, discovery must fail fast on the TCP error without making a second connect attempt to `/v1/models` on the same unreachable `host:port` (pinned in Task 2).
5. **Unsaved Settings draft URL/key probing & explicit error surfacing:** Clicking `Refresh Models` in `AiSettingsSection.tsx` with unsaved draft edits or an unconfigured cloud provider must probe/report explicitly and render a visible diagnostic alert rather than silent `0 model(s)` (pinned in Task 5).

---

### File Structure Map

- **Modify:** `crates/soclens-core/src/settings_specs/specs_platform.rs` — add `ollama_base_url`, `ollama_api_key`, `openai_base_url`, `anthropic_base_url`, `gemini_base_url` specs.
- **Create:** `crates/soclens-ai/src/providers/local_llm.rs` — provider alias normalizer (`normalize_ai_provider_id`), `LocalLlmDialect`, `resolve_local_probe_plan`, dual-dialect live probing, bounded 64-entry dialect & live-catalog caches, `is_local_openai_compat_target`, and `stream_local_llm`.
- **Modify:** `crates/soclens-ai/src/providers/mod.rs` — export `local_llm` helpers, isolate `ollama_api_key` in `resolve_dedicated_llm_api_key` / `resolve_llm_api_key`, accept `"local"` / `"local_llm"` in `has_credentials` and `stream_llm_completion_with_routing`, and dispatch `"ollama"` to `local_llm::stream_local_llm`.
- **Modify:** `crates/soclens-ai/src/providers/discovery.rs` — update `resolve_provider_base_url` & `can_attach_provider_key` precedence (`{prov}_base_url` -> unowned `llm_base_url` -> vendor default), delegate `"ollama"` probing to `local_llm::probe_local_llm_models`, expose `detected_dialect`, read live catalog cache when `probe == false`, and always surface explicit errors for selected/default unconfigured providers.
- **Modify:** `crates/soclens-ai/src/providers/openai.rs` & `crates/soclens-ai/src/providers/streams.rs` — add `stream_openai_compat_with_local_policy(..., allow_local_http: bool)` (using `validate_ollama_base_url` when `allow_local_http == true`) and attach optional `.bearer_auth` in `stream_ollama`.
- **Modify:** `crates/soclens-ai/src/orchestrator/mod.rs`, `crates/soclens-ai/src/swarm/models.rs`, `crates/soclens-ai/src/swarm/orchestrator.rs`, `crates/soclens-ai/src/triage/llm_runner.rs`, `crates/soclens-ai/src/embeddings.rs`, `crates/soclens-ai/src/naming.rs` — route base URL lookup through `resolve_provider_base_url`, enable dialect-aware native tool declarations / Swarm `supports_tools` for `OpenAiCompat` `"ollama"` endpoints, and enable `"ollama"` dual-dialect embeddings and chat title generation.
- **Modify:** `src-tauri/src/secret_keys.rs`, `src-tauri/src/commands/settings_store_guard/validation.rs`, `src-tauri/src/commands/studios.rs`, `src-tauri/src/commands/onboarding.rs`, `src-tauri/src/commands/onboarding_probes.rs`, `src-tauri/src/commands/connectors.rs` — register `ollama_api_key`, validate `*_base_url` at save time, accept `"local"` / `"local_llm"` aliases, store `{provider}_base_url` on onboarding, surface `detected_dialect` in probe details, and enforce admin RBAC on `Unlocked` non-loopback onboarding probes.
- **Modify:** `ui/src/types.ts`, `ui/src/views/settings/aiProviderConfig.ts`, `ui/src/views/settings/AiSettingsSection.tsx`, `ui/src/views/settings/AiTaskRoutingPanel.tsx`, `ui/src/views/settings/SettingsSectionRouter.tsx`, `ui/src/views/settings/SettingsCategoryPanel.tsx`, `ui/src/views/settings/SettingsSidebar.tsx`, `ui/src/views/settings/SettingsSearchResults.tsx`, `ui/src/views/settings/PersonalWorkspaceSections.tsx`, `ui/src/views/admin/AdminDiagnosticsPanel.tsx` — complete Settings-window remediation (`WILL CLEAR` state, post-save secret rotation re-probe, inline `Test & Hydrate`, dialect & endpoint readiness badges, 7-slot `AiTaskRoutingPanel` draft hydration & badges, Settings search keywords & `rf_llm_base_url` deduplication, `Connected Services` select dropdowns, `Diagnostics & Doctor` provider formatting, and PAM / `Admin Locks` key registration).
- **Modify:** `ui/src/views/onboarding/OnboardingAiStep.tsx`, `ui/src/hooks/useFreeChatModelsAndKnowledge.ts`, `ui/src/views/queue/QueueCopilotShell.tsx`, `ui/src/components/chat/ChatModelPopover.tsx`, `ui/src/ipc/devPreviewTrio.ts` — unify Local LLM Onboarding fields/labels and remove cross-provider `llmBaseUrl` overrides across Threat Hunt and Queue Copilot.
- **Test:** `crates/soclens-ai/tests/integration/openai_compat_tests.rs`, `src-tauri/src/commands/onboarding_tests.rs`, `src-tauri/src/commands/ai_pg_hydration_tests.rs`, `ui/src/test/settings_usability_and_errors.test.tsx`, `ui/src/views/onboarding/OnboardingWizard.test.tsx`.

---

### Task 1: Per-Provider Settings Specs, Credential Isolation & Save-Time URL Guards

**Files:**
- Modify: `crates/soclens-core/src/settings_specs/specs_platform.rs:44-84`
- Create: `crates/soclens-ai/src/providers/local_llm.rs` (initial provider ID normalizer + URL guard helpers)
- Modify: `crates/soclens-ai/src/providers/mod.rs:70-190`
- Modify: `crates/soclens-ai/src/providers/discovery.rs:135-259`
- Modify: `src-tauri/src/secret_keys.rs:200-220`
- Modify: `src-tauri/src/commands/settings_store_guard/validation.rs:56-152`
- Test: `crates/soclens-ai/tests/integration/openai_compat_tests.rs`, `src-tauri/src/commands/ai_pg_hydration_tests.rs`

**Interfaces:**
- Produces:
  - `SETTING_SPECS` entries: `ollama_base_url` (`url`), `ollama_api_key` (`secret`), `openai_base_url` (`url`), `anthropic_base_url` (`url`), `gemini_base_url` (`url`).
  - `soclens_ai::providers::normalize_ai_provider_id(raw: &str) -> String` (maps `"local" | "local_llm" | "ollama"` -> `"ollama"`, trims & lowercases others).
  - `soclens_ai::providers::validate_provider_gateway_base_url(raw: &str) -> Result<reqwest::Url, AiError>` (enforces `https://` or loopback `http://`, rejects `\`, control chars, userinfo, query, fragment).
  - Updated `resolve_provider_base_url(provider: &str, settings: &ConnectorSettings) -> String` and `can_attach_provider_key(provider: &str, target_base_url: &str, settings: &ConnectorSettings) -> bool`.
  - Updated `resolve_dedicated_llm_api_key` (`"ollama"` -> `ollama_api_key`) and `resolve_llm_api_key` (`"ollama"` never falls back to `rf_llm_api_key`).

- [ ] **Step 1: Write failing unit & integration tests for URL/key isolation and save-time validation**

Add `per_provider_base_urls_and_local_api_key_stay_isolated_across_provider_switches` in `crates/soclens-ai/tests/integration/openai_compat_tests.rs` asserting:
1. Setting `ollama_base_url = "http://192.0.2.50:11434"` and `llm_base_url = "http://192.0.2.50:11434"` when `llm_provider = "openai"` still resolves `resolve_provider_base_url("openai", &s) == "https://api.openai.com/v1"` (Review Focus #2) while `resolve_provider_base_url("ollama", &s) == "http://192.0.2.50:11434"`.
2. Setting `openai_base_url = "https://gw.example.com/v1"`, `anthropic_base_url = "https://anth.example.com/v1"`, `gemini_base_url = "https://gem.example.com/v1beta"` isolates `can_attach_provider_key` per provider.
3. `resolve_llm_api_key("ollama", &secrets)` returns `ollama_api_key` when present and `""` when only `rf_llm_api_key` or `openai_api_key` is present (T-LOC-03).
4. `"local"` and `"local_llm"` normalize to `"ollama"` and satisfy `LlmStreamRequest::has_credentials()` without an API key.

Add `save_settings_validates_per_provider_ai_base_urls_and_enforces_rbac` in `src-tauri/src/commands/ai_pg_hydration_tests.rs` asserting:
1. Non-admin `save_structured_settings_inner` / `save_settings_inner` rejects `ollama_base_url`, `openai_base_url`, `anthropic_base_url`, and `gemini_base_url` with `"Permission denied"` (T-LOC-02).
2. Admin save accepts `ollama_base_url = "http://192.0.2.50:11434"` and rejects `ollama_base_url = "http://169.254.169.254:11434"` and remote `openai_base_url = "http://192.0.2.50:8080/v1"` with `"Validation error"` (T-LOC-01).
3. `collect_admin_db_updates` and `collect_admin_db_deletes` synchronize and lock `ollama_base_url`, `ollama_api_key`, `openai_base_url`, `anthropic_base_url`, and `gemini_base_url` under category `"ai"` across shared PostgreSQL / SQLite `admin_controlled_settings` (Spec §5.4 #8).
4. Relabel `rf_llm_base_url` in `specs_platform.rs` to `"Shared LLM Base URL (Fallback)"` so `Admin Locks & Sources` clearly distinguishes it from per-provider `*_base_url` keys.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p soclens-ai --test mod per_provider_base_urls_and_local_api_key_stay_isolated && cargo test -p soclens-app save_settings_validates_per_provider_ai_base_urls`
Expected: FAIL (missing specs/functions and unisolated fallback behavior).

- [ ] **Step 3: Implement specs, `normalize_ai_provider_id`, credential isolation, URL precedence, and save-time validation**

1. Add the 5 specs in `crates/soclens-core/src/settings_specs/specs_platform.rs` and `("ollama_api_key", "ollama_api_key")` in `src-tauri/src/secret_keys.rs`.
2. Create `crates/soclens-ai/src/providers/local_llm.rs` with `normalize_ai_provider_id` and `validate_provider_gateway_base_url`, export from `crates/soclens-ai/src/providers/mod.rs`, and update `has_credentials`, `resolve_dedicated_llm_api_key`, and `resolve_llm_api_key`.
3. Update `resolve_provider_base_url` and `can_attach_provider_key` in `crates/soclens-ai/src/providers/discovery.rs` so `{prov}_base_url` takes precedence over `settings.llm_base_url`, and `settings.llm_base_url` is ignored for `prov` whenever another provider's `{other_prov}_base_url` equals `settings.llm_base_url` or when `prov != "ollama"` and `settings.llm_base_url` uses remote `http://`.
4. Add `"ollama_base_url"` (`validate_ollama_base_url`) and `"openai_base_url" | "anthropic_base_url" | "gemini_base_url"` (`validate_provider_gateway_base_url`) checks to `validate_notification_setting_value` in `src-tauri/src/commands/settings_store_guard/validation.rs`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p soclens-core && cargo test -p soclens-ai --test mod per_provider_base_urls_and_local_api_key_stay_isolated && cargo test -p soclens-app save_settings_validates_per_provider_ai_base_urls`
Expected: PASS.

---

### Task 2: Unified Local LLM Auto-Dialect Discovery & Bounded Live Model Cache

**Files:**
- Modify: `crates/soclens-ai/src/providers/local_llm.rs`
- Modify: `crates/soclens-ai/src/providers/discovery.rs`
- Test: `crates/soclens-ai/tests/integration/openai_compat_tests.rs`

**Interfaces:**
- Consumes: `normalize_ai_provider_id`, `resolve_provider_base_url`, `can_attach_provider_key`, `validate_ollama_base_url`, `read_bounded_json`.
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] pub enum LocalLlmDialect { OllamaNative, OpenAiCompat }` with `pub fn as_str(self) -> &'static str` (`"ollama"` | `"openai_compat"`).
  - `pub struct LocalProbePlan { pub primary_dialect: LocalLlmDialect, pub ollama_root: String, pub openai_base: String }` and `pub fn resolve_local_probe_plan(raw_base_url: &str) -> Result<LocalProbePlan, String>`.
  - `pub fn is_local_openai_compat_target(raw_base_url: &str) -> bool` (checks bounded 64-entry dialect cache first, then URL path suffix `/v1`, `/models`, `/chat/completions`).
  - `pub async fn probe_local_llm_models(http: &reqwest::Client, raw_base_url: &str, api_key: &str) -> Result<(LocalLlmDialect, String, Vec<String>), String>` (caches dialect + live models on success; skips second probe on `reqwest::Error::is_connect()` / `is_timeout()`).
  - `discover_ai_models` emits `"detected_dialect": Option<&str>` on `"ollama"` provider entries, reads the bounded 64-entry live-catalog cache when `probe == false`, and sets an explicit non-null `"error"` when `selected.is_some()` or `prov == default_provider` is unconfigured.

- [ ] **Step 1: Write failing tests for dual-dialect auto-probing, suffix normalization, fast offline fail, and cache hydration**

Add `unified_local_llm_auto_probes_ollama_and_openai_compat_dialects_and_caches_catalog` in `crates/soclens-ai/tests/integration/openai_compat_tests.rs` using loopback `wiremock::MockServer`:
1. Bare root `MockServer` returning `404` on `GET /api/tags` and `200 {"data":[{"id":"qwen2.5-coder-32b"},{"id":"nomic-embed-text"}]}` on `GET /v1/models` (LM Studio / vLLM simulation) -> `discover_ai_models(..., Some("ollama"), None, true)` returns `ok: true`, `detected_dialect: "openai_compat"`, `models: ["qwen2.5-coder-32b"]`, `embedding_models: ["nomic-embed-text"]`, and `is_local_openai_compat_target(&srv.uri()) == true`. Subsequent `discover_ai_models(..., None, None, false)` returns `["qwen2.5-coder-32b"]` from the live catalog cache instead of static placeholders.
2. Explicit `/v1` or pasted `/v1/models` / `/v1/chat/completions` URL (Review Focus #1) probes `GET /v1/models` directly first and normalizes cleanly without `/v1/models/models`.
3. Native Ollama `MockServer` returning `200 {"models":[{"name":"llama3.3:70b"}]}` on `GET /api/tags` (with optional `Authorization: Bearer demo-local-key` asserted when `ollama_api_key` is set) -> returns `ok: true`, `detected_dialect: "ollama"`, `models: ["llama3.3:70b"]`.
4. Closed loopback port (`http://127.0.0.1:9`) fails fast with non-null redacted `"error"` (Review Focus #4, T-LOC-05), and unconfigured default `"openai"` with `discover_ai_models(..., None, None, true)` returns non-null `"error": "API key not configured"`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p soclens-ai --test mod unified_local_llm_auto_probes_ollama_and_openai_compat_dialects`
Expected: FAIL.

- [ ] **Step 3: Implement `resolve_local_probe_plan`, `probe_local_llm_models`, bounded caches, and `discovery.rs` wiring**

Implement `LocalLlmDialect`, `resolve_local_probe_plan`, 64-entry FIFO-evicting `LOCAL_DIALECT_CACHE` and `LIVE_CATALOG_CACHE` (keyed with SHA-256 hash of `api_key`), and `probe_local_llm_models` in `crates/soclens-ai/src/providers/local_llm.rs`. Wire `"ollama"` discovery, `probe == false` cache lookup, `detected_dialect` JSON field, and default-provider explicit unconfigured error reporting in `crates/soclens-ai/src/providers/discovery.rs`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p soclens-ai`
Expected: PASS (all existing `soclens-ai` tests plus new auto-probe tests green).

---

### Task 3: Unified Local LLM Streaming, Dialect-Aware Tool Calling, Embeddings & Title Generation

**Files:**
- Modify: `crates/soclens-ai/src/providers/local_llm.rs`
- Modify: `crates/soclens-ai/src/providers/openai.rs:535-625`
- Modify: `crates/soclens-ai/src/providers/streams.rs:583-615`
- Modify: `crates/soclens-ai/src/providers/mod.rs:304-369`
- Modify: `crates/soclens-ai/src/orchestrator/mod.rs:420-555`
- Modify: `crates/soclens-ai/src/swarm/models.rs:138-248`
- Modify: `crates/soclens-ai/src/swarm/orchestrator.rs:45-80`
- Modify: `crates/soclens-ai/src/triage/llm_runner.rs:254-320`
- Modify: `crates/soclens-ai/src/embeddings.rs:68-155`
- Modify: `crates/soclens-ai/src/naming.rs:365-455`
- Test: `crates/soclens-ai/tests/integration/openai_compat_tests.rs`

**Interfaces:**
- Consumes: `LocalLlmDialect`, `is_local_openai_compat_target`, `resolve_local_probe_plan`, `resolve_provider_base_url`.
- Produces:
  - `openai::stream_openai_compat_with_local_policy(..., allow_local_http: bool)` (uses `validate_ollama_base_url` when `allow_local_http` is `true`, `validate_openai_compat_base_url` when `false`).
  - `local_llm::stream_local_llm(client, req, routing, delta_tx, tool_executor, loop_policy) -> Result<(), AiError>` (dispatches `OpenAiCompat` vs `OllamaNative`, with cold-start `404`/`405` transparent fallback from `/api/chat` to `/v1/chat/completions`).
  - Dialect-aware tool gating in `orchestrator/mod.rs` and `swarm/models.rs` (`supports_tools = true` for `"ollama"` when `is_local_openai_compat_target` is `true`), plus `"ollama"` dual-dialect support in `embeddings.rs` and `naming.rs`.

- [ ] **Step 1: Write failing tests for cold-start `/api/chat` -> `/v1/chat/completions` fallback, local native tool calling, redaction, and local embeddings/naming**

Add `unified_local_llm_streams_tools_cold_fallback_embeddings_and_redacts_secrets` in `crates/soclens-ai/tests/integration/openai_compat_tests.rs`:
1. Cold-start bare root `MockServer` (uncached port) returning `404` on `POST /api/chat` and OpenAI SSE tool-call + final answer on `POST /v1/chat/completions` -> `stream_llm_completion_with_tools` with `provider = "ollama"` and empty `api_key` succeeds, executes the tool callback, caches `OpenAiCompat`, and redacts canary secrets (Review Focus #3, T-LOC-04).
2. `resolve_effective_llm_request_with_tools` populates non-empty `tools` when `provider = "ollama"` and `ollama_base_url` ends with `/v1` (or was probed as `OpenAiCompat`), and leaves `tools` empty with non-function-calling `tool_suffix` when `OllamaNative`.
3. `embed_texts_with_config` with `llm_provider = "ollama"` and keyless `ollama_base_url` succeeds against both `/v1/embeddings` (`OpenAiCompat`) and `/api/embed` (`OllamaNative`), and rejects `http://169.254.169.254:11434` (`None`).
4. `generate_chat_title_with_llm` with `llm_provider = "ollama"` and keyless `ollama_base_url` generates a clean title and falls back to `generate_chat_title` offline.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p soclens-ai --test mod unified_local_llm_streams_tools_cold_fallback_embeddings`
Expected: FAIL.

- [ ] **Step 3: Implement local streaming fallback, dialect-aware tool gating, and local embeddings/naming**

1. Add `stream_openai_compat_with_local_policy` in `crates/soclens-ai/src/providers/openai.rs` and `.bearer_auth` support (when `!req.api_key.trim().is_empty()`) in `crates/soclens-ai/src/providers/streams.rs` (`stream_ollama`).
2. Implement `stream_local_llm` in `crates/soclens-ai/src/providers/local_llm.rs` and wire `"ollama"` (plus `"local"` / `"local_llm"` via `normalize_ai_provider_id`) in `crates/soclens-ai/src/providers/mod.rs`.
3. Update `orchestrator/mod.rs`, `swarm/models.rs`, `swarm/orchestrator.rs`, `triage/llm_runner.rs`, `embeddings.rs`, and `naming.rs` to use `resolve_provider_base_url` and `is_local_openai_compat_target`.

- [ ] **Step 4: Run all `soclens-ai` tests to verify they pass**

Run: `cargo test -p soclens-ai`
Expected: PASS.

---

### Task 4: Tauri IPC Commands, Onboarding Wiring & RBAC Hardening

**Files:**
- Modify: `src-tauri/src/commands/studios.rs:938-1018`
- Modify: `src-tauri/src/commands/onboarding.rs:467-550`
- Modify: `src-tauri/src/commands/onboarding_probes.rs:373-523`
- Modify: `src-tauri/src/commands/connectors.rs:719-775`
- Test: `src-tauri/src/commands/onboarding_tests.rs`

**Interfaces:**
- Consumes: `normalize_ai_provider_id`, `resolve_provider_base_url`, `can_attach_provider_key`, `discover_ai_models`, `is_caller_admin`.
- Produces:
  - `onboarding.rs`: writes normalized provider, `{provider}_base_url` (`ollama_base_url`, `openai_base_url`, `anthropic_base_url`, `gemini_base_url`, or `ms_copilot_directline_url`), plus `rf_llm_base_url` for single-provider onboarding compatibility, and stores `"ollama"` API key under `"ollama_api_key"`.
  - `onboarding_probes.rs` (`test_onboarding_ai_connection_inner`): normalizes provider aliases, stores `"ollama"` API key under `"ollama_api_key"`, enforces `is_caller_admin(state)` when `phase == AuthPhase::Unlocked` and a non-loopback `base_url` is supplied (T-LOC-02), and includes `detected_dialect` + model count in `detail`.
  - `studios.rs` & `connectors.rs`: normalizes `"local"` / `"local_llm"` in `validate_model_discovery_base_url`, and reports `src_of("ollama_api_key")` (or `"local"` when keyless) plus `detected_dialect` in connector health.

- [ ] **Step 1: Write failing onboarding & RBAC tests in `src-tauri/src/commands/onboarding_tests.rs`**

Add `test_unified_local_llm_onboarding_dialect_probe_key_isolation_and_unlocked_rbac` in `src-tauri/src/commands/onboarding_tests.rs`:
1. `test_onboarding_ai_connection_inner` with `provider: "ollama"`, LAN/loopback OpenAI-compatible `MockServer` (`/api/tags` -> 404, `/v1/models` -> 200 `["qwen2.5-coder"]`), and optional `api_key: Some("demo-local-key")` returns `ok: true`, `models: Some(vec!["qwen2.5-coder"])`, and `detail` mentioning `openai_compat`.
2. `complete_onboarding` with `provider: "ollama"` and `base_url: Some("http://192.0.2.50:1234/v1")` persists `ollama_base_url == "http://192.0.2.50:1234/v1"`, `ollama_api_key` in vault secrets (not `rf_llm_api_key` or `openai_api_key`), and leaves `openai_base_url` unset.
3. In `AuthPhase::Unlocked` with `CallerRole::Analyst`, `test_onboarding_ai_connection_inner` with `base_url: Some("http://192.0.2.99:11434")` is rejected with `"Permission denied"` (T-LOC-02), whereas `CallerRole::Admin` succeeds.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p soclens-app test_unified_local_llm_onboarding_dialect_probe`
Expected: FAIL.

- [ ] **Step 3: Implement IPC, onboarding, probe RBAC, and connector health updates**

Update `onboarding.rs`, `onboarding_probes.rs`, `studios.rs`, and `connectors.rs` concisely (verifying `wc -l src-tauri/src/commands/studios.rs src-tauri/src/commands/onboarding.rs` both remain `< 1,075` LOC).

- [ ] **Step 4: Run `soclens-app` tests to verify they pass**

Run: `cargo test -p soclens-app onboarding && cargo test -p soclens-app security_hardening && cargo test -p soclens-app ai_pg_hydration`
Expected: PASS.

---

### Task 5: Settings Window End-to-End Audit & Remediation (All 8 Settings Sub-Views)

**Files:**
- Modify: `ui/src/types.ts`
- Modify: `ui/src/views/settings/aiProviderConfig.ts`
- Modify: `ui/src/views/settings/AiSettingsSection.tsx`
- Modify: `ui/src/views/settings/AiTaskRoutingPanel.tsx`
- Modify: `ui/src/views/settings/SettingsSectionRouter.tsx`
- Modify: `ui/src/views/settings/SettingsCategoryPanel.tsx`
- Modify: `ui/src/views/settings/SettingsSidebar.tsx`
- Modify: `ui/src/views/settings/SettingsSearchResults.tsx`
- Modify: `ui/src/views/settings/PersonalWorkspaceSections.tsx`
- Modify: `ui/src/views/admin/AdminDiagnosticsPanel.tsx`
- Test: `ui/src/test/settings_usability_and_errors.test.tsx`

**Interfaces:**
- Consumes: `list_ai_models` (`detected_dialect?: "ollama" | "openai_compat"` on `AiProviderModelsEntry` in `ui/src/types.ts`), `test_onboarding_ai_connection`, new `SETTING_SPECS` keys (`ollama_base_url`, `ollama_api_key`, `openai_base_url`, `anthropic_base_url`, `gemini_base_url`).
- Produces:
  - `getAiProviderLabel(providerId: string): string` and `getAiProviderShortLabel(providerId: string): string` in `aiProviderConfig.ts` + isolated `PROVIDER_ACCORDIONS` (`ollama`: `["ollama_base_url", "ollama_api_key"]`; `openai`: `["openai_api_key", "openai_base_url", "rf_llm_api_key"]`; `anthropic`: `["anthropic_api_key", "anthropic_base_url"]`; `gemini`: `["gemini_api_key", "gemini_base_url"]`).
  - `AiSettingsSection.tsx` (`clearKeys: string[]` threaded from both `SettingsSectionRouter.tsx` and `SettingsCategoryPanel.tsx`, plus `showTechnicalKeys` in `SettingsCategoryPanel.tsx`):
    1. `WILL CLEAR` destructive badge + clear-pending placeholder when `clearKeys.includes(spec.key)` (Spec §5.4 #1).
    2. Post-save re-hydration whenever `items` refreshes after saving a rotated secret or any `*_base_url` (Spec §5.4 #2).
    3. Draft-aware `refreshModels` + inline **Test & Hydrate** button inside each expanded provider accordion, merging draft-probed `chat_models` and `embedding_models` into `catalog` so both **Default AI / LLM Model** and all 7 slots of `AiTaskRoutingPanel` hydrate immediately before saving, rendering `DETECTED: OLLAMA` / `DETECTED: OPENAI-COMPAT` + `ENDPOINT CONFIGURED` / `DEFAULT LOCALHOST` badges, auto-opening the active provider accordion across profile switches, queuing `onClearKey("rf_llm_base_url")` when migrating off a configured shared fallback URL, and always rendering a `role="alert"` banner when `!ok` (Review Focus #5, Spec §5.4 #3–#4).
  - `SettingsSidebar.tsx` & `SettingsSearchResults.tsx`: expanded local-LLM keywords (`local self-hosted lm studio vllm llama.cpp localai litellm ollama_base_url openai_base_url`) and `hiddenKeys={["rf_llm_base_url"]}` when `rf_llm_base_url` is unconfigured so Settings Search never shows duplicate URL inputs; `SettingsCategoryPanel.tsx` formats `rf_llm_provider` choices with `getAiProviderLabel` (Spec §5.4 #5).
  - `PersonalWorkspaceSections.tsx` (`ConnectedServicesSummary`): renders `item.choices` unlocked workspace overrides (`rf_llm_provider`, `rf_llm_reasoning_effort`) as `<Select>` dropdowns using `getAiProviderLabel` rather than raw `<Input>` textboxes (Spec §5.4 #6).
  - `AdminDiagnosticsPanel.tsx`: formats `LLM Provider` summary with `getAiProviderLabel` (Spec §5.4 #7).

- [ ] **Step 1: Write failing Vitest Settings-window regression tests in `ui/src/test/settings_usability_and_errors.test.tsx`**

Add tests covering every audited Settings surface:
1. **Isolated Provider Accordions & `WILL CLEAR` State (`AI Models & Policy`):** `AiSettingsSection` renders separate `ollama_base_url` + `ollama_api_key` (under **Local / Self-Hosted LLM**) and `openai_base_url` + `openai_api_key` (under **OpenAI**); clicking **Clear** on a configured key/URL renders `WILL CLEAR` immediately.
2. **Unsaved Draft `Test & Hydrate` + 7-Slot `AiTaskRoutingPanel` Hydration + Post-Save Rotation Re-Probe:** Typing an unsaved `ollama_base_url` (`http://127.0.0.1:1234/v1`) and clicking inline **Test & Hydrate** (or top **Refresh Models**) calls `test_onboarding_ai_connection`, hydrates models into both **Default AI / LLM Model** and `AiTaskRoutingPanel` slots with `"Local LLM"` badges, renders `DETECTED: OPENAI-COMPAT`, and re-probes automatically when `items` reloads after saving a rotated secret.
3. **Explicit Probe Error Banner:** Probing an unconfigured/unreachable provider renders a visible `role="alert"` diagnostic banner instead of silent `0 model(s)`.
4. **Settings Search, Connected Services, PAM Mappings, Admin Locks & Diagnostics:**
   - Searching `"lm studio"` or `"base url"` in `SettingsView` matches **AI Models & Policy** and hides unconfigured `rf_llm_base_url` while showing `ollama_base_url` and `openai_base_url`.
   - `ConnectedServicesSummary` renders unlocked `rf_llm_provider` as a friendly `<Select>` (`Local / Self-Hosted LLM (Ollama, LM Studio, vLLM)`) rather than a raw `"ollama"` `<Input>`.
   - `PamSecretManagerSection` (`VaultSecretMapTable`) includes `ollama_api_key` in secret key options, `AdminDbControlledSection` includes `ollama_base_url` and `ollama_api_key` under `"ai"`, and `AdminDiagnosticsPanel` displays the friendly Local LLM provider label.

- [ ] **Step 2: Run Settings UI tests to verify they fail**

Run: `npm --prefix ui test -- src/test/settings_usability_and_errors.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Implement all Settings-window fixes across the 10 files**

Update `ui/src/types.ts`, `aiProviderConfig.ts`, `AiSettingsSection.tsx`, `AiTaskRoutingPanel.tsx`, `SettingsSectionRouter.tsx`, `SettingsCategoryPanel.tsx`, `SettingsSidebar.tsx`, `SettingsSearchResults.tsx`, `PersonalWorkspaceSections.tsx`, and `AdminDiagnosticsPanel.tsx`.

- [ ] **Step 4: Run Settings & RBAC UI test suites to verify they pass**

Run: `npm --prefix ui test -- src/test/settings_usability_and_errors.test.tsx src/test/settings_rbac_admin_and_palette.test.tsx src/test/langdock_settings_strict_hydration.test.tsx`
Expected: PASS.

---

### Task 6: Onboarding & Dual-Chat Hydration Parity

**Files:**
- Modify: `ui/src/views/onboarding/OnboardingAiStep.tsx`
- Modify: `ui/src/hooks/useFreeChatModelsAndKnowledge.ts`
- Modify: `ui/src/views/queue/QueueCopilotShell.tsx`
- Modify: `ui/src/components/chat/ChatModelPopover.tsx`
- Modify: `ui/src/ipc/devPreviewTrio.ts`
- Test: `ui/src/views/onboarding/OnboardingWizard.test.tsx`, `ui/src/test/hydration_settings_queue.test.tsx`

**Interfaces:**
- Consumes: `getAiProviderLabel`, `getAiProviderShortLabel`, `list_ai_models`, `test_onboarding_ai_connection`.
- Produces:
  - `OnboardingAiStep.tsx`: unified **Local / Self-Hosted LLM (Ollama, LM Studio, vLLM)** label, `"http://127.0.0.1:11434 or http://127.0.0.1:1234/v1"` placeholder, optional **Local LLM API Key (Optional)** field, and detected dialect display on **Test AI Connection**.
  - `useFreeChatModelsAndKnowledge.ts` (Threat Hunt Channels/DMs) and `QueueCopilotShell.tsx` (Queue Alert Triage Copilot): invoke `soclensApi.listAiModels(..., undefined, ...)` without passing `settings.llm_base_url` across unrelated providers; `ChatModelPopover.tsx` displays `"Local LLM"` for `"ollama"`.
  - `devPreviewTrio.ts`: adds `ollama_base_url`, `ollama_api_key`, `openai_base_url`, `anthropic_base_url`, `gemini_base_url` to `PREVIEW_SPECS` for dev-preview & screenshot parity.

- [ ] **Step 1: Write failing Onboarding & Dual-Chat hydration tests**

Add assertions in `ui/src/views/onboarding/OnboardingWizard.test.tsx` and `ui/src/test/hydration_settings_queue.test.tsx` verifying:
1. Selecting `"ollama"` in `OnboardingAiStep` shows the unified Local LLM label, `/v1`-capable URL placeholder, and optional Local LLM API key field.
2. Refreshing models for `"gemini"` or `"openai"` in Threat Hunt and Queue Copilot when `settings.llm_base_url` contains an `"ollama"` HTTP URL does **not** pass `llm_base_url` as `baseUrl` override to `list_ai_models`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm --prefix ui test -- src/views/onboarding/OnboardingWizard.test.tsx src/test/hydration_settings_queue.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Implement Onboarding, Dual-Chat, and `devPreviewTrio.ts` updates**

Update `OnboardingAiStep.tsx`, `useFreeChatModelsAndKnowledge.ts`, `QueueCopilotShell.tsx`, `ChatModelPopover.tsx`, and `devPreviewTrio.ts`.

- [ ] **Step 4: Run full frontend typecheck, unit test suite, and production build**

Run: `npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build`
Expected: PASS.

---

### Task 7: Fresh-Context Adversarial Security Review & Workspace Deterministic Gates

**Files:**
- Verify: workspace-wide Rust crates, Tauri IPC, UI, and `docs/superpowers/**`

- [ ] **Step 1: Run mechanical security, architecture, and formatting gates**

Run:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
gitleaks detect --no-banner --redact
```
Expected: PASS with zero warnings, zero arch-test violations, and zero leaks.

- [ ] **Step 2: Dispatch fresh-context `security-reviewer` subagent (`soclens-adversarial-review`)**

Invoke `security-reviewer` on the full `git diff` against `T-LOC-01` through `T-LOC-05` (SSRF/IMDS/scheme guards, `Unlocked` RBAC on URL settings & probes, cross-provider secret isolation, prompt/stream redaction, bounded caches & fast offline fail). Remediate any `CRITICAL`, `HIGH`, or `MEDIUM` findings and re-run Step 1 gates before completion.
