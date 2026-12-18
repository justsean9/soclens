# Unified Local / Self-Hosted LLM Auto-Probing & Isolated Provider Hydration Design (SOCLens v4.0.3)

**Status:** Partially Implemented (migrated 2026-12-18 from `docs/superpowers/specs/2026-12-17-unified-local-llm-hydration-design.md`)

> [!NOTE]
> **Migration Status (audited against `v4.1.0` `e6ed587` + `fix_local_llm_context` merge, 2026-12-18):** Core architecture (§5.1--§5.3, §5.4 #1--#6 & #8) and all threat-model controls (`T-LOC-01`--`T-LOC-05`) shipped. Per `AGENTS.md` Code Precedence:
> - **Intentional refinements:** `local_llm.rs` uses per-process CSPRNG-keyed SipHash (`RandomState`) for `key_fingerprint` instead of SHA-256 (`e6ed587`), and native Ollama `/api/chat` now supports native tool declarations + fallback via `ollama::stream_ollama_with_tools` (merged from `fix_local_llm_context`).
> - **Remaining open items (tracked in `.planning/plans/2026-12-17-unified-local-llm-hydration.md`):**
>   1. Include the resolved base URL in the `"LLM Provider"` health card detail (`src-tauri/src/commands/connectors.rs`).
>   2. Render `"Local LLM"` instead of raw `"ollama"` in `ChatModelPopover.tsx`'s collapsed trigger pill (`ui/src/components/chat/ChatModelPopover.tsx`).
>   3. Tighten 2 partial test assertions: `AiTaskRoutingPanel` 7-slot `"Local LLM"` badge + post-save re-probe (`ui/src/test/settings_usability_and_errors.test.tsx`), and Queue/Hunt non-empty `ollama` HTTP `llm_base_url` coverage (`ui/src/test/hydration_settings_queue.test.tsx`).

## 1. Intent & Background

Analysts and administrators running local or LAN-hosted LLM engines (Ollama, LM Studio, vLLM, `llama.cpp` / `llama-server`, LocalAI, LiteLLM, OpenWebUI) need a single, reliable **Local / Self-Hosted LLM** configuration that automatically detects whether the local server speaks native Ollama (`/api/tags`, `/api/chat`) or OpenAI-compatible (`/v1/models`, `/v1/chat/completions`), hydrates live models immediately without silent no-ops, and never shares or overwrites base URLs across Cloud OpenAI, Anthropic, or Gemini.

### Root Causes of the v4.0 Regression (vs. v3.1)
1. **Shared single URL setting (`rf_llm_base_url`):** `ollama`, `openai`, `anthropic`, and `gemini` all bound to `rf_llm_base_url` in `ui/src/views/settings/aiProviderConfig.ts`, and both chat views (`ui/src/hooks/useFreeChatModelsAndKnowledge.ts`, `ui/src/views/queue/QueueCopilotShell.tsx`) passed `settings.llm_base_url` as an override into `listAiModels` regardless of the selected provider.
2. **Silent 0-model skip with `error: null`:** `AiSettingsSection.tsx` invoked `listAiModels(undefined, undefined, true)` (ignoring unsaved draft inputs and omitting `provider`). In `crates/soclens-ai/src/providers/discovery.rs` (and `crates/soclens-ai/src/swarm/models.rs`), `"openai"` was treated as `configured = false` unless an API key existed or a saved loopback URL was already set as the default provider. When `selected.is_none() && !configured`, discovery skipped probing and returned `ok: false, models: [], error: null`, causing the UI to display `0 model(s)` with no error banner.
3. **LAN `http://` and keyless execution blocked for local OpenAI-compatible servers:** Commit `24d8959` enabled LAN `http://` (`validate_ollama_base_url`) and keyless requests only for `"ollama"`. Local OpenAI-compatible engines (LM Studio, vLLM, `llama.cpp`, LocalAI) failed URL scheme checks on LAN `http://` and failed `LlmStreamRequest::has_credentials()` when keyless, silently dropping back to offline deterministic text in `turn_runner.rs`.

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Unified Local / Self-Hosted LLM provider (`"ollama"` canonical ID, `"local"` / `"local_llm"` input aliases):** Present one unified **Local / Self-Hosted LLM (Ollama, LM Studio, vLLM)** entry across Onboarding, Settings, Threat Hunt Channels/DMs, Queue Alert Triage Copilot, and Swarm routing while keeping `"ollama"` as the canonical stored/wire ID so existing workspaces require zero migration.
- **Automatic Local Dialect Probing & Transport Routing:** Probe local/LAN HTTP or HTTPS endpoints to detect whether they speak **Ollama Native** (`/api/tags` -> `/api/chat`) or **OpenAI-Compatible** (`/v1/models` -> `/v1/chat/completions`), supporting keyless operation, optional bearer auth (`ollama_api_key`), and reasoning chunks across both dialects, plus full native multi-turn tool calling whenever the local endpoint resolves to `OpenAiCompat` (LM Studio, vLLM, `llama.cpp`, LocalAI, or Ollama `/v1`).
- **Per-Provider Isolated Base URLs & Credentials:** Expose dedicated `ollama_base_url`, `ollama_api_key`, `openai_base_url`, `anthropic_base_url`, and `gemini_base_url` settings in `SETTING_SPECS` and UI accordions so local and cloud endpoints never collide, while preserving read-fallback compatibility for workspaces with an existing `rf_llm_base_url` matching only their saved default provider.
- **Reliable Live Hydration & Explicit Error Surfacing:** Support live model hydration in Onboarding, Settings (including unsaved draft URL/API key probing for authorized administrators), Threat Hunt Channels, Queue Alert Triage Copilot, and Swarm accessible-model discovery — surfacing clear, redacted diagnostics whenever an endpoint is unreachable or unconfigured.

### Non-Goals
- Changing Cloud OpenAI (`"openai"`), Anthropic (`"anthropic"`), or Gemini (`"gemini"`) remote security posture: cloud providers continue to enforce `https://` for remote hosts and require a configured API key (except loopback `http://127.0.0.1` / `localhost` test harnesses).
- Adding external scanning or port-sweeping across arbitrary ports not entered by the user; auto-probing inspects only the configured base URL (or default `http://127.0.0.1:11434` when blank).

### Anti-Goals
- Never silently return `0 model(s)` with `error: null` when the user actively probes or selects an unconfigured/unreachable provider.
- Never attach a cloud API key (`openai_api_key`, `rf_llm_api_key`, `anthropic_api_key`, `gemini_api_key`) to a local/LAN `"ollama"` endpoint, and never attach `ollama_api_key` to cloud providers.
- Never double-wait on connection timeouts against an offline `host:port`: only fall back from `/api/tags` to `/v1/models` when the server actively responds over HTTP (such as HTTP `404`/`405` or non-Ollama JSON).

## 3. Constraints

- **Zero-Webserver & Centralized HTTP Builder:** All probes and streams must use `soclens_connectors::http_client` (`reqwest` + `rustls-tls`, `redirect::Policy::none()`, TLS >= 1.2, `verify_ssl`, `ca_bundle`, `https_proxy` / `llm_bypass_proxy`, bounded response readers).
- **Module Size & Workspace Fitness (`soclens-arch-tests`):** Keep every modified module well below the `1,100` LOC hard ceiling (`studios.rs` is `1,051` LOC and `onboarding.rs` is `1,038` LOC; extract local dialect probing and streaming dispatch into a focused `crates/soclens-ai/src/providers/local_llm.rs` module `<= 500` LOC). Maintain zero banned terminology, zero `unsafe`, zero invisible Unicode/BiDi characters, and strict RFC 2606 / RFC 5737 test fixtures (`leak_check` + `gitleaks`).
- **Dual-Chat Parity (`dual-chat-parity`):** Both Threat Hunt Channels (`scope_type = "channel"`) and Queue Alert Triage (`scope_type = "queue"`) must resolve per-provider base URLs, stream tokens/thinking through `StreamingSecretRedactor`, execute audited read-only tools, and hydrate live-discovered models identically.

## 4. Approaches Considered

1. **Approach 1 (Selected): Unified Local / Self-Hosted LLM (`"ollama"` canonical ID) + Per-Provider Isolated URLs + Auto-Dialect Probe & Bounded Cache**
   - Keeps `"ollama"` as the canonical wire ID (normalizing `"local"` / `"local_llm"` aliases to `"ollama"`) and relabels it **Local / Self-Hosted LLM (Ollama, LM Studio, vLLM)**.
   - Splits `rf_llm_base_url` in UI into per-provider `ollama_base_url` (+ optional `ollama_api_key`), `openai_base_url`, `anthropic_base_url`, and `gemini_base_url`.
   - Auto-detects `OllamaNative` vs. `OpenAiCompat` during model discovery and cold-start streaming, caching the resolved dialect and live-discovered model list in bounded in-memory caches so Settings, Onboarding, Chat popovers, and Swarm all hydrate seamlessly.
   - *Trade-off:* Internal provider ID remains `"ollama"` for storage compatibility even when driving LM Studio or vLLM; mitigated by surfacing `detected_dialect` (`"ollama"` or `"openai_compat"`) in discovery metadata and UI badges.
2. **Approach 2: Separate `"ollama"` and `"local_openai"` Providers in UI**
   - Keeps two separate local entries in dropdowns and splits URLs.
   - *Rejected:* Forces users to know/choose protocol dialects manually, directly contrary to the user's goal of combining local LLMs and auto-probing the server type.
3. **Approach 3: Rename Canonical Wire ID from `"ollama"` to `"local_llm"` Everywhere**
   - *Rejected:* Breaks backward compatibility with existing SQLite/PostgreSQL `admin_controlled_settings`, `ai_task_routing` JSON, `llm_visible_providers`, Swarm allowlists, and existing IPC contract tests without adding user-visible value over Approach 1.

## 5. Technical Design (Decided How)

### 5.1 Per-Provider Settings & Isolation (`soclens-core`, `src-tauri`, `soclens-ai`)
- **`crates/soclens-core/src/settings_specs/specs_platform.rs`:**
  - Add `ollama_base_url` (`url`), `ollama_api_key` (`secret`), `openai_base_url` (`url`), `anthropic_base_url` (`url`), and `gemini_base_url` (`url`) under category `"ai"` (all four `*_base_url` keys are already registered in `is_privileged_setting_key` in `crates/soclens-core/src/settings_specs/mod.rs`).
- **Secret Store & Redaction Registration:**
  - Register `("ollama_api_key", "ollama_api_key")` in `src-tauri/src/secret_keys.rs` (`SECRET_KEY_PAIRS`), `crates/soclens-ai/src/swarm/models.rs` (fingerprint hashing), `src-tauri/src/commands/connectors.rs` (`ai_src`), `src-tauri/src/commands/onboarding.rs`, and `src-tauri/src/commands/onboarding_probes.rs`.
  - In `crates/soclens-ai/src/providers/mod.rs`:
    - `resolve_dedicated_llm_api_key("ollama" | "local" | "local_llm", secrets)` returns `secrets.get("ollama_api_key")` (trimmed).
    - `resolve_llm_api_key` adds `"ollama" | "local" | "local_llm"` to the no-generic-fallback list so `rf_llm_api_key` never leaks to a local/LAN HTTP endpoint.
- **URL Resolution & Save-Time Validation:**
  - `validate_notification_setting_value` (`src-tauri/src/commands/settings_store_guard/validation.rs`): validate `ollama_base_url` with `validate_ollama_base_url` (HTTP or HTTPS local/LAN, no IMDS/link-local/obfuscated IP/userinfo/query/fragment/backslash), and validate `openai_base_url`, `anthropic_base_url`, `gemini_base_url` with strict HTTPS (or loopback HTTP) `validate_provider_gateway_base_url` (no userinfo/query/fragment/backslash).
  - `resolve_provider_base_url(provider, settings)` and `can_attach_provider_key(provider, target_base_url, settings)` (`crates/soclens-ai/src/providers/discovery.rs`):
    1. Normalize provider (`"local" | "local_llm"` -> `"ollama"`).
    2. Check dedicated `{prov}_base_url` in `settings.custom_fields` first (or `ms_copilot_directline_url` for `copilot_directline`). If non-empty, use it exclusively (and require `target_origin` to match it in `can_attach_provider_key`).
    3. Else, fall back to `settings.llm_base_url` (`rf_llm_base_url`) **only** when `prov` matches `settings.llm_provider` (defaulting empty `llm_provider` to `"ollama"`) **and** no other provider's `{other_prov}_base_url` already owns that exact `settings.llm_base_url` value.
    4. Else, return `default_base_url_for_provider(&prov)` (`http://127.0.0.1:11434` for `"ollama"`, `https://api.openai.com/v1` for `"openai"`, etc.).
  - Route `orchestrator/mod.rs` (`resolve_effective_llm_request_with_tools`), `swarm/orchestrator.rs`, `triage/llm_runner.rs`, `embeddings.rs`, and `naming.rs` through `resolve_provider_base_url` instead of reading `settings.llm_base_url` directly:
    - **Builder Call — Embeddings (`embeddings.rs`) & Title Generation (`naming.rs`):** Enable both for `"ollama"` (keyless or with optional `ollama_api_key`, validated via `validate_ollama_base_url`) in addition to `"openai"`. For `"ollama"`, `embeddings.rs` dispatches to `POST {openai_base}/embeddings` when `is_local_openai_compat_target` is true and `POST {ollama_root}/api/embed` (`embeddings[][]`, with `404`/`405` fallback to `/v1/embeddings`) when `OllamaNative`; `naming.rs` dispatches to `POST {openai_base}/chat/completions` when `is_local_openai_compat_target` is true and `POST {ollama_root}/api/chat` (`stream: false`) when `OllamaNative`, falling back cleanly to `generate_chat_title(prompt)` on any error.

### 5.2 Auto-Probing Local Dialect & Transport (`crates/soclens-ai/src/providers/local_llm.rs`)
- **`LocalLlmDialect` (`"ollama"` | `"openai_compat"`):**
  - Input URL validation: validate raw URL (defaulting blank to `http://127.0.0.1:11434`) via `validate_ollama_base_url` first so any invalid scheme, IMDS/link-local IP, userinfo, query, fragment, or backslash fails closed immediately.
  - Candidate path normalization (`resolve_local_probe_plan(validated_url)`):
    - Strip trailing `/`, `/api/tags`, `/api/chat`, `/v1/models`, `/models`, `/v1/chat/completions`, `/chat/completions` (case-insensitive).
    - If the input URL explicitly ended with `/v1`, `/v1/models`, `/v1/chat/completions`, `/models`, `/chat/completions`, or a non-root custom prefix: probe **OpenAI-compatible** `GET {openai_base}/models` first; if it returns an HTTP status error or non-model JSON (not a TCP connect timeout/refusal), fall back to **Ollama** `GET {ollama_root}/api/tags`.
    - Otherwise (bare root URL like `http://127.0.0.1:11434` or `http://127.0.0.1:1234`, or `/api/tags`): probe **Ollama** `GET {ollama_root}/api/tags` first; if it returns an HTTP non-2xx status (such as `404 Not Found` on LM Studio, vLLM, `llama.cpp`, LocalAI) or JSON lacking a `"models"` array, immediately probe **OpenAI-compatible** `GET {ollama_root}/v1/models`. If TCP connection itself fails (refused/timed out), fail fast without a duplicate connect attempt to the same offline `host:port`.
  - Model parsing:
    - Ollama `/api/tags`: extract `models[].name` (fallback `models[].model`).
    - OpenAI `/v1/models`: extract `data[].id` (fallback `data[].name` or `models[].id` / `models[].name` for hybrid local gateways), up to 200 entries, partitioned via `partition_chat_and_embedding_models`.
  - Bounded in-memory caches (`MAX_LOCAL_CACHE_ENTRIES = 64`):
    - **Dialect cache:** `(normalized_origin_and_path) -> (LocalLlmDialect, resolved_transport_base_url)` so subsequent chat/tool turns, Swarm workers, embeddings, and title generation immediately use the right transport.
    - **Live catalog cache:** `(provider, normalized_base_url, api_key_fingerprint) -> (Vec<String>, Vec<String>, Option<&'static str>)` so non-probing catalog reads (`list_ai_models(..., probe: false)`) in Threat Hunt and Queue Copilot return the real hydrated models discovered in Onboarding/Settings rather than static placeholders.
- **Streaming & Native Tool Execution (`stream_local_llm`):**
  - **Builder Call — Dialect-Aware Native Tool Gating:** Expose `is_local_openai_compat_target(raw_base_url: &str) -> bool` (true when cached dialect is `OpenAiCompat` or URL path explicitly targets `/v1` / `/models` / `/chat/completions`). In `orchestrator/mod.rs` and `swarm/models.rs`, enable native tool declarations and Swarm `supports_tools` for `"ollama"` when `is_local_openai_compat_target` is `true` (and `supports_native_tools(model, routing)`), while keeping `OllamaNative` (`/api/chat`) text+thinking-only with an explicit non-function-calling `tool_suffix` so `/api/chat` models are never instructed to emit raw tool JSON.
  - When `provider` normalizes to `"ollama"`:
    - If resolved dialect is `OpenAiCompat` (via cache or explicit `/v1` URL), call `openai::stream_openai_compat_with_local_policy(..., allow_local_http = true)` which validates with `validate_ollama_base_url` (allowing local/LAN HTTP & HTTPS) and executes full SSE streaming, reasoning extraction, `StreamingSecretRedactor`, and native tool-calling loops.
    - If resolved dialect is `OllamaNative`, call `streams::stream_ollama` (attaching `.bearer_auth` when `ollama_api_key` is non-empty, and continuing to emit both `/message/thinking` and `/message/content` deltas).
    - If dialect is uncached on a bare root URL (cold chat turn before discovery), attempt `POST {root}/api/chat`; if the server responds `404` or `405` before streaming tokens, cache `OpenAiCompat` (`{root}/v1`) and transparently dispatch to `openai::stream_openai_compat_with_local_policy`.

### 5.3 UI Hydration, Onboarding & Dual-Chat (`ui/src/`)
- **`ui/src/views/settings/aiProviderConfig.ts`:**
  - Expose `getAiProviderLabel(providerId: string): string` and `getAiProviderShortLabel(providerId: string): string` helpers so every Settings, Diagnostics, Task-Routing, and Chat surface renders human-readable labels instead of raw `"ollama"`.
  - Relabel `"ollama"` to `"Local / Self-Hosted LLM (Ollama, LM Studio, vLLM)"` with `keys: ["ollama_base_url", "ollama_api_key"]`.
  - Relabel `"openai"` to `"OpenAI (Cloud / Enterprise Gateway)"` with `keys: ["openai_api_key", "openai_base_url", "rf_llm_api_key"]`.
  - Update `"anthropic"` to `keys: ["anthropic_api_key", "anthropic_base_url"]` and `"gemini"` to `keys: ["gemini_api_key", "gemini_base_url"]`.
- **`ui/src/views/onboarding/OnboardingAiStep.tsx`:**
  - Update labels/placeholders for `"ollama"` (`"Local / Self-Hosted LLM (Ollama, LM Studio, vLLM)"`, base URL placeholder `"http://127.0.0.1:11434 or http://127.0.0.1:1234/v1"`), expose optional API key input for authenticated local servers, and display the auto-detected dialect in the connection test detail message.
- **Dual-Chat (`ui/src/hooks/useFreeChatModelsAndKnowledge.ts`, `ui/src/views/queue/QueueCopilotShell.tsx`, `ui/src/components/chat/ChatModelPopover.tsx`):**
  - Stop passing `settings.llm_base_url` as `baseUrl` override to `soclensApi.listAiModels(...)` so each provider resolves its own isolated endpoint on the backend.
  - Update `"ollama"` display label in `ChatModelPopover.tsx` to `"Local LLM"` / `"Local / Self-Hosted LLM"`.

### 5.4 Complete Settings Window Audit & Remediation (`ui/src/views/settings/`, `ui/src/views/admin/`, `src-tauri/src/`)
A full audit of all 16 sections in `SettingsView.tsx` identified eight concrete Settings-window defects that must be remediated alongside the unified Local LLM changes:

1. **`AiSettingsSection.tsx` + `SettingsSectionRouter.tsx` + `SettingsCategoryPanel.tsx` — Broken `Clear` / `WILL CLEAR` State & Missing `showTechnicalKeys`:**
   - Neither `SettingsSectionRouter.tsx` (`case "ai_policy"`) nor `SettingsCategoryPanel.tsx` (`selectedCat === "ai"`) passed `clearKeys` into `AiSettingsSection` (and `SettingsCategoryPanel.tsx` omitted `showTechnicalKeys`). Clicking **Clear** on an AI key or URL continued rendering `<Badge>LOCAL CONFIG</Badge>` and `"Configured — leave blank to keep existing key"` instead of `<Badge variant="destructive">WILL CLEAR</Badge>` and `"Will clear on save"`.
   - *Fix:* Thread `clearKeys: string[]` and `showTechnicalKeys` into `AiSettingsSection`, render `WILL CLEAR` badge + clear-pending placeholder when `clearKeys.includes(spec.key)`, and hide redundant Clear clicks while queued for deletion.
2. **`AiSettingsSection.tsx` — Post-Save Secret Rotation Fails to Re-Probe Models:**
   - `aiHydrationSignature` previously hashed `it.secret ? String(it.configured) : it.value` and only watched `rf_llm_provider` and `rf_llm_base_url`. Rotating an already-configured API key kept `configured === true` across `Save Changes`, so `aiHydrationSignature` never changed and stale `HTTP 401` probe errors persisted after save.
   - *Fix:* Watch all per-provider `*_base_url` keys and re-run `refreshModels(true, true)` whenever fresh `items` arrive from `get_structured_settings` after a save/rehydrate/profile switch.
3. **`AiSettingsSection.tsx` — Provider Accordion Readiness Badges, Inline `Test & Hydrate`, & Stale Shared-URL Cleanup:**
   - Keyless Local LLM (`"ollama"`) showed no readiness badge on its accordion row (`hasConfiguredKey` was always `false`), had no inline test button inside the expanded accordion, and did not auto-open the active provider accordion when switching profiles in `Profiles & Storage`.
   - *Fix:* Render `DETECTED: OLLAMA` / `DETECTED: OPENAI-COMPAT` + `ENDPOINT CONFIGURED` (or `DEFAULT LOCALHOST`) + `KEY HYDRATED` badges on provider rows; add an inline **Test & Hydrate** button inside each expanded provider accordion (probing unsaved draft URL/key via `testOnboardingAiConnection` or saved config via `listAiModels(grp.id, undefined, true)`); sync `openGroups` on `effProvider` transitions; and automatically queue `onClearKey("rf_llm_base_url")` whenever a per-provider `*_base_url` is edited/cleared or `rf_llm_provider` changes while a prior `rf_llm_base_url` is configured.
4. **`AiTaskRoutingPanel.tsx` — 7 Task Routing Comboboxes Empty on Draft Probe & Raw `"ollama"` Badges:**
   - Draft-probed models were not merged into the `catalog` prop passed to `AiTaskRoutingPanel`, leaving all 7 task slots empty until after saving, and model option badges displayed raw `"ollama"`.
   - *Fix:* Merge live draft-probed `chat_models` and `embedding_models` into `catalog` in `AiSettingsSection.tsx`, and map provider badges through `getAiProviderShortLabel` (`"Local LLM"`).
5. **`SettingsSidebar.tsx` & `SettingsSearchResults.tsx` — Search Keywords & Duplicate Shared URL Field:**
   - `SettingsSidebar.tsx` (`ai_policy` keywords) lacked `"local"`, `"self-hosted"`, `"lm studio"`, `"vllm"`, `"llama.cpp"`, `"localai"`, and `"litellm"`. Meanwhile, searching `"base url"` or `"llm"` in `SettingsSearchResults.tsx` exposed the superseded `rf_llm_base_url` field alongside per-provider `*_base_url` fields, and `SettingsCategoryPanel.tsx` rendered raw `"ollama"` in `rf_llm_provider` choice dropdowns.
   - *Fix:* Expand `ai_policy` search keywords in `SettingsSidebar.tsx`, pass `hiddenKeys={["rf_llm_base_url"]}` in `SettingsSearchResults.tsx` whenever `rf_llm_base_url` is unconfigured (relabeling `rf_llm_base_url` to `"Shared LLM Base URL (Fallback)"` when configured), and format `rf_llm_provider` choices via `getAiProviderLabel` in `SettingsCategoryPanel.tsx`.
6. **`PersonalWorkspaceSections.tsx` (`ConnectedServicesSummary` — Settings -> Connected Services):**
   - Unlocked workspace-scoped AI settings (`rf_llm_provider`, `rf_llm_reasoning_effort`, `rf_llm_model`) rendered as raw `<Input>` textboxes displaying literal `"ollama"`.
   - *Fix:* Render `item.choices` entries in `ConnectedServicesSummary` with `<Select>` controls using `getAiProviderLabel` for `rf_llm_provider`.
7. **`AdminDiagnosticsPanel.tsx` & `src-tauri/src/commands/connectors.rs` (Settings -> Diagnostics & Doctor):**
   - `AdminDiagnosticsPanel.tsx` rendered raw `ollama · auto`, and `connectors.rs` (`test_connector_health_mode_inner`) hardcoded `ai_src = "local"` even when `ollama_api_key` came from vault/PAM/DB and omitted the resolved endpoint / detected dialect.
   - *Fix:* Format `LLM Provider` in `AdminDiagnosticsPanel.tsx` via `getAiProviderLabel`, report `src_of("ollama_api_key")` (when configured) or `"local"` in `connectors.rs`, and include the resolved base URL and detected dialect in the `"LLM Provider"` health card detail.
8. **`PamSecretManagerSection.tsx` (`VaultSecretMapTable`), `AdminDbControlledSection.tsx` (`Admin Locks & Sources`), & PostgreSQL/SQLite `db_admin_sync.rs`:**
   - Verify end-to-end that `ollama_api_key` appears in PAM `Secret Path Mappings` (`secretKeyMetadata`), all five new keys (`ollama_base_url`, `ollama_api_key`, `openai_base_url`, `anthropic_base_url`, `gemini_base_url`) appear under category `"ai"` in `AdminDbControlledSection`, and `collect_admin_db_updates` / `collect_admin_db_deletes` synchronize and lock them identically across SQLite and shared PostgreSQL.

## 6. Threat Model (STRIDE + CSA MAESTRO)

| Threat ID | Boundary & Attack Vector | Fail-Closed Control | Negative Security Test | AST / CI Invariant |
| :--- | :--- | :--- | :--- | :--- |
| **T-LOC-01** | SSRF / cloud IMDS / link-local / scheme / path smuggling via `ollama_base_url`, `openai_base_url`, `anthropic_base_url`, `gemini_base_url`, or auto-probe fallback (`http://169.254.169.254`, `file://`, obfuscated IPs `0177.0.0.1`, embedded userinfo, `?query`, `#fragment`, `\`, HTTP 30x redirects) | Validate `ollama_base_url` via `validate_ollama_base_url` and cloud `*_base_url` via strict HTTPS/loopback `validate_provider_gateway_base_url` at save time, onboarding, discovery, and stream time. Block remote `http://` on `openai`/`anthropic`/`gemini`. Centralized `reqwest` builder enforces `redirect::Policy::none()`. | `local_llm_and_provider_urls_reject_ssrf_imds_and_remote_cloud_http` | `soclens-arch-tests` centralized HTTP builder & `redirect::Policy::none()` |
| **T-LOC-02** | Unprivileged analyst EoP / SSRF via `save_settings`, `save_structured_settings`, `list_ai_models`, or `test_onboarding_ai_connection` in `Unlocked` workspace | Keep all `*_base_url` keys in `is_privileged_setting_key` (admin-only write + `ForensicAuditLog`). `list_ai_models` rejects unsaved non-loopback `base_url` overrides. In `AuthPhase::Unlocked`, `test_onboarding_ai_connection` requires admin role (`is_caller_admin`) whenever probing non-loopback or custom URLs. | `non_admin_cannot_save_or_probe_custom_provider_base_urls` | `ai_pg_hydration_tests` & `onboarding_tests` RBAC gates |
| **T-LOC-03** | Cross-provider credential leakage (sending `openai_api_key` or `rf_llm_api_key` to a local/LAN HTTP `"ollama"` server, or sending `ollama_api_key` / custom-gateway keys to `api.openai.com`) | Isolate `ollama_api_key` exclusively to `"ollama"` (`resolve_llm_api_key` never falls back to `rf_llm_api_key` for `"ollama"`). Enforce `can_attach_provider_key` per dedicated `{prov}_base_url` origin. Zeroize ephemeral probe payloads on drop and redact all error strings with `redact_secrets`. | `local_llm_isolates_credentials_from_cloud_providers_and_redacts_errors` | `leak_check` + `gitleaks` |
| **T-LOC-04** | Outbound prompt / tool secret leakage or prompt injection across local OpenAI-compatible & Ollama streams (CSA MAESTRO / Lethal Trifecta) | Pass all prompts through `sanitize_llm_request` (`redact_secrets`) before egress, wrap untrusted alert/tool outputs in delimiters, stream tokens/thinking through `StreamingSecretRedactor`, and enforce `AIPolicyConfig` circuit breakers + Global Kill Switch across both `channel` and `queue`. | `local_llm_openai_compat_stream_redacts_secrets_and_audits_tools` | `soclens-arch-tests` AI redaction & dual-chat parity |
| **T-LOC-05** | Resource exhaustion / DoS via oversized `/api/tags` or `/v1/models` payload, unbounded dialect/model caches, or double connect-timeout hangs on offline servers | Read discovery responses via `read_bounded_json(..., MAX_DISCOVERY_RESPONSE_BYTES)` (512 KiB), cap discovered models at 200, cap in-memory dialect & catalog caches at 64 entries (FIFO/LRU eviction), and skip second-dialect fallback on TCP connect timeout/refusal. | `local_llm_discovery_enforces_size_bounds_and_fast_offline_fail` | Integration tests |

## 7. Left to the Builder

- Internal helper structuring inside `crates/soclens-ai/src/providers/local_llm.rs` and exact badge styling in `AiSettingsSection.tsx` (using existing `Badge` variants `"cyan"` / `"ok"`).
- Exact cache key serialization format for the 64-entry bounded in-memory dialect and live-model caches, provided API keys are hashed (SHA-256) rather than stored in plaintext cache keys.
