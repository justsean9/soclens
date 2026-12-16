# Copilot Studio Direct Line v3 Integration Design (SOCLens v4.0.1)

## 1. Intent & Background
Enable analysts to configure and converse with **Microsoft Copilot Studio** agents in SOCLens (across both **AI Threat Hunt** channels/DMs and **Queue Alert Triage** threads) using a **Direct Line Secret** (`ms_copilot_directline_secret`) or optional **Mobile/Web Channel Token Endpoint** (`ms_copilot_token_endpoint`), with optional custom/regional Direct Line base URL (`ms_copilot_directline_url`).

## 2. Protocol Contract (Bot Framework Direct Line 3.0 & Copilot Studio)
Verified against Microsoft Learn documentation:
- **Base URL:** `https://directline.botframework.com/v3/directline` (or regional endpoint such as `https://europe.directline.botframework.com/v3/directline`).
- **Authentication:**
  - **Direct Line Secret (primary):** `Authorization: Bearer <secret>` passed to `POST {base}/conversations` (start conversation) or `POST {base}/tokens/generate` (non-invasive credential probe).
  - **Token Endpoint (fallback when secret is empty):** `GET <token_endpoint>` (no `Authorization` header) returns `{ token, expires_in, conversationId }`, then `POST {base}/conversations` with `Authorization: Bearer <token>`.
  - **Token Refresh:** `POST {base}/tokens/refresh` with `Authorization: Bearer <token>` before `expires_in` elapses.
- **Messaging & Watermark Polling:**
  - `POST {base}/conversations/{conversationId}/activities` with `Authorization: Bearer <token>` and `{ type: "message", from: { id: "dl_<uuid>", name: "SOCLens Analyst" }, text, textFormat: "markdown" }`.
  - `GET {base}/conversations/{conversationId}/activities?watermark=<w>` with `Authorization: Bearer <token>`. Preserve previous `watermark` if omitted/null; deduplicate by `activity.id`; ignore echo activities from `from.id == session.user_id`; ignore proactive greeting messages preceding `sent_id` unless `replyToId == sent_id`.

## 3. Approaches Considered
1. **Approach A (Selected): Hardened HTTP GET Watermark Polling + Bounded In-Memory Session Cache**
   - Uses SOCLens's centralized `reqwest` (`rustls-tls`) client with zero new dependencies, automatic proxy/CA-bundle/TLS support, and `redirect::Policy::none()`.
   - Caches `{ conversationId, token, watermark, expires_at, seen_ids }` in memory per chat scope `(tenant_id, scope_type, scope_id, sub_id)` so multi-turn Copilot Studio topic/slot state is preserved.
   - Trade-off: `typing` indicators (WebSocket-only in Direct Line) are not streamed, and replies arrive per-message rather than token-by-token.
2. **Approach B: Pure Stateless HTTP GET Polling**
   - Starts a new conversation on every turn. Rejected because Copilot Studio agents lose multi-turn topic/slot memory.
3. **Approach C: WebSocket `streamUrl` + HTTP GET Fallback**
   - Lower latency and `typing` indicators, but requires a new WebSocket dependency and custom proxy/CA-bundle TLS wiring. Deferred unless future UX requires live typing indicators.

## 4. Threat Model (STRIDE + CSA MAESTRO)

| Threat ID | Boundary & Attack Vector | Fail-Closed Control | Negative Security Test | AST / CI Invariant |
| :--- | :--- | :--- | :--- | :--- |
| **T-DL-01** | SSRF / scheme smuggling on Direct Line base URL or Token Endpoint (`http://` remote, `169.254.169.254`, `file://`, obfuscated IPs, embedded creds, query/fragment on base URL, HTTP 30x redirects) | Validate base URL via `validate_directline_base_url` (`validate_outbound_url` + reject `\`, control chars, `?`, `#`); validate token endpoint via `validate_directline_token_endpoint` (`validate_outbound_url` + reject `#`, control chars/whitespace). Use centralized `reqwest` builders (`redirect::Policy::none()`, TLS >= 1.2, `verify_ssl`, `ca_bundle`, `https_proxy`). Enforce `can_attach_provider_key` during discovery/probing. | `directline_rejects_ssrf_insecure_and_smuggled_urls` | `soclens-arch-tests` centralized HTTP client & `redirect::Policy::none()` |
| **T-DL-02** | Path traversal / SSRF smuggling via malicious server-returned `conversationId` (`../../admin`, `abc?x=1`) | Validate & percent-encode `conversationId` with `validate_and_encode_path_segment` before building `/conversations/{id}/activities`. Pass `watermark` strictly via `.query(&[("watermark", wm)])`. | `directline_rejects_malicious_conversation_id_path_traversal` | Clippy + wiremock negative test |
| **T-DL-03** | Credential leakage or cross-provider credential misrouting (`ms_copilot_directline_secret`, `ms_copilot_token_endpoint`, session `token`, or M365 `ms_copilot_client_secret`) | Store session tokens in `zeroize::Zeroizing<String>`; redact `api_key` and `directline_token_endpoint` in `Debug for LlmStreamRequest`; wrap all error details in `redact_secrets`. In `resolve_dedicated_llm_api_key("copilot_directline", ...)`, prefer `ms_copilot_directline_secret` first, optionally fallback to `ms_copilot_bearer_token`, and NEVER fallback to `ms_copilot_client_secret`. Never attach `Authorization` header to `GET <token_endpoint>`. | `directline_never_leaks_secret_or_token_endpoint_in_errors_or_debug` + `directline_prefers_directline_secret_over_m365_credentials` | `leak_check` + `gitleaks` |
| **T-DL-04** | Cross-tenant or post-rotation session bleed in in-memory session cache | Key `DirectLineSessionCache` by `SHA-256(session_key + "\0" + normalized_base_url + "\0" + auth_material)` where `session_key = "{tenant_id}:{scope_type}:{scope_id}:{sub_id}"`. Stateless requests (`session_key = None`) bypass cache completely. | `directline_session_cache_isolates_tenants_and_invalidates_on_secret_rotation` | Concurrency & isolation integration test |
| **T-DL-05** | Outbound/inbound secret leakage & prompt injection (Lethal Trifecta) | Run `sanitize_llm_request` (`redact_secrets` on `system_prompt` & `user_prompt`) before activity egress; run `redact_secrets` on extracted bot message/card text before emitting `StreamDelta::Token`; keep native SOCLens tool calling disabled (`tools: Vec::new()`) for `copilot_directline`. | `directline_redacts_outbound_secrets_and_inbound_replies` | `soclens-arch-tests` AI redaction invariants |
| **T-DL-06** | Resource exhaustion / DoS (oversized JSON response, infinite polling, unbounded session cache, ignored Kill Switch) | Bound all JSON reads with `read_bounded_json(..., MAX_DIRECTLINE_RESPONSE_BYTES)` (2 MiB) and error reads with `MAX_ERROR_BODY_BYTES`; bound polling timeout & max poll iterations (`DirectLinePollConfig`); cap `DirectLineSessionCache` at `MAX_DIRECTLINE_SESSIONS = 128` (oldest-entry eviction); abort cleanly on `CancellationToken`. | `directline_enforces_response_size_and_poll_timeout_bounds` | Integration tests |

## 5. Dual-Chat, Onboarding & Settings Parity
- **Dual-Chat Parity:** `execute_dual_chat_turn` and `execute_dual_chat_turn_with_stream` route both `scope_type = "channel"` and `scope_type = "queue"` through `resolve_effective_llm_request_with_tools`, which resolves `ms_copilot_directline_url`, `ms_copilot_directline_secret`, `ms_copilot_token_endpoint`, and `session_key`.
- **Onboarding & Settings:** `onboarding.rs` and `onboarding_probes.rs` save/probe `copilot_directline` credentials under `ms_copilot_directline_secret` and `ms_copilot_directline_url` (fixing the prior bug where they were written to `ms_copilot_bearer_token`). `OnboardingAiStep.tsx` and `AiSettingsSection.tsx` surface Direct Line Secret + URL cleanly without requiring Entra ID fields.
