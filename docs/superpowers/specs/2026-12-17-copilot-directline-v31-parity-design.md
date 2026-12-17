# Copilot Studio Direct Line v3.1 Parity Design (Tools, Streaming, Typing & Thinking)

## 1. Intent & Background
In SOCLens `v3.1.0`, the `copilot_directline` integration supported full multi-turn read-only SOC tool execution (`<tool_call>` / `<tool_result>` protocol paired with `COPILOT_STUDIO_AGENT_INSTRUCTIONS.md`) as well as live typing, incremental streaming (`channelData.streamType` / `streaminfo` entities), `DynamicPlan*` trace/event reasoning steps, harness `thought`/`toolCall` entities, `<think>...</think>` tag splitting, and transitional narration handling.

During the `v4.0` native Rust rewrite, `crates/soclens-ai/src/providers/directline.rs` was implemented as a single-turn `message`-only poller with `tools: Vec::new()`, stripping `[Active Per-Chat Tools ...]` from system prompts and ignoring `typing`, `trace`, and `event` activities. As a result, Copilot Studio agents over Direct Line v3 have zero awareness of enabled SOCLens tools and produce no live typing or thinking feedback.

This design restores full `v3.1.0` Direct Line capability in pure Rust across both **AI Threat Hunt** (`scope_type = "channel"`) and **Queue Alert Triage** (`scope_type = "queue"`).

## 2. Goals, Non-Goals & Constraints
- **Goals:**
  1. Attach active per-chat read-only tool declarations (`build_native_tool_declarations`) for `copilot_directline` and inject `v3.1.0`-compatible `[Analyst Instructions]` (`Operational Rules`, Code Interpreter suppression, `<tool_call>` JSON contract, and `Permitted Read-Only Tools:` catalog).
  2. Execute multi-turn `<tool_call>` (and explicit Direct Line `event` tool-call) loops via `NativeToolExecutor` + `ToolLoopGuard` + period-2..4 repeating-cycle detection, posting redacted, untrusted-framed `<tool_result name="..." ok="true|false">` payloads and `[Next Step Rule]` / `[Guardrail Notice]` guidance back to the active Direct Line `conversationId`.
  3. Strip `<tool_call>...</tool_call>` blocks and split `<think>...</think>` blocks live from streamed tokens so raw protocol tags never leak into chat bubbles.
  4. Parse Direct Line `typing`, `trace`, `event` (`DynamicPlan*`), and `message` activities (`streamType`: `informative`, `streaming`, `final`; harness `thought` & `toolCall` entities; `inputHint: "ignoringInput"`; transitional mid-step bubbles) into `StreamDelta::Thinking` and `StreamDelta::Token` while holding polling open until active streams/plans settle.
  5. Compact oversized JSON telemetry blocks (`compact_copilot_context_text`) before Direct Line egress so Copilot Studio's built-in Code Interpreter sandbox does not attempt to write Python parser scripts.
  6. Retry malformed `<tool_call>` JSON (up to 2 retries), auto-continue thinking-only or mid-step transitional turns (up to 2 continuations), and handle Ask-Only `<tool_call>` emissions gracefully with a `GuardRejection` trace + plain-Markdown follow-up notice.
  7. Restore `docs/COPILOT_STUDIO_AGENT_INSTRUCTIONS.md` for v4.0 users.
- **Non-Goals:**
  - Bot Framework `OAuthCard` (`signin/tokenExchange`) MSAL Entra user token-exchange (Direct Line Secret and Token Endpoint authentication already work).
  - Adding `copilot_directline` to autonomous background Swarm standing-cron schedules (which intentionally reject delegated interactive Copilot providers).
- **Architectural Constraints (`AGENTS.md`):**
  - Pure Rust (`reqwest` + `rustls-tls` centralized client builder, zero new crates, zero `unsafe`, zero HTTP listeners).
  - Target `<= 500` LOC per Rust source file (`providers/directline/` decomposed into focused submodules).
  - Dual-Chat parity across `channel` and `queue` scopes (`StreamingSecretRedactor`, forensic audit logs, tenant isolation, Kill Switch cancellation).

## 3. Approaches Considered
1. **Approach A (Selected): Modular `providers/directline/` Submodules with `v3.1.0` Protocol & Activity Engine**
   - Decomposes `directline.rs` into `providers/directline/{mod.rs, activity_parser.rs, stream_filters.rs, tool_protocol.rs}` (each `<= 500` LOC).
   - Preserves 100% wire compatibility with existing published Copilot Studio agents using `v3.1.0`'s `Permitted Read-Only Tools:` + `<tool_call>` / `<tool_result>` instructions while adding Direct Line `event` (`soclens.tool_call`) support and full `NativeToolExecutor` + `ToolLoopGuard` parity with OpenAI/Gemini.
2. **Approach B: Two-Stage Helper Model Only (`turn_runner.rs`)**
   - Relies on a secondary OpenAI/Gemini model to run tools before calling Direct Line. Rejected because analysts using Copilot Direct Line as their primary provider have no secondary LLM configured, and it still fails to restore Direct Line `typing`/`thinking`/`DynamicPlan*` streaming.
3. **Approach C: Direct Line WebSocket `streamUrl` Transport**
   - Adds a WebSocket client crate for `streamUrl`. Rejected because Copilot Studio delivers `typing`, `streamType: "streaming"`, and `DynamicPlan*` `trace`/`event` activities over standard Direct Line REST `GET /activities` polling with zero extra dependencies and full corporate proxy/CA-bundle compatibility.

## 4. Module Architecture (`crates/soclens-ai/src/providers/directline/`)
- `mod.rs`: URL validation, session cache, token generation/refresh, HTTP `POST`/`GET` activity transport, poll-settle state machine, and multi-turn `stream_directline_with_tools` loop.
- `activity_parser.rs`: Adaptive Card extraction, `channelData` / `streaminfo` metadata (`streamType`, `streamId`, `streamSequence`), `DynamicPlan*` trace/event parser, harness `thought` & `toolCall` entity extractor, transitional narration detector (`is_transitional_copilot_text`, `looks_like_incomplete_copilot_response`), and multi-step `replyToId` validation.
- `stream_filters.rs`: Incremental `StreamThinkSplitter` (`<think>...</think>` -> thinking vs visible text) and `TagStripStreamFilter` (strips `<tool_call>...</tool_call>` across arbitrary chunk boundaries).
- `tool_protocol.rs`: `Permitted Read-Only Tools:` catalog formatter, `[Analyst Instructions]` + compact turn-reminder builder, `compact_copilot_context_text`, JSON-string-aware `<tool_call>` + fenced-JSON extractor, `<tool_result>` untrusted-delimiter formatter (escaping `</tool_result>`), SHA-256 duplicate large-result stubber, and period-2..4 repeating-cycle detector.

## 5. Threat Model (STRIDE + CSA MAESTRO)

| Threat ID | Boundary & Attack Vector | Fail-Closed Control | Negative Security Test | AST / CI Invariant |
| :--- | :--- | :--- | :--- | :--- |
| **T-DLT-01** | Prompt-injected Copilot reply invokes undeclared, disabled, or mutating tool (`splunk_delete`, disabled integration, or Ask-Only mode) via `<tool_call>` or `event` activity | Enforce strict active-tool allowlist (`allowed_names` derived from `req.tools`) in `directline` AND second-layer `execute_native_tool` (`is_forbidden_mutating_method`, `check_tool_allowed`, `KillSwitchController`). Emit `StreamDelta::GuardRejection` (`status: "blocked"`) for forensic audit logging on every rejected call. | `directline_blocks_undeclared_mutating_and_ask_only_tool_calls_with_audit` | `soclens-arch-tests` + `ReadOnlyToolRegistry` allowlist |
| **T-DLT-02** | Delimiter-breakout / prompt injection inside tool JSON output (`</tool_result><tool_call>...`) or untrusted alert telemetry | Wrap every tool output via `execute_native_tool` (`wrap_untrusted_tool_json`), redact via `redact_json_value` + `redact_secrets`, and escape any case-insensitive `</tool_result>` occurrence (`[escaped:/tool_result]`) before posting `<tool_result>` back to Direct Line. | `directline_escapes_tool_result_closing_tags_and_redacts_tool_secrets` | Redaction & untrusted-framing unit + wiremock tests |
| **T-DLT-03** | Infinite tool loop, alternating cycle (`A -> B -> A -> B`), or malformed `<tool_call>` DoS | Enforce `ToolLoopGuard` (`max_tool_steps`, `max_identical_tool_calls`, `max_same_tool_failures`), period-2..4 `detect_repeating_cycle`, `MAX_MALFORMED_JSON_RETRIES = 2`, `MAX_COPILOT_CONTINUATIONS = 2`, `MAX_TOOL_CALLS_PER_DIRECTLINE_TURN = 16`, and bounded response/stream buffers. | `directline_halts_on_tool_loop_breakers_cycles_and_malformed_json_cap` | Bounded loop policy & `DirectLinePollConfig` |
| **T-DLT-04** | Secret leakage across `<think>`, `typing`, `DynamicPlan` trace thoughts, tool arguments, or outbound `<tool_result>` | Redact all outbound prompts, `[Analyst Instructions]`, and `<tool_result>` payloads with `redact_secrets`; redact every emitted `StreamDelta::Thinking`, `StreamDelta::Token`, `StreamDelta::ToolTrace`, and `StreamDelta::GuardRejection` at provider boundary and via `turn_runner` `StreamingSecretRedactor`. | `directline_redacts_secrets_across_thinking_traces_streaming_and_tool_results` | `leak_check` + `gitleaks` |
| **T-DLT-05** | Raw `<tool_call>` or `<think>` tags leaking into visible chat markdown across split streaming chunks | Pipe all streaming and final visible chunks through `StreamThinkSplitter` followed by `TagStripStreamFilter`, and strip consumed `<tool_call>` spans from final non-streamed text. | `directline_strips_split_think_and_tool_call_tags_from_visible_tokens` | Unit + property/chunk-split tests |
| **T-DLT-06** | Cross-tenant bleed in Queue Triage or Hunt Channels during Direct Line tool execution | Bind queue alert `tenant_id` via `bind_queue_tenant_scope` before building `NativeToolExecutor` and isolate `SESSION_CACHE` by `SHA-256(tenant_id:scope_type:scope_id:sub_id + base_url + auth_material)`. | `directline_dual_chat_tool_loop_enforces_tenant_isolation_across_channel_and_queue` | Dual-Chat parity integration test |
