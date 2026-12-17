# Copilot Studio Direct Line v3.1 Parity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restore full `v3.1.0` Copilot Studio Direct Line v3 tool calling (`<tool_call>` / `<tool_result>` multi-turn loop), live typing/streaming deltas, and thinking/plan trace extraction in pure Rust across SOCLens Dual-Chat.

**Architecture:** Decompose `crates/soclens-ai/src/providers/directline` into four `<= 500` LOC submodules (`mod.rs`, `activity_parser.rs`, `stream_filters.rs`, `tool_protocol.rs`), enable `build_native_tool_declarations` for `copilot_directline` in `orchestrator/mod.rs`, wire `NativeToolExecutor` + `ToolLoopPolicy` through `providers/mod.rs`, and restore `docs/COPILOT_STUDIO_AGENT_INSTRUCTIONS.md`.

**Tech Stack:** Rust (`tokio`, `reqwest` with `rustls-tls`, `serde_json`, `regex`, `sha2`, `zeroize`), `wiremock` (dev-dependency).

**Spec:** `docs/superpowers/specs/2026-12-17-copilot-directline-v31-parity-design.md`

## Global Constraints

- Target `<= 500` LOC per Rust module (hard ceiling `<= 1,100` LOC).
- Zero new crate dependencies, zero `unsafe` blocks, zero `reqwest::Client::new()` or `Client::builder()` in production code.
- Redact all outbound activities, `<tool_result>` payloads, thinking chunks, tokens, and tool traces via `redact_secrets` / `redact_json_value`.
- Enforce Dual-Chat parity across `scope_type = "channel"` and `scope_type = "queue"` with strict `tenant_id` isolation and forensic `ai_tool_call` audit logging.
- Preserve all existing Direct Line v3 security invariants (SSRF/scheme checks, `redirect::Policy::none()`, `conversationId` path-segment encoding, token refresh, 404 session recovery, and secret scrubbing).

## Review Focus

1. **Copilot emits `<tool_call>` while chat is in Ask-Only mode (`tools: []`):** Must strip `<tool_call>` from visible output, emit `StreamDelta::GuardRejection` (`status = "blocked"`), and send one `[System Notice]` follow-up turn if visible text was empty so the user gets a clean plain-Markdown answer.
2. **Multi-step Copilot Studio reply has `replyToId` pointing to an internal `DynamicPlan` step ID rather than `sent_id`:** Must accept the reply once `sent_id` has been echoed (or watermark has advanced), while still rejecting proactive greetings before `sent_id` and stale replies whose `replyToId` matches an earlier user turn's `sent_id`.
3. **Split `<think>` or `<tool_call>` tags across incremental `streamType = "streaming"` `typing` activities followed by `streamType = "final"` `message`:** Must emit only unseen suffix text on `final`, route `<think>` content strictly to `StreamDelta::Thinking`, and never leak `<tool_call>` JSON to `StreamDelta::Token`.
4. **Tool output JSON contains literal `</tool_result>` or raw API tokens:** Must escape closing `</tool_result>` tags case-insensitively to `[escaped:/tool_result]` and redact secrets before posting back to Direct Line.
5. **Alternating 2-tool loop (`tool_a -> tool_b -> tool_a -> tool_b` with identical results) or malformed `<tool_call>` JSON:** Must detect repeating cycle / cap malformed retries at 2, post `[Guardrail Notice]`, and synthesize a clean final response instead of hanging or timing out.

---

### Task 1: Streaming Tag Filters & Activity / Thinking Parser (`stream_filters.rs` + `activity_parser.rs`)

**Files:**
- Create: `crates/soclens-ai/src/providers/directline/stream_filters.rs`
- Create: `crates/soclens-ai/src/providers/directline/activity_parser.rs`
- Create: `crates/soclens-ai/src/providers/directline/mod.rs` (move from `directline.rs`)
- Delete: `crates/soclens-ai/src/providers/directline.rs`

**Interfaces:**
- Produces in `stream_filters`:
  - `StreamThinkSplitter::new() -> Self`, `feed(&mut self, chunk: &str) -> (String, String)`, `flush(&mut self) -> (String, String)`
  - `TagStripStreamFilter::new() -> Self`, `feed(&mut self, chunk: &str) -> String`, `flush(&mut self) -> String`
  - `split_think_tags(text: &str) -> (String, String)`
- Produces in `activity_parser`:
  - `ActivityStreamMeta { pub stream_type: String, pub stream_id: String, pub sequence: Option<i64> }`
  - `HarnessToolEvent { pub id: String, pub name: String, pub active: bool }`
  - `HarnessEntities { pub thoughts: Vec<String>, pub tool_events: Vec<HarnessToolEvent>, pub is_thought_only: bool }`
  - `PlanTraceInfo { pub label: String, pub plan_state: Option<&'static str> }`
  - `extract_activity_markdown(activity: &Value) -> String`
  - `extract_activity_stream_meta(activity: &Value) -> ActivityStreamMeta`
  - `extract_harness_entities(activity: &Value, stream_type: &str, rendered_text: &str) -> HarnessEntities`
  - `extract_trace_thinking_text(activity: &Value) -> PlanTraceInfo`
  - `is_transitional_copilot_text(text: &str) -> bool`
  - `looks_like_incomplete_copilot_response(text: &str) -> bool`

- [ ] **Step 1: Write failing unit tests in `stream_filters.rs` and `activity_parser.rs`** covering chunk-split `<think>` and `<tool_call>` tags, `DynamicPlan*` trace events, harness `thought`/`toolCall` entities, Adaptive Card + citation extraction, and transitional narration detection.
- [ ] **Step 2: Run `cargo test -p soclens-ai --lib` to verify RED, then implement minimal code to reach GREEN.**

---

### Task 2: `v3.1.0` Tool Catalog, `<tool_call>` Parser, Guardrails & `<tool_result>` Formatter (`tool_protocol.rs`)

**Files:**
- Create: `crates/soclens-ai/src/providers/directline/tool_protocol.rs`
- Modify: `crates/soclens-ai/src/providers/directline/mod.rs`

**Interfaces:**
- Produces in `tool_protocol`:
  - `ParsedDirectLineToolCall { pub id: String, pub name: String, pub arguments: Value }`
  - `ExtractedToolCalls { pub calls: Vec<ParsedDirectLineToolCall>, pub parse_errors: Vec<String>, pub clean_content: String }`
  - `build_directline_analyst_instructions(system_prompt: &str, tools: &[Value], tools_enabled_hint: bool) -> String`
  - `format_directline_first_turn_text(instructions: &str, user_prompt: &str, prior_instructions_hash: Option<&str>) -> (String, Option<String>)`
  - `compact_copilot_context_text(text: &str, max_untrusted_chars: usize) -> String`
  - `extract_directline_tool_calls(content: &str, event_calls: &[ParsedDirectLineToolCall], turn_idx: usize, allowed_tool_names: &HashSet<String>) -> ExtractedToolCalls`
  - `format_tool_result_block(tool_name: &str, ok: bool, redacted_body: &str) -> String`
  - `detect_repeating_cycle(history: &[((String, String), String)], min_laps: usize) -> bool`

- [ ] **Step 1: Write failing unit tests in `tool_protocol.rs`** for `Permitted Read-Only Tools:` formatting, nested/fenced `<tool_call>` extraction, untagged ```` ```json ```` fallback matching allowlisted tools, `</tool_result>` delimiter-escape injection prevention, JSON compaction, and period-2..4 repeating-cycle detection.
- [ ] **Step 2: Run `cargo test -p soclens-ai --lib` to verify RED, then implement `tool_protocol.rs` to reach GREEN.**

---

### Task 3: Multi-Turn Direct Line Poll + Tool Execution Loop & Orchestrator Wiring

**Files:**
- Modify: `crates/soclens-ai/src/providers/directline/mod.rs`
- Modify: `crates/soclens-ai/src/providers/mod.rs:339-368`
- Modify: `crates/soclens-ai/src/orchestrator/mod.rs:510-567`
- Create: `docs/COPILOT_STUDIO_AGENT_INSTRUCTIONS.md`
- Test: `crates/soclens-ai/tests/integration/directline_tests.rs`

**Interfaces:**
- Consumes: `stream_filters::*`, `activity_parser::*`, `tool_protocol::*`, `NativeToolExecutor`, `ToolLoopGuard`, `ToolLoopPolicy`.
- Produces:
  - `stream_directline_with_tools(client: &Client, req: &LlmStreamRequest, delta_tx: StreamDeltaTx, tool_executor: Option<NativeToolExecutor>, loop_policy: ToolLoopPolicy) -> Result<(), AiError>`
  - `stream_directline_with_tools_and_config(client: &Client, req: &LlmStreamRequest, delta_tx: StreamDeltaTx, tool_executor: Option<NativeToolExecutor>, loop_policy: ToolLoopPolicy, config: DirectLinePollConfig) -> Result<(), AiError>`

- [ ] **Step 1: Write failing wiremock integration & negative security tests in `crates/soclens-ai/tests/integration/directline_tests.rs`** covering:
  1. Multi-step `<tool_call>` -> local `NativeToolExecutor` -> `<tool_result>` -> final Markdown synthesis across both `channel` and `queue` scopes (verifying `Permitted Read-Only Tools:` in Turn 1, `ToolTrace` cards, `forensic_audit_logs`, and tenant isolation).
  2. Live `typing` (`streamType: "streaming"`), `DynamicPlan*` `event`/`trace`, harness `thought`/`toolCall` entities, `informative` status bubbles, `<think>...</think>` tags, transitional narration promotion to `StreamDelta::Thinking`, and multi-step `replyToId` internal plan IDs.
  3. Negative security tests for T-DLT-01..06: undeclared/mutating/Ask-Only `<tool_call>` blocking + audit log, `</tool_result>` breakout escaping + secret redaction across thinking/tool outputs, malformed JSON retry cap (2x), repeating cycle / `ToolLoopGuard` breaker halt + synthesis, and split `<tool_call>`/`<think>` tag stripping.
- [ ] **Step 2: Run `cargo test -p soclens-ai --test integration directline` to verify RED.**
- [ ] **Step 3: Implement the poll state machine & multi-turn tool loop in `directline/mod.rs`, wire `orchestrator/mod.rs` and `providers/mod.rs`, and restore `docs/COPILOT_STUDIO_AGENT_INSTRUCTIONS.md`.**
- [ ] **Step 4: Run `cargo test -p soclens-ai` to verify GREEN across all existing and new tests.**

---

### Task 4: Full Workspace Verification, Security Scanners & Fresh-Context Adversarial Review

**Files:**
- Verify entire workspace (`crates/*`, `src-tauri`, `ui`, `docs`)

- [ ] **Step 1: Run deterministic verification gates:**
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `cargo test -p soclens-arch-tests`
  - `cargo run --locked -p soclens-core --example leak_check`
  - `npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build`
  - `gitleaks detect --no-banner --redact`
- [ ] **Step 2: Dispatch fresh-context `security-reviewer` subagent (`soclens-adversarial-review`) on the full diff and remediate any findings.**
