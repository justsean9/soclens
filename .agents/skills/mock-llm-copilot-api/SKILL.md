---
name: mock-llm-copilot-api
description: Pure-Rust in-memory trait and fixture mocking guide for LLM providers (Ollama, OpenAI, Anthropic, Gemini) and Microsoft Enterprise Copilot transports in SOCLens v4.0 (zero HTTP servers, zero listening ports).
---

# Pure-Rust Mock LLM & Copilot Transport Skill (`crates/soclens-ai/`)

Use this skill when building or extending Pure-Rust in-memory test doubles for `crates/soclens-ai/src/providers.rs`, `copilot.rs`, and `orchestrator.rs` to test Dual-Chat streaming, reasoning traces, native tool calls, failover, and outbound redaction.

> **ZERO-WEBSERVER INVARIANT:** Never spawn an HTTP server or bind `TcpListener` to mock LLM or Copilot endpoints. Implement an in-memory Rust trait / scripted stream transport (see `.agents/skills/mock-api-builder/SKILL.md`).

## In-Memory Mock Transport Design

Model `MockLlmTransport` around a `VecDeque<MockTurnScript>` and a captured-request log (`Arc<Mutex<Vec<CapturedLlmRequest>>>`):

1. **Provider Protocol Fixtures:**
   - **OpenAI / Ollama / Anthropic / Gemini:** Yield deterministic `LlmStreamEvent` items (`ThinkingDelta`, `ContentDelta`, `ToolCall`, `Usage`, `Done`) directly over a `tokio::sync::mpsc` channel or `futures::stream::Stream` without opening sockets.
   - **Model Discovery Fixtures:** Return deterministic synthetic model lists (`sim-gpt-4o`, `sim-claude`, `sim-gemini-2.5-flash`, `sim-qwen:latest`) and verify that stored API keys are **only** attached when the target origin matches the configured allowlisted provider origin.
   - **Microsoft Enterprise Copilot Transports (`copilot.rs`):** Simulate M365 Copilot Graph, DirectLine, Copilot Studio Direct-to-Engine, and Security Copilot session/evaluation transitions via in-memory state machines with explicit request timeout assertions.

2. **Scripted Agentic Investigation & Dual-Chat Parity:**
   - **Multi-Turn Tool Loops:** Script Turn 1 to emit a tool call (`local_search_alerts_history`, `splunk_search`, `osint_lookup`) and Turn 2 to synthesize the returned tool payload — testing both `scope_type = "channel"` and `scope_type = "queue"`.
   - **Reasoning & Chunk-Boundary Streaming:** Split synthetic secret canary tokens and multi-line PEM test fixtures across small stream chunks (e.g., 7-byte and 32-byte deltas) to verify `StreamingSecretRedactor` never leaks across boundaries.
   - **Fault & Circuit-Breaker Injection:** Simulate `429`, `503`, malformed SSE/NDJSON frames, oversized newline-free stream payloads (verifying bounded line buffers), identical repeated tool calls, and repeated tool failures to verify `AIPolicyConfig` circuit breakers.

## Mandatory Security & Leak Assertions

1. **Outbound Prompt Redaction Audit:** Assert every `CapturedLlmRequest` (`system_prompt`, `user_prompt`, tool results) contains **zero** unredacted canary tokens, DB DSNs, or auth headers — across both `channel` and `queue` scopes.
2. **Kill Switch Enforcement:** Assert zero mock requests are emitted when the Global AI Kill Switch is enabled (via IPC or tray).
3. **Cross-Tenant & Prompt-Injection Coverage:** Inject synthetic prompt-injection strings into mock tool payloads and verify untrusted-data framing and tenant filtering hold end-to-end.

## Verification

```bash
cargo test -p soclens-ai
cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
```
