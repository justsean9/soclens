# Pure-Rust Mock LLM & Copilot Transport (`crates/soclens-ai/`)

Model `MockLlmTransport` around a `VecDeque<MockTurnScript>` and a captured-request log (`Arc<Mutex<Vec<CapturedLlmRequest>>>`), with zero listening ports.

## Provider Protocol Fixtures
- **OpenAI / Ollama / Anthropic / Gemini:** Yield deterministic `LlmStreamEvent` items (`ThinkingDelta`, `ContentDelta`, `ToolCall`, `Usage`, `Done`) over `tokio::sync::mpsc` or `futures::stream::Stream`.
- **Model Discovery:** Return synthetic model lists (`sim-gpt-4o`, `sim-claude`, `sim-gemini-2.5-flash`, `sim-qwen:latest`) and verify stored API keys attach **only** when the target origin matches the configured allowlisted provider origin.
- **Microsoft Enterprise Copilot (`copilot.rs`):** Simulate M365 Copilot Graph, DirectLine, Copilot Studio Direct-to-Engine, and Security Copilot session transitions via in-memory state machines with explicit timeout assertions.

## Scripted Agentic Investigation & Dual-Chat Parity
- **Multi-Turn Tool Loops:** Script Turn 1 to emit a tool call (`local_search_alerts_history`, `splunk_search`, `osint_lookup`) and Turn 2 to synthesize the payload across both `scope_type = "channel"` and `scope_type = "queue"`.
- **Chunk-Boundary Streaming:** Split synthetic secret canaries and multi-line PEM fixtures across small deltas (7-byte and 32-byte) to verify `StreamingSecretRedactor` never leaks across chunk boundaries.
- **Fault & Circuit-Breaker Injection:** Simulate `429`, `503`, malformed SSE/NDJSON frames, oversized newline-free stream payloads (bounded buffers), repeated identical tool calls, and repeated tool failures to verify `AIPolicyConfig` circuit breakers.

## Mandatory Security Assertions
1. Every `CapturedLlmRequest` (`system_prompt`, `user_prompt`, tool results) contains zero unredacted canary tokens, DB DSNs, or auth headers across both `channel` and `queue`.
2. Zero mock requests emit when the Global AI Kill Switch is enabled.
3. Prompt-injection strings in mock tool payloads stay framed as untrusted data and respect `tenant_id` filtering.

```bash
cargo test -p soclens-ai && cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
```
