---
name: mock-llm-copilot-api
description: Use this skill when building or extending configurable fake LLM providers (Ollama, OpenAI, Anthropic, Gemini) and Microsoft Enterprise Copilot transports (M365 Graph, DirectLine, Copilot Studio D2E, Security Copilot) for testing SOCLens agentic streaming, thinking traces, tool calls, and failover.
---

# Mock LLM & Microsoft Enterprise Copilot API Skill (`soclens/llm.py`, `soclens/copilot.py`)

Use this skill when building local fake AI/Copilot endpoints for testing `LocalLLMClient`, `SocAgentOrchestrator`, SSE streaming (`Free-Form Chat` and `Queue Triage`), scripted `<tool_call>` loops, thinking-token rendering, model discovery, and error/failover handling.

## Reference Baseline

An existing minimal mock lives in `MockLLMHTTPServer` inside `tests/e2e_v28/mocks.py` (`/api/tags`, `/v1/models`, `/api/chat`, `/v1/chat/completions`, `/v1beta/models...`). Extend this pattern when adding Anthropic or Microsoft Enterprise Copilot transports or building configurable Admin Lab controls.

## Supported Protocols & Exact URL Patterns

### 1. Standard LLM Providers (`soclens/llm.py`)
- **Ollama** (`rf_llm_provider="ollama"`, `rf_llm_base_url`):
  - `GET /api/tags` -> `{"models": [{"name": "sim-qwen:latest", "model": "sim-qwen:latest"}]}`
  - `POST /api/chat`
    - When `"stream": true`: emit NDJSON lines `{"message": {"role": "assistant", "content": "...", "thinking": "..."}, "done": false}\n` ending with `"done": true`.
    - When `"stream": false`: return single JSON `{"message": {"role": "assistant", "content": "..."}}`.
- **OpenAI / LM Studio / vLLM / Custom OpenAI-compatible** (`rf_llm_base_url` ending with or without `/v1`):
  - `GET /v1/models` -> `{"object": "list", "data": [{"id": "sim-gpt-4o", "object": "model"}]}`
  - `POST /v1/chat/completions` (check `Authorization: Bearer <key>` if `require_auth=True`)
    - Support `"stream": true` (`Content-Type: text/event-stream`) emitting `data: {"choices": [{"delta": {"content": "...", "reasoning_content": "..."}}]}\n\n` and `data: [DONE]\n\n`.
- **Anthropic (`anthropic`):**
  - `POST /v1/messages` (check `x-api-key`) -> Return `{"id": "msg_sim_1", "type": "message", "role": "assistant", "content": [{"type": "text", "text": "..."}]}` or SSE `content_block_delta` events when `"stream": true`.
- **Google Gemini (`gemini`):**
  - `GET /v1beta/models` -> `{"models": [{"name": "models/sim-gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]}]}`
  - `POST /v1beta/models/{model}:generateContent` & `:streamGenerateContent?alt=sse` (accept `x-goog-api-key` or `?key=`).

### 2. Microsoft Enterprise Copilot Transports (`soclens/copilot.py`)
- **M365 Copilot Graph (`m365_copilot`, `ms_copilot_graph_base_url`):**
  - `POST /beta/copilot/conversations` (or `/copilot/conversations` matching configured `ms_copilot_graph_base_url`) -> `{"id": "sim-m365-conv-1"}`
  - `POST .../copilot/conversations/{id}/chat` -> Return conversation turn payload with assistant message array.
  - `POST .../copilot/conversations/{id}/chatOverStream` -> Emit SSE JSON chunks updating message `text`.
- **Copilot DirectLine (`copilot_directline`, `ms_copilot_directline_url`, `ms_copilot_token_endpoint`):**
  - Optional token issue endpoint -> `{"token": "sim-dl-tok", "expires_in": 1800}`
  - `POST /conversations` -> `{"conversationId": "sim-dl-conv-1", "token": "sim-dl-tok"}`
  - `POST /conversations/{id}/activities` -> `{"id": "act-1"}`
  - `GET /conversations/{id}/activities?watermark=...` -> Return `{"activities": [{"type": "message", "from": {"role": "bot"}, "text": "..."}], "watermark": "1"}`.
- **Copilot Studio Direct-to-Engine (`copilot_studio`):**
  - URL pattern `/copilotstudio/.../bots/<schema>/conversations?api-version=...` -> Accept `POST` start + turn activities and return SSE / JSON bot responses.
- **Microsoft Security Copilot (`security_copilot`):**
  - `GET .../security/securityCopilot/workspaces` -> Return synthetic workspace `{"value": [{"id": "sim-ws-1", "displayName": "SimSecWorkspace"}]}`.
  - `POST .../workspaces/{ws}/sessions` -> `{"id": "sim-sc-sess-1"}`
  - `POST .../sessions/{sess}/prompts` -> `{"id": "sim-sc-prompt-1"}`
  - `POST .../prompts/{prompt}/evaluations` -> `{"id": "sim-sc-eval-1", "state": "running"}`
  - `GET .../prompts/{prompt}/evaluations/{eval_id}` -> Poll transition to `{"id": "...", "state": "completed", "result": {"content": "..."}}`.

## Scripted Agentic Investigation & Parity Testing

1. **Tool Call Scripting:** Configure an ordered queue or prompt-pattern matcher in mock server state so Turn 1 outputs `<tool_call>{"name": "local_search_alerts_history", "arguments": {"query": "..."}}</tool_call>` (testing `SocAgentOrchestrator` + `ReadOnlyToolRegistry`) and Turn 2 outputs a grounded summary synthesizing tool outputs.
2. **Reasoning Traces:** Emit `reasoning_content` / `<think>...</think>` blocks on Turn 1 to verify Dual-Chat Parity (`free_chat.js` and `queue_closeout.js` live reasoning UI & `chat_live_states`).
3. **Fault Injection:** Support configurable HTTP `429` / `503` / latency simulation to test retry backoff and provider fallback.
4. **Prompt Capture Leak Audit:** Retain sanitized request logs on the mock LLM server so tests assert **zero real DB tokens or secrets** ever entered system prompts, user prompts, or tool outputs during Mock Isolation.

## Verification

- Test streaming, non-streaming, tool calling, model discovery, and leak-free prompts across `tests/test_llm.py`, `tests/test_copilot.py`, `tests/test_agent_orchestrator.py`, and `tests/test_mock_api.py`.
- Run `uv run python scripts/check_leaks.py` and `uv run --with ruff ruff check soclens tests`.
