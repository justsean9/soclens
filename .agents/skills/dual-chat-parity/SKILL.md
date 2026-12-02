---
name: dual-chat-parity
description: Checklist and implementation guide ensuring every chat, streaming, thinking/reasoning, live-presence, identity, or UI improvement is applied consistently to both Free-Form Chat and Queue Triage Chats in SOCLens.
---

# Dual-Chat Parity Skill (Free-Form + Queue Triage)

Use this skill whenever touching either **Free-Form Chat** or **Queue Triage Chats** in SOCLens so both interfaces evolve in lockstep.

## Surface Mapping

| Capability | Free-Form Chat | Queue Triage Chats | Shared Backbone |
| :--- | :--- | :--- | :--- |
| Primary AI Endpoint | `/api/ai/chat/stream` (`soclens/web/ai_routes/chat_investigate.py`, facade `soclens/web/api_ai.py`) | `/api/ai/investigate` (`soclens/web/ai_routes/chat_investigate.py`, facade `soclens/web/api_ai.py`) | `soclens/agent/orchestrator/`, `soclens/llm_runtime/` |
| Persistence API | `/api/ai/threads*` (`soclens/storage_repos/freeform_chats_repo.py`, `soclens/storage_repos/chats_runs_sync.py`) | `/api/queue/chats*`, `EventAIStore` (`soclens/events/ai_panel_store.py`) | PostgreSQL / SQLite via `soclens/storage_repos/` |
| Frontend View | `soclens/web/static/views/free_chat.js` | `soclens/web/static/views/queue_closeout.js` (and `soclens/web/static/views/queue/`) | `soclens/web/static/app.js`, `soclens/web/static/api.js` |
| Live Scope Key | `scope_type="freeform"`, `scope_id=thread_id`, `sub_id="default"` | `scope_type="queue"`, `scope_id=event_key`, `sub_id=chat_id` | `chat_live_states` (`upsert_live_chat_state`, `clear_live_chat_state`), `/api/chat/presence` |
| SSE Refresh Events | `freeform_thread_updated`, `chat_live_state` | `triage_update`, `queue_chat_updated`, `tool_event`, `chat_live_state` | `soclens/web/runtime/` (facade `soclens/web/state.py`) cross-instance DB sync |

## Mandatory Parity Checklist

When adding or modifying a chat feature, verify every item across **both** chat stacks before finishing:

1. **Streaming & Live Reasoning / Thinking Logic**
   - Attach both `stream_callback` and `thinking_callback` with secret redaction (`StreamingSecretRedactor` / `redact_web_payload`).
   - Inside live flush helpers (`_flush_live` and `_flush_queue_live`), flush immediately on the first thinking chunk (`first_think = len(chunks) == 0`) AND first token (`first_tok = len(parts) == 0`), plus tool events (`force=True`), with a `0.25s` steady-state throttle.
   - Coalesce incremental thinking deltas into a clean string (`["".join(chunks).strip()]`) when publishing `thinking` in `chat_live_states` and saving final `thinking_steps`, rather than creating one bullet per token delta.
   - In both `free_chat.js` and `queue_closeout.js`:
     - Render `<details class="thinking-box" open>` with `Live Reasoning (N)` and `<ol class="thinking-steps-list">` for both local active streams AND remote/teammate `.live-preview` cards (as well as reloaded tabs where no local request handle exists).
     - Respect user visibility toggles (`#chkShowThinking`, `#chkShowTools`, `#chkShowMatchedFindings` / Queue `#qChkShowThinking`, `#qChkShowTools`, `#qChkShowMatchedFindings`) consistently.

2. **Persistence & Cleanup Ordering**
   - Emit initial `kind="stream"` (`status="running"`, `question`, empty `thinking`/`content`) before executing the orchestrator so remote tabs see activity immediately.
   - Always save the final assistant message and publish `freeform_thread_updated` / `triage_update` **inside the `try` block before** clearing `chat_live_states` in `finally`, preventing a blank gap between live preview removal and DB reload.

3. **Live Typing & Shared Multi-User Collaboration**
   - Trigger `/api/chat/presence` typing heartbeats on input (when applicable) and explicitly clear `kind="typing"` when sending a message or leaving an empty state.
   - Clear or hide `#ffLivePresenceBar` / Queue presence bar cleanly when switching to a view with no selected thread or item.
   - Attribute user/assistant turns via server-resolved analyst identity (`soclens/platform/identity.py`) and preserve Free-Form `is_shared` + owner-only unshare semantics vs unified shared Queue chat tabs.
   - Ensure conversational knowledge extraction (`_record_takeaway_safe` -> `record_chat_turn_learning` / `record_post_investigation_takeaway`) and `policy.env_tenant_fields` prompt guidance apply consistently to **both** Free-Form Chat and Queue Triage Chats (even on zero-tool Q&A turns).

4. **Tests & Verification**
   - Update `tests/test_identity.py` (and `tests/test_web_server.py` if routes change) to test **both** Free-Form and Queue code paths.
   - Validate syntax & lint:
     - `for f in soclens/web/static/*.js soclens/web/static/views/*.js; do node --check "$f" || exit 1; done`
     - `uv run ruff check soclens tests`
     - `uv run pytest tests/test_identity.py tests/test_web_server.py`
