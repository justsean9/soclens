---
name: dual-chat-parity
description: >-
  Use when modifying chat UI, streaming, thinking/reasoning, secret redaction,
  tool auditing, live presence, slash commands, or learning in either SOCLens
  Hunt Channels/DMs or Queue Alert Triage Threads.
---

# Dual-Chat Parity (Hunt Channels + Queue Triage Threads)

Both chat surfaces must evolve in lockstep with identical security and reliability guarantees.

## Surface Mapping

| Capability | Hunt Channels & DMs | Queue Alert Triage Threads | Shared Backbone |
| :--- | :--- | :--- | :--- |
| Backend Orchestrator | `scope_type = "channel"`, `sub_id = "default"` | `scope_type = "queue"`, `scope_id = alert_id`, `sub_id = thread_id` | `soclens_ai::orchestrator::execute_dual_chat_turn` |
| Persistence | `channels_repo::append_chat_message` | `channels_repo::append_chat_message` + `queue_repo` | `soclens-storage` (SQLite / Postgres `LISTEN/NOTIFY`) |
| Live Presence & Stream | `presence_repo::upsert_live_chat_state` | `presence_repo::upsert_live_chat_state` | `chat_live_states` + `workspace:sync_event` Tauri IPC |
| Tool Execution & Audit | `tool_exec` + `audit_repo::append_audit_log` | `tool_exec` + `audit_repo::append_audit_log` | `soclens-ai` + `soclens-storage` (`forensic_audit_logs`) |
| Frontend View | `ui/src/App.tsx` | `ui/src/views/queue/QueueInspectorSheet.tsx` | `ui/src/components/chat/DualChat.tsx` |

## Mandatory Parity Checklist

1. **Outbound & Inbound Secret Redaction:**
   - Redact outbound user prompts, system prompts, and attached alert context via `redact_secrets` before external LLM API calls and before DB persistence — identically on `channel` and `queue`, and again at provider egress.
   - Attach `StreamingSecretRedactor` to all thinking chunks, streamed assistant tokens, and tool outputs across both scopes so long tokens and multi-line PEM blocks cannot leak across chunk boundaries.
2. **Untrusted-Data Framing & Tenant Isolation:**
   - Wrap alert fields, SIEM/EDR/TI payloads, and external tool responses in explicit untrusted-data delimiters before injecting into LLM messages on both scopes.
   - Propagate active `tenant_id` into all local knowledge and alert/IOC lookup tools so cross-tenant data never mixes into either surface.
3. **Forensic Tool Audit-Logging Parity:**
   - Record redacted `ForensicAuditLog` entries (`actor`, `target`, `detail` all redacted) via `audit_repo::append_audit_log` for every native tool call, Splunk dry-run, and kill-switch event from either scope.
   - Enforce `AIPolicyConfig` circuit breakers (`max_identical_tool_calls`, `max_same_tool_failures`) and the Global AI Kill Switch identically on both surfaces.
4. **Streaming & Persistence Ordering:**
   - Flush immediately on `first_think` and `first_tok`, then throttle steady-state `chat_live_states` updates at `250ms`.
   - Persist the final assistant `ChatMessage` and emit `chat_message_created` **before** clearing `chat_live_states` (`kind="stream"`).
5. **Learning Parity & Verification:**
   - Run `record_chat_turn_learning` consistently for both scopes with untrusted-data sanitization.
   - Verify with `cargo test --workspace`, `cargo test -p soclens-arch-tests`, `npm --prefix ui run typecheck`, and `npm --prefix ui test`.
