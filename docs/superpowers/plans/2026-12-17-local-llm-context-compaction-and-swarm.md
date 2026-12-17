# Local LLM Multi-Turn Context, Anchored Compaction & Multi-Wave Swarm Implementation Plan

> Reference Spec: [2026-12-17-local-llm-context-compaction-and-swarm-design.md](../specs/2026-12-17-local-llm-context-compaction-and-swarm-design.md)

## Wave 1: Foundations (Parallel)

### Wave 1A — Storage & Core Models (`soclens-core`, `soclens-storage`)
- Add `crates/soclens-core/src/models/compaction.rs` (`AnchoredCaseLedger`, `ChatContextCheckpoint`, `CompactionStats`, `normalize_chat_tenant_id`) and export from `models/mod.rs`.
- Add `#[serde(default = "default_global_tenant_id")] pub tenant_id: String` to `ChatMessage`.
- Bump `CURRENT_SCHEMA_VERSION` to `6` in `crates/soclens-storage/src/migrations.rs`:
  - Idempotently add `chat_messages.tenant_id TEXT NOT NULL DEFAULT 'global'` and `idx_chat_messages_scope_tenant_created`.
  - Create `chat_context_checkpoints` with composite primary key `(scope_type, scope_id, sub_id, tenant_id)` for SQLite & PostgreSQL.
- Implement `crates/soclens-storage/src/channels_repo/compaction_repo.rs` (`get_context_checkpoint`, `upsert_context_checkpoint`, `delete_context_checkpoint`) and clean up checkpoints on channel clear/delete.
- Update `channels_repo/messages.rs` & `mutations.rs` to persist/read `tenant_id` and provide `list_chat_messages_for_tenant`.
- Add integration tests for v5 -> v6 migration, tenant isolation on `chat_messages`, and checkpoint CRUD roundtrips.

### Wave 1B — LLM Providers, Multi-Turn History, Thinking Sanitizers & Embeddings (`soclens-ai`)
- Add `LlmHistoryMessage` and `LlmStreamRequest.history` in `providers/mod.rs`; update `has_credentials()`, `is_keyless_loopback_openai()`, and `sanitize_llm_request()`.
- Add `providers/thinking_sanitizer.rs` handling `<think>...</think>`, Gemma 4 `<|channel>thought\n...<channel|>`, and `to=self<|message|>...<|eom|>to=user<|message|>`.
- Update `providers/routing.rs` for 256K/128K model capabilities, `estimate_messages_tokens()`, and `compact_tool_result_for_llm()`.
- Wire multi-turn `history` across `openai.rs`, `openai_sse.rs` (`delta.reasoning`), `ollama.rs` (native `/api/chat` tools + `/api/show` `num_ctx`), `streams.rs` (Anthropic/Gemini), `directline.rs`, and `embeddings.rs` (Ollama `/api/embed` + keyless loopback OpenAI).

### Wave 1C — UI Slash Skills, Swarm Sub-Thread Continuity & Tauri IPC (`ui/`, `src-tauri/`)
- Add `/compact` slash command in `ui/src/lib/chatSkills.ts`.
- Add `ChatMessage.tenant_id` (`ui/src/types.ts`) and `SwarmKickoffContext.subId` (`ui/src/types/swarm.ts`).
- Propagate `subId` through `App.tsx`, `FreeChatView.tsx`, `queueCopilotProps.ts`, `QueueCopilotShell.tsx`, `swarmApi.ts`, `devPreviewSwarm.ts`, `useSwarmMissionState.ts`, and `src-tauri/src/commands/swarm.rs`.

## Wave 2: Integration & Orchestration
- Implement `crates/soclens-ai/src/compaction.rs` (history normalization, `>= 70%` watermark trigger, deterministic IOC/MITRE/entity/tool anchoring, LLM tactical merge with offline fallback, anti-injection scrubbing, `/compact` skill).
- Wire multi-turn `history` + checkpoint loading into `orchestrator/mod.rs` and `orchestrator/turn_runner.rs`, plus `unset` -> `"ollama"` base URL resolution.
- Implement role-scoped Swarm tool filtering (`swarm/roles.rs`), Wave 2 `@coordinator` pivot pass (`swarm/orchestrator.rs`), and bidirectional chat <-> Swarm context continuity.

## Wave 3: Adversarial Security Review & Verification
- Run `soclens-adversarial-review` across all modified crates and IPC boundaries.
- Run full workspace unit/integration tests, `soclens-arch-tests`, `leak_check`, `cargo audit`, `cargo deny check`, and `gitleaks`.
