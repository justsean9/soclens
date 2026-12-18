# Autonomous Multi-Phase Investigation Swarm Specification

**Domain:** `investigation-swarm`  
**Crates & Surfaces:** `soclens-core`, `soclens-storage`, `soclens-connectors`, `soclens-ai`, `src-tauri` (`soclens-app`), `soclens-arch-tests`, `ui/`

## 1. Architecture & System Boundaries

SOCLens Investigation Swarm executes multi-phase, multi-hour autonomous Tier-2/Tier-3 SOC investigations in-process inside the Tauri v2 Rust desktop runtime with **zero external webservers** and **zero listening ports**.

```mermaid
flowchart TD
    UI["SwarmView + Langdock Portals (#sidebar-view-slot / #topbar-view-slot)"] <-->|"Non-blocking IPC + seq_id cursor sync"| Sup["SwarmSupervisor & SwarmSchedulerDaemon (src-tauri)"]
    Sup -->|"Lease-scoped Zeroizing secrets + KillSwitch + auth epoch"| Orch["Multi-Phase Swarm Orchestrator (soclens-ai)"]
    Orch --> Seed["Phase 0: Deterministic SOC Context Seeder\n(Alert JSON / Hunt History + Static Context + Approved Lessons)"]
    Seed --> Coord["@coordinator Loop\n(Maintains Competing Hypotheses & Task DAG)"]
    Coord --> Pool["Bounded Worker Pool (<= 8 concurrent)\nRole-scoped read-only tools + Live deltas + Mailbox steer"]
    Pool <-->|"Artifact offload > 4 KiB & 70% window compaction"| DB["SQLite / PostgreSQL:\nswarm_hypotheses, swarm_tasks, swarm_artifacts, swarm_stream_log"]
    Pool --> Verifier["Tool-Enabled @skeptic-verifier\nExecutes counter-queries & stamps evidence verdicts"]
    Verifier -->|"Unresolved hypotheses & budget remaining"| Coord
    Verifier -->|"Converged or budget ceiling"| Handoff["Human-Triggered SOC Handoffs\nCloseout Note | Chat Thread | Sigma Studio | Case Export | /learn Proposal"]
```

### Core Architectural Invariants
- **Zero Webservers & Zero Mutating Agent Tools:** All Swarm roles (`SiemHunter`, `EdrForensics`, `TiOsint`, `CloudSaas`, `SigmaEngineer`, `SkepticVerifier`) execute strictly read-only subsets of the 90 canonical tools in `soclens-guards` (`READONLY_TOOL_CATALOG.len() == 90`) plus the mission-scoped virtual read-only `read_swarm_artifact` tool. Containment, ticket creation, closeout note saves, and `/learn` persistence remain explicit human-triggered IPC actions.
- **Zero Auto-Learning (`knowledge-integration-parity`):** Swarm runs never write directly into `soc_learnings` or `soc_static_context`; lesson extraction always produces a `LearningProposalCard` requiring manual analyst approval.
- **Hybrid Iterative Coordinator + Durable Hypothesis/Task DAG:** `@coordinator` drives a `Seed -> Plan -> Execute Wave -> Falsify/Verify -> Re-Plan or Synthesize` loop backed by persistent `swarm_hypotheses` (requiring at least one `"attack"` and one `"benign_alternative"` hypothesis) and dependency-checked `swarm_tasks` (`depends_on` cycle-free DAG). Workers never chat unboundedly all-to-all; discoveries propagate through structured evidence, persistent `swarm_artifacts`, and task dependencies.
- **Multi-Hour Durability, Lock Policy, & Halt Propagation:**
  - Active runs execute inside a detached `SwarmSupervisor` registered in `KillSwitchController` (`scope_type = "swarm"`) and `state.swarm_cancel_tokens` before setup `.await` points, with spawned tasks guarded by `AbortOnDrop` / `WorkerHandlesGuard` and `biased` cancellation `tokio::select!` arms.
  - When `AIPolicyConfig.allow_background_swarm_while_locked == true` (default), UI idle auto-lock (`15m`) locks the interactive desktop UI while permitting already-authorized in-flight Swarm runs to continue via mission-scoped `Zeroizing` credential leases (`SwarmCredentialResolver`).
  - Engaging `KillSwitchController` or `stop_swarm_mission` aborts immediately (`status = "aborted"` / `"cancelled"`). Unrecoverable credential expiry, app exit, crash recovery (`mark_orphaned_running_missions_paused`), or locking when `allow_background_swarm_while_locked == false` flushes worker checkpoints and transitions to `status = "paused_checkpoint"` for deterministic resumption via `resume_swarm_mission`.

---

## 2. Domain Models & Storage Schema Contracts

### 2.1 Core Types (`crates/soclens-core/src/models/`)
- **`SwarmBudgetConfig`:** `{ max_phases: usize, max_total_tool_calls: usize, max_wall_clock_secs: u64, max_total_tokens: usize }`.
  - Default: `{ max_phases: 4, max_total_tool_calls: 48, max_wall_clock_secs: 3_600, max_total_tokens: 500_000 }`.
  - Hard clamped ceilings (`clamped()`): `max_phases <= 12`, `max_total_tool_calls <= 120`, `max_wall_clock_secs <= 28_800` (`8h`), `max_total_tokens <= 4_000_000`.
- **`SwarmUsageStats`:** `{ phases_completed: usize, tool_calls_used: usize, estimated_tokens_used: usize, elapsed_secs: u64 }`.
- **`SwarmEvidenceVerdict`:** `"confirmed" | "disputed" | "inconclusive"` (`snake_case` serde), attached to `SwarmEvidenceItem.verdict` alongside `bisection_window: Option<String>` and `artifact_id: Option<String>`.
- **`SwarmHypothesis`:** Competing hypothesis record with `kind: "attack" | "benign_alternative"`, `status: "open" | "confirmed" | "refuted" | "inconclusive"`, `confidence: f64`, `supporting_evidence_ids`, `refuting_evidence_ids`, and `verifier_note`.
- **`SwarmTaskNode`:** DAG unit with `phase_index`, `role`, `worker_name` (supporting multi-instance workers per role such as `@siem-hunter#1`, `@siem-hunter#2`), `title`, `instruction`, `target_entities`, `depends_on`, `status` (`"pending" | "blocked" | "in_progress" | "completed" | "failed" | "cancelled"`), `assigned_worker_id`, `result_summary`, and `retry_count`.
- **`SwarmArtifactRecord`:** Redacted tool-output blob capped at `MAX_SWARM_ARTIFACT_BYTES = 262_144` (`256 KiB`) with extracted `entities` and optional `bisection_window`.
- **`SwarmSequencedEvent`:** `{ mission_id: String, seq_id: i64, event: SwarmStreamEvent, created_at: DateTime<Utc> }`.
- **`SwarmStreamEvent` extensions:** `PhaseStarted`, `HypothesisUpdated`, `TaskUpdated`, and `WorkerToolTrace` (in addition to `MissionUpdated`, `WorkerStarted`, `WorkerProgress`, `WorkerCompleted`, `BoardEventPosted`, `EvidenceAdded`, `MissionCompleted`).
- **`AIPolicyConfig.allow_background_swarm_while_locked: bool`** (`#[serde(default = "default_true")]`).

### 2.2 Dual-Backend SQLite & PostgreSQL Schema (`crates/soclens-storage/`)
All Swarm v2 tables and columns apply identically to local SQLite and shared PostgreSQL (`LISTEN/NOTIFY`) and enforce `(workspace_id, tenant_id)` query binding:

1. **`swarm_missions` columns:** `phase_index BIGINT NOT NULL DEFAULT 0`, `max_phases BIGINT NOT NULL DEFAULT 4`, `budget_json TEXT NOT NULL DEFAULT '{}'`, `usage_json TEXT NOT NULL DEFAULT '{}'`, `seed_context_json TEXT NOT NULL DEFAULT '{}'`, `final_report_md TEXT NOT NULL DEFAULT ''`, `last_seq_id BIGINT NOT NULL DEFAULT 0`.
2. **`swarm_workers` columns:** `task_id TEXT NOT NULL DEFAULT ''`, `phase_index BIGINT NOT NULL DEFAULT 1`, `provider TEXT NOT NULL DEFAULT ''`, `thinking_text TEXT NOT NULL DEFAULT ''`, `latency_ms BIGINT`, `bisection_window TEXT`, `tool_traces_json TEXT NOT NULL DEFAULT '[]'`, `checkpoint_messages_json TEXT NOT NULL DEFAULT '[]'`.
3. **`swarm_schedules` columns:** `leased_by TEXT`, `lease_until TEXT`, `expires_at TEXT` (`created_at + ttl_secs` for `kind = 'watch'`).
4. **`swarm_hypotheses`:** `(id TEXT PRIMARY KEY, mission_id TEXT NOT NULL, workspace_id TEXT NOT NULL, tenant_id TEXT NOT NULL, statement TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL, confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5, supporting_evidence_ids_json TEXT NOT NULL DEFAULT '[]', refuting_evidence_ids_json TEXT NOT NULL DEFAULT '[]', verifier_note TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL)`.
5. **`swarm_tasks`:** `(id TEXT PRIMARY KEY, mission_id TEXT NOT NULL, workspace_id TEXT NOT NULL, tenant_id TEXT NOT NULL, phase_index BIGINT NOT NULL, role TEXT NOT NULL, worker_name TEXT NOT NULL, title TEXT NOT NULL, instruction TEXT NOT NULL, target_entities_json TEXT NOT NULL DEFAULT '[]', depends_on_json TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL, assigned_worker_id TEXT, result_summary TEXT NOT NULL DEFAULT '', retry_count BIGINT NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`.
6. **`swarm_artifacts`:** `(id TEXT PRIMARY KEY, mission_id TEXT NOT NULL, workspace_id TEXT NOT NULL, tenant_id TEXT NOT NULL, worker_id TEXT NOT NULL, tool_name TEXT NOT NULL, summary TEXT NOT NULL, redacted_payload TEXT NOT NULL, byte_len BIGINT NOT NULL, entities_json TEXT NOT NULL DEFAULT '[]', bisection_window TEXT, created_at TEXT NOT NULL)`.
7. **`swarm_stream_log`:** `(mission_id TEXT NOT NULL, seq_id BIGINT NOT NULL, workspace_id TEXT NOT NULL, tenant_id TEXT NOT NULL, event_json TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (mission_id, seq_id))`.

---

## 3. Provider Tool-Loop, Adaptive Search, & Compaction Contracts

- **4-Provider Streaming Native Tool Parity (`crates/soclens-ai/src/providers/`):**
  - `openai` (`providers/openai.rs`), `anthropic` (`providers/anthropic.rs` Messages SSE with `thinking_delta` + `input_json_delta` `tool_use`), `gemini` (`providers/gemini.rs` SSE `:streamGenerateContent?alt=sse` streaming `thought`/`text` + `functionCall`/`functionResponse`), and `ollama` (`providers/ollama.rs` `/api/chat` NDJSON + `providers/local_llm.rs` `OpenAiCompat` routing) all support multi-turn read-only tool loops guarded by `ToolLoopGuard` (`MAX_SWARM_TOOL_STEPS = 24`; interactive chat default remains `4`).
  - `swarm/models.rs` marks `supports_tools = true` across `"openai" | "anthropic" | "gemini" | "ollama"` whenever `supports_native_tools(&mid, routing)` holds.
  - Full-history prompt token accounting (`estimate_messages_tokens(messages, tools)`) runs on every tool-loop turn.
- **Role-Scoped Tool Sets & Virtual Artifact Reader (`crates/soclens-ai/src/swarm/`):**
  - `filter_tools_for_swarm_role` restricts each specialist role (`SiemHunter`, `EdrForensics`, `TiOsint`, `CloudSaas`, `SigmaEngineer`) and `SkepticVerifier` (`local_lookup_static_context`, `local_search_soc_knowledge`, `local_lookup_entity_graph`, `local_search_alerts_history`, `splunk_search`, `s1_dv_query`, `osint_lookup_ioc`) to its domain allowlist plus the virtual read-only `read_swarm_artifact(artifact_id, offset_chars, max_chars, contains_filter)` tool.
  - Tool outputs exceeding `4 KiB` store up to `256 KiB` of redacted content in `swarm_artifacts` and return a compact summary envelope + extracted IOCs + `[artifact_id: art_...]`. When worker message history reaches `70%` of `lookup_model_max_len`, older tool turns fold into a redacted `<compacted_turn_checkpoint>` preserving all `art_...` IDs, entities, and timestamps in `swarm_workers.checkpoint_messages_json`.
- **Swarm-Tier Adaptive Search (`crates/soclens-connectors/src/adaptive_search.rs`):**
  - `AdaptiveSearchConfig::for_swarm()` uses `timeout_secs: 75`, `max_retries: 4`, `window_ladder: [30d, 7d, 24h, 6h, 1h]`, and `max_rows_cap: 500` when `ChatTurnParams.is_swarm_worker == true`, propagating bisection labels (e.g., `"7d -> 24h"`) into `ToolExecutionOutput.bisection_window`, `SwarmWorkerState.bisection_window`, and `SwarmEvidenceItem.bisection_window`.
- **Phase-0 Seeding & Live Steering:**
  - Queue-launched missions (`scope_type == "queue"`) unconditionally resolve `tenant_id` from the authoritative `AlertQueueItem` row (failing closed if missing) before loading bounded (`<= 12 KiB`), redacted, untrusted-wrapped alert/channel context, tenant `soc_static_context`, approved `soc_learnings`, and 1-hop `entity_repo` neighbors.
  - Between worker tool turns, `worker_runner` drains unread `"steer"` events from `swarm_board_events` and injects sanitized `<analyst_steer>` blocks without restarting the worker.

---

## 4. Tauri IPC, Scheduler, & UI Shell Contracts

### 4.1 Tauri Commands & RBAC Policy (`src-tauri/` & `soclens-arch-tests`)
Every command enforces synchronous `require_unlocked_epoch` before the first `.await`, `ensure_still_unlocked_at_epoch` before state/DB commits, fail-closed RBAC, and redacted `ForensicAuditLog` entries:

| Command | `CommandPolicy` | Contract |
| :--- | :--- | :--- |
| `start_swarm_mission` | `SwarmOperator` | Validates RBAC, model allowlists, and queue-tenant binding; creates `SwarmMission` (`status = "running"`); registers in `KillSwitchController` + `SwarmSupervisor`; attaches optional live `Channel<SwarmStreamEvent>`; returns `SwarmMission` immediately without blocking on multi-phase completion. |
| `resume_swarm_mission` | `SwarmOperator` | Creator-or-admin check; resumes `"paused_checkpoint"` or `"error"` mission from persisted `swarm_hypotheses`, `swarm_tasks`, and `checkpoint_messages_json`. |
| `get_swarm_events_since` | `AnalystVerified` | Scope + tenant check; returns `Vec<SwarmSequencedEvent>` with `seq_id > after_seq_id` from `swarm_stream_log`. |
| `get_swarm_artifact` | `AnalystVerified` | Scope + tenant check; returns `SwarmArtifactRecord` for on-demand UI inspection. |
| `format_swarm_closeout_handoff` | `AnalystVerified` | Scope + tenant check; returns `{ closeout_markdown, sigma_rules, confirmed_entities }` for Alert Closeout Notes and `SigmaStudioWorkbench`. |
| `post_swarm_summary_to_chat` | `SwarmOperator` | Scope + tenant check; appends a redacted assistant `ChatMessage` summary to the originating `channel` or `queue` triage thread and emits `chat_message_created`. |
| `propose_swarm_learnings` | `SwarmOperator` | Builds a manual-review `LearningProposalCard` from confirmed hypotheses (zero direct DB writes to `soc_learnings`). |

- **`SwarmSchedulerDaemon` (`src-tauri/src/swarm_supervisor.rs`):** Polls every `30s` while unlocked, disables expired `watch` schedules (`expires_at <= now`), atomically claims a `120s` lease via `claim_due_schedule_lease` (`WHERE enabled = 1 AND next_run_at <= now AND (lease_until IS NULL OR lease_until < now)`), updates `last_run_at` / `next_run_at`, and dispatches via `SwarmSupervisor`.
- **Case Export (`src-tauri/src/commands/case_export.rs`):** `export_investigation_bundle_inner` includes same-tenant completed/paused Swarm mission verdicts, hypotheses, and confirmed evidence linked to `(scope_type, scope_id)`.

### 4.2 Unified Langdock Shell & Live Multi-Analyst UI (`ui/`)
- **Langdock Slot Portals:** `SwarmView.tsx` projects `SwarmMissionRail` into `#sidebar-view-slot` and mission header actions (`New Swarm`, role/phase/budget status, `Resume`, `Stop`) into `#topbar-view-slot` (`SwarmTopbarPortal.tsx`), avoiding duplicate inner sidebars or stacked title bars.
- **Tenant & Cursor Sync:** Empty `tenantId` resolves to `"global"`. `useSwarmLiveSync.ts` rehydrates `runningMissionIds` from `status === "running"` missions on mount, listens to `workspace:sync_event`, and replays `get_swarm_events_since(afterSeqId)` across view switches and shared PostgreSQL sessions.
- **Interactive Inspection & Handoffs:** `SwarmHypothesisDagPanel.tsx` displays Phase `k/N`, competing `"attack"` vs `"benign_alternative"` hypotheses, and task dependency status; `SwarmArtifactDrawer.tsx` renders redacted `art_...` slices via `ChatMarkdown`; `SwarmEvidenceLedger.tsx` renders real entity-to-entity edges; `SwarmHandoffBar.tsx` exposes one-click Closeout Note, Chat Thread, Sigma Studio, `/learn` Proposal, and Case Export actions.

---

## 5. Security & Threat Model (`T-01` -- `T-06`)

| Threat ID | Attack Vector & Trust Boundary | Fail-Closed Control | Required Negative Verification |
| :--- | :--- | :--- | :--- |
| **T-01** | Caller spoofs `tenant_id` on a `scope_type == "queue"` mission to pivot across another tenant's alerts, static context, learnings, or artifacts. | Authoritative alert lookup overrides `tenant_id` on `queue` scope (failing closed if alert is missing); every `swarm_v2_repo` and `read_swarm_artifact` query binds `(workspace_id, tenant_id)`. | `t_swarm_queue_launch_overrides_spoofed_tenant_id_and_isolates_artifacts` |
| **T-02** | Prompt injection inside SIEM log, alert note, chat message, or OSINT payload attempts to invoke mutating/undeclared tools or forge benign verdicts. | `sanitize_untrusted_delimiters` + `redact_secrets` + `wrap_untrusted_data` on all seeded/steered/tool data; `ReadOnlyToolRegistry` + per-role tool allowlist; tool-backed `@skeptic-verifier` falsification. | `t_prompt_injection_in_seeded_alert_cannot_invoke_undeclared_or_mutating_tool` |
| **T-03** | Tier-1 analyst invokes privileged Swarm v2 IPC or Tier-2 operator steers/resumes/reads artifacts from a peer's mission or unauthorized channel. | `require_swarm_operator` on launch/resume/chat-post/learn-propose, creator-or-admin check on `resume`/`steer`/`stop`, `ensure_scope_access` + tenant check on event/artifact/closeout reads, exhaustive `CommandPolicy` in `tauri.rs`. | `t_tier1_rejected_and_tier2_cannot_resume_or_steer_peer_mission` |
| **T-04** | Runaway multi-phase coordinator loop, cyclic `depends_on` graph, or oversized tool output causes billing DoS, deadlock, or DB OOM. | `SwarmBudgetConfig::clamped()` ceilings (`<= 12` phases, `<= 120` tool calls, `<= 28,800s`), Kahn topological cycle rejection on `depends_on`, `256 KiB` cap per `swarm_artifacts` row, per-worker `ToolLoopGuard`. | `t_dag_rejects_dependency_cycles_and_halts_at_phase_and_tool_budget_caps` |
| **T-05** | Shared PostgreSQL multi-desktop cron race double-fires standing hunts, or credentials remain active after lock/kill when prohibited by policy. | Atomic SQL lease claim on `swarm_schedules`; `Zeroizing`-backed `SwarmCredentialResolver` wiped immediately on `Drop`, `KillSwitchController`, or lock when `allow_background_swarm_while_locked == false` (plus `ensure_still_unlocked_at_epoch`). | `t_concurrent_scheduler_ticks_claim_single_lease_and_lock_honors_policy` |
| **T-06** | Multi-turn Anthropic/Gemini/Ollama streaming tool loops leak split-chunk secrets or UI renders unsafe HTML from artifacts/hypotheses. | `StreamingSecretRedactor` + `redact_json_value` across every delta and tool payload; all UI markdown rendered via `ChatMarkdown` with zero dangerous DOM sinks. | `t_anthropic_ollama_gemini_tool_loops_redact_split_secrets_and_enforce_breaker` |
