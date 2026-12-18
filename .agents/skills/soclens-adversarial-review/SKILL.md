---
name: soclens-adversarial-review
description: >-
  Use when a SOCLens PR, merge, release, or diff touches Rust crates, Tauri
  IPC/capabilities, React UI security sinks, CI workflows, or AGENTS.md/.agents
  and requires a fresh-context adversarial security review.
---

# SOCLens Adversarial Security Review (Zero-Human-Review)

An authoring agent must never self-certify its own security-relevant diff. Every non-trivial or security-touching change passes this decoupled protocol plus all deterministic CI gates.

## 1. Multi-Role Protocol (Maker -> Reviewer -> Critic -> Arbiter)

1. **Builder (Author):** Implements changes, security invariants, unit tests, and negative security tests.
2. **Fresh-Context Reviewer (`security-reviewer` subagent):**
   - Dispatch `invoke_subagent` with `TypeName: "security-reviewer"` (isolated context, read-only).
   - Provide ONLY: (a) git diff + surrounding files, (b) `AGENTS.md` + `.agents/skills/soclens-security-hardening/SKILL.md`, and (c) the threat model / acceptance criteria.
   - Audit every touched crate against [references/9-crate-rubric.md](references/9-crate-rubric.md).
3. **Skeptic / Critic (Mandatory on High-Risk Diffs):** Trigger whenever a diff touches `crates/soclens-secrets/`, `src-tauri/src/commands/`, `src-tauri/capabilities/`, `src-tauri/tauri.conf.json`, `crates/soclens-ai/`, `crates/soclens-connectors/`, `crates/soclens-sigma/`, `.github/workflows/`, `.githooks/`, or `AGENTS.md`/`.agents/`. Challenge every "LGTM" or downgraded finding with concrete bypass attempts.
4. **Deterministic Arbiter Gate:** No AI verdict waives a failing gate (`cargo test`, `soclens-arch-tests`, `clippy`, `cargo audit`, `cargo deny`, `npm audit`, `leak_check` incl. `--diff-range`, `gitleaks` (`--no-git` / `--staged` / branch `--log-opts`, plus CI `leak-guard`), `CodeQL`, `actionlint`, `zizmor`).

## 2. Touched-Surface Security Checklist (1:1 with `AGENTS.md`)

Check each item whenever its surface is touched by the diff:

- **Async Lock-Epoch (TOCTOU across `.await`):** Non-public async `src-tauri` commands enforce `all_non_public_commands_require_unlocked_workspace` and call synchronous `require_unlocked(state)?` plus `let start_epoch = state.current_auth_epoch();` **before** the first `.await` — including **before** `.await`ing async RBAC guards (`authorize_analyst_or_admin`, `require_admin`, `require_swarm_operator`). In-memory mutations re-check `state.is_unlocked_at_epoch(start_epoch)` inside the lock guard (`update_snapshot_if_unlocked_at_epoch`); async disk/KV/keyring mutations check `is_unlocked_at_epoch(start_epoch)` both *before* async I/O and *again* inside the lock guard before committing memory (`commit_vault_master_key_at_epoch_async`, `commit_admin_settings_key_at_epoch_async`, `rehydrate_state_from_storage_with_epoch_impl`). `async fn state.swap_storage` is never called inside any lock guard (`storage_cell`, `auth`, `runtime_commit_gate`) and is not treated as epoch-safe across its internal `.await`s; epoch-safe swaps check `is_unlocked_at_epoch(start_epoch)` inside `storage_cell.write()`, drop the guard before `old.shutdown().await`, gate `rbac` updates on `is_unlocked_at_epoch`, and call `rehydrate_state_from_storage_with_epoch_impl` with `Some(start_epoch)`. No `std::sync::{MutexGuard, RwLockReadGuard, RwLockWriteGuard}` is held across `.await`.
- **Cancellation & Task Teardown:** Cancellation tokens (`KillSwitchController::try_register_run` / `register_run`, `state.swarm_cancel_tokens`) are pre-registered before DB/setup `.await`s. Inner `tokio::spawn` tasks are wrapped in `AbortOnDrop` guards (see `crates/soclens-ai/src/orchestrator/turn_runner.rs`). LLM streams and native tool/OSINT calls are awaited inside `tokio::select! { biased; _ = cancel_token.cancelled() => ... }`.
- **Optimistic UI Redaction Parity:** Any optimistic UI prompt preview mirrors `StreamingSecretRedactor` / `redact_secrets` patterns (`crates/soclens-core/src/redaction/`) so raw secrets cannot flash or persist in client state.
- **Anti-Leak Fixtures & LOC Budgets:** Non-RFC-2606 secret/webhook redaction test vectors are built via split string literals (`concat()` / `.join("")`) rather than raw literals so `leak_check` (`repository_anti_leak_scan_clean`) and `gitleaks` do not false-positive. `src-tauri/src/commands/auth.rs` and `src-tauri/src/commands/auth_preferences.rs` stay `<= 500` LOC (`t10_auth_modules_stay_within_500_loc_discipline`); other production modules stay `<= 1,100` raw LOC (`module_loc_budget_enforced`), with new helpers/tests extracted out of `> 950` LOC files into sibling submodules or `*_tests.rs` / `*.test.ts(x)`.

## 3. Anti-Tautology & Mutation Verification

- Every security control requires a **negative test** exercising the exact attack vector (unauthorized caller, cross-tenant ID, `../` traversal, comment-obfuscated SPL, canary secret, HTTP redirect, private IP to OSINT, invalid nonce/KDF params) and asserting fail-closed rejection.
- **Mutation Spot-Check:** Verify inverting/removing the guard causes at least one automated test to fail. If tests still pass, they are tautological and must be strengthened before sign-off.

## 4. Severity Matrix & Required Sign-Off Output

- **Diff-Scoped `BLOCK` Rule:** On non-release PR/merge diffs, `BLOCK` verdicts apply strictly to vulnerabilities introduced, widened, or exposed on touched surfaces (including coupled callers/callees). On **release** reviews, any known Critical/High finding triggers `BLOCK`. Report pre-existing hardening ideas in untouched subsystems under **Non-Blocking Notes (Untouched Surfaces)** without triggering `BLOCK` or forcing diff expansion; record any uncovered pre-existing Critical/High vulnerability there as requiring a dedicated security issue (and blocking releases).
- **CRITICAL / HIGH:** Automatic merge block on touched/exposed surfaces (and always on release reviews). Fix, add negative regression test (plus `soclens-arch-tests` invariant if structural), and re-review on final commit SHA.
- **MEDIUM:** Fix before merge unless tracked with compensating control.
- **LOW / INFO:** Document and clean up opportunistically.

Report must include: (1) reviewed commit SHA/diff scope & crates inspected, (2) touched-surface findings grouped by severity with `file:line`, concrete exploit vector, and fix, (3) **Non-Blocking Notes (Untouched Surfaces)** (pre-existing hardening ideas outside the diff, plus any uncovered pre-existing Critical/High vulnerabilities flagged for a dedicated security issue, or `None`), (4) mutation/negative-test summary, (5) deterministic gate results, and (6) final verdict (`PASS` or `BLOCK`).
