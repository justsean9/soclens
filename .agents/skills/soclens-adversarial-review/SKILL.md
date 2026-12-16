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
4. **Deterministic Arbiter Gate:** No AI verdict waives a failing gate (`cargo test`, `soclens-arch-tests`, `clippy`, `cargo audit`, `cargo deny`, `npm audit`, `leak_check`, `gitleaks`, `CodeQL`, `actionlint`, `zizmor`).

## 2. Anti-Tautology & Mutation Verification

- Every security control requires a **negative test** exercising the exact attack vector (unauthorized caller, cross-tenant ID, `../` traversal, comment-obfuscated SPL, canary secret, HTTP redirect, private IP to OSINT, invalid nonce/KDF params) and asserting fail-closed rejection.
- **Mutation Spot-Check:** Verify inverting/removing the guard causes at least one automated test to fail. If tests still pass, they are tautological and must be strengthened before sign-off.

## 3. Severity Matrix & Required Sign-Off Output

- **CRITICAL / HIGH:** Automatic merge block. Fix, add negative regression test (plus `soclens-arch-tests` invariant if structural), and re-review on final commit SHA.
- **MEDIUM:** Fix before merge unless tracked with compensating control.
- **LOW / INFO:** Document and clean up opportunistically.

Report must include: (1) reviewed commit SHA/diff scope & crates inspected, (2) findings grouped by severity with `file:line`, concrete exploit vector, and fix, (3) mutation/negative-test summary, (4) deterministic gate results, and (5) final verdict (`PASS` or `BLOCK`).
