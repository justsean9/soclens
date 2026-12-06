---
name: soclens-adversarial-review
description: Zero-human-review fresh-context adversarial security review protocol calibrated to SOCLens v4.0's 9 Rust crates, Tauri v2 shell, React 19 UI, negative security tests, and mutation testing.
---

# SOCLens Zero-Human-Review Adversarial Security Review Skill

Because SOCLens operates under a **zero manual human code review** model, an authoring agent **must never self-certify its own security-relevant diff**. Every non-trivial or security-touching PR/change must pass this decoupled adversarial review protocol plus all deterministic CI gates before merge or release.

## 1. Decoupled Multi-Role Protocol (Maker -> Reviewer -> Critic -> Arbiter)

1. **Role 1 — Builder (Author):** Implements changes, security invariants, unit tests, and negative security tests against the threat model.
2. **Role 2 — Fresh-Context Adversarial Security Reviewer (Mandatory Isolation):**
   - Spawn a **new subagent or clean session** with **zero** access to the Builder's chain-of-thought or explanations.
   - Provide only: (a) the git diff + surrounding files, (b) `AGENTS.md` + `.agents/skills/soclens-security-hardening/SKILL.md`, and (c) the threat model / acceptance criteria.
   - Prefer a **different model family** when available to eliminate correlated blind spots.
   - Instruct the Reviewer to act offensively: perform source-to-sink taint tracing, authz/IDOR checks, parser/injection bypass attempts, redirect/SSRF tracing, crypto parameter verification, and race/state-drift analysis.
3. **Role 3 — Skeptic / Critic (For High-Risk Diffs):**
   - Mandatory whenever a diff touches `crates/soclens-secrets/`, `src-tauri/src/commands/`, `src-tauri/capabilities/`, `src-tauri/tauri.conf.json`, `crates/soclens-ai/`, `crates/soclens-connectors/`, `crates/soclens-sigma/`, `.github/workflows/`, `.githooks/`, or `AGENTS.md` / `.agents/`.
   - Challenges any "LGTM" or downgraded finding by attempting to build concrete counterexamples, bypasses, or negative tests.
4. **Role 4 — Deterministic Arbiter Gate (Non-Negotiable):**
   - No AI verdict can waive a failing deterministic gate (`cargo test`, `soclens-arch-tests`, `clippy`, `cargo audit`, `cargo deny`, `npm audit`, `leak-check`, `gitleaks`, `CodeQL`, `actionlint`, `zizmor`).

## 2. SOCLens 9-Crate + Tauri + UI Offensive Audit Rubric

Inspect every touched area against its specific trust boundaries:

| Target | Offensive Questions Reviewer Must Answer |
| :--- | :--- |
| **`soclens-core`** | Can long tokens (>96B) or multi-line PEM blocks bypass `StreamingSecretRedactor` across chunk boundaries? Are all secret formats/host paths caught by `leak_scanner` without logging secret material? Does `soclens-core` remain free of storage/connector/HTTP dependencies? |
| **`soclens-storage`** | Are all `sqlx` queries parameterized? Is PostgreSQL TLS enforced (`verify-full`/`require`)? Are sensitive org values encrypted? Are `app_preferences` local-only? Are private/system channel ACLs resistant to identity spoofing? Are `audit_repo` `actor`/`target`/`detail` fields all redacted? |
| **`soclens-sigma`** | Can malicious Sigma YAML inject SPL via field names, escape S1QL quotes via `\"`, inject INI directives via `\r`/`\n`/`]`, traverse output directories via `bucket`, or crash the process via deep recursion / oversized YAML? |
| **`soclens-secrets`** | Any hardcoded fallback keys/passphrases? Any `0644`/`0755` secret file permissions or non-atomic writes? Raw KEK bytes leaked into metadata? Unbounded Argon2id params or unchecked nonce lengths? Missing `zeroize`? PAM secrets persisted to disk? Unencoded PAM URL paths? |
| **`soclens-connectors`** | Can Splunk inline comments, macros, or alerting/scripting/REST commands bypass `validate_readonly_spl`? Do redirects leak custom auth headers? Does `verify_ssl` default to `true` with TLS >= 1.2? Are path segments percent-encoded? Are RFC 1918/loopback IPs blocked from external OSINT? |
| **`soclens-ai`** | Can raw unredacted prompts reach any LLM provider? Can `list_ai_models` send stored API keys to an arbitrary `base_url`? Can Tenant A read Tenant B queue items or learnings? Can prompt injection in alert payloads poison `soc_learnings`? Are loop/failure breakers, Kill Switch, bounded SSE buffers, and forensic tool audit logs enforced on both `channel` and `queue`? |
| **`soclens-cli`** | Does `leak-check` scan tracked/staged files and fail closed with non-zero exit? Does `sigma` CLI enforce the same parser/path containment bounds as Tauri IPC? |
| **`src-tauri`** | Does every privileged `#[tauri::command]` enforce RBAC + audit logging? Are filesystem paths canonicalized and root-contained? Does `capabilities/*.json` grant only minimal required permissions? Is CSP hardened? Are tray and IPC states synchronized? |
| **`ui/`** | Zero `dangerouslySetInnerHTML`/`innerHTML`/`outerHTML`/`eval`/`new Function`? Zero external CDN URLs? Zero secrets in `localStorage`/`sessionStorage`? Are links in untrusted alert/LLM Markdown rendered safely? Zero `npm audit` Moderate+ advisories? |
| **`.github/`, `.githooks/`, `.agents/`** | All Actions pinned to real 40-char SHAs? Top-level `permissions: {}` and `persist-credentials: false`? Zero template injection in `run:`? Zero invisible Unicode / BiDi overrides? Clean `actionlint` and `zizmor`? |

## 3. Anti-Tautology: Negative Security Tests & Mutation Verification

Because AI-authored tests frequently mirror implementation flaws:
- Every security control MUST have an accompanying **negative test** that exercises the exact attack vector (unauthorized caller, cross-tenant ID, path traversal `../`, comment-obfuscated SPL, unredacted canary secret, HTTP redirect, private IP to OSINT, invalid nonce/KDF params) and asserts fail-closed rejection.
- **Mutation Check on Security-Critical Paths:** Verify that inverting or removing the guard (e.g., disabling an RBAC check, stripping redaction, weakening SPL validation, or removing tenant filter) causes at least one automated test to **fail**. If a test suite still passes with the guard removed, the tests are tautological and must be strengthened before sign-off.

## 4. Blocking Severity Matrix & Sign-Off Format

- **CRITICAL / HIGH:** **Automatic merge block.** Must be fixed, covered by a regression negative test (and `soclens-arch-tests` invariant if structural), and re-reviewed on the final commit SHA.
- **MEDIUM:** Fix before merge unless explicitly tracked with compensating control and documented rationale.
- **LOW / INFO:** Document and clean up opportunistically.

Every adversarial review report must include:
1. Reviewed commit SHA / diff scope and crates inspected.
2. Findings grouped by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) with `file:line`, concrete attack vector, and required fix.
3. Mutation / negative-test verification summary.
4. Full deterministic gate results (`cargo test --workspace`, `soclens-arch-tests`, `clippy`, `cargo audit`, `cargo deny`, `npm audit`, `leak-check`, `gitleaks`, `actionlint`, `zizmor`).
5. Final verdict: `PASS` or `BLOCK`.
