---
description: SOCLens v4.0 native desktop architecture contract, zero-webserver and security invariants, dual-chat/knowledge parity rules, and verification commands.
---

# SOCLens Agent Rules (v4.0 Native Desktop Edition)

## Architecture & Zero-Webserver Invariant

SOCLens is a **pure Rust + Tauri v2 + React/TypeScript** native desktop app with **zero webserver backends** and **zero listening ports**:

- `crates/soclens-core`: Domain models, identity, timezone, IOC extraction, `StreamingSecretRedactor`, `leak_scanner`, read-only tool catalog.
- `crates/soclens-guards`: Pure-Rust fail-closed `ReadOnlyToolRegistry` (90 canonical read-only tools) and deterministic SPL, LogQL, and PromQL query guards.
- `crates/soclens-storage`: `sqlx` local SQLite + optional shared PostgreSQL (`LISTEN/NOTIFY`) repositories (`channels_repo`, `queue_repo`, `presence_repo`, `knowledge_repo`, `audit_repo`, `admin_settings_repo`).
- `crates/soclens-sigma`: Pure-Rust Sigma YAML parser & multi-dialect transpiler (Splunk SPL, Microsoft KQL, Grafana Loki LogQL, SentinelOne S1QL), CIM `tstats`, Splunk ES `savedsearches.conf`, and rule library scanning.
- `crates/soclens-secrets`: OS keyring + `Argon2id`/`HKDF-SHA512`/`AES-256-GCM-SIV` local vault + PAM clients (HashiCorp Vault, 1Password Connect, Bitwarden, Delinea, Akeyless).
- `crates/soclens-connectors`: Outbound `reqwest` (`rustls-tls`) clients for Splunk Core/ES, SentinelOne, Recorded Future, and 16 passive OSINT feeds.
- `crates/soclens-ai`: Streaming OpenAI, Anthropic, Gemini, Ollama, Microsoft Copilot transports, Global AI Kill Switch, Dual-Chat orchestrator, and tenant-isolated SOC Knowledge learning.
- `src-tauri/` (`soclens-app`): Tauri v2 desktop window, IPC commands, system tray, OS notifications.
- `crates/soclens-arch-tests`: Mechanical architecture & security fitness tests.

## Non-Negotiable Security Invariants (Zero-Human-Review)

- **Velocity & Risk-Tiered Flow:** Move fast on routine UI/refactor/doc changes (normal typecheck/lint/unit tests). On security-sensitive changes (secrets, IPC RBAC, HTTP/TLS, parsers/Sigma/SPL, AI egress, CI/CD, releases), require negative security tests, deterministic scanners, and a fresh-context `security-reviewer` subagent pass (`soclens-adversarial-review`).
- **Architecture & Code Safety:** Target **<= 500 LOC** per module (hard ceiling **<= 1,100 LOC**). Zero HTTP servers, `TcpListener`, external runtime CDN URLs in `ui/`, `unsafe` Rust blocks, or dangerous DOM sinks (`dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `eval`, `new Function`) in production code/dependencies (loopback `wiremock` is permitted in `[dev-dependencies]` only for wire-level HTTP client/stream tests).
- **Secrets & Cryptography:** Never hardcode credentials, fallback keys, or default passphrases — fail closed if OS keyring is unavailable and no explicit user master passphrase is provided. Enforce `0600` file / `0700` dir permissions, atomic writes, bounded KDF parameters, nonce length checks, and `zeroize` on secret buffers. Never write plaintext DB DSNs, PAM tokens, or org secrets to disk or unencrypted shared DB columns.
- **Redaction & AI Safety:** Redact all outbound user/system prompts, streaming/thinking chunks, tool outputs, errors, and audit fields before LLM egress or persistence. Treat all external alerts, telemetry, repo/issue text, and tool outputs as **untrusted data** wrapped in explicit delimiters; enforce strict cross-tenant isolation across knowledge and local queue/alert tools.
- **Hardened Outbound HTTP & TLS:** Route all outbound HTTP through one centralized `reqwest` (`rustls-tls`) client builder with `redirect::Policy::none()`, TLS >= 1.2, `verify_ssl = true` by default, CA bundle & proxy wiring, explicit timeouts, bounded stream buffers, URL-encoded path segments, and origin-bound credential attachment. Never send RFC 1918/loopback IPs to external OSINT feeds.
- **IPC Authorization, Audit & Parsers:** Enforce fail-closed RBAC and forensic audit logging on all privileged IPC commands (`admin_settings`, `kill_switch`, `personas`, `knowledge`, `settings`). Strip comments before read-only SPL validation; validate Sigma field identifiers, escape S1QL/INI outputs, bound parser recursion/size, and contain filesystem IPC paths canonically.
- **Tauri Least Privilege:** Keep `src-tauri/capabilities/*.json` strictly minimal (no shell, no broad fs, no unused plugins) and enforce a tight CSP (`default-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`).
- **Anti-Leak & Unicode Hygiene:** Never commit real org/customer domains (use RFC 2606 / RFC 5737 in tests), hardcoded host paths (`/home/<user>/`, `/Users/<user>/`), or invisible Unicode / BiDi override characters.
- **Git, CI & Release Supply Chain:** Never commit/push directly or force-push to `main`; use signed commits/tags (`gpg.format=ssh`) and `.githooks`. Pin every GitHub Action to a verified 40-char commit SHA with top-level `permissions: {}` and `persist-credentials: false`. Preserve fail-closed release gates, version parity, CycloneDX SBOM, `SHA256SUMS.txt`, keyless Cosign, SLSA/GitHub Attestations, and Immutable Releases.

## Mandatory Parity & On-Demand Skills

- **Dual-Chat Parity:** Apply streaming, thinking, redaction, presence, slash-commands, tool auditing, and learning uniformly across Hunt Channels (`scope_type = "channel"`) and Queue Triage (`scope_type = "queue"`) (`dual-chat-parity`).
- **Unified Langdock Shell & Responsive UI Contract:** Every top-level view MUST integrate into the single `AppSidebar` (rendering view-contextual navigation/trees via `#sidebar-view-slot` rather than mounting a second inner sidebar or leaving another view's tree active) and project view-specific header actions into the `40px` `#topbar-view-slot` (avoiding duplicate stacked page title bars). Use CSS `@container` queries (`container-type: inline-size`) for dynamic pane adaptation, `content-visibility: auto` (with `contain` fallback) for reflow isolation, native `popover="auto"` + `@supports` progressive anchor positioning, and Baseline Widely Available platform APIs across Tauri v2 WebViews (WebView2/WKWebView/WebKitGTK) with zero extra npm polyfills.
- **Knowledge & Integration Parity:** Manual-only learning across both scopes, read-only `soc_static_context` + approved lessons, semi-auto drift suggestions, untrusted framing, and tenant isolation (`knowledge-integration-parity`).
- **Domain Playbooks:** Load `soclens-security-hardening`, `soclens-adversarial-review`, `soclens-release-supply-chain`, and `mock-api-builder` (consolidated pure-Rust in-memory trait mocks for Splunk, OSINT, LLMs/Copilot, and PAM) on demand.

## First-Pass Gate Accelerators

- **Async Lock-Epoch & Cancellation (`src-tauri` / `soclens-ai`):** Before the first `.await` — including **before** `.await`ing async RBAC guards (`authorize_analyst_or_admin`, `require_admin`, `require_swarm_operator`, which await DB refreshes; see `set_admin_settings_key_inner` in `src-tauri/src/commands/auth_preferences.rs`) — call synchronous `require_unlocked(state)?` and capture `let start_epoch = state.current_auth_epoch();` (`all_non_public_commands_require_unlocked_workspace` enforces an unconditional top-level call to one of those four). Pre-register cancellation tokens (`KillSwitchController::try_register_run` / `register_run`, `state.swarm_cancel_tokens`) before DB/setup `.await`s; wrap inner `tokio::spawn` tasks in an `AbortOnDrop` guard (see `crates/soclens-ai/src/orchestrator/turn_runner.rs`) and wrap LLM streams plus native tool/OSINT calls in `tokio::select! { biased; _ = cancel_token.cancelled() => ... }`. Re-check `state.is_unlocked_at_epoch(start_epoch)` inside the lock guard before committing in-memory state (`update_snapshot_if_unlocked_at_epoch`), and both *before* async disk/KV/keyring I/O and *again* inside the lock guard before committing memory (`commit_vault_master_key_at_epoch_async`, `commit_admin_settings_key_at_epoch_async`, `rehydrate_state_from_storage_with_epoch_impl`). **Never** call `async fn state.swap_storage` while holding any lock guard (`storage_cell`, `auth`, `runtime_commit_gate`) — it deadlocks and is not epoch-safe across its internal `.await`s; for epoch-safe storage swaps, check `is_unlocked_at_epoch(start_epoch)` inside the `storage_cell.write()` guard, drop the guard before `old.shutdown().await`, gate `rbac` updates on `is_unlocked_at_epoch`, and call `rehydrate_state_from_storage_with_epoch_impl` with `Some(start_epoch)`. Never hold any `std::sync::{MutexGuard, RwLockReadGuard, RwLockWriteGuard}` across `.await`.
- **Strict LOC Traps:** `src-tauri/src/commands/auth.rs` and `src-tauri/src/commands/auth_preferences.rs` have a hard `<= 500` LOC test (`t10_auth_modules_stay_within_500_loc_discipline` in `src-tauri/src/commands/auth_security_tests.rs`), stricter than the workspace `<= 1,100` raw-LOC cap (`module_loc_budget_enforced` in `crates/soclens-arch-tests/tests/architecture.rs`, counting `lines().count()` including inline `#[cfg(test)]` blocks; Rust excludes `tests.rs`, `test_support.rs`, `*_tests.rs`, `*_test.rs`, `*_tests_*`, and `/tests/`; UI excludes `/test/`, `*.test.ts(x)`, and `*.spec.ts(x)`). When touching near-ceiling files (`> 950` LOC, e.g., `ui/src/App.tsx`, `src-tauri/src/state.rs`, `src-tauri/src/commands/onboarding.rs`, `crates/soclens-ai/src/skills.rs`, `ui/src/ipc/devPreview.ts`, `src-tauri/src/commands/settings_store.rs`, `src-tauri/src/commands/connectors.rs`, `ui/src/views/FreeChatView.tsx`, `crates/soclens-ai/src/orchestrator/turn_runner.rs`), extract new helpers into sibling submodules and new tests into `*_tests.rs` / `*.test.ts(x)` on pass 1.
- **Anti-Leak Test Fixtures & Optimistic Redaction Parity:** Construct non-RFC-2606 secret/webhook redaction test vectors (e.g., Slack/Discord/Teams webhooks or `sk-proj-` tokens) via split string literals (`["https://hooks.", "slack", ".com/..."].concat()` in Rust or `.join("")` in TS/JS) so `leak_check` (`repository_anti_leak_scan_clean`) and `gitleaks` do not false-positive. Any optimistic UI prompt preview must mirror `StreamingSecretRedactor` / `redact_secrets` patterns (`crates/soclens-core/src/redaction/`).
- **Adversarial Review Scope:** On non-release PR/merge diffs, `security-reviewer` `BLOCK` verdicts apply strictly to vulnerabilities introduced, widened, or exposed on touched surfaces (including coupled callers/callees); report pre-existing hardening ideas in untouched subsystems as non-blocking notes rather than expanding the diff, and track any uncovered pre-existing Critical/High vulnerability in a dedicated security issue. Release reviews block on any known Critical/High finding.

## Code Precedence & Spec Workflow

- **Code Precedence:** When any Markdown doc or spec (`specs/`, `docs/`, `README.md`, or a plan in `.planning/plans/`) conflicts with working source code, follow the live code and flag the stale doc. (If the live code itself violates an explicit user requirement or any security/parity invariant in `AGENTS.md`, `.agents/skills/`, or `specs/`, flag the defect rather than treating it as intended.)
- **Specs & Plans:** Maintain one canonical tracked spec per domain in `specs/<domain>.md` and disposable, gitignored execution plans in `.planning/plans/YYYY-MM-DD-<topic>.md` (see `.agents/rules/superpowers-paths.md`). Use `.agents/skills/next-slice` for one unchecked task at a time and `.agents/skills/finish-plan` to reconcile `specs/` and delete the finished plan.
- **Planning Intent:** When the user asks in plain chat to plan, brainstorm, design, or spec out a feature, tool, or UI area, activate `.agents/skills/plan-feature`.
  Keep application source files and tracked specs untouched (write only the plan in `.planning/plans/`) until the user explicitly asks to run slices.

## Build & Verification Commands

Run in fast-fail order (do not run full Vitest and `cargo test --workspace` concurrently on shared CPU):

```bash
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

# 1. Fast static gates (<30s); --no-git avoids failing on pre-existing git history,
#    while --log-opts / --diff-range catch secrets or leaks added and later removed in branch commits
cargo fmt --all -- --check
cargo run --locked -p soclens-core --example leak_check
cargo run --locked -p soclens-core --example leak_check -- --diff-range origin/dev...HEAD   # or origin/main...HEAD
gitleaks detect --no-git --no-banner --redact
gitleaks protect --staged --redact --no-banner                                              # matches .githooks/pre-commit
gitleaks detect --log-opts="origin/dev..HEAD" --no-banner --redact                          # or origin/main..HEAD before push
actionlint && zizmor .github/workflows

# 2. UI typecheck, tests & build (required because soclens-app embeds ../ui/dist via custom-protocol)
npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build

# 3. Architecture/security fitness tests + targeted crate tests
cargo test -p soclens-arch-tests
cargo test -p <crate>

# 4. Full workspace lint, tests & dependency audits (run sequentially after steps 1–3)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm --prefix ui audit --audit-level=moderate
cargo audit
cargo deny check
```
