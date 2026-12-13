# Design Doc: SOCLens v4.0 Full Audit Remediation & MacBook Deployment

## 1. Intent & Goals
Remediate all P0, P1, and P2 findings from the codebase audit, Context7 upstream docs review, and 17 CodeRabbit findings on `feat/lab-notes-assign-sync` using a TDD-driven `/swarm`, landing each wave cleanly on `dev` after full verification and fresh code review, then building, installing, and launching `SOCLens.app` on `macbook`.

- **Non-Goals:** No pushes/force-pushes to `main`; no HTTP servers, `unsafe` Rust, or CSP/capability relaxations; no unvetted dependencies; no homelab network identifiers committed to the repo.
- **Anti-Goals:** Production code without a failing test first; bypassing `soclens-arch-tests` or `.githooks`; breaking dual-chat parity (`channel` vs `queue`) or manual-only knowledge learning; skipping fresh review before pushing `dev`.

## 2. Global Constraints
- **Worktree & Branching:** Wave 1 branches from `feat/lab-notes-assign-sync` (carrying its 2 commits + fixing all 17 CodeRabbit findings) and merges into `dev`. Waves 2 and 3 branch from updated `dev`.
- **Module Hygiene:** Rust `edition = 2021`, `unsafe_code = "forbid"`, target `<= 500 LOC` per module (hard ceiling `<= 1,100 LOC`). Signed commits (`gpg.format = ssh`, never `--no-verify`).
- **Context7 Gate:** Workers query Context7 before modifying Tauri v2 (`2.13.0`), React 19 (`^19.0.0`), SQLx (`0.9.1`), Reqwest (`0.12.28`), or Tokio (`1.54.1`) APIs.
- **Per-Wave Verification Gate:**
  - `npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace` + `cargo test -p soclens-arch-tests`
  - `cargo run -p soclens-cli -- leak-check` + `gitleaks detect --no-banner --redact`
  - Fresh-context code review (CodeRabbit CLI `--base dev` + independent verifier diff/security check) before pushing to `dev`.

## 3. Approaches Considered
1. **Sequential 3-Wave Swarm (Chosen):** Isolates P0 security/correctness fixes, breaking IPC/UI architecture upgrades, and Sigma/React 19 cleanup into three independently verified and pushed waves on `dev`, preventing cross-worker merge collisions and keeping every CodeRabbit review sharp.
2. **Single Mega-Branch (Rejected):** 100+ touched files across Rust + TS simultaneously invites merge conflicts and muddy regressions.
3. **Skip Typed `IpcError` (Rejected):** Leaves frontend error handling coupled to English prefix sniffing across 158 commands.

## 4. Wave Architecture & Swarm Ownership
- **Wave 1 (`feat/audit-wave-1`):** All P0s + 17 CodeRabbit findings + `spawn_blocking` + SQLx/Reqwest pooling + SSE/AI streaming & RBAC fixes + UI P0/streaming hotfixes.
- **Wave 2 (`feat/audit-wave-2`):** Tauri v2 `Channel<T>` streaming, `AppState` snapshot lock (`RwLock<Arc<...>>`), typed `IpcError`, parallel hot paths, UI God-component decomposition, list virtualization, and bundle code-splitting.
- **Wave 3 (`feat/audit-wave-3`):** `soclens-sigma` / `sigma-studio` unification, oversized Rust module splits, `schema_migrations`, React 19 `forwardRef` / `ElementRef` / hooks modernization, dead-code removal, and `macbook` build + `/Applications/SOCLens.app` install + launch.
