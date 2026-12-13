# Wave 1 Implementation Plan: P0 Security/Correctness, 17 CodeRabbit Fixes & Core Runtime Foundation

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:test-driven-development` (failing test first for every fix/change) and Context7 before touching Tauri v2, React 19, SQLx 0.9, Reqwest 0.12, or Tokio APIs.

**Goal:** Resolve all P0 bugs/security gaps, all 17 CodeRabbit findings on `feat/lab-notes-assign-sync`, and core runtime bottlenecks (`spawn_blocking`, SQLx pooling, Reqwest pooling, AI streaming/kill-switch/RBAC, and UI listener/race/typing-storm fixes).

**Spec:** `docs/superpowers/specs/2026-12-13-soclens-audit-remediation-design.md`

## Ownership (Disjoint File Sets)
- `core-storage`: `crates/soclens-core/`, `crates/soclens-storage/`
- `connectors-ai`: `crates/soclens-connectors/`, `crates/soclens-ai/`
- `tauri-secrets`: `crates/soclens-secrets/`, `crates/soclens-guards/`, `crates/soclens-mcp/`, `src-tauri/`
- `ui-p0`: `ui/src/`
- `verifier`: Read-only verification + CodeRabbit + adversarial review

## Verification Gate
```bash
npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace && cargo test -p soclens-arch-tests
cargo run -p soclens-cli -- leak-check && gitleaks detect --no-banner --redact
```
