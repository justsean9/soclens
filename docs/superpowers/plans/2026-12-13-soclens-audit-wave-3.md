# Wave 3 Implementation Plan: Sigma Unification, React 19 Modernization, Cleanup & MacBook Deploy

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:test-driven-development` and Context7 (`React 19`).

**Goal:** Unify `soclens-sigma` onto `sigma-studio`, split remaining >500 LOC Rust modules, add `schema_migrations`, remove dead code/duplication, migrate UI away from `React.forwardRef` / deprecated types to React 19 hooks, verify full security/audit gates, push `dev`, and build/install/launch `SOCLens.app` on `macbook`.

**Spec:** `docs/superpowers/specs/2026-12-13-soclens-audit-remediation-design.md`

## Ownership
- `sigma-refactor`: `crates/soclens-sigma/`, `crates/sigma-studio/`, `crates/soclens-connectors/`, `crates/soclens-storage/`, `crates/soclens-ai/`, `crates/soclens-cli/`, `crates/soclens-mcp/`, `src-tauri/`, `AGENTS.md`
- `react19-cleanup`: `ui/src/`
- `verifier`: Read-only verification + CodeRabbit + adversarial review
