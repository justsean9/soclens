# Wave 2 Implementation Plan: Tauri v2 Channel Streaming, AppState Snapshot, Typed IpcError & UI Architecture

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:test-driven-development` and Context7 (`tauri::ipc::Channel`, `@tauri-apps/api/core`, React 19 `lazy`/`Suspense`/`Context`).

**Goal:** Replace `app.emit()` + full-history DB re-fetch streaming with `tauri::ipc::Channel<ChatStreamEvent>`, introduce typed `IpcError`, replace 16 `AppState` mutexes with `RwLock<Arc<RuntimeSnapshot>>`, parallelize sequential backend hot paths, decompose oversized UI views (`<= 500 LOC`), virtualize large lists, and code-split views + theme palettes.

**Spec:** `docs/superpowers/specs/2026-12-13-soclens-audit-remediation-design.md`

## Ownership
- `tauri-ipc`: `src-tauri/`, `crates/soclens-ai/`, `crates/soclens-arch-tests/`
- `ui-arch`: `ui/src/`, `ui/vite.config.ts`
- `verifier`: Read-only verification + CodeRabbit + adversarial review
