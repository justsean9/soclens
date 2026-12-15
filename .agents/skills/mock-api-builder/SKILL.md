---
name: mock-api-builder
description: >-
  Use when building or extending offline Rust test doubles, deterministic
  fixtures, or simulation backends in SOCLens for Splunk Core/ES, OSINT feeds,
  LLMs/Microsoft Copilot, PAM secret managers, SentinelOne, or Recorded Future.
---

# Pure-Rust In-Memory Mock Builder (SOCLens v4.0)

> **ZERO-WEBSERVER INVARIANT:** Production code and normal `[dependencies]` strictly forbid HTTP servers, `TcpListener`, `UdpSocket::bind`, `axum`, `actix_web`, `tiny_http`, or `hyper::server` (enforced by `soclens-arch-tests`). Build business-logic mocks as **Pure-Rust in-memory traits and fixture providers**; loopback `wiremock` is permitted in `[dev-dependencies]` **only** for wire-level HTTP client, redirect/TLS/timeout, bounded-read, and SSE chunking tests.

## Integration Reference Map

| Integration Family | Real Rust Modules | Detailed Fixture Contract |
| :--- | :--- | :--- |
| **Splunk Core, ES & Mission Control** | `crates/soclens-connectors/src/splunk.rs` | [references/splunk-es.md](references/splunk-es.md) |
| **16 Passive OSINT Feeds** | `crates/soclens-connectors/src/osint.rs` | [references/osint-feeds.md](references/osint-feeds.md) |
| **LLMs & Microsoft Copilot** | `crates/soclens-ai/src/providers.rs`, `copilot.rs` | [references/llm-copilot.md](references/llm-copilot.md) |
| **Secret Managers / PAM (5 backends)** | `crates/soclens-secrets/src/pam.rs` | [references/secret-managers.md](references/secret-managers.md) |
| **Recorded Future & SentinelOne** | `crates/soclens-connectors/src/recorded_future.rs`, `sentinelone.rs` | Follow Core Design Invariants below |

## Core Design Invariants

1. **In-Memory Trait / Fixture Injection:**
   - Inject narrow async traits (or `#[cfg(test)]` transports) backed by `Arc<Mutex<MockState>>` with deterministic fault injection (`401`, `403`, `429`, `503`, timeout, malformed JSON, redirect rejection) and bounded request capture (`VecDeque`, max 250 entries, auth headers redacted).
   - Mirror real pagination, filtering, and stateful mutations inside `MockState`.
2. **Deterministic Pseudonymization & RFC-Safe Fixtures:**
   - Never embed real customer names, production domains, live IPs, real analyst IDs, or realistic API key prefixes.
   - Use strictly synthetic values: RFC 2606 domains (`*.sim-threat.invalid`, `*.sim-corp.test`, `*.example.com`), RFC 5737 / RFC 3849 IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), `simuser_<hex>`, `sim.analyst@sim-corp.test`, and non-triggering tokens (`mock-rf-token-01`).
   - Shift fixture timestamps relative to `chrono::Utc::now()` at construction time.
3. **Storage, AI & Frontend Isolation:**
   - Use ephemeral `tempfile::tempdir()` or `:memory:` SQLite pools — never user home dirs.
   - Assert zero unredacted secrets, zero cross-tenant IDs, and zero external URLs leak in captured mock requests; verify across both `channel` and `queue` scopes (`dual-chat-parity`).
   - In `ui/`, mock Tauri IPC via Vitest module mocks of `@tauri-apps/api/core` (`invoke`) and `@tauri-apps/api/event` (`listen`).

## Verification
```bash
cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace && cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
npm --prefix ui run typecheck && npm --prefix ui test
```
