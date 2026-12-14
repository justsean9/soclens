---
name: mock-api-builder
description: Architectural guide and checklist for building Pure-Rust in-memory trait and fixture mocks for SOCLens v4.0 integrations (zero HTTP servers, zero listening ports), including deterministic pseudonymization, isolated SQLite storage, and anti-leak verification.
---

# Pure-Rust In-Memory Mock Builder Skill (SOCLens v4.0)

Use this skill whenever adding or extending offline test doubles, deterministic fixtures, or simulation backends for external integrations in SOCLens v4.0.

> **ZERO-WEBSERVER INVARIANT (NON-NEGOTIABLE):** SOCLens v4.0 strictly forbids HTTP servers, `TcpListener`, `UdpSocket::bind`, `axum`, `actix_web`, `tiny_http`, `hyper::server`, or any bound network socket inside production code and normal `[dependencies]`. This invariant is enforced mechanically by `crates/soclens-arch-tests` via `cargo_metadata` and AST checks. Implement business-logic mocks as **Pure-Rust in-memory trait implementations and fixture providers**; loopback `wiremock` is permitted in `[dev-dependencies]` **only** for wire-level HTTP client, redirect/TLS/timeout, bounded-read, and SSE chunking tests.

## Integration Map & Sibling Skills

| Integration Family | Real Rust Modules | Sibling Skill / Pattern |
| :--- | :--- | :--- |
| **Recorded Future (RF)** | `crates/soclens-connectors/src/recorded_future.rs` | In-memory `RecordedFutureTransport` / trait fixture following this guide |
| **SentinelOne (S1)** | `crates/soclens-connectors/src/sentinelone.rs` | In-memory `SentinelOneTransport` / trait fixture following this guide |
| **Splunk Core, ES & Mission Control** | `crates/soclens-connectors/src/splunk.rs` | Use [`mock-splunk-es-api`](../mock-splunk-es-api/SKILL.md) |
| **16 Passive OSINT Feeds** | `crates/soclens-connectors/src/osint.rs` | Use [`mock-osint-feeds-api`](../mock-osint-feeds-api/SKILL.md) |
| **LLMs & Microsoft Copilot** | `crates/soclens-ai/src/providers.rs`, `copilot.rs` | Use [`mock-llm-copilot-api`](../mock-llm-copilot-api/SKILL.md) |
| **Secret Managers / PAM (5 backends)** | `crates/soclens-secrets/src/pam.rs` | Use [`mock-secret-managers-api`](../mock-secret-managers-api/SKILL.md) |

## Core v4.0 Design Invariants

1. **Pure-Rust Trait / Fixture Injection (Zero Listening Ports):**
   - Define narrow async traits (or enum-dispatched test transports behind `#[cfg(test)]` / feature flags) at the connector or provider boundary so unit and integration tests pass an in-memory `Mock*Client` backed by `Arc<Mutex<MockState>>` instead of opening sockets.
   - Support deterministic latency simulation (`tokio::time::sleep`), fault/status injection (`401`, `403`, `429`, `503`, timeout, malformed JSON, redirect rejection), and bounded in-memory request recording (`VecDeque`, max 250 entries) with auth headers redacted.
   - Mirror real pagination, filtering, and stateful mutations (e.g., notable closeout, threat note updates) inside `MockState` so subsequent queries observe updated state immediately.

2. **Deterministic Pseudonymization & RFC-Safe Fixtures:**
   - Never embed real customer names, production domains, live IPs, real analyst IDs, or realistic API key prefixes in fixtures or tests.
   - Use strictly reserved/synthetic test values:
     - Domains: RFC 2606 only (`dom-<hex>.sim-threat.invalid`, `brand-<hex>.sim-corp.test`, `*.example.com`)
     - Hostnames: `wkstn-sim-<hex>.ad.sim-corp.test`, `srv-sim-<hex>.ad.sim-corp.test`
     - IPv4/IPv6: RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849 (`2001:db8::/32`) only
     - Users/Emails: `simuser_<hex>`, `sim.analyst@sim-corp.test`
     - Tokens: clearly synthetic placeholders (`mock-rf-token-01`, `mock-s1-token-01`) that never match live vendor secret patterns
     - Hashes: deterministic SHA-256 / SHA-1 / MD5 hex derived from seeded HMAC over synthetic labels
   - Shift fixture timestamps relative to `chrono::Utc::now()` at construction time so `last_24h` / `last_7d` queue tests remain deterministic across time.

3. **Strict Storage & AI Real-Data Isolation:**
   - Run all integration tests against ephemeral `tempfile::tempdir()` SQLite databases (or `:memory:` SQLite pools via `soclens-storage`), never against user home directories (`~/.config/soclens`, `~/.local/share/soclens`).
   - Record outbound prompts and tool arguments inside mock transports and assert zero unredacted secrets, zero cross-tenant identifiers, and zero external URLs leak across boundaries.
   - Apply **Dual-Chat Parity** (`.agents/skills/dual-chat-parity/SKILL.md`) when testing AI workflows across both `channel` and `queue` scopes.

4. **Frontend UI Testing (`ui/`):**
   - Mock Tauri IPC calls via Vitest module mocks of `@tauri-apps/api/core` (`invoke`) and `@tauri-apps/api/event` (`listen`) — never embed literal `http://`/`https://`/`ws://`/`wss://` runtime URLs in `ui/src/`.

## Verification Checklist

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
npm --prefix ui run typecheck && npm --prefix ui test
```
