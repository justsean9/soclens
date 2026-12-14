---
name: mock-secret-managers-api
description: Pure-Rust in-memory trait and fixture mocking guide covering HashiCorp Vault, 1Password Connect, Bitwarden, Delinea Secret Server, and Akeyless PAM backends in SOCLens v4.0 (zero HTTP servers, zero listening ports).
---

# Pure-Rust Mock Secret Managers / PAM Skill (`crates/soclens-secrets/src/pam.rs`)

Use this skill when building or extending Pure-Rust in-memory mocks for SOCLens's 5 external PAM backends (`HashiCorp Vault`, `1Password Connect`, `Bitwarden`, `Delinea Secret Server`, `Akeyless`) to test credential hydration, auth expiry, path validation, and memory-only guarantees.

> **ZERO-WEBSERVER INVARIANT:** Never spawn a local HTTP server or bind `TcpListener` for PAM tests. Inject an in-memory Rust trait / fixture provider backed by `Arc<Mutex<MockPamStore>>` (see `.agents/skills/mock-api-builder/SKILL.md`).

## Supported Backend Fixture Contracts

Represent all 5 PAM providers through a unified in-memory trait returning deterministic synthetic items:
1. **HashiCorp Vault:** AppRole login (`sim-vault-token`), health (`initialized: true, sealed: false`), KV v2 `data` / `metadata` / `subkeys` lookups keyed by validated secret path.
2. **1Password Connect:** Vault listing (`simvault111`), item listing, and field resolution requiring matching synthetic bearer auth.
3. **Bitwarden:** Status (`unlocked`, `sim.analyst@sim-corp.test`), item listing/search, and field extraction.
4. **Delinea Secret Server:** OAuth2 token issuance/expiry (`sim-tss-access`), secret search, and slug-based field lookup.
5. **Akeyless:** Access-ID/key auth (`sim-akeyless-tok`), item listing under `/sim-soclens`, and static secret value lookup.

## Mandatory Security & Negative Test Invariants

1. **Non-Triggering Synthetic Values Only:** Return clearly synthetic placeholder strings (`mock-rf-token-01`, `mock-s1-token-01`, `mock-splunk-token-01`) — never mimic live vendor token prefixes so `soclens leak-check` and `gitleaks` remain clean.
2. **Strict Memory-Only Hydration:** Assert PAM-hydrated credentials populate in-memory runtime state (wrapped in `zeroize` types) **only** and are **never** serialized to `vault.enc.json`, `settings.json`, `db_backend.json`, or logs.
3. **Path Traversal & Redirect Safety:** Include negative tests asserting secret paths containing `..`, `?`, `#`, raw control characters, or non-HTTPS remote URLs are rejected before request dispatch, and HTTP 3xx redirects are never followed with auth headers (`X-Vault-Token`, `Authorization`).
4. **Auth Failure & Error Redaction:** Simulate `401`/`403`/expired-token responses and assert error messages returned to callers/logs redact all tokens and secrets.

## Verification

```bash
cargo test -p soclens-secrets
cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
```
