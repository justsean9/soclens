---
name: soclens-security-hardening
description: >-
  Use when designing, implementing, or hardening security controls across
  SOCLens Rust crates, Tauri v2 IPC/CSP/capabilities, outbound HTTP/TLS,
  SPL/Sigma parsers, AI redaction, or soclens-arch-tests fitness invariants.
---

# SOCLens v4.0 Security Hardening Playbook

Apply these domain controls whenever touching security-sensitive code in SOCLens. For detailed per-crate rules and remediation-gated `soclens-arch-tests` invariants, read [references/crate-controls.md](references/crate-controls.md).

## Security Surface Summary

| Surface | Crates | Non-Negotiable Control |
| :--- | :--- | :--- |
| **Secrets & Crypto** | `soclens-secrets`, `src-tauri` | OS keyring only (fail closed if unavailable without user passphrase), explicit bounded Argon2id + `AES-256-GCM-SIV` (`nonce.len() == 12`), `zeroize::Zeroizing`, `0700`/`0600` atomic writes, memory-only PAM hydration, never persist plaintext `db_dsn`. |
| **IPC RBAC & Storage** | `src-tauri`, `soclens-storage` | Fail-closed RBAC + redacted `ForensicAuditLog` on all privileged IPC commands; PostgreSQL TLS (`VerifyFull`/`Require`); local-only `app_preferences`; canonical root-contained filesystem paths; minimal `capabilities/*.json` and strict CSP. |
| **Outbound HTTP & TLS** | `soclens-connectors`, `soclens-ai`, `soclens-secrets` | Single centralized `reqwest` (`rustls-tls`) builder with `redirect::Policy::none()`, TLS >= 1.2, `verify_ssl = true` default, origin-bound credentials, percent-encoded path segments, no RFC 1918/loopback IPs to external OSINT. |
| **SPL & Sigma Parsers** | `soclens-connectors`, `soclens-sigma` | Strip comments before read-only SPL validation; strict Sigma field identifier allowlist (`^[A-Za-z0-9_.\-]+$`); escape `\` before `"` in S1QL; sanitize INI stanzas/values; bound YAML size & AST recursion depth (`<= 64`). |
| **AI Safety & Anti-Leak** | `soclens-ai`, `soclens-core` | Outbound prompt redaction at entry and egress; PEM/long-token-safe `StreamingSecretRedactor`; untrusted delimiters; loop/failure breakers; strict `tenant_id` isolation; expanded `leak_scanner` (diffs, host paths, keys). |

## Verification
```bash
cargo test --workspace && cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
cargo clippy --workspace --all-targets -- -D warnings
```
