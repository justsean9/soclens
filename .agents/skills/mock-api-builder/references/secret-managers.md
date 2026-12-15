# Pure-Rust Mock Secret Managers / PAM (`crates/soclens-secrets/src/pam.rs`)

Inject an in-memory Rust trait / fixture provider backed by `Arc<Mutex<MockPamStore>>` with zero listening ports.

## Supported Backend Fixture Contracts (All 5 PAM Backends)
1. **HashiCorp Vault:** AppRole login (`sim-vault-token`), health (`initialized: true, sealed: false`), KV v2 `data` / `metadata` / `subkeys` lookups keyed by validated secret path.
2. **1Password Connect:** Vault listing (`simvault111`), item listing, and field resolution requiring matching synthetic bearer auth.
3. **Bitwarden:** Status (`unlocked`, `sim.analyst@sim-corp.test`), item listing/search, and field extraction.
4. **Delinea Secret Server:** OAuth2 token issuance/expiry (`sim-tss-access`), secret search, and slug-based field lookup.
5. **Akeyless:** Access-ID/key auth (`sim-akeyless-tok`), item listing under `/sim-soclens`, and static secret value lookup.

## Mandatory Security & Negative Test Invariants
1. **Non-Triggering Synthetic Values:** Return clearly synthetic placeholders (`mock-rf-token-01`, `mock-s1-token-01`, `mock-splunk-token-01`) so `leak_check` and `gitleaks` stay clean.
2. **Strict Memory-Only Hydration:** Assert PAM-hydrated credentials populate `zeroize`-wrapped in-memory runtime state **only** — never serialized to `vault.enc.json`, `settings.json`, `db_backend.json`, or logs.
3. **Path Traversal & Redirect Safety:** Reject secret paths containing `..`, `?`, `#`, raw control chars, or non-HTTPS remote URLs before dispatch; never follow HTTP 3xx redirects with `X-Vault-Token` or `Authorization`.
4. **Auth Failure Redaction:** Simulate `401`/`403`/expired-token responses and assert returned errors/logs redact all tokens.

```bash
cargo test -p soclens-secrets && cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
```
