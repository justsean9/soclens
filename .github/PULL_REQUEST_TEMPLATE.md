## Summary
<!-- Describe what this PR changes, why, and which crates/UI surfaces are affected. -->

## Threat Model & Trust Boundaries
- [ ] Reviewed trust boundaries (STRIDE / MAESTRO) for any new or modified Tauri IPC command, outbound HTTP client, query/Sigma parser, secret/crypto path, or AI tool.
- [ ] Confirmed zero webserver listeners, zero `unsafe` Rust blocks, zero dangerous DOM sinks, zero hardcoded credentials/fallback keys, and strict cross-tenant isolation.
- [ ] Confirmed Dual-Chat Parity (`channel` + `queue`) and Knowledge Integration Parity where applicable.

## Zero-Human-Review Adversarial Verification
- [ ] Completed a fresh-context adversarial security review per `.agents/skills/soclens-adversarial-review/SKILL.md` with zero unresolved Critical/High findings.
- [ ] Added negative security tests covering attacker-controlled inputs / authz / boundary rejections (and verified mutation sensitivity on security-critical guards).

## Deterministic Verification Gates
- [ ] `npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build` passes
- [ ] `npm --prefix ui audit --audit-level=moderate` passes
- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes
- [ ] `cargo test -p soclens-arch-tests` passes
- [ ] `cargo audit && cargo deny check` passes
- [ ] `cargo run --locked -p soclens-core --example leak_check` and `gitleaks detect --no-banner --redact` pass
- [ ] `actionlint && zizmor .github/workflows` pass (if workflows modified)
