---
name: soclens-release-supply-chain
description: >-
  Use when cutting a SOCLens v4.0+ release, auditing .github/workflows/release.yml,
  verifying signed desktop binaries and SBOM/SLSA attestations, or applying
  live GitHub Rulesets and repository protection settings.
---

# SOCLens v4.0 Release & Supply-Chain Security

## 1. Pre-Release Fail-Closed Checklist
Never tag or publish until **all** pass on the exact release commit SHA:
1. **Semver & Version Parity:** Tag matches `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$` and exact version matches across `Cargo.toml` (`[workspace.package].version`), `src-tauri/tauri.conf.json`, and `ui/package.json`.
2. **Deterministic Local & CI Gates:** Run every command in `AGENTS.md` (UI typecheck/test/build/audit, `cargo fmt`, `clippy -D warnings`, `cargo test --workspace`, `soclens-arch-tests`, `cargo audit`, `cargo deny check`, `leak_check`, `gitleaks`, `actionlint`, `zizmor`).
3. **Adversarial Review Sign-Off:** Fresh-context `soclens-adversarial-review` passed with `PASS` on the diff since the previous tag.
4. **Signed Tag:** `git tag -s v4.x.y -m "Release v4.x.y"` from a clean, CI-green commit on `main`.

## 2. Hardened Release Pipeline (`.github/workflows/release.yml`)
- Top-level `permissions: {}`; `prepare`, `build-desktop-bundles`, and `generate-sbom` use `contents: read` only; every job runs 40-char SHA-pinned `step-security/harden-runner` and `persist-credentials: false` with zero untrusted cache restore.
- Only `publish-release` and `slsa-provenance` receive write/OIDC scopes (`contents: write`, `id-token: write`, `attestations: write`), gated on build + SBOM success.
- **Outputs:** Desktop bundles (`.AppImage`, `.deb`, `.dmg`, `.exe`/`.msi`), CycloneDX SBOM (`soclens-v<VER>-sbom.cdx.json`), `SHA256SUMS.txt`, keyless Cosign bundles (`*.sigstore.json`), GitHub Artifact Attestations (`attest-build-provenance` + `attest-sbom`), SLSA L3 provenance (`*.intoto.jsonl`), and GitHub Immutable Releases.

## 3. Consumer Verification & GitHub Rulesets Cutover
See [references/rulesets-cutover.md](references/rulesets-cutover.md) for consumer verification commands (`sha256sum`, `gh attestation verify`, `cosign verify-blob`) and the live `gh api` Rulesets cutover runbook (`protect-main`, `protect-dev`, `protect-release-tags`, Immutable Releases, and `release` environment).
