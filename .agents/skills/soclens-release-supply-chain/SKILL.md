---
name: soclens-release-supply-chain
description: SOCLens v4.0 Tauri release engineering, supply-chain attestation verification (CycloneDX SBOM, SHA256SUMS, keyless Cosign, SLSA L3, GitHub Artifact Attestations, Immutable Releases), and GitHub Rulesets cutover runbook.
---

# SOCLens v4.0 Release & Supply-Chain Security Skill

Use this skill before cutting a v4.0+ release, auditing `.github/workflows/release.yml`, verifying published binaries, or applying live GitHub Rulesets and repository security settings when v4 merges to `main`.

## 1. Pre-Release Fail-Closed Checklist

Never tag or publish a release until **all** conditions pass on the exact release commit SHA:
1. **Strict Semver Tag & Version Parity:**
   - Tag matches `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`.
   - Exact version match across all 3 manifests:
     - `Cargo.toml` (`[workspace.package].version`)
     - `src-tauri/tauri.conf.json` (`version`)
     - `ui/package.json` (`version`)
2. **Deterministic Local & CI Gates (Zero Advisories / Zero Warnings):**
   - `npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build`
   - `npm --prefix ui audit --audit-level=moderate`
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace && cargo test -p soclens-arch-tests`
   - `cargo audit && cargo deny check`
   - `cargo run --locked -p soclens-core --example leak_check && gitleaks detect --no-banner --redact`
   - `actionlint && zizmor .github/workflows`
3. **Adversarial Review Sign-Off:** Fresh-context adversarial security review (`soclens-adversarial-review` skill) completed with `PASS` on the release diff since the previous tag.
4. **Signed Tag Creation:** Create an SSH-signed annotated tag (`git tag -s v4.x.y -m "Release v4.x.y"`) only from a clean, CI-green commit on `main`.

## 2. Hardened Release Pipeline Guarantees (`.github/workflows/release.yml`)

- **Privilege Separation & Runner Hardening:**
  - Top-level `permissions: {}`; `prepare`, `build-desktop-bundles`, and `generate-sbom` run strictly with `contents: read`.
  - Every release job runs `step-security/harden-runner` (40-char SHA-pinned) and `actions/checkout` with `persist-credentials: false`.
  - Clean multi-OS builds (`ubuntu-latest`, `windows-latest`, `macos-latest`) with zero untrusted Actions cache restoration (anti-`Cacheract` defense).
  - Only `publish-release` and `slsa-provenance` receive write/OIDC scopes (`contents: write`, `id-token: write`, `attestations: write`), gated on `prepare`, `build-desktop-bundles`, and `generate-sbom` succeeding.
- **Cryptographic Release Outputs:**
  - Platform desktop bundles (`.AppImage`, `.deb`, `.dmg`, `.exe`/`.msi`)
  - CycloneDX JSON SBOM (`soclens-v<VER>-sbom.cdx.json`) generated via Syft (`anchore/sbom-action`)
  - `SHA256SUMS.txt` covering all release binaries and SBOM
  - Keyless Sigstore **Cosign** signature bundles (`*.sigstore.json`) for every release binary, SBOM, and `SHA256SUMS.txt`
  - **GitHub Artifact Attestations** (`actions/attest-build-provenance` + `actions/attest-sbom`)
  - **SLSA Level 3** provenance (`soclens-v<VER>-provenance.intoto.jsonl` via `slsa-framework/slsa-github-generator`)
  - **GitHub Immutable Releases** enabled so assets and tags cannot be altered post-publication.

## 3. Consumer Verification Commands

```bash
# 1. Verify SHA-256 checksums
sha256sum -c SHA256SUMS.txt --ignore-missing

# 2. Verify GitHub Artifact Attestations (SLSA Build Provenance + CycloneDX SBOM)
gh attestation verify ./<release-artifact> --owner justsean9
gh attestation verify ./SHA256SUMS.txt --owner justsean9

# 3. Verify keyless Sigstore Cosign bundle
cosign verify-blob \
  --bundle ./<release-artifact>.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/justsean9/soclens/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ./<release-artifact>
```

## 4. Live GitHub Rulesets & Repo Settings Cutover Runbook (Run on v4 Merge to `main`)

Execute these `gh api` commands as the repository admin (`justsean9`) immediately when v4 merges to `main` so GitHub enforces v4 checks, signed commits, SHA pinning, tag immutability, and hardened secret scanning server-side:

```bash
# 1. Enable delete-branch-on-merge, non-provider secret scanning, validity checks, and Immutable Releases
gh api -X PATCH repos/justsean9/soclens \
  -f delete_branch_on_merge=true \
  -F 'security_and_analysis[secret_scanning][status]=enabled' \
  -F 'security_and_analysis[secret_scanning_push_protection][status]=enabled' \
  -F 'security_and_analysis[secret_scanning_non_provider_patterns][status]=enabled' \
  -F 'security_and_analysis[secret_scanning_validity_checks][status]=enabled'

# 2. Enforce 40-char SHA pinning for all third-party GitHub Actions
gh api -X PUT repos/justsean9/soclens/actions/permissions \
  -F enabled=true \
  -f allowed_actions=all \
  -F sha_pinning_required=true

# 3. Enable GitHub Immutable Releases (locks assets & tags on publish)
gh api -X PUT repos/justsean9/soclens/immutable-releases

# 4. Create protected 'release' deployment environment restricted to v* tags
gh api -X PUT repos/justsean9/soclens/environments/release \
  --input - <<'JSON'
{
  "deployment_branch_policy": {
    "protected_branches": false,
    "custom_branch_policies": true
  }
}
JSON
gh api -X POST repos/justsean9/soclens/environments/release/deployment-branch-policies \
  -f name="v*" -f type="tag"

# 5. Update 'protect-main' ruleset (ID 28614634) to v4 required checks + signed commits + CODEOWNERS
#    (Preserves solo-dev RepositoryRole admin pull_request bypass and GitHub Actions integration_id 15368)
gh api -X PUT repos/justsean9/soclens/rulesets/28614634 \
  --input - <<'JSON'
{
  "name": "protect-main",
  "target": "branch",
  "enforcement": "active",
  "bypass_actors": [
    {
      "actor_id": 5,
      "actor_type": "RepositoryRole",
      "bypass_mode": "pull_request"
    }
  ],
  "conditions": {
    "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] }
  },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "required_signatures" },
    {
      "type": "pull_request",
      "parameters": {
        "allowed_merge_methods": ["merge", "squash", "rebase"],
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": true,
        "require_code_owner_review": true,
        "require_extra_approval_for_unattributed_changes": true,
        "require_last_push_approval": true,
        "required_review_thread_resolution": true
      }
    },
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": true,
        "required_status_checks": [
          { "context": "lint-type-test", "integration_id": 15368 },
          { "context": "workflow-audit", "integration_id": 15368 },
          { "context": "supply-chain-audit", "integration_id": 15368 },
          { "context": "anti-leak-scan", "integration_id": 15368 },
          { "context": "Analyze (rust)", "integration_id": 15368 },
          { "context": "Analyze (javascript-typescript)", "integration_id": 15368 },
          { "context": "Analyze (actions)", "integration_id": 15368 },
          { "context": "Upload CodeQL SARIF", "integration_id": 15368 }
        ]
      }
    },
    {
      "type": "code_scanning",
      "parameters": {
        "code_scanning_tools": [
          {
            "tool": "CodeQL",
            "alerts_threshold": "all",
            "security_alerts_threshold": "all"
          }
        ]
      }
    }
  ]
}
JSON

# 6. Create 'protect-dev' branch ruleset (no force-push/deletion, signed commits, anti-leak-scan)
gh api -X POST repos/justsean9/soclens/rulesets \
  --input - <<'JSON'
{
  "name": "protect-dev",
  "target": "branch",
  "enforcement": "active",
  "conditions": {
    "ref_name": { "include": ["refs/heads/dev"], "exclude": [] }
  },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "required_signatures" },
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": false,
        "required_status_checks": [
          { "context": "anti-leak-scan" }
        ]
      }
    }
  ]
}
JSON

# 7. Create 'protect-release-tags' ruleset blocking deletion & non-fast-forward on v* tags
gh api -X POST repos/justsean9/soclens/rulesets \
  --input - <<'JSON'
{
  "name": "protect-release-tags",
  "target": "tag",
  "enforcement": "active",
  "conditions": {
    "ref_name": { "include": ["refs/tags/v*"], "exclude": [] }
  },
  "rules": [
    { "type": "deletion" },
    { "type": "update" },
    { "type": "non_fast_forward" },
    { "type": "required_signatures" }
  ]
}
JSON
```

> Note: Keep `dependency-health.yml`'s `osv-scanner` job active on lockfile PRs and weekly cron; if you remove the `paths:` filter on `dependency-health.yml`, you may also bind `{ "context": "osv-scanner" }` directly into `protect-main`.
