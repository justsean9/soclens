# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `4.0.x` (Rust + Tauri v2 Native Desktop) | :white_check_mark: |
| `< 4.0` (Prior Python / FastAPI editions) | :x: |

## Reporting a Vulnerability (Coordinated Vulnerability Disclosure)

If you discover a security vulnerability, credential leak, or unsafe behavior in SOCLens, **please do not open a public GitHub issue or pull request**.

Report vulnerabilities privately through **GitHub Private Vulnerability Reporting (PVR)**:
- Navigate to **Security → Advisories → Report a vulnerability** on `justsean9/soclens`.

**Response & Disclosure SLA:**
- Initial acknowledgement within **7 days** (always within **14 days**).
- Triage, private remediation, and coordinated public advisory / CVE publication are managed directly inside the draft GitHub Security Advisory.
- Good-faith security research adhering to this private disclosure policy is welcomed under standard safe-harbor principles.

Please include:
- A clear description of the issue and affected component/crate
- Minimal reproduction steps or proof of concept
- Impact assessment and suggested remediation (if known)

## v4.0 Desktop Security Architecture & User Best Practices

- **Zero Listening Ports & Native Tauri v2 Isolation:** SOCLens v4.0 runs as a pure Rust + Tauri v2 + React 19 desktop application with zero embedded HTTP servers and zero listening network sockets. The webview enforces a strict Content Security Policy (CSP), zero external runtime CDN assets, and least-privilege Tauri capabilities.
- **Encrypted Local Secrets & Keyring Protection:** Local vault and settings encryption uses **Argon2id**, **HKDF-SHA512**, and **AES-256-GCM-SIV** with context-bound AAD, backed by your OS keystore (macOS Keychain, Windows Credential Manager, or Linux Secret Service) or an explicit Master Passphrase. Restrict permissions on local configuration and database directories (`0700` / `0600`) and never commit `settings.json`, `*.enc.json`, `db_backend.json`, `.settings.key`, `*.key`, `*.pem`, or `.env*` files.
- **External PAM & Memory-Only Credentials:** Prefer external Secret Manager / PAM integrations (**HashiCorp Vault**, **1Password Connect**, **Bitwarden**, **Delinea Secret Server**, or **Akeyless**) so fetched API tokens stay in process memory rather than static files on disk.
- **Read-Only AI, Redaction & Kill Switch:** SOCLens AI Hunt and Queue Triage workflows enforce secret redaction, tenant isolation, read-only SIEM query validation, forensic audit logging, and an instant **Global AI Kill Switch**.
- **TLS & Proxy Hardening:** Keep TLS certificate verification enabled (`verify_ssl = true`) and configure your organization's root CA bundle (`ca_bundle`) when operating behind an inspecting corporate proxy. For shared PostgreSQL deployments, require TLS (`sslmode=verify-full` or `require`) and separate read-only analyst roles from admin roles.
- **Contributor Guardrails:** Enable repository hooks (`git config core.hooksPath .githooks`) and run `cargo test -p soclens-arch-tests` and `cargo run --locked -p soclens-core --example leak_check` before committing or pushing.

## Automated Repository & Supply-Chain Security Controls

- **CodeQL SAST (`.github/workflows/codeql.yml`):** Analyzes `rust`, `javascript-typescript`, and `actions` on every push, PR, and weekly schedule with an automated zero-alert SARIF verification gate.
- **Dependency & Supply-Chain Auditing (`.github/workflows/ci.yml`, `dependency-health.yml`, `deny.toml`):** Enforces `cargo audit`, `cargo deny check`, Google `osv-scanner` v2, `npm audit`, and weekly Dependabot updates with release-age cooldowns.
- **Secret Scanning & Anti-Leak Gates (`.github/workflows/leak-guard.yml`):** Combines GitHub Secret Scanning + Push Protection with native Rust `leak_check` (`soclens-core`) and `gitleaks`.
- **Workflow Hardening & OpenSSF Scorecard (`.github/workflows/ci.yml`, `scorecard.yml`):** All GitHub Actions are pinned to verified 40-character commit SHAs, audited with `actionlint` and `zizmor`, and evaluated continuously via [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/justsean9/soclens).
- **Live Security Telemetry (`.github/workflows/security-badges.yml`):** Publishes live paginated CodeQL and Dependabot alert counts to the [`badges`](https://github.com/justsean9/soclens/tree/badges) branch.

## Verifying Official Releases

Every official v4.0+ GitHub Release is built in isolated CI runners (`step-security/harden-runner`) after passing all pre-release tests and security gates, and ships with a CycloneDX SBOM (`*.cdx.json`), `SHA256SUMS.txt`, keyless Sigstore **Cosign** bundles (`*.sigstore.json`), **GitHub Artifact Attestations** (SLSA build provenance + SBOM attestation), and **SLSA Level 3** provenance (`*.intoto.jsonl`).

Verify downloaded release assets before installation:

```bash
# 1. Verify SHA-256 checksums
sha256sum -c SHA256SUMS.txt --ignore-missing

# 2. Verify GitHub Artifact Attestations (Build Provenance & CycloneDX SBOM)
gh attestation verify ./<downloaded-asset> --owner justsean9
gh attestation verify ./SHA256SUMS.txt --owner justsean9

# 3. Verify keyless Sigstore Cosign bundle
cosign verify-blob \
  --bundle ./<downloaded-asset>.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/justsean9/soclens/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ./<downloaded-asset>
```
