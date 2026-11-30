# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 3.0.x   | :white_check_mark: |
| < 3.0   | :x:                |

## Reporting a Vulnerability

If you discover a security vulnerability, credential leak, or unsafe behavior in this project, **please do not open a public GitHub issue**.

Instead, report it privately via GitHub Security Advisories:
- Go to **Security → Advisories → Report a vulnerability** on `justsean9/soclens`.

**Initial Response SLA:** Private vulnerability reports are acknowledged within **7 days** (always within **14 days**), with coordinated remediation and advisory disclosure timelines tracked directly in the GitHub Security Advisory.

Please include:
- A description of the issue and potential impact
- Steps to reproduce or a minimal proof of concept
- Any suggested remediation, if known

## Security Best Practices for Users

- **Encrypted Local Settings:** Per-user `settings.json` files are encrypted at rest with **AES-256-GCM** using your OS keystore (Windows DPAPI, macOS Keychain, or Linux Secret Service) by default. On headless Linux servers (which fall back to a separate `0600` local keyfile) or shared hosts, run `soclens settings encrypt --passphrase` (or use **Settings → Profiles & Storage → Set / Change Passphrase**) to require a Scrypt-derived Master Passphrase with zero key material stored on disk.
- **PAM & In-Memory Credentials:** Prefer an external Secret Manager / PAM integration (**HashiCorp Vault**, **1Password Connect**, **Bitwarden**, **Delinea Secret Server**, or **Akeyless**) or environment variables (`RF_API_TOKEN`, `SPLUNK_TOKEN`, `S1_API_TOKEN`, etc.) so pulled API tokens stay strictly in process memory — never commit `apikey.key`, `settings.json`, `.settings.key`, or `.env` files.
- **Localhost & Web UI Hardening:** The standalone Web UI and native desktop shells bind strictly to loopback (`127.0.0.1`), exchange a 256-bit URL fragment bootstrap token for an `HttpOnly; SameSite=Strict` session cookie + `X-SOCLens-Token` CSRF header, validate `Host`/`Origin`/`Sec-Fetch-Site` headers, and never store tokens or secrets in browser `localStorage` or `sessionStorage`.
- **Read-Only AI & RBAC Guardrails:** AI Threat Hunt and Queue Triage agents operate strictly read-only with recursive secret redaction, prompt-injection guards, an instant **AI Kill Switch**, and Role-Based Access Control (separating per-analyst personal action tokens from Admin/Tier 2 controls).
- **TLS Verification:** Keep `SOCLENS_INSECURE_SSL` disabled unless you are intentionally operating behind an internal SSL-inspecting proxy and understand the trade-offs (prefer `SOCLENS_CA_BUNDLE` with your organization's root CA when possible).
- **Leak Guardrails for Contributors:** Enable repository hooks (`git config core.hooksPath .githooks`) and run `python3 scripts/check_leaks.py` before committing or pushing so organizational identifiers, internal domains, and credentials are never committed.

## Automated Repository Security Checks

- **CodeQL Multi-Language SAST (`.github/workflows/codeql.yml`):** Continuously analyzes `python`, `javascript-typescript`, `c-cpp`, and `actions` on push, PR, and weekly schedule (`swift` analysis on `macos-latest` is temporarily disabled).
- **Dependabot Alerts & Version Updates (`.github/dependabot.yml`):** GitHub Dependabot Security Updates and weekly `uv` / `github-actions` dependency monitoring.
- **Secret Scanning & Leak Guard (`.github/workflows/leak-guard.yml`):** GitHub Secret Scanning with push protection plus automated `scripts/check_leaks.py` verification on tracked files and commit diffs.
- **OpenSSF Scorecard (`.github/workflows/scorecard.yml`):** Supply-chain security posture checks published to [Scorecard](https://scorecard.dev/viewer/?uri=github.com/justsean9/soclens).
- **Signed Releases & SLSA Level 3 Provenance (`.github/workflows/release.yml`):** Every GitHub Release attaches keyless **Sigstore Cosign** (`*.sigstore.json`) signatures for all binaries/bundles/`SHA256SUMS.txt`, **SLSA Level 3** provenance (`*.intoto.jsonl` via `slsa-framework/slsa-github-generator`), and GitHub Artifact Attestations (`actions/attest-build-provenance`); the GHCR container image (`ghcr.io/justsean9/soclens`) is likewise signed with `cosign sign` and attested to the registry.
- **Live Telemetry Endpoints (`badges` branch):** [`.github/workflows/security-badges.yml`](.github/workflows/security-badges.yml) publishes live CodeQL and Dependabot alert counts to the [`badges`](https://github.com/justsean9/soclens/tree/badges) branch for the README status badges.

## Windows Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

### Scope & Build Integrity
- **Signed Artifacts:** Only the SOCLens-authored Windows executable (`SOCLens/SOCLens.exe`) packaged inside `soclens-v<version>-app-win_amd64.zip` is eligible for Authenticode signing. Third-party runtime libraries bundled in `_internal/` (CPython, OpenSSL, MSVC runtime, and PyPI extensions) are not modified or re-signed.
- **Trusted Build Pipeline:** Releases are built and submitted exclusively by GitHub Actions ([`.github/workflows/release.yml`](.github/workflows/release.yml)) on GitHub-hosted runners (`windows-latest` / `ubuntu-latest`) from tagged commits on `justsean9/soclens`. Locally compiled developer binaries are never submitted for signing.
- **Post-Signing Verification & Provenance:** When Windows signing is active, the `sign-windows-app` job verifies `Get-AuthenticodeSignature` (`Status == Valid`) on `SOCLens.exe` inside the signed ZIP before `publish-release` computes `SHA256SUMS.txt`, Sigstore Cosign signatures, GitHub Artifact Attestations, and SLSA Level 3 provenance.

### Team Roles & Responsibilities
- **Committers / Authors:** Authorized maintainers with write access to `justsean9/soclens` (`@justsean9`).
- **Reviewers:** Designated maintainers (`@justsean9`) responsible for reviewing pull requests, dependency updates, and CI/CD workflow changes prior to merging into the protected `main` branch (`protect-main` ruleset).
- **Approvers:** Designated maintainer(s) (`@justsean9`) authorized in SignPath to inspect and approve individual release signing requests before certificates are applied. Two-factor authentication (MFA) is enforced on both GitHub and SignPath accounts.

### Privacy Policy
- SOCLens operates locally and offline-first. It does not collect telemetry, analytics, or crash reports, and never transmits data to external networks unless explicitly configured and initiated by the operator (such as outbound HTTPS requests to configured SIEM, EDR, threat intelligence, OSINT, or LLM endpoints).

### GitHub Actions Configuration
Signing in `.github/workflows/release.yml` is gated on `vars.SIGNPATH_ORGANIZATION_ID != ''` so releases continue succeeding as unsigned `--onedir` ZIPs while SignPath Foundation onboarding is pending. Once approved, configure the following in **Repository Settings → Secrets and variables → Actions** (see [`.github/signpath/README.md`](.github/signpath/README.md)):
- **Secret:** `SIGNPATH_API_TOKEN` — SignPath REST API token for the GitHub Actions CI user.
- **Variables:**
  - `SIGNPATH_ORGANIZATION_ID` — SignPath organization UUID (enables the `sign-windows-app` job when non-empty).
  - `SIGNPATH_PROJECT_SLUG` — SignPath project slug (defaults to `soclens`).
  - `SIGNPATH_RELEASE_POLICY_SLUG` — SignPath signing policy slug (defaults to `release-signing`).

For full security architecture and configuration details, see [docs/CONFIGURATION_AND_SECURITY.md](docs/CONFIGURATION_AND_SECURITY.md).
