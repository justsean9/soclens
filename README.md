<a id="readme-top"></a>

<div align="center">

# SOCLens v4.0

### Local-First Native Desktop SOC Workbench — Pure Rust, Tauri v2 & React 19

**Triage alerts, hunt across 28 SOC platforms & 16 passive OSINT feeds, orchestrate 90 fail-closed read-only AI tools & investigation swarms, and compile Sigma rules offline — from one native executable with zero webservers and zero listening ports.**

[Quick Start](#quick-start) &middot; [Visual Tour](#visual-tour) &middot; [How It Works](#how-it-works-zero-webserver-architecture--security) &middot; [Integrations](#integrations--capabilities) &middot; [63-Backend Matrix](#solo-developer-transparency--63-backend-validation-matrix) &middot; [Docs](#documentation-disclaimer--license)

[![Release](https://img.shields.io/github/v/release/justsean9/soclens?include_prereleases&label=Release&logo=github)](https://github.com/justsean9/soclens/releases)
[![Platforms](https://img.shields.io/badge/macOS%20%7C%20Windows%20%7C%20Linux-Native%20Tauri%20v2-24C8DB?logo=tauri&logoColor=white)](https://github.com/justsean9/soclens/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/ci.yml?branch=main&label=CI&logo=github)](https://github.com/justsean9/soclens/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/justsean9/soclens/badge)](https://scorecard.dev/viewer/?uri=github.com/justsean9/soclens)
[![Supply Chain](https://img.shields.io/badge/SLSA%20L3%20%C2%B7%20Cosign%20%C2%B7%20SBOM-Verified-0969da)](SECURITY.md#verifying-official-releases)
[![License: AGPL-3.0](https://img.shields.io/github/license/justsean9/soclens?color=blue)](LICENSE)

<br />

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/01_queue_closeout_light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/01_queue_closeout_dark.png">
  <img alt="SOCLens v4.0 Unified Security Queue and Alert Inspector" src="docs/screenshots/01_queue_closeout_dark.png" width="100%">
</picture>

</div>

---

## Why SOCLens v4.0?

Modern SOC analysts bounce between a dozen browser tabs — SIEM, EDR, threat intel, email gateways, ticketing, and AI copilots — while pasting sensitive telemetry into third-party SaaS apps. **SOCLens v4.0** consolidates daily triage, threat hunting, detection engineering, and team memory into a **single native desktop binary** (`soclens`, `AGPL-3.0-only`) running directly on your workstation.

> [!IMPORTANT]
> **Zero Webserver. Fail-Closed Read-Only AI.** SOCLens compiles with **0 listening TCP ports** and no SaaS middlemen: frontend assets load over `tauri://localhost` via typed in-memory IPC, and all external traffic is strictly outbound `rustls-tls` HTTPS. Every AI tool runs through deterministic read-only guards (`crates/soclens-guards`), wraps external data in `<untrusted_*>` delimiters, redacts secrets in-stream before LLM egress, and obeys an instant **Global AI Kill Switch**.

### At a Glance

| Pillar | What Ships Inside the Single Native Binary (`soclens`) |
| :--- | :--- |
| **Native Desktop Shell** | Pure Rust + Tauri v2 + React 19 across **6 keyboard-driven views** (`Alt+1`–`Alt+6`), `Ctrl/Cmd+K` Command Palette, and **18 WCAG AA/AAA OKLCH themes + 3-seed Custom Studio** |
| **Unified Triage & Hunt** | **28 SOC platform connectors** (SIEM, EDR, TI, ITSM, Email, Cloud/IAM, Paging) + **16 passive OSINT feeds** (RFC 1918 egress blocked) + local `.eml` & JSON ingest |
| **Read-Only AI & Swarms** | **8 AI backends** (local Ollama, OpenAI, Anthropic, Gemini, 4 Microsoft Enterprise Copilots), **90 allowlisted read-only tools**, Dual-Chat parity, and role-gated **Multi-Swarm** boards |
| **Detection & Memory** | Offline pure-Rust **Sigma Studio** (`yaml-rust2` -> SPL, KQL, LogQL, S1QL, CIM `tstats`, ES `savedsearches.conf`) + tenant-isolated **SOC Knowledge Base** with drift reconciliation |
| **Vault, Sync & Audit** | OS Keyring + **Argon2id / AES-256-GCM-SIV** Vault v4, **5 PAM vaults** (`pam://` memory-only hydration), local **SQLite WAL** or team **PostgreSQL (`LISTEN/NOTIFY`)**, **OCSF v1.3.0** logs |

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

## Quick Start

### 1. Download a Prebuilt Native Installer

Grab the signed release for your OS from **[GitHub Releases](https://github.com/justsean9/soclens/releases)**:

- **macOS:** `.dmg` disk image (`SOCLens.app`)
- **Windows:** `.exe` (NSIS installer)
- **Linux:** `.AppImage` or `.deb`

Before running a downloaded binary, verify `SHA256SUMS.txt`, GitHub Artifact Attestations (`gh attestation verify`), and keyless Sigstore Cosign bundles (`cosign verify-blob`) using the exact commands in **[SECURITY.md](SECURITY.md#verifying-official-releases)**.

### 2. First Launch (60-Second Guided Onboarding)

1. **Pick your workspace mode:** Start solo with zero-config local **SQLite (WAL)**, or connect to a team **PostgreSQL (`LISTEN/NOTIFY`)** deployment.
2. **Unlock your vault:** Bind credentials to your **OS Keyring** (macOS Keychain, Windows Credential Manager, Linux Secret Service) or an explicit **Argon2id Master Passphrase**.
3. **Connect or explore offline:** Add your first SIEM/EDR/OSINT feed or local **Ollama** model in the 8-step Onboarding Wizard — or skip straight to offline **Sigma Studio**, **OSINT Lookup**, and `.eml` triage.

<details>
<summary><strong>Option 2: Build from Source (macOS, Windows & Linux Tauri v2 Prerequisites)</strong></summary>

**Common prerequisites:** Rust stable (`rustfmt`, `clippy`) and Node.js `22+`.

- **macOS:** Install Xcode Command Line Tools (`xcode-select --install`).
- **Windows:** Install Microsoft C++ Build Tools (Desktop development with C++) and WebView2 Runtime.
- **Linux (Debian / Ubuntu):**
  ```bash
  sudo apt-get update && sudo apt-get install -y \
    libwebkit2gtk-4.1-dev libjavascriptcoregtk-4.1-dev libsoup-3.0-dev \
    libayatana-appindicator3-dev librsvg2-dev patchelf libssl-dev \
    pkg-config libdbus-1-dev libgtk-3-dev build-essential
  ```
- **Linux (Fedora):**
  ```bash
  sudo dnf install -y webkit2gtk4.1-devel openssl-devel libappindicator-gtk3-devel librsvg2-devel libxdo-devel
  sudo dnf group install -y "c-development"
  ```
- **Linux (Arch / Manjaro):** `sudo pacman -S --needed webkit2gtk-4.1 base-devel openssl libappindicator-gtk3 librsvg`

Build the React 19 UI bundle and native Rust + Tauri v2 executable:

```bash
git clone https://github.com/justsean9/soclens.git
cd soclens

npm --prefix ui ci
npm --prefix ui run build
cargo build --release -p soclens-app

# Launch the native desktop workbench (embeds ui/dist via custom-protocol)
./target/release/soclens

# Optional: run headless bootstrap & connector health diagnostics
./target/release/soclens --check-bootstrap --live --sync

# Live Vite hot-reload desktop development:
# npm --prefix ui run tauri:dev
```

</details>

<details>
<summary><strong>Option 3: Free Self-Hosted Local Docker E2E SOC Lab (127.0.0.1 Only)</strong></summary>

Spin up `127.0.0.1`-only self-hosted profiles (**OpenBao**, **Mailpit + Rspamd**, **OpenSearch Security Analytics**, **Elastic Security**, **Wazuh**, **DFIR-IRIS**, **MISP**, **OpenCTI**, and **Splunk Core**) to test real wire protocols with zero SaaS accounts:

```bash
cp labs/e2e-free-soc/.env.example labs/e2e-free-soc/.env
chmod 0600 labs/e2e-free-soc/.env
# Edit labs/e2e-free-soc/.env to replace placeholder tokens (never commit .env)

set -a && source labs/e2e-free-soc/.env && set +a
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile openbao up -d
cargo test -p soclens-secrets --test live_e2e_pam -- --ignored --nocapture
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile openbao down -v
```

See **[labs/e2e-free-soc/README.md](labs/e2e-free-soc/README.md)** and **[docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md](docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md)** for full profile matrices and RAM requirements.

</details>

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

## Visual Tour

Navigate every workflow with one contextual sidebar and `Alt+1`–`Alt+6` (**`Alt+2` Unified Queue & Closeout** is shown in the hero above; press `Ctrl/Cmd+K` anywhere for the Command Palette or `?` for shortcuts).

### Core Analyst Workbenches

| **AI Threat Hunt (`Alt+1`)** — Dual-Chat parity, live reasoning traces, read-only tool tables & inline Sigma cards | **Investigation Swarm (`Alt+6`)** — Role-gated `@persona` multi-agent sweeps on a live board with Kill Switch armed |
| :---: | :---: |
| ![SOCLens v4.0 AI Threat Hunt](docs/screenshots/02_ai_threat_hunt_dark.png) | ![SOCLens v4.0 Investigation Swarm and Live Board](docs/screenshots/03_swarm_board_dark.png) |
| **Per-Tenant Knowledge Base (`Alt+3`)** — Guarded AI lessons, static baselines & entity drift reconciliation | **Offline Rust Sigma Studio (`Alt+4`)** — Transpile Sigma YAML to 6 dialects + live Splunk/Loki validation |
| ![SOCLens v4.0 Per-Tenant SOC Knowledge Base](docs/screenshots/04_knowledge_base_dark.png) | ![SOCLens v4.0 Native Rust Sigma Studio](docs/screenshots/05_sigma_studio_dark.png) |
| **16-Feed OSINT Workbench (`Alt+4`)** — Passive IP, domain, hash & CVE enrichment (RFC 1918 blocked) | **First-Run Guided Onboarding** — 8-step setup for SQLite/PostgreSQL, Vault, PAM & multi-instance connectors |
| ![SOCLens v4.0 IOC and OSINT Lookup Workbench](docs/screenshots/06_osint_workbench_dark.png) | ![SOCLens v4.0 First-Run Guided Onboarding Wizard](docs/screenshots/07_onboarding_wizard_dark.png) |

### Unified Settings, AI Governance, OKLCH Themes & Forensic Audit (`Alt+5`)

| **Integrations Hub** — Domain-filtered catalog across 30+ SOC platforms & OSINT feeds | **AI Models & 90-Tool Policy** — Provider routing, loop guards, tool allowlist & Global Kill Switch |
| :---: | :---: |
| ![SOCLens v4.0 Unified Settings Integrations Hub](docs/screenshots/08_settings_integrations_dark.png) | ![SOCLens v4.0 AI Models and 90-Tool Policy](docs/screenshots/09_settings_ai_policy_dark.png) |
| **18-Preset OKLCH Theme Studio** — WCAG AA/AAA curated themes (`Tokyo Night` shown) + 3-seed Custom Studio | **OCSF v1.3.0 Forensic Logs** — Redacted `AI_AUDIT`, `UI_AUDIT`, `API_ERROR` & `HTTP_WIRE` inspector |
| ![SOCLens v4.0 Appearance and OKLCH Theme Studio](docs/screenshots/10_settings_appearance_themes_dark.png) | ![SOCLens v4.0 Forensic Logs and OCSF v1.3.0 Inspector](docs/screenshots/11_settings_forensic_logs_dark.png) |

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

## How It Works: Zero-Webserver Architecture & Security

SOCLens v4.0 embeds all React 19 UI assets inside the native `soclens` executable over `tauri://localhost`, talking to Rust exclusively through typed in-memory Tauri v2 IPC. All external network calls leave through a single centralized `reqwest` (`rustls-tls`) client builder — your chosen LLM never receives inbound network access to your SIEM, EDR, or secret vault.

```mermaid
flowchart LR
    subgraph DESKTOP["Analyst Workstation - Single Native Binary (0 Listening Ports)"]
        UI["6-View Native Desktop UI - React 19 + 18 OKLCH Themes"]
        IPC["Tauri v2 Typed IPC - Least-Privilege + Strict CSP"]
        GUARDS["soclens-guards - 90 Read-Only Tools + Query Guards"]
        AI["soclens-ai - Dual-Chat + Swarm + Redaction + Kill Switch"]
        SIGMA["soclens-sigma - Offline SPL KQL LogQL S1QL CIM ES"]
        SEC["soclens-secrets - OS Keyring + Argon2id + AES-256-GCM-SIV"]
        DB["soclens-storage - Local SQLite WAL"]
    end

    subgraph STACK["Enterprise Security Stack - Outbound HTTPS Only"]
        SOC["28 SOC Platforms - SIEM EDR TI ITSM Email Cloud Comms"]
        OSINT["16 Passive OSINT Feeds - Private RFC 1918 Blocked"]
        PAM["5 PAM Vaults - Vault 1Password Bitwarden Delinea Akeyless"]
    end

    subgraph LLM["Analyst-Chosen AI - Outbound HTTPS Only"]
        LOCAL["Local Ollama - 127.0.0.1:11434"]
        CLOUD["OpenAI Anthropic Gemini - 4 Microsoft Copilots"]
    end

    subgraph TEAM["Optional Shared Team DB - TLS Required"]
        PG["Self-Hosted PostgreSQL - soclens_v4 LISTEN/NOTIFY"]
    end

    UI <--> IPC
    IPC <--> AI & SIGMA & SEC & DB
    AI <--> GUARDS
    AI -- "Read-Only HTTPS (rustls-tls)" --> SOC & OSINT
    SEC -- "Memory-Only pam:// Hydration" --> PAM
    AI -- "Redacted Context Only" --> LOCAL & CLOUD
    DB <--> PG
```

### Four Core Security Invariants

- **Tauri v2 Least Privilege & Strict CSP:** `src-tauri/capabilities/default.json` grants only `["core:default", "notification:default"]` (no shell, filesystem, or opener plugins). The webview enforces `default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; frame-src 'none'; connect-src ipc: http://ipc.localhost` with zero external CDN assets and `dragDropEnabled: false`.
- **AI Safety, Redaction & Kill Switch:** Outbound prompts, streaming/thinking chunks, tool outputs, errors, and audit entries pass through `StreamingSecretRedactor`. External alerts and tool outputs are wrapped in explicit `<untrusted_*>` delimiters and scanned against prompt-injection signatures. Queue triage enforces fail-closed tenant scope binding, and the **Global AI Kill Switch** (`Ctrl/Cmd+K` or Topbar) cancels active runs immediately.
- **OS Keyring, Vault v4 & Memory-Only `pam://`:** Integrates with macOS Keychain, Windows Credential Manager, and Linux Secret Service (`keyring` 3.6) with zero hardcoded fallback passphrases. Local vaults use **Argon2id** (`128 MiB`, `t=4`, `p=4`), **HKDF-SHA512**, and **AES-256-GCM-SIV** with `zeroize` and atomic `0600`/`0700` permissions; `pam://<path>[#<field>]` secrets hydrate strictly in memory.
- **Hardened Transport TLS & Verifiable Releases:** One `reqwest` (`rustls-tls`) builder enforces TLS >= 1.2, `verify_ssl = true` by default, `redirect::Policy::none()`, corporate CA/proxy wiring, bounded reads, and origin-bound credentials. Non-loopback PostgreSQL requires TLS (`verify-full`/`verify-ca`/`require`). Official releases emit **CycloneDX SBOM** (`*.cdx.json`), `SHA256SUMS.txt`, keyless **Cosign** bundles (`*.sigstore.json`), **SLSA Level 3** provenance (`*.intoto.jsonl`), and **GitHub Artifact Attestations** on immutable GitHub Releases. See **[SECURITY.md](SECURITY.md)**.

<details>
<summary><strong>9-Crate Rust Workspace Breakdown</strong></summary>

| Crate / Package | Responsibility |
| :--- | :--- |
| **`crates/soclens-guards`** | Pure-Rust fail-closed `ReadOnlyToolRegistry` (**90 canonical read-only tools**) and deterministic SPL, LogQL, and PromQL query guards with comment stripping and mutating-verb rejection. |
| **`crates/soclens-core`** | Domain models, analyst identity, timezones, IOC extraction/refanging, `StreamingSecretRedactor`, `leak_scanner`, entity classification, and structured settings specs (zero storage, connector, AI, or HTTP deps). |
| **`crates/soclens-storage`** | `sqlx` (`tls-rustls`) local SQLite (WAL, `0600`/`0700`) and optional shared PostgreSQL (`soclens_v4` schema, `LISTEN/NOTIFY`, fail-closed TLS policy, Static Reference Context, Entity Drift reconciliation). |
| **`crates/soclens-sigma`** | Pure-Rust Sigma YAML parser (`yaml-rust2`, zero `serde_yaml`), AST/modifiers, multi-dialect transpiler (**SPL**, **KQL**, **LogQL**, **S1QL**), CIM `tstats`, Splunk ES `savedsearches.conf`, and rule library scanning. |
| **`crates/soclens-secrets`** | OS keyring (`keyring` 3.6), Argon2id + HKDF-SHA512 + AES-256-GCM-SIV vault v4, `zeroize`, atomic `0600`/`0700` I/O, and 5 PAM backends. |
| **`crates/soclens-connectors`** | Centralized hardened outbound `reqwest` (`rustls-tls`) builder, `HttpJsonTransport`/`MockJsonTransport`, **28 built-in SOC platforms**, generic JSON + RFC-5322 `.eml` ingest, **16 passive OSINT feeds**, and event deep-links. |
| **`crates/soclens-ai`** | Streaming LLM & Microsoft Copilot orchestrator, Dual-Chat parity (`channel` & `queue`), Multi-Swarm coordination, `ToolLoopGuard`, prompt-injection framing, `KillSwitchController`, and Per-Tenant SOC Knowledge learning. |
| **`crates/soclens-arch-tests`** | Mechanical architecture, security fitness, and property/fuzz regression tests enforcing zero webservers, zero CDN URLs, `<= 1,100` LOC ceilings, zero `unsafe`, zero DOM sinks, zero invisible Unicode/BiDi, SHA-pinned CI workflows, RBAC/audit, and crypto invariants. |
| **`src-tauri` (`soclens-app`)** | Tauri v2 native desktop shell (`soclens` binary, `1440x900` window, minimize-to-tray, single-instance guard, OS notifications, typed IPC commands, `--check-bootstrap [--live] [--sync]` diagnostic mode). |

</details>

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

## Integrations & Capabilities

### 28 Built-In SOC Platform Connectors (+ Generic JSON, `.eml` & Outbound Webhooks)

| Category | Built-In Integrations | Highlights |
| :--- | :--- | :--- |
| **SIEM & Observability (6)** | **Splunk Core / Splunk ES**, **Microsoft Sentinel**, **Wazuh**, **Elastic Security**, **OpenSearch Security Analytics**, **Grafana (Alerting, Loki & Prometheus)** | Allowlisted read-only SPL, KQL, LogQL & PromQL guards (`<= 8 KiB` SPL, comment stripping, subsearch cap), ES dynamic `reviewstatuses`, owner picker & deep-links, Kibana signal writeback, Wazuh Manager JWT + Indexer vulns. |
| **EDR / XDR (4)** | **SentinelOne**, **CrowdStrike Falcon**, **Microsoft Defender XDR**, **Palo Alto Cortex XDR** | Threat/incident ingestion, endpoint inventory, Deep Visibility S1QL, site-to-tenant mapping, closeout writeback, and analyst-confirmed containment actions. |
| **Threat Intelligence (3)** | **Recorded Future**, **MISP**, **OpenCTI** | Classic & playbook alerts, IOC/CVE risk enrichment, entity links, watchlists, MISP events/attributes/sightings, OpenCTI 6.x GraphQL observables/incidents/notes. |
| **ITSM & Case Management (4)** | **ServiceNow**, **Jira Cloud**, **DFIR-IRIS**, **Salesforce** | ServiceNow ITSM Incidents, CSM Cases, RITMs, SecOps SIR, CMDB CIs, live field hydration & one-click **Escalate to SNOW & Close**; Jira Cloud bounded JQL + ADF v1; DFIR-IRIS v2/v2.4 escalation & IOC import; Salesforce case/account context. |
| **Email Security (3)** | **Check Point Harmony Email**, **KnowBe4 PhishER / KMSAT**, **Proofpoint TAP** | SPF/DKIM/DMARC evidence, confirmation-gated quarantine/restore & PhishRIP, Proofpoint TAP v2 SIEM (`format=json`), plus local RFC-5322 `.eml` ingestion. |
| **Cloud, IAM, Edge, AppSec & Vuln (5)** | **Wiz**, **Tenable VM**, **Okta**, **Cloudflare**, **GitHub Security** | Wiz GraphQL `issuesV2`, Tenable CVSS/VPR workbenches, Okta System Log & session revocation, Cloudflare `firewallEventsAdaptive` & IP rules, GitHub Dependabot / Code Scanning / Secret Scanning. |
| **Comms & Incident Paging (3)** | **Everbridge xMatters**, **Slack** *(outbound Web API)*, **Microsoft Teams** *(outbound)* | xMatters `/api/xm/1/on-call` & Flow Designer paging; strictly outbound Slack (`xoxb-`) and Teams escalations & war rooms (zero inbound sockets). |

### OSINT, AI / Copilots & PAM Ecosystem

- **16 Passive OSINT Feeds (RFC 1918 / Private IPs Fail-Closed Blocked):** **6 Zero-Key** (`shodan_internetdb`, `nvd_epss`, `cisa_kev`, `crt_sh`, `rdap_bgp`, `osv_dev`), **6 Free-Key** (`virustotal`, `abuseipdb`, `greynoise`, `urlscan`, `alienvault_otx`, `pulsedive`), and **4 `abuse.ch` Keyed Feeds** (`threatfox`, `malwarebazaar`, `urlhaus`, `feodo_tracker`).
- **8 AI / Copilot Providers & 90 Read-Only Tools:** **4 LLM backends** (`ollama` local `127.0.0.1:11434`, `openai` / OpenAI-compatible SSE, `anthropic` Claude SSE, `gemini` streaming + native tool loop) and **4 Microsoft Enterprise Copilots** (`m365_copilot`, `copilot_studio` Direct-to-Engine, `copilot_directline` v3, `security_copilot` with Entra ID Device-Code OAuth2). Dual-Chat parity across Hunt Channels (`channel`) and Queue Triage (`queue`) with **14 slash commands** (`/ioc`, `/triage`, `/hunt`, `/swarm`, `/research`, `/watch`, `/report`, `/sigma`, `/spl`, `/mitre`, `/decode`, `/learn`, `/help`, `/clear`) and **6 `@persona` handles**.
- **5 PAM / Secret Managers:** **HashiCorp Vault / OpenBao**, **1Password Connect**, **Bitwarden** (local `bw serve`), **Delinea Secret Server**, and **Akeyless** (`pam://<secret_path>[#<field_key>]`, hydrated strictly in memory and wiped on exit).

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

## Solo Developer Transparency & 63-Backend Validation Matrix

SOCLens is designed, built, and maintained by a **solo developer (`justsean9`)** working extensively with **AI coding tools**. Being upfront about that matters for two reasons:

1. **Why community validation on commercial stacks matters:** No solo open-source developer has enterprise licenses to 15+ commercial SIEM, EDR, CNAPP, email security, and PAM platforms simultaneously. Connectors for paid-only enterprise stacks are built against vendor API specifications and tested via pure-Rust contract mocks, so hands-on verification from defenders with real sandbox tenants is essential to catch API version drift, SKU gating, and tenant-specific field quirks.
2. **How quality and security are enforced mechanically:**
   - **Compile-Time & Static Safety:** Pure Rust (`clippy --workspace --all-targets -- -D warnings`, `#![forbid(unsafe_code)]` workspace-wide) and strict TypeScript checking.
   - **Automated Architecture & Security Fitness Suite (`crates/soclens-arch-tests`):** Mechanical tests verifying zero webservers/`TcpListener`, zero UI CDN URLs, zero DOM sinks, module LOC ceilings, Tauri least-privilege capabilities/CSP, RBAC + forensic audit coverage on privileged IPC commands, hardened outbound HTTP, zero hardcoded fallback keys, strong Argon2id/zeroize settings, zero invisible Unicode/BiDi, and Sigma/SPL/redaction fuzz regressions.
   - **Negative Security & Pure-Rust Contract Tests:** Tests explicitly proving fail-closed rejection on destructive SPL/KQL/LogQL/PromQL queries, private-IP OSINT egress, TLS downgrades, path traversal, and secret leakage.
   - **Fresh-Context Adversarial Reviews:** Clean-context security reviews run before merging security-sensitive changes.
   - **Continuous Supply-Chain Gates:** CodeQL (`rust`, `javascript-typescript`, `actions`), `cargo audit`, `cargo deny`, `osv-scanner`, `npm audit`, `soclens-core` `leak_check`, `gitleaks`, `actionlint`, `zizmor`, OpenSSF Scorecard, and cryptographically signed SLSA Level 3 / Cosign / CycloneDX SBOM releases.

> [!TIP]
> **Have access to a non-production or sandbox tenant?** Testing any backend marked `❌` below — especially **CrowdStrike Falcon**, **Microsoft Defender XDR**, **Microsoft Sentinel**, **Palo Alto Cortex XDR**, **Wiz**, **Tenable VM**, **Proofpoint TAP**, **Check Point Harmony Email**, **KnowBe4 PhishER / KMSAT**, **ServiceNow**, **Salesforce**, **Microsoft Teams**, **1Password Connect**, **Bitwarden**, **Anthropic Claude**, or **M365 / Security Copilot** — is one of the highest-impact ways to harden SOCLens.

<details>
<summary><strong>Full Integration Testing Matrix (63 Backends — 63/63 Mock/Unit · 39/63 Live E2E · 31/63 Human Validated)</strong></summary>

| Tool / Backend | Mock / Unit | Live E2E | Human Validated |
| :--- | :---: | :---: | :---: |
| **SIEM & Observability** | | | |
| Splunk Core | ✅ | ✅ | ✅ |
| Splunk Enterprise Security (ES) | ✅ | ✅ | ✅ |
| Grafana (Alerting, Loki & Prometheus) | ✅ | ✅ | ✅ |
| Wazuh | ✅ | ✅ | ❌ |
| Elastic Security | ✅ | ✅ | ❌ |
| OpenSearch Security Analytics | ✅ | ✅ | ❌ |
| Microsoft Sentinel | ✅ | ❌ | ❌ |
| **EDR / XDR** | | | |
| SentinelOne | ✅ | ✅ | ✅ |
| CrowdStrike Falcon | ✅ | ❌ | ❌ |
| Microsoft Defender XDR | ✅ | ❌ | ❌ |
| Palo Alto Cortex XDR | ✅ | ❌ | ❌ |
| **Threat Intelligence** | | | |
| Recorded Future | ✅ | ✅ | ✅ |
| MISP | ✅ | ✅ | ❌ |
| OpenCTI | ✅ | ✅ | ❌ |
| **ITSM & Case Management** | | | |
| Jira Cloud | ✅ | ✅ | ✅ |
| DFIR-IRIS | ✅ | ✅ | ❌ |
| ServiceNow (ITSM / CSM / RITM) | ✅ | ❌ | ❌ |
| ServiceNow SecOps SIR | ✅ | ❌ | ❌ |
| Salesforce | ✅ | ❌ | ❌ |
| **Email Security & Ingest** | | | |
| Local `.eml` Ingest (RFC-5322 / Mailpit) | ✅ | ✅ | ❌ |
| Check Point Harmony Email | ✅ | ❌ | ❌ |
| KnowBe4 PhishER / KMSAT | ✅ | ❌ | ❌ |
| Proofpoint TAP | ✅ | ❌ | ❌ |
| **Cloud, IAM, Edge, AppSec & Vuln** | | | |
| Wiz | ✅ | ❌ | ❌ |
| Tenable VM | ✅ | ❌ | ❌ |
| Okta | ✅ | ❌ | ❌ |
| Cloudflare | ✅ | ❌ | ❌ |
| GitHub Security | ✅ | ❌ | ❌ |
| **Comms & Incident Paging** | | | |
| Everbridge xMatters | ✅ | ❌ | ❌ |
| Slack (Outbound Web API) | ✅ | ❌ | ❌ |
| Microsoft Teams (Outbound) | ✅ | ❌ | ❌ |
| **Passive OSINT Feeds (16)** | | | |
| Shodan InternetDB (`shodan_internetdb`) | ✅ | ✅ | ✅ |
| FIRST EPSS + NIST NVD (`nvd_epss`) | ✅ | ✅ | ✅ |
| CISA KEV (`cisa_kev`) | ✅ | ✅ | ✅ |
| crt.sh (`crt_sh`) | ✅ | ✅ | ✅ |
| RIPEstat RDAP / BGP (`rdap_bgp`) | ✅ | ✅ | ✅ |
| Google OSV.dev (`osv_dev`) | ✅ | ✅ | ✅ |
| VirusTotal (`virustotal`) | ✅ | ✅ | ✅ |
| AbuseIPDB (`abuseipdb`) | ✅ | ✅ | ✅ |
| GreyNoise (`greynoise`) | ✅ | ✅ | ✅ |
| urlscan.io (`urlscan`) | ✅ | ✅ | ✅ |
| AlienVault OTX (`alienvault_otx`) | ✅ | ✅ | ✅ |
| Pulsedive (`pulsedive`) | ✅ | ✅ | ✅ |
| ThreatFox (`threatfox`) | ✅ | ✅ | ✅ |
| MalwareBazaar (`malwarebazaar`) | ✅ | ✅ | ✅ |
| URLhaus (`urlhaus`) | ✅ | ✅ | ✅ |
| Feodo Tracker (`feodo_tracker`) | ✅ | ✅ | ✅ |
| **PAM / Secret Managers & Vault** | | | |
| OS Keyring & Local Vault v4 | ✅ | ✅ | ✅ |
| Akeyless | ✅ | ✅ | ✅ |
| Delinea Secret Server | ✅ | ✅ | ✅ |
| HashiCorp Vault / OpenBao | ✅ | ✅ | ❌ |
| Bitwarden (`bw serve`) | ✅ | ❌ | ❌ |
| 1Password Connect | ✅ | ❌ | ❌ |
| **AI / LLM & Microsoft Copilot** | | | |
| Ollama (Local) | ✅ | ✅ | ✅ |
| OpenAI / OpenAI-Compatible | ✅ | ✅ | ✅ |
| Google Gemini | ✅ | ✅ | ✅ |
| Copilot Studio (Direct-to-Engine) | ✅ | ✅ | ✅ |
| Anthropic Claude | ✅ | ❌ | ❌ |
| M365 Copilot Chat | ✅ | ❌ | ❌ |
| Copilot Studio (Direct Line v3) | ✅ | ❌ | ❌ |
| Microsoft Security Copilot | ✅ | ❌ | ❌ |
| **Storage & Team Sync** | | | |
| Local SQLite (WAL) | ✅ | ✅ | ✅ |
| Shared PostgreSQL (`LISTEN/NOTIFY`) | ✅ | ✅ | ✅ |

</details>

<details>
<summary><strong>Maintainer Verification Suite & Opt-In Live BYOL Smoke Tests</strong></summary>

Enable repository hooks once (`git config core.hooksPath .githooks`), then run the full local verification suite:

```bash
npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build
npm --prefix ui audit --audit-level=moderate
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
cargo audit
cargo deny check
gitleaks detect --no-banner --redact
actionlint && zizmor .github/workflows
```

All live connector smoke tests are `#[ignore]` by default and skip cleanly when environment variables are unset:

```bash
# 1. Cloud Free & Commercial BYOL connectors (filter by connector name)
# Filters: crowdstrike, ms_defender_xdr, ms_sentinel, cortex_xdr, wiz, tenable_vm,
#          proofpoint_tap, servicenow, xmatters, slack, jira_cloud, okta, cloudflare, github_security
cargo test -p soclens-connectors --test live_e2e_cloud_byol crowdstrike -- --ignored --nocapture

# 2. PAM backends (OpenBao / HashiCorp Vault & Akeyless)
cargo test -p soclens-secrets --test live_e2e_pam -- --ignored --nocapture

# 3. Passive OSINT feeds (6 zero-key + optional keyed feeds)
cargo test -p soclens-connectors --test live_e2e_phase0 live_e2e_osint -- --ignored --nocapture

# 4. Desktop app live connector bootstrap check
./target/release/soclens --check-bootstrap --live --sync
```

**Commercial BYOL Environment Variable Prefixes (`live_e2e_cloud_byol.rs`):**
- **CrowdStrike:** `SOCLENS_E2E_CROWDSTRIKE_{CLIENT_ID,CLIENT_SECRET,BASE_URL}`
- **Microsoft Defender XDR:** `SOCLENS_E2E_DEFENDER_{TENANT_ID,CLIENT_ID,CLIENT_SECRET}`
- **Microsoft Sentinel:** `SOCLENS_E2E_SENTINEL_{TENANT_ID,CLIENT_ID,CLIENT_SECRET,SUBSCRIPTION_ID,RESOURCE_GROUP,WORKSPACE_NAME,WORKSPACE_ID}`
- **Palo Alto Cortex XDR:** `SOCLENS_E2E_CORTEX_{BASE_URL,API_KEY_ID,API_KEY,AUTH_MODE}`
- **Wiz:** `SOCLENS_E2E_WIZ_{API_URL,CLIENT_ID,CLIENT_SECRET,AUTH_URL}`
- **Tenable VM:** `SOCLENS_E2E_TENABLE_{ACCESS_KEY,SECRET_KEY,BASE_URL}`
- **Proofpoint TAP:** `SOCLENS_E2E_PROOFPOINT_{PRINCIPAL,SECRET,BASE_URL}`
- **Keyed OSINT / PAM:** `SOCLENS_E2E_{VT,ABUSEIPDB,GREYNOISE,URLSCAN,OTX,PULSEDIVE}_API_KEY`, `SOCLENS_E2E_ABUSECH_AUTH_KEY`, `SOCLENS_E2E_NVD_API_KEY`, `SOCLENS_E2E_AKEYLESS_{CRED,PATH,URL}`

**Before sharing payloads or opening a PR:**
1. Always test against a **non-production / sandbox tenant** using minimum required permissions.
2. Replace all real tenant IDs, org/customer domains, internal hostnames, IPs, emails, and tokens with RFC 2606 domains (`.example`, `.example.com`) and RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
3. Run `cargo run --locked -p soclens-core --example leak_check` and `gitleaks detect --no-banner --redact`, then open a [GitHub Issue](https://github.com/justsean9/soclens/issues) or Pull Request noting the platform version/SKU, pagination/auth quirk, or sanitized mock fixture in `crates/soclens-connectors/tests/`.

</details>

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

## Documentation, Disclaimer & License

Browse the complete documentation hub in **[docs/README.md](docs/README.md)**:

- **[Desktop UI, Shortcuts & Theme Guide](docs/DESKTOP_UI_GUIDE.md)** — Walkthrough of the 6 desktop views, Onboarding, Sigma Studio & OSINT Tools, Unified Settings/PAM, shortcuts, and 18 curated OKLCH themes + Custom Studio
- **[Solo-Developer Free Accounts, Trials & Live E2E Guide](docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md)** — Verified setup, rate limits, and live smoke-test matrix across SOC platforms, OSINT feeds, and PAM backends
- **[Free Self-Hosted Local Docker E2E SOC Labs](labs/e2e-free-soc/README.md)** — Loopback-only Compose profiles and live Cargo E2E commands
- **[SECURITY.md](SECURITY.md)** — Coordinated Vulnerability Disclosure, v4.0 security architecture, and official release verification commands
- **[CONTRIBUTING.md](CONTRIBUTING.md)** & **[CHANGELOG.md](CHANGELOG.md)** — Contributor workflow and versioned release notes

### Vendor Non-Affiliation Disclaimer

**SOCLens is an independent software project.** It is **not affiliated with, endorsed by, sponsored by, or officially connected to** any third-party vendor or trademark holder integrated with or referenced by this software — including, without limitation, **Splunk / Cisco**, **SentinelOne**, **Recorded Future / Mastercard**, **CrowdStrike**, **Microsoft**, **Palo Alto Networks**, **Wiz**, **Tenable**, **Check Point / Avanan**, **KnowBe4**, **Proofpoint**, **ServiceNow**, **Atlassian / Jira**, **Everbridge / xMatters**, **Slack / Salesforce**, **Grafana Labs**, **Elastic**, **OpenSearch**, **Wazuh**, **MISP**, **OpenCTI / Filigran**, **DFIR-IRIS**, **Okta**, **Cloudflare**, **GitHub**, **OpenAI**, **Google**, **Anthropic**, **Ollama**, **HashiCorp**, **OpenBao**, **1Password**, **Bitwarden**, **Delinea / Thycotic**, **Akeyless**, **VirusTotal**, **Shodan**, **GreyNoise**, **AbuseIPDB**, **AlienVault / LevelBlue**, **Pulsedive**, **urlscan.io**, or **abuse.ch**. All product names, logos, APIs, and trademarks are the property of their respective owners and are used solely to identify technical interoperability.

### Contributing, Security & License

- **Bug Reports, Connector Quirks & Feature Requests:** Open an issue on [GitHub Issues](https://github.com/justsean9/soclens/issues).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
- **Security:** Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- **Copyright & License:** Copyright © 2026 Sean (`justsean9`). Licensed under the **[GNU Affero General Public License v3.0 (`AGPL-3.0-only`)](LICENSE)** — see **[NOTICE](NOTICE)** for copyright and vendor non-affiliation notices.

<p align="right">(<a href="#readme-top">back to top</a>)</p>
