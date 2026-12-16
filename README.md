<a id="readme-top"></a>

<div align="center">

# SOCLens v4.0

### Local-First Native Desktop SOC Workbench — Pure Rust, Tauri v2 & React 19

**Zero webservers. Zero listening ports. Direct analyst control over 28 SOC platforms, 16 passive OSINT feeds, 5 PAM vaults, 8 AI/Copilot providers, 90 read-only agent tools, and an offline Rust Sigma Studio.**

[Quick Start](#installation--quick-start) &middot; [Visual Tour](#visual-tour) &middot; [Architecture](#architecture--zero-webserver-model) &middot; [Integrations](#core-capabilities--integrations-matrix) &middot; [Security](#security--supply-chain-posture) &middot; [Solo Dev & Testing](#solo-developer--ai-assisted-engineering-transparency) &middot; [Docs](#documentation)

[![Release](https://img.shields.io/github/v/release/justsean9/soclens?include_prereleases&label=Release&logo=github)](https://github.com/justsean9/soclens/releases)
[![License: AGPL-3.0-only](https://img.shields.io/github/license/justsean9/soclens?color=blue)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows%20%7C%20Linux-1f6feb.svg)](https://github.com/justsean9/soclens/releases)
[![Rust Edition 2021](https://img.shields.io/badge/Rust-Edition%202021-orange?logo=rust)](Cargo.toml)
[![Tauri v2](https://img.shields.io/badge/Tauri-v2-24C8DB?logo=tauri&logoColor=white)](src-tauri/tauri.conf.json)
[![UI: React 19 + TS 5.7](https://img.shields.io/badge/UI-React%2019%20%2B%20TS%205.7-61DAFB?logo=react&logoColor=black)](ui/package.json)
[![Zero Webserver](https://img.shields.io/badge/Zero%20Webserver-0%20Listening%20Ports-2ea043.svg)](#architecture--zero-webserver-model)

[![CI](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/ci.yml?branch=main&label=CI&logo=github)](https://github.com/justsean9/soclens/actions/workflows/ci.yml)
[![Release Pipeline](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/release.yml?label=Release%20Pipeline&logo=github)](https://github.com/justsean9/soclens/actions/workflows/release.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/codeql.yml?branch=main&label=CodeQL&logo=github)](https://github.com/justsean9/soclens/actions/workflows/codeql.yml)
[![Leak Guard](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/leak-guard.yml?branch=main&label=Leak%20Guard&logo=github)](https://github.com/justsean9/soclens/actions/workflows/leak-guard.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/justsean9/soclens/badge)](https://scorecard.dev/viewer/?uri=github.com/justsean9/soclens)
[![Supply Chain](https://img.shields.io/badge/Supply%20Chain-SLSA%20L3%20%7C%20Cosign%20%7C%20CycloneDX%20SBOM-0969da.svg)](#security--supply-chain-posture)

[![Integrations](https://img.shields.io/badge/Integrations-28%20SOC%20%7C%2016%20OSINT%20%7C%205%20PAMs-6f42c1.svg)](#core-capabilities--integrations-matrix)
[![Read-Only Tools](https://img.shields.io/badge/Agent%20Tools-90%20Fail--Closed%20Read--Only-0e8a16.svg)](#ai--llm-microsoft-copilot--90-read-only-agent-tools)
[![Engineering](https://img.shields.io/badge/Engineering-Solo%20Dev%20%2B%20AI--Assisted-8250df.svg)](#solo-developer--ai-assisted-engineering-transparency)
[![Paid-Tool Testers Welcome](https://img.shields.io/badge/Community-Paid--Tool%20Testers%20Welcome-bf8700.svg)](#contributing-with-access-to-paid--enterprise-tools)

<br />

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/08_theme_light_modern.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/01_queue_closeout_dark.png">
  <img alt="SOCLens v4.0 Unified Security Queue and Closeout Workbench" src="docs/screenshots/01_queue_closeout_dark.png" width="100%">
</picture>

</div>

---

## Why SOCLens v4.0?

Modern SOC analysts bounce between a dozen browser tabs — SIEM, EDR, threat intel, email gateways, ticketing, and AI copilots — while pasting sensitive telemetry into third-party SaaS apps. **SOCLens v4.0** consolidates daily investigation, triage, detection engineering, and team knowledge into a **single native executable** (`AGPL-3.0-only`) that runs directly on the analyst's workstation:

- **Zero Webserver Attack Surface:** Compiles into one native desktop binary (`soclens`) with **zero listening TCP ports** and **zero SaaS middlemen**. Frontend assets ship embedded over `tauri://localhost` via typed in-memory IPC; all external traffic is strictly outbound `rustls-tls` HTTPS.
- **Standalone or Team-Synced:** Start instantly on one workstation with zero-config local **SQLite (WAL)**, or point your SOC team at self-hosted **PostgreSQL (`LISTEN/NOTIFY`)** for shared hunt channels, live typing presence, synchronized queue triage, Per-Tenant SOC Knowledge, and OCSF v1.3.0 forensic audit logs.
- **Fail-Closed Read-Only AI & Investigation Swarms:** Orchestrate local **Ollama**, **OpenAI**, **Anthropic**, **Google Gemini**, or **4 Microsoft Enterprise Copilots** across **90 strictly read-only allowlisted tools** (`crates/soclens-guards`), protected by streaming secret redaction, prompt-injection delimiters, a **Global AI Kill Switch**, and role-gated **Multi-Swarm** investigation boards.
- **Unified Langdock-Style Desktop Shell:** Navigate 6 streamlined views (`Alt+1`–`Alt+6`) with a single contextual sidebar, `40px` action topbar, Command Palette (`Ctrl/Cmd+K`), and an offline **OKLCH theme engine** with **18 WCAG AA/AAA curated presets + 3-seed Custom Studio**.

<details>
<summary><strong>Table of Contents</strong></summary>

1. [Visual Tour](#visual-tour)
2. [Architecture & Zero-Webserver Model](#architecture--zero-webserver-model)
3. [Core Capabilities & Integrations Matrix](#core-capabilities--integrations-matrix)
4. [Security & Supply-Chain Posture](#security--supply-chain-posture)
5. [Installation & Quick Start](#installation--quick-start)
6. [Verification Commands](#verification-commands)
7. [Solo Developer & AI-Assisted Engineering Transparency](#solo-developer--ai-assisted-engineering-transparency)
8. [Testing Status & Community Sandbox Validation](#testing-status--community-sandbox-validation)
9. [Documentation](#documentation)
10. [Vendor Non-Affiliation Disclaimer & License](#vendor-non-affiliation-disclaimer)

</details>

---

## Visual Tour

### 1. Unified Security Queue & Closeout (`Alt+2`)
Triage alerts from **Splunk ES**, **SentinelOne**, **CrowdStrike**, **Recorded Future**, **ServiceNow**, **Jira Cloud**, **Check Point Harmony Email**, **Grafana**, and more in one tenant-isolated queue. Toggle sources directly with Off/All controls, right-click for quick actions, and investigate in the right-hand **Alert Inspector** with an embedded AI Chat tab, clustered alert context, synced platform notes, one-click escalation (**ServiceNow**, **xMatters**, **Slack**, **Teams**), and closeout controls.

![SOCLens v4.0 Unified Security Queue and Closeout](docs/screenshots/01_queue_closeout_dark.png)

### 2. AI Threat Hunt (`Alt+1`)
Investigate alerts and IOCs across collaborative team channels, private hunt threads, and specialist `@persona` workspaces with full **Dual-Chat parity**, live reasoning traces, multi-source read-only tool calls across **90 allowlisted tools**, inline Sigma conversion cards, **14 slash commands** (`/ioc`, `/triage`, `/hunt`, `/swarm`, `/sigma`, `/spl`, `/learn`, and more), and streaming secret redaction.

![SOCLens v4.0 AI Threat Hunt](docs/screenshots/02_ai_threat_hunt_dark.png)

### 3. Investigation Swarm (`Alt+6`)
Launch role-gated (Tier 2 / Admin) multi-agent read-only investigations from the **Multi-Swarm Mission Rail** and watch specialist workers (`@siem-hunter`, `@skeptic-verifier`, etc.) collaborate in real time on the Antigravity-style scrolling **Live Board**, with the **Global AI Kill Switch** always armed.

![SOCLens v4.0 Investigation Swarm and Live Board](docs/screenshots/06_swarm_board_dark.png)

### 4. Per-Tenant SOC Institutional Knowledge Base (`Alt+3`)
Turn completed investigations into durable, prompt-injection-guarded team memory with **AI Lessons**, **Static Reference Context**, **Entity Map & Exposure** drift reconciliation, **Tenant Overview** KPI cards, Frozen Prefix budget metering, Factual & Secret Guard verification, and fail-closed cross-tenant isolation.

![SOCLens v4.0 Per-Tenant SOC Knowledge Base](docs/screenshots/03_knowledge_base_dark.png)

### 5. Tools Hub — Native Rust Sigma Studio & IOC/OSINT Workbench (`Alt+4`)
The 4-tab **Tools Hub** brings together **Sigma Studio**, **IOC & OSINT Lookup**, **Cases & Tickets**, and an interactive **MITRE ATT&CK Matrix**:

- **Sigma Studio:** Author, load, and compile **Sigma YAML** completely offline in pure Rust (`yaml-rust2`) into **Splunk SPL**, **Microsoft KQL**, **Grafana Loki LogQL**, **SentinelOne S1QL**, **Splunk CIM `tstats`**, and **Splunk ES `savedsearches.conf`** — with live target syntax validation.

![SOCLens v4.0 Native Rust Sigma Studio](docs/screenshots/04_sigma_studio_dark.png)

- **IOC & OSINT Lookup Workbench:** Enrich IPs, domains, hashes, URLs, and CVEs across **16 passive OSINT feeds** and connected TI platforms in a structured enrichment workbench (with private/RFC 1918 IPs fail-closed blocked from external OSINT egress).

![SOCLens v4.0 IOC and OSINT Lookup Workbench](docs/screenshots/05_osint_workbench_dark.png)

### 6. Unified Settings — Integrations Hub, PAM Vault, AI Policy & Forensic Logs (`Alt+5`)
Configure all **30+ integrations and feeds** from the domain-filtered **Integrations Hub**, bind credentials to OS Keyring / local **Argon2id + AES-256-GCM-SIV** Vault v4 or memory-only `pam://` references, govern the **90 read-only agent tools** and AI loop guards, and inspect **OCSF v1.3.0** forensic logs from one unified Settings hub.

![SOCLens v4.0 Settings Integrations Hub](docs/screenshots/07_settings_integrations_dark.png)

### 7. Offline OKLCH Theme Engine — 18 Curated WCAG AA/AAA Presets + Custom Studio
Switch instantly between **18 curated offline presets** (including **Aura Dark**, **SynthWave '84**, **Tokyo Night**, **Catppuccin**, **Nord**, **High Contrast (WCAG AAA)**, **GitHub Light**, and stylized terminal themes) or craft a **3-seed Custom OKLCH theme** (`Mode`, `Base`, `Accent`, `Contrast`) with automatic OS appearance sync.

![SOCLens v4.0 GitHub Light Theme on Unified Queue](docs/screenshots/08_theme_light_modern.png)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

## Architecture & Zero-Webserver Model

SOCLens v4.0 compiles into a **single native desktop binary** (`soclens`) with **zero embedded HTTP servers and zero listening TCP ports**. All frontend assets are bundled inside the application via `tauri://localhost`, communicating exclusively with the Rust core over typed, in-memory Tauri v2 IPC. All external traffic is **strictly outbound HTTPS** through one centralized `reqwest` (`rustls-tls`) client builder — your chosen LLM never receives inbound network access to your SIEM, EDR, or secret vault.

```mermaid
flowchart LR
    subgraph DESKTOP["Analyst Workstation (Single Native Binary — 0 Listening Ports)"]
        UI["6-View Native Desktop UI<br/>React 19 · Tailwind · 18 OKLCH Themes"]
        IPC["Tauri v2 Typed IPC<br/>Least-Privilege Capabilities · Strict CSP"]
        GUARDS["soclens-guards<br/>90 Read-Only Tools · SPL / LogQL / PromQL Guards"]
        AI["soclens-ai Orchestrator<br/>Dual-Chat · Swarm · Redaction · Kill Switch"]
        SIGMA["soclens-sigma<br/>Offline SPL · KQL · LogQL · S1QL · CIM · ES"]
        SEC["soclens-secrets<br/>OS Keyring · Argon2id · AES-256-GCM-SIV"]
        DB["soclens-storage<br/>Local SQLite WAL"]
    end

    subgraph STACK["Enterprise Security Stack (Outbound HTTPS Only)"]
        SOC["28 SOC Platforms<br/>SIEM · EDR · TI · ITSM · Email · Cloud · Comms"]
        OSINT["16 Passive OSINT Feeds<br/>Private / RFC 1918 IPs Blocked"]
        PAM["5 PAM / Secret Managers<br/>Vault · 1Password · Bitwarden · Delinea · Akeyless"]
    end

    subgraph LLM["Analyst-Chosen AI (Outbound HTTPS Only)"]
        LOCAL["Local Ollama<br/>127.0.0.1:11434"]
        CLOUD["OpenAI · Anthropic · Gemini<br/>4 Microsoft Enterprise Copilots"]
    end

    subgraph TEAM["Optional Shared Team DB (TLS Required)"]
        PG["Self-Hosted PostgreSQL<br/>soclens_v4 · LISTEN/NOTIFY"]
    end

    UI <--> IPC
    IPC <--> AI & SIGMA & SEC & DB
    AI <--> GUARDS
    AI -- "Read-Only HTTPS (rustls-tls)" --> SOC & OSINT
    SEC -- "Memory-Only pam:// Hydration" --> PAM
    AI -- "Redacted Context Only" --> LOCAL & CLOUD
    DB <--> PG
```

### 9-Crate Rust Workspace

| Crate / Package | Responsibility |
| :--- | :--- |
| **`crates/soclens-guards`** | Pure-Rust fail-closed `ReadOnlyToolRegistry` (**90 canonical read-only tools**) and deterministic SPL, LogQL, and PromQL query guards with comment stripping and mutating-verb rejection. |
| **`crates/soclens-core`** | Domain models, analyst identity, timezones, IOC extraction/refanging, `StreamingSecretRedactor`, `leak_scanner`, entity classification, and structured settings specs (zero storage, connector, AI, or HTTP deps). |
| **`crates/soclens-storage`** | `sqlx` (`tls-rustls`) local SQLite (WAL, `0600`/`0700`) and optional shared PostgreSQL (`soclens_v4` schema, `LISTEN/NOTIFY`, fail-closed TLS policy, Static Reference Context, Entity Drift reconciliation). |
| **`crates/soclens-sigma`** | Pure-Rust Sigma YAML parser (`yaml-rust2`, zero `serde_yaml`), AST/modifiers, multi-dialect transpiler (**SPL**, **KQL**, **LogQL**, **S1QL**), CIM `tstats`, Splunk ES `savedsearches.conf`, and rule library scanning. |
| **`crates/soclens-secrets`** | OS keyring (`keyring` 3.6: macOS Keychain, Windows Credential Manager, Linux Secret Service), Argon2id + HKDF-SHA512 + AES-256-GCM-SIV vault v4, `zeroize`, atomic `0600`/`0700` I/O, and 5 PAM backends. |
| **`crates/soclens-connectors`** | Centralized hardened outbound `reqwest` (`rustls-tls`) builder, `HttpJsonTransport`/`MockJsonTransport`, **28 built-in SOC platforms**, generic JSON + RFC-5322 `.eml` ingest, **16 passive OSINT feeds**, and event deep-links. |
| **`crates/soclens-ai`** | Streaming LLM & Microsoft Copilot orchestrator, Dual-Chat parity (`channel` & `queue`), Multi-Swarm coordination, `ToolLoopGuard`, prompt-injection framing, `KillSwitchController`, and Per-Tenant SOC Knowledge learning. |
| **`crates/soclens-arch-tests`** | Mechanical architecture, security fitness, and property/fuzz regression tests enforcing zero webservers, zero CDN URLs, `<= 1,100` LOC ceilings, zero `unsafe`, zero DOM sinks, zero invisible Unicode/BiDi, SHA-pinned CI workflows, RBAC/audit, and crypto invariants. |
| **`src-tauri` (`soclens-app`)** | Tauri v2 native desktop shell (`soclens` binary, `1440x900` window, minimize-to-tray, single-instance guard, OS notifications, typed IPC commands, `--check-bootstrap [--live] [--sync]` diagnostic mode). |

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

## Core Capabilities & Integrations Matrix

### 28 Built-In SOC Platform Connectors (+ Generic JSON, `.eml` & Custom Webhooks)

| Category | Built-In Integrations | Highlights |
| :--- | :--- | :--- |
| **SIEM & Observability (6)** | **Splunk Core / Splunk ES**, **Microsoft Sentinel**, **Wazuh**, **Elastic Security**, **OpenSearch Security Analytics**, **Grafana (Alerting, Loki & Prometheus)** | Allowlisted read-only SPL, KQL, LogQL & PromQL guards (`<= 8 KiB` SPL, comment stripping, subsearch cap), ES dynamic `reviewstatuses`, owner picker & deep-links, Kibana signal writeback, Wazuh Manager JWT + Indexer vulns. |
| **EDR / XDR (4)** | **SentinelOne**, **CrowdStrike Falcon**, **Microsoft Defender XDR**, **Palo Alto Cortex XDR** | Threat/incident ingestion, endpoint inventory, Deep Visibility S1QL, site-to-tenant mapping, closeout writeback, and analyst-confirmed containment actions. |
| **Threat Intelligence (3)** | **Recorded Future**, **MISP**, **OpenCTI** | Classic & playbook alerts, IOC/CVE risk enrichment, entity links, watchlists, MISP events/attributes/sightings, OpenCTI 6.x GraphQL observables/incidents/notes. |
| **ITSM & Case Management (4)** | **ServiceNow**, **Jira Cloud**, **DFIR-IRIS**, **Salesforce** | ServiceNow ITSM Incidents, CSM Cases, RITMs, SecOps SIR, CMDB CIs, live field hydration & one-click **Escalate to SNOW & Close**; Jira Cloud bounded JQL + ADF v1; DFIR-IRIS v2/v2.4 escalation & IOC import; Salesforce case/account context. |
| **Email Security (3)** | **Check Point Harmony Email**, **KnowBe4 PhishER / KMSAT**, **Proofpoint TAP** | SPF/DKIM/DMARC evidence, confirmation-gated quarantine/restore & PhishRIP, Proofpoint TAP v2 SIEM (`format=json`), plus local RFC-5322 `.eml` ingestion. |
| **Cloud, IAM, Edge, AppSec & Vuln (5)** | **Wiz**, **Tenable VM**, **Okta**, **Cloudflare**, **GitHub Security** | Wiz GraphQL `issuesV2`, Tenable CVSS/VPR workbenches, Okta System Log & session revocation, Cloudflare `firewallEventsAdaptive` & IP rules, GitHub Dependabot / Code Scanning / Secret Scanning. |
| **Comms & Incident Paging (3)** | **Everbridge xMatters**, **Slack** *(outbound Web API)*, **Microsoft Teams** *(outbound)* | xMatters `/api/xm/1/on-call` & Flow Designer paging; strictly outbound Slack (`xoxb-`) and Teams escalations & war rooms (zero inbound sockets). |

### 16 Passive OSINT Feeds (Private/RFC 1918 IPs Fail-Closed Blocked)

- **6 Zero-Key Feeds:** `shodan_internetdb` (Shodan InternetDB), `nvd_epss` (FIRST EPSS + NIST NVD 2.0, optional free key), `cisa_kev` (CISA KEV, 6h cache), `crt_sh` (Certificate Transparency), `rdap_bgp` (RIPEstat BGP/ASN/Prefix), `osv_dev` (Google OSV.dev).
- **6 Free-Key Feeds:** `virustotal` (VirusTotal v3), `abuseipdb` (AbuseIPDB v2), `greynoise` (GreyNoise v3 Community), `urlscan` (urlscan.io v1 passive), `alienvault_otx` (AlienVault OTX v1), `pulsedive` (Pulsedive v1).
- **4 `abuse.ch` Keyed Feeds (`abusech_auth_key`):** `threatfox`, `malwarebazaar`, `urlhaus`, `feodo_tracker` (5m cache).

### AI / LLM, Microsoft Copilot & 90 Read-Only Agent Tools

- **8 Providers:** **4 LLM providers** (`ollama` local `127.0.0.1:11434`, `openai` / OpenAI-compatible SSE, `anthropic` Claude SSE, `gemini` streaming + native tool loop) and **4 Microsoft Enterprise Copilot providers** (`m365_copilot`, `copilot_studio` Direct-to-Engine, `copilot_directline` v3, `security_copilot`) with Entra ID OAuth2 Device-Code flow.
- **90 Canonical Read-Only Agent Tools:** Enforced by `crates/soclens-guards` (`ReadOnlyToolRegistry`) across core workspace, SIEM/observability (Splunk, Grafana Loki/PromQL, Sentinel, Elastic, OpenSearch, Wazuh), EDR/XDR (SentinelOne, CrowdStrike, Defender, Cortex), TI/OSINT (Recorded Future, MISP, OpenCTI, 16 OSINT feeds), ITSM (ServiceNow, Jira, DFIR-IRIS, Salesforce), IAM/Cloud/Edge (Okta, Cloudflare, Wiz, Tenable, GitHub), and Comms (xMatters, Slack, Teams). Mutating verbs are rejected fail-closed.
- **Dual-Chat Parity & Multi-Swarm:** Hunt Channels (`scope_type = "channel"`) and Queue Triage (`scope_type = "queue"`) share one orchestrator with live reasoning/tool-trace/Sigma-card streaming, `StreamingSecretRedactor`, `ToolLoopGuard`, **14 slash commands** (`/ioc`, `/triage`, `/hunt`, `/swarm`, `/research`, `/watch`, `/report`, `/sigma`, `/spl`, `/mitre`, `/decode`, `/learn`, `/help`, `/clear`), **6 default `@persona` handles**, and role-gated Multi-Swarm boards.

### Secrets, Cryptography & 5 PAM / Secret Managers

- **OS Keyring & Local Vault v4:** Integrates with macOS Keychain, Windows Credential Manager, and Linux Secret Service (`keyring` 3.6), failing closed with zero hardcoded fallback passphrases. Local encrypted vaults use **Argon2id** (`128 MiB`, `t=4`, `p=4`), **HKDF-SHA512**, and **AES-256-GCM-SIV** (context-bound AAD), with `zeroize` on secret buffers and atomic `0600`/`0700` file/directory permissions.
- **5 PAM Backends & Memory-Only `pam://` Hydration:** **HashiCorp Vault / OpenBao**, **1Password Connect**, **Bitwarden** (local `bw serve`), **Delinea Secret Server**, and **Akeyless**. Admin settings can reference `pam://<secret_path>[#<field_key>]`, hydrated strictly into process memory and wiped on exit.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

## Security & Supply-Chain Posture

- **Tauri v2 Least Privilege & Strict CSP:** `src-tauri/capabilities/default.json` grants only `["core:default", "notification:default"]` (no shell, filesystem, or opener plugins). The webview enforces `default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; frame-src 'none'; connect-src ipc: http://ipc.localhost` with zero external CDN assets and `dragDropEnabled: false`.
- **AI Safety, Redaction & Kill Switch:** All outbound prompts, streaming/thinking chunks, tool outputs, errors, and forensic audit entries pass through `StreamingSecretRedactor`. External alerts and tool outputs are wrapped in explicit `<untrusted_*>` delimiters and scanned against prompt-injection signatures. Queue triage enforces fail-closed tenant scope binding, and the **Global AI Kill Switch** (Topbar toggle or `Ctrl/Cmd+K`) cancels active runs immediately.
- **Hardened Transport & Storage TLS:** One centralized `reqwest` (`rustls-tls`) builder enforces TLS >= 1.2, `verify_ssl = true` by default, `redirect::Policy::none()`, corporate CA bundle & proxy wiring, bounded response reads, and origin-bound credentials. Non-loopback PostgreSQL connections require TLS (`verify-full`/`verify-ca`/`require`) and reject `disable`/`allow`/`prefer` fail-closed; plaintext DSNs are never written to disk.
- **Verifiable Supply Chain & Immutable Releases:** Every GitHub Action is pinned to a verified 40-character commit SHA and audited with `actionlint` and `zizmor`. Official releases run under `step-security/harden-runner` and publish a **CycloneDX SBOM** (`*.cdx.json`), `SHA256SUMS.txt`, keyless Sigstore **Cosign** bundles (`*.sigstore.json`), **SLSA Level 3** provenance (`*.intoto.jsonl`), and **GitHub Artifact Attestations** on immutable GitHub Releases. See **[SECURITY.md](SECURITY.md)** for full verification commands and Coordinated Vulnerability Disclosure instructions.

---

## Installation & Quick Start

### Option 1: Prebuilt Native Installers (GitHub Releases)

Download the native installer for your OS from **[GitHub Releases](https://github.com/justsean9/soclens/releases)**:

- **macOS:** `.dmg` disk image (`SOCLens.app`)
- **Windows:** `.exe` (NSIS installer)
- **Linux:** `.AppImage` or `.deb`

Before installing, verify `SHA256SUMS.txt`, GitHub Artifact Attestations (`gh attestation verify`), and keyless Cosign signatures (`cosign verify-blob`) using the exact commands in **[SECURITY.md](SECURITY.md#verifying-official-releases)**.

### Option 2: Build from Source

**Prerequisites:** Rust stable (`rustfmt`, `clippy`), Node.js `22+`, and on Linux (Debian/Ubuntu) the Tauri v2 system libraries:

```bash
# Linux (Ubuntu / Debian) Tauri v2 system dependencies
sudo apt-get update && sudo apt-get install -y \
  libwebkit2gtk-4.1-dev libjavascriptcoregtk-4.1-dev libsoup-3.0-dev \
  libayatana-appindicator3-dev librsvg2-dev patchelf libssl-dev \
  pkg-config libdbus-1-dev libgtk-3-dev
```

Build the React 19 UI bundle and native Rust + Tauri v2 binary:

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

# For live Vite hot-reload desktop development instead of embedded assets:
# npm --prefix ui run tauri:dev
```

### Option 3: Local Docker Free-SOC E2E Lab

Spin up `127.0.0.1`-only self-hosted Docker profiles (**OpenBao**, **Mailpit + Rspamd**, **OpenSearch Security Analytics**, **Elastic Security**, **Wazuh**, **DFIR-IRIS**, **MISP**, **OpenCTI**, and **Splunk Core**) to exercise live wire-protocol integrations with zero SaaS accounts:

```bash
cp labs/e2e-free-soc/.env.example labs/e2e-free-soc/.env
chmod 0600 labs/e2e-free-soc/.env
# Edit labs/e2e-free-soc/.env to replace placeholder tokens (never commit .env)

set -a && source labs/e2e-free-soc/.env && set +a
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile openbao up -d
cargo test -p soclens-secrets --test live_e2e_pam -- --ignored --nocapture
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile openbao down -v
```

See **[labs/e2e-free-soc/README.md](labs/e2e-free-soc/README.md)** and **[docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md](docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md)** for full profile matrices, RAM requirements, and integration setup guides.

---

## Verification Commands

Enable the repository hooks once (`git config core.hooksPath .githooks`), then run the full local verification suite:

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

<p align="right">(<a href="#readme-top">back to top</a>)</p>

---

## Solo Developer & AI-Assisted Engineering Transparency

SOCLens is designed, built, and maintained by a **solo developer (`justsean9`)** working extensively with **AI coding tools**. Being upfront about that matters for two reasons:

1. **Why community validation on commercial stacks matters:** No solo open-source developer has enterprise licenses to 15+ commercial SIEM, EDR, CNAPP, email security, and PAM platforms simultaneously. Connectors for paid-only enterprise stacks are built carefully against vendor API specifications and tested via pure-Rust contract mocks, so hands-on verification from defenders with real sandbox tenants is genuinely essential to catch API version drift, SKU gating, and tenant-specific field quirks.
2. **How quality and security are enforced mechanically:** Rather than trusting AI-generated code by inspection alone, SOCLens pairs AI-assisted engineering with strict, deterministic guardrails:
   - **Compile-Time & Static Safety:** Pure Rust (`clippy --workspace --all-targets -- -D warnings`, `#![forbid(unsafe_code)]` workspace-wide) and strict TypeScript checking.
   - **Automated Architecture & Security Fitness Suite (`crates/soclens-arch-tests`):** Mechanical tests verifying zero webservers/`TcpListener`, zero UI CDN URLs, zero DOM sinks, module LOC ceilings, Tauri least-privilege capabilities/CSP, RBAC + forensic audit coverage on privileged IPC commands, hardened outbound HTTP, zero hardcoded fallback keys, strong Argon2id/zeroize settings, zero invisible Unicode/BiDi, and Sigma/SPL/redaction fuzz regressions.
   - **Negative Security & Pure-Rust Contract Tests:** Tests explicitly proving fail-closed rejection on destructive SPL/KQL/LogQL/PromQL queries, private-IP OSINT egress, TLS downgrades, path traversal, and secret leakage.
   - **Fresh-Context Adversarial Reviews:** Clean-context security reviews run before merging security-sensitive changes.
   - **Continuous Supply-Chain Gates:** CodeQL (`rust`, `javascript-typescript`, `actions`), `cargo audit`, `cargo deny`, `osv-scanner`, `npm audit`, `soclens-core` `leak_check`, `gitleaks`, `actionlint`, `zizmor`, OpenSSF Scorecard, and cryptographically signed SLSA Level 3 / Cosign / CycloneDX SBOM releases.

---

## Testing Status & Community Sandbox Validation

### Contributing With Access to Paid / Enterprise Tools

If you are a security analyst, detection engineer, or SOC architect with access to a **non-production or sandbox tenant** for any tool marked `❌` in the matrix below — especially **CrowdStrike Falcon**, **Microsoft Defender XDR**, **Microsoft Sentinel**, **Palo Alto Cortex XDR**, **Wiz**, **Tenable VM**, **Proofpoint TAP**, **Check Point Harmony Email**, **KnowBe4 PhishER / KMSAT**, **ServiceNow** (ITSM/CSM/RITM & SecOps SIR), **Salesforce**, **Microsoft Teams**, **1Password Connect**, **Bitwarden**, **Anthropic Claude**, or **M365 / Security Copilot** — your real-world testing is one of the highest-impact ways to harden SOCLens.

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
<summary><strong>Running Opt-In Live Smoke Tests & Reporting Sanitized Fixtures</strong></summary>

All live tests are `#[ignore]` by default and cleanly skip when environment variables are unset. Use read-only or least-privilege sandbox credentials:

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
3. Run the anti-leak checks:
   ```bash
   cargo run --locked -p soclens-core --example leak_check
   gitleaks detect --no-banner --redact
   ```
4. Open a [GitHub Issue](https://github.com/justsean9/soclens/issues) or Pull Request noting the platform version/SKU, pagination/auth quirk, redacted response shape, or updated pure-Rust mock fixture in `crates/soclens-connectors/tests/`.

</details>

---

## Documentation

Browse the complete documentation hub in **[docs/README.md](docs/README.md)**:

- **[Desktop UI, Shortcuts & Theme Guide](docs/DESKTOP_UI_GUIDE.md)** — Walkthrough of the desktop views, Sigma Studio & OSINT Tools, Settings/PAM, keyboard shortcuts, and 18 curated OKLCH themes + Custom Studio
- **[Solo-Developer Free Accounts, Trials & Live E2E Guide](docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md)** — Verified setup, rate limits, and live smoke-test matrix across SOC platforms, OSINT feeds, and PAM backends
- **[Free Self-Hosted Local Docker E2E SOC Labs](labs/e2e-free-soc/README.md)** — Loopback-only Compose profiles and live Cargo E2E commands
- **[SECURITY.md](SECURITY.md)** — Coordinated Vulnerability Disclosure, v4.0 security architecture, and official release verification commands
- **[CONTRIBUTING.md](CONTRIBUTING.md)** & **[CHANGELOG.md](CHANGELOG.md)** — Contributor workflow and versioned release notes

---

## Vendor Non-Affiliation Disclaimer

**SOCLens is an independent software project.** It is **not affiliated with, endorsed by, sponsored by, or officially connected to** any third-party vendor or trademark holder integrated with or referenced by this software — including, without limitation, **Splunk / Cisco**, **SentinelOne**, **Recorded Future / Mastercard**, **CrowdStrike**, **Microsoft**, **Palo Alto Networks**, **Wiz**, **Tenable**, **Check Point / Avanan**, **KnowBe4**, **Proofpoint**, **ServiceNow**, **Atlassian / Jira**, **Everbridge / xMatters**, **Slack / Salesforce**, **Grafana Labs**, **Elastic**, **OpenSearch**, **Wazuh**, **MISP**, **OpenCTI / Filigran**, **DFIR-IRIS**, **Okta**, **Cloudflare**, **GitHub**, **OpenAI**, **Google**, **Anthropic**, **Ollama**, **HashiCorp**, **OpenBao**, **1Password**, **Bitwarden**, **Delinea / Thycotic**, **Akeyless**, **VirusTotal**, **Shodan**, **GreyNoise**, **AbuseIPDB**, **AlienVault / LevelBlue**, **Pulsedive**, **urlscan.io**, or **abuse.ch**. All product names, logos, APIs, and trademarks are the property of their respective owners and are used solely to identify technical interoperability.

---

## Contributing, Security & License

- **Bug Reports, Connector Quirks & Feature Requests:** Open an issue on [GitHub Issues](https://github.com/justsean9/soclens/issues).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
- **Security:** Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- **Copyright & License:** Copyright © 2026 Sean (`justsean9`). Licensed under the **[GNU Affero General Public License v3.0 (`AGPL-3.0-only`)](LICENSE)** — see **[NOTICE](NOTICE)** for copyright and vendor non-affiliation notices.

<p align="right">(<a href="#readme-top">back to top</a>)</p>
