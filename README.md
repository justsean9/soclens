# SOCLens

### Local-First Native Desktop SOC Workbench — Pure Rust, Tauri v2 & React 19

[![Release](https://img.shields.io/github/v/release/justsean9/soclens?include_prereleases&label=Release&logo=github)](https://github.com/justsean9/soclens/releases)
[![License: AGPL-3.0-only](https://img.shields.io/github/license/justsean9/soclens?color=blue)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows%20%7C%20Linux-1f6feb.svg)](https://github.com/justsean9/soclens/releases)
[![Rust Edition 2021](https://img.shields.io/badge/Rust-Edition%202021-orange?logo=rust)](Cargo.toml)
[![Tauri v2](https://img.shields.io/badge/Tauri-v2-24C8DB?logo=tauri&logoColor=white)](src-tauri/tauri.conf.json)
[![UI: React 19 + TypeScript 5.7](https://img.shields.io/badge/UI-React%2019%20%2B%20TS%205.7-61DAFB?logo=react&logoColor=black)](ui/package.json)
[![Zero Webserver](https://img.shields.io/badge/Zero%20Webserver-0%20Listening%20Ports-2ea043.svg)](#architecture--zero-webserver-model)
[![Last Commit](https://img.shields.io/github/last-commit/justsean9/soclens)](https://github.com/justsean9/soclens/commits/main)
[![GitHub Stars](https://img.shields.io/github/stars/justsean9/soclens?style=flat)](https://github.com/justsean9/soclens/stargazers)
[![GitHub Issues](https://img.shields.io/github/issues/justsean9/soclens)](https://github.com/justsean9/soclens/issues)

[![CI](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/ci.yml?branch=main&label=CI&logo=github)](https://github.com/justsean9/soclens/actions/workflows/ci.yml)
[![Release Pipeline](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/release.yml?label=Release%20Pipeline&logo=github)](https://github.com/justsean9/soclens/actions/workflows/release.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/codeql.yml?branch=main&label=CodeQL&logo=github)](https://github.com/justsean9/soclens/actions/workflows/codeql.yml)
[![CodeQL Alerts](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/justsean9/soclens/badges/codeql-alerts.json)](https://github.com/justsean9/soclens/tree/badges)
[![CodeQL Coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/justsean9/soclens/badges/codeql-coverage.json)](https://github.com/justsean9/soclens/actions/workflows/codeql.yml)
[![Dependabot Updates](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/justsean9/soclens/badges/dependabot-updates.json)](https://github.com/justsean9/soclens/pulls?q=is%3Apr+author%3Aapp%2Fdependabot)
[![Dependabot Alerts](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/justsean9/soclens/badges/dependabot-alerts.json)](https://github.com/justsean9/soclens/tree/badges)
[![Dependency Health](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/dependency-health.yml?branch=main&label=Dependency%20Health&logo=github)](https://github.com/justsean9/soclens/actions/workflows/dependency-health.yml)
[![Leak Guard](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/leak-guard.yml?branch=main&label=Leak%20Guard&logo=github)](https://github.com/justsean9/soclens/actions/workflows/leak-guard.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/justsean9/soclens/badge)](https://scorecard.dev/viewer/?uri=github.com/justsean9/soclens)

[![Supply Chain](https://img.shields.io/badge/Supply%20Chain-SLSA%20L3%20%7C%20Cosign%20%7C%20CycloneDX%20SBOM-0969da.svg)](#security--supply-chain-posture)
[![Rust SCA](https://img.shields.io/badge/Rust%20SCA-cargo--audit%20%26%20cargo--deny-1f883d.svg)](deny.toml)
[![Integrations](https://img.shields.io/badge/Integrations-25%20SOC%20%7C%2016%20OSINT%20%7C%205%20PAMs-6f42c1.svg)](#core-capabilities--integrations-matrix)
[![Engineering](https://img.shields.io/badge/Engineering-Solo%20Dev%20%2B%20AI--Assisted-8250df.svg)](#solo-developer--ai-assisted-engineering-transparency)
[![Paid-Tool Testers Welcome](https://img.shields.io/badge/Community-Paid--Tool%20Testers%20Welcome-bf8700.svg)](#contributing-with-access-to-paid--enterprise-tools)

**SOCLens v4.0** is an open-source (`AGPL-3.0-only`), **single-executable, zero-webserver native desktop workbench** for Security Operations teams. Built with **Rust**, **Tauri v2**, and **React 19**, it puts analysts in direct local-first control of **25 SOC platform connectors**, **16 passive OSINT feeds**, **5 PAM / Secret Managers**, **8 local or cloud LLM and Microsoft Enterprise Copilot providers**, **73 strictly read-only agent tools**, and a **Native Rust Sigma Studio** — with **zero listening network ports** and **zero SaaS middlemen**.

Run standalone on a single workstation with zero-config local **SQLite (WAL)**, or point a SOC team at a self-hosted **PostgreSQL (`LISTEN/NOTIFY`)** database for shared hunt channels, live typing presence, synchronized queue triage, Per-Tenant SOC Knowledge, and OCSF v1.3.0 forensic audit trails.

---

## Visual Tour

### Unified Security Queue & Closeout (`Alt+2`)
Triage alerts from **Splunk ES**, **SentinelOne**, **CrowdStrike**, **Recorded Future**, **ServiceNow**, **Jira Cloud**, **Check Point Harmony Email**, and more in a single queue with saved filter presets, synced platform notes, one-click escalation (**ServiceNow**, **xMatters**, **Slack**), and a right-hand Alert Inspector with contextual AI triage and closeout controls.

![SOCLens Unified Security Queue and Closeout](docs/screenshots/01_queue_closeout_dark.png)

### AI Threat Hunt (`Alt+1`)
Investigate alerts and IOCs across collaborative team channels, private hunt threads, and specialist `@persona` workspaces with full **Dual-Chat parity**, live reasoning traces, multi-source read-only tool calls across **73 allowlisted tools**, slash skills (`/ioc`, `/sigma`, `/spl`, `/learn`, and more), and streaming secret redaction.

![SOCLens AI Threat Hunt with Multi-Source Tool Traces](docs/screenshots/02_ai_threat_hunt_dark.png)

### Native Rust Sigma Studio (`Admin -> 2. Detections & Sigma`)
Author, load, and compile **Sigma YAML** rules completely offline in pure Rust (`yaml-rust2`) into **Splunk SPL**, **Splunk CIM `tstats`**, **Splunk ES `savedsearches.conf`**, and **SentinelOne Deep Visibility S1QL** — inside the desktop UI, via `/sigma` in chat, or via the built-in `soclens sigma` CLI.

![SOCLens Native Rust Sigma Studio](docs/screenshots/04_sigma_studio_dark.png)

### Per-Tenant SOC Institutional Knowledge Base (`Alt+6`)
Turn completed investigations into durable, prompt-injection-guarded team memory with **Per-Tenant KPI overview cards**, Frozen Prefix budget metering, factual and secret guard verification, approval workflows, and fail-closed cross-tenant retrieval isolation.

![SOCLens Per-Tenant SOC Institutional Knowledge Base](docs/screenshots/03_knowledge_base_dark.png)

### Admin Workbench — AI Policy & 73 Read-Only Tools (`Alt+4`)
Govern autonomous investigation depth, identical-call loop guards, background platform discovery toggles, individual read-only tool enablement across **14 tool groups**, database diagnostics, branding, and custom analyst personas from a 7-tab Admin Workbench.

![SOCLens Admin Workbench AI Policy and 73 Read-Only Tools](docs/screenshots/05_admin_workbench_dark.png)

### User Settings, Connector Health & PAM Vault (`Alt+3`)
Monitor live readiness across connectors from the **Connector Health Strip**, protect personal credentials with OS keyring + **Argon2id / HKDF-SHA512 / AES-256-GCM-SIV** local encryption, or hydrate memory-only `pam://` references directly from **HashiCorp Vault / OpenBao**, **1Password Connect**, **Bitwarden**, **Delinea Secret Server**, or **Akeyless**.

![SOCLens User Settings Connector Health Strip and PAM Mapping](docs/screenshots/06_settings_connectors_pam_dark.png)

### Expanded Forensic Logs & OCSF v1.3.0 Inspector (`Alt+5`)
Audit every AI tool execution, blocked SPL/KQL query, HTTP wire trace, UI action, and runtime event across 5 streams with automatic secret redaction and canonical **OCSF v1.3.0** (`Application Activity` / `API Activity`) inspection.

![SOCLens Expanded Forensic Logs with OCSF v1.3.0 Mapping](docs/screenshots/07_forensic_logs_dark.png)

### Modern Dark & Light Themes — 32 Built-In WCAG AA Palettes
SOCLens ships with **32 offline, WCAG AA contrast-verified themes** (26 dark, 6 light), including **26 modern dark/light themes** (such as **GitHub Light**, shown below) and **6 retro themes** (`Windows 98 Classic`, `Pip-Boy 3000`, `Green Phosphor CRT`, `Amber VT220 CRT`, `DOS / QBasic Blue`, and `Commodore 64`). See **[docs/DESKTOP_UI_GUIDE.md](docs/DESKTOP_UI_GUIDE.md)** for the complete desktop UI walkthrough, keyboard shortcuts, and the full theme gallery including retro theme screenshots.

![SOCLens GitHub Light Modern Theme on Unified Queue](docs/screenshots/08_theme_light_modern.png)

---

## Architecture & Zero-Webserver Model

SOCLens v4.0 compiles into a **single native desktop and CLI binary** (`soclens`) with **zero embedded HTTP servers and zero listening TCP ports**. All frontend assets are bundled inside the application via `tauri://localhost`, communicating exclusively with the Rust core over typed, in-memory Tauri v2 IPC. All external traffic is **strictly outbound HTTPS** through one centralized `reqwest` (`rustls-tls`) client builder — your chosen LLM never receives inbound network access to your SIEM, EDR, or secret vault.

```mermaid
flowchart LR
    subgraph DESKTOP["Analyst Workstation (Single Native Binary — 0 Listening Ports)"]
        UI["`6-View Native Desktop UI
React 19 + Tailwind + 32 Themes`"]
        CLI["`Built-in Clap v4 CLI
sigma · leak-check · doctor`"]
        IPC["`Tauri v2 Typed IPC
Least-Privilege Capabilities + Strict CSP`"]
        AI["`soclens-ai Orchestrator
73 Read-Only Tools · Redaction · Kill Switch`"]
        SIGMA["`soclens-sigma
Offline SPL · CIM tstats · ES · S1QL`"]
        SEC["`soclens-secrets
OS Keyring · Argon2id · AES-256-GCM-SIV`"]
        DB["`soclens-storage
Local SQLite WAL (16 Tables)`"]
    end

    subgraph STACK["Enterprise Security Stack (Outbound HTTPS Only)"]
        SOC["`25 SOC Platforms
SIEM · EDR · TI · ITSM · Email · Cloud · Comms`"]
        OSINT["`16 Passive OSINT Feeds
Private / RFC 1918 IPs Blocked`"]
        PAM["`5 PAM / Secret Managers
Vault · 1Password · Bitwarden · Delinea · Akeyless`"]
    end

    subgraph LLM["Analyst-Chosen AI (Outbound HTTPS Only)"]
        LOCAL["`Local Ollama
127.0.0.1:11434`"]
        CLOUD["`OpenAI · Anthropic · Gemini
4 Microsoft Enterprise Copilots`"]
    end

    subgraph TEAM["Optional Shared Team DB (TLS Required)"]
        PG["`Self-Hosted PostgreSQL
soclens_v4 · LISTEN/NOTIFY`"]
    end

    UI <--> IPC
    IPC <--> AI & SIGMA & SEC & DB
    CLI <--> SIGMA & DB
    AI -- "Read-Only HTTPS (rustls-tls)" --> SOC & OSINT
    SEC -- "Memory-Only pam:// Hydration" --> PAM
    AI -- "Redacted Context Only" --> LOCAL & CLOUD
    DB <--> PG
```

### 9-Crate Rust Workspace

| Crate / Package | Responsibility |
| :--- | :--- |
| **`crates/soclens-core`** | Domain models, analyst identity, timezones, IOC extraction/refanging, `StreamingSecretRedactor`, `leak_scanner`, 31 structured settings categories, and the 73-tool read-only catalog (strictly isolated from storage, connectors, AI, and HTTP). |
| **`crates/soclens-storage`** | `sqlx` (`tls-rustls`) local SQLite (WAL, `0600`/`0700`) and optional shared PostgreSQL (`soclens_v4` schema, `LISTEN/NOTIFY` on `soclens_events`, fail-closed TLS policy in `pg_tls.rs`, 16 tables, and automatic v3 migration sync). |
| **`crates/soclens-sigma`** | Pure-Rust Sigma YAML parser (`yaml-rust2`, zero `serde_yaml`), AST/modifiers, pipelines (`splunk_windows`, `splunk_windows_sysmon`, `splunk_cim`, `sentinelone_dv`), 4 output targets, 3 starter rules, folder scanning, and bulk export. |
| **`crates/soclens-secrets`** | OS keyring (`keyring`: macOS Keychain, Windows Credential Manager, Linux Secret Service), Argon2id + HKDF-SHA512 + AES-256-GCM-SIV vault v4, `zeroize`, atomic `0600`/`0700` I/O, and 5 PAM backends. |
| **`crates/soclens-connectors`** | Centralized hardened outbound `reqwest` (`rustls-tls`) builder, `HttpJsonTransport`/`MockJsonTransport`, 25 built-in SOC platforms, generic JSON + RFC-5322 `.eml` ingest, 16 passive OSINT feeds, secure event deep-links, and read-only SPL/KQL guards. |
| **`crates/soclens-ai`** | Streaming LLM & Microsoft Copilot orchestrator, Dual-Chat parity (`channel` & `queue`), 73 read-only tools with `ToolLoopGuard`, 10 slash skills, 6 default `@persona` handles, prompt-injection framing, `KillSwitchController`, and Per-Tenant SOC Knowledge learning. |
| **`crates/soclens-cli`** | Clap v4 CLI compiled directly into the `soclens` binary (`sigma convert`, `sigma export`, `leak-check`, `doctor`). |
| **`crates/soclens-arch-tests`** | Mechanical architecture, security fitness, and fuzz/property regression tests enforcing zero webservers, zero CDN URLs, `<= 1,100` LOC ceilings, zero `unsafe`, zero DOM sinks, zero invisible Unicode/BiDi, SHA-pinned CI workflows, RBAC/audit, and cryptographic invariants. |
| **`src-tauri` (`soclens-app`)** | Tauri v2 native desktop shell (binary `soclens`, `1440x900` window, minimize-to-tray, single-instance guard, native OS notifications, typed IPC commands, `--check-bootstrap [--live] [--sync]` diagnostic mode). |

---

## Core Capabilities & Integrations Matrix

### 25 Built-In SOC Platform Connectors (+ Generic JSON, `.eml` & Custom Providers)

| Category | Built-In Integrations | Highlights |
| :--- | :--- | :--- |
| **SIEM (5)** | **Splunk Core / Splunk ES**, **Microsoft Sentinel**, **Wazuh**, **Elastic Security**, **OpenSearch Security Analytics** | Allowlisted read-only SPL guard (`<= 8 KiB`, comment stripping, subsearch cap), read-only Log Analytics KQL guard, ES dynamic `reviewstatuses`, owner picker & deep-links, Kibana signal writeback, Wazuh Manager JWT + Indexer vulns. |
| **EDR / XDR (4)** | **SentinelOne**, **CrowdStrike Falcon**, **Microsoft Defender XDR**, **Palo Alto Cortex XDR** | Threat/incident ingestion, endpoint inventory, Deep Visibility S1QL, site-to-tenant mapping, closeout writeback, and analyst-confirmed containment actions. |
| **Threat Intelligence (3)** | **Recorded Future**, **MISP**, **OpenCTI** | Classic & playbook alerts, IOC/CVE risk enrichment, entity links, watchlists, MISP events/attributes/sightings (raw `Authorization` header), OpenCTI 6.x GraphQL observables/incidents/notes. |
| **ITSM & Case Management (3)** | **ServiceNow**, **Jira Cloud**, **DFIR-IRIS** | ServiceNow ITSM Incidents, CSM Cases, Service Catalog RITMs, SecOps SIR, CMDB CIs, live field hydration & one-click **Escalate to SNOW & Close**; Jira Cloud bounded `/rest/api/3/search/jql` + ADF v1; DFIR-IRIS v2/v2.4 escalation & IOC import. |
| **Email Security (3)** | **Check Point Harmony Email**, **KnowBe4 PhishER / KMSAT**, **Proofpoint TAP** | SPF/DKIM/DMARC evidence, quarantine/restore & PhishRIP (confirmation-gated), Proofpoint TAP v2 SIEM (`format=json`), plus local RFC-5322 `.eml` ingestion. |
| **Cloud, IAM, Edge, AppSec & Vuln (5)** | **Wiz**, **Tenable VM**, **Okta**, **Cloudflare**, **GitHub Security** | Wiz GraphQL `issuesV2`, Tenable CVSS/VPR workbenches, Okta System Log & session revocation, Cloudflare `firewallEventsAdaptive` & IP rules, GitHub Dependabot / Code Scanning / Secret Scanning. |
| **Comms & Incident Paging (2)** | **Everbridge xMatters**, **Slack** *(outbound Web API connector)* | xMatters `/api/xm/1/on-call` & Flow Designer paging; strictly outbound Slack HTTPS Web API (`xoxb-`) / webhook alert escalations & war rooms (zero inbound sockets). |

### 16 Passive OSINT Feeds (Private/RFC 1918 IPs Fail-Closed Blocked)

- **6 Zero-Key Feeds:** `shodan_internetdb` (Shodan InternetDB), `nvd_epss` (FIRST EPSS + NIST NVD 2.0, optional free key), `cisa_kev` (CISA KEV, 6h cache), `crt_sh` (Certificate Transparency), `rdap_bgp` (RIPEstat BGP/ASN/Prefix), `osv_dev` (Google OSV.dev).
- **6 Free-Key Feeds:** `virustotal` (VirusTotal v3), `abuseipdb` (AbuseIPDB v2), `greynoise` (GreyNoise v3 Community), `urlscan` (urlscan.io v1 passive), `alienvault_otx` (AlienVault OTX v1), `pulsedive` (Pulsedive v1).
- **4 `abuse.ch` Keyed Feeds (`abusech_auth_key`):** `threatfox`, `malwarebazaar`, `urlhaus`, `feodo_tracker` (5m cache).

### AI / LLM, Microsoft Copilot & 73 Read-Only Agent Tools

- **8 Providers:** **4 LLM providers** (`ollama` local `127.0.0.1:11434`, `openai` / OpenAI-compatible SSE, `anthropic` Claude SSE, `gemini` streaming + native tool loop) and **4 Microsoft Enterprise Copilot providers** (`m365_copilot`, `copilot_studio` Direct-to-Engine, `copilot_directline` v3, `security_copilot`) with Entra ID OAuth2 Device-Code flow.
- **73 Unique Allowlisted Read-Only Agent Tools:** 35 core tools (`local_db` [3], `watchlists_osint` [5], `sigma_native` [1], `splunk_search` [4], `recorded_future` [8], `sentinelone` [7], `splunk_es` [7]) + 38 Top-25 integration tools (`servicenow` [8], `xmatters` [5], `slack` [4], `siem_open` [5], `cti_ir` [5], `identity_edge` [4], `enterprise_xdr_cnapp` [7]). Mutating verbs are rejected by automated unit tests.
- **Dual-Chat Parity:** Hunt Channels (`scope_type = "channel"`) and Queue Triage Threads (`scope_type = "queue"`) share one orchestrator with live thinking/token/tool-trace/Sigma-card streaming, `StreamingSecretRedactor`, `ToolLoopGuard`, per-chat tool allowlist overrides, **10 slash skills** (`/ioc` [alias `/lookup`], `/sigma`, `/spl`, `/learn`, `/triage`, `/hunt`, `/report`, `/mitre`, `/decode`, `/help`), **6 default `@persona` handles** (`@soc-investigator`, `@tier1-triage`, `@threat-hunter`, `@cti-profiler`, `@spl-engineer`, `@payload-auditor`), drag-to-tile canvas, and Per-Tenant SOC Knowledge learning.

### Secrets, Cryptography & 5 PAM / Secret Managers

- **OS Keyring & Local Vault v4:** Integrates with macOS Keychain, Windows Credential Manager, and Linux Secret Service (`keyring` 3.6), failing closed with zero hardcoded fallback passphrases. Local encrypted vaults use **Argon2id** (default `128 MiB`, `t=4`, `p=4`), **HKDF-SHA512**, and **AES-256-GCM-SIV** (context-bound AAD), with `zeroize` on secret buffers and atomic `0600`/`0700` file/directory permissions.
- **5 PAM Backends & Memory-Only `pam://` Hydration:** **HashiCorp Vault / OpenBao**, **1Password Connect**, **Bitwarden** (local `bw serve`), **Delinea Secret Server**, and **Akeyless**. Admin settings can reference `pam://<secret_path>[#<field_key>]`, hydrated strictly into process memory and wiped on exit.

### Native Rust Sigma Studio & Built-In CLI

- Compile Sigma YAML offline into **Splunk SPL**, **Splunk CIM `tstats`**, **Splunk ES `savedsearches.conf`**, and **SentinelOne S1QL** using pipelines `splunk_windows`, `splunk_windows_sysmon`, `splunk_cim`, or `sentinelone_dv`.
- Built-in CLI subcommands compiled into the `soclens` executable:
  - `soclens sigma convert <FILE> [--pipeline <PIPELINE>] [--index <INDEX>] [--json]`
  - `soclens sigma export <INPUT_DIR> <OUTPUT_DIR> [--pipeline <PIPELINE>] [--split-by-index]`
  - `soclens leak-check [--staged] [--diff-range <RANGE>] [--repo <PATH>]`
  - `soclens doctor`
  - `soclens --check-bootstrap [--live] [--sync]`

---

## Security & Supply-Chain Posture

- **Tauri v2 Least Privilege & Strict CSP:** `src-tauri/capabilities/default.json` grants only `["core:default", "notification:default"]` (no shell, filesystem, or opener plugins). The webview enforces `default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; frame-src 'none'; connect-src ipc: http://ipc.localhost` with zero external CDN assets and `dragDropEnabled: false`.
- **AI Safety, Redaction & Kill Switch:** All outbound prompts, streaming/thinking chunks, tool outputs, errors, and forensic audit entries pass through `StreamingSecretRedactor`. External alerts and tool outputs are wrapped in explicit `<untrusted_*>` delimiters and scanned against 20 prompt-injection signatures. Queue triage threads enforce fail-closed tenant scope binding (`bind_queue_tenant_scope`), and the **Global AI Kill Switch** (Topbar toggle or Command Palette `Ctrl/Cmd+K`) cancels active runs and halts new AI requests immediately.
- **Hardened Transport & Storage TLS:** One centralized `reqwest` (`rustls-tls`) builder enforces TLS >= 1.2, `verify_ssl = true` by default, `redirect::Policy::none()`, corporate CA bundle & proxy wiring, bounded response reads, and origin-bound credentials. Non-loopback PostgreSQL connections require TLS (`verify-full`/`verify-ca`/`require`) and reject `disable`/`allow`/`prefer` fail-closed; plaintext DSNs are never written to `db_backend.json`.
- **Verifiable Supply Chain & Immutable Releases:** Every GitHub Action is pinned to a verified 40-character commit SHA and audited with `actionlint` and `zizmor`. Official releases run under `step-security/harden-runner` and publish a **CycloneDX SBOM** (`*.cdx.json`), `SHA256SUMS.txt`, keyless Sigstore **Cosign** bundles (`*.sigstore.json`), **SLSA Level 3** provenance (`*.intoto.jsonl`), and **GitHub Artifact Attestations** on immutable GitHub Releases. See **[SECURITY.md](SECURITY.md)** for full verification commands and Coordinated Vulnerability Disclosure instructions.

---

## Testing Status: End-to-End Tested vs. Not Yet Live-Tested

SOCLens is designed to be completely honest about what has been verified against live services versus what is currently verified only through pure-Rust in-memory contract mocks (`HttpJsonTransport` / `MockJsonTransport`). Default `cargo test --workspace` runs 100% offline and deterministically; live wire-protocol tests are opt-in (`#[ignore]`).

| Coverage Tier | Components & Integrations | Verification Method & Exact Status |
| :--- | :--- | :--- |
| **Live E2E Wire-Protocol Tested (10/10 PASS + Core)** | **Splunk Core** (`10.6.2` — Core SPL/REST/indexes/SPL guard **only**; *not* Splunk ES), **Wazuh** (`4.11.2`), **Elastic Security** (`8.17.0` + Kibana writeback), **OpenSearch Security Analytics** (`2.19.8`), **MISP** (`2.5.53`), **OpenCTI** (`6.5.10` GraphQL), **DFIR-IRIS** (`v2.4.25`), **HashiCorp Vault / OpenBao** (`2.2.2` KV v2), **RFC-5322 `.eml` Ingest** (Mailpit + Rspamd), **6 Zero-Key OSINT Feeds** (`shodan_internetdb`, `rdap_bgp`, `cisa_kev`, `nvd_epss`, `osv_dev`, `crt_sh` + 16-feed private-IP block), **Local SQLite (WAL)**, **Local Encrypted Vault v4** | Live wire-protocol E2E verified via `labs/e2e-free-soc/` Docker profiles (`live_e2e_phase0`, `live_e2e_docker_soc`, `live_e2e_pam`) and default workspace tests (`cargo test --workspace`). See [labs/e2e-free-soc/README.md](labs/e2e-free-soc/README.md). |
| **Contract/Mock Tested in CI + Opt-In Free Cloud `--ignored` Tests Ready** | **ServiceNow** *(ITSM Incident / CSM Case / RITM via free PDI)*, **Everbridge xMatters**, **Slack** *(outbound Web API)*, **Jira Cloud**, **Okta**, **Cloudflare**, **GitHub Security**, **Akeyless PAM**, **10 Keyed OSINT Feeds** (`virustotal`, `abuseipdb`, `greynoise`, `urlscan`, `alienvault_otx`, `pulsedive`, `threatfox`, `malwarebazaar`, `urlhaus`, `feodo_tracker`) | Covered in CI by pure-Rust in-memory contract/fixture mocks (`*_connectors_tests.rs`, `osint_live_contract_tests.rs`). Opt-in `--ignored` live smoke tests (`live_e2e_cloud_byol`, `live_e2e_pam`, `live_e2e_phase0`) are implemented and cleanly skip (`14/14`) when credentials are unset. |
| **Paid / Enterprise — Contract/Mock Tested ONLY + Opt-In BYOL `--ignored` Ready (Not Yet Live-Tested)** | **CrowdStrike Falcon**, **Microsoft Defender XDR**, **Microsoft Sentinel**, **Palo Alto Cortex XDR**, **Wiz**, **Tenable VM**, **Proofpoint TAP** | Verified **only** via pure-Rust in-memory contract & negative security mocks. Opt-in BYOL smoke tests exist in `crates/soclens-connectors/tests/live_e2e_cloud_byol.rs`, but have **not yet been live-tested against a paid enterprise tenant**. |
| **Paid / Enterprise & Team Backends — Contract/Unit Mocks ONLY (No Dedicated Live CI Target Yet)** | **Splunk Enterprise Security (ES)** *(notables/RBA/owner/writeback)*, **SentinelOne**, **Recorded Future**, **Check Point Harmony Email**, **KnowBe4 PhishER / KMSAT**, **ServiceNow SecOps SIR (`sn_si_incident`)**, **1Password Connect**, **Bitwarden (`bw serve`)**, **Delinea Secret Server**, **Shared PostgreSQL (`LISTEN/NOTIFY`)**, **All 8 AI / LLM & Microsoft Copilot Providers** (`ollama`, `openai`, `anthropic`, `gemini`, `m365_copilot`, `copilot_studio`, `copilot_directline`, `security_copilot`) | Verified **only** via pure-Rust unit, trait-mock, TLS-policy (`pg_tls`), and security/redaction tests (`crates/soclens-connectors/tests/`, `crates/soclens-ai/tests/`, `crates/soclens-storage/tests/`, `crates/soclens-secrets/`). Connectors can be smoke-checked live via the desktop app or `./target/release/soclens --check-bootstrap --live --sync`. |

---

## Installation & Quick Start

### Option 1: Prebuilt Native Installers (GitHub Releases)

Download the native installer for your operating system from **[GitHub Releases](https://github.com/justsean9/soclens/releases)**:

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

# Launch the native desktop workbench
./target/release/soclens

# Or run built-in CLI commands from the same binary
./target/release/soclens sigma --help
./target/release/soclens doctor
./target/release/soclens leak-check
```

### Option 3: Local Docker Free-SOC E2E Lab

Spin up `127.0.0.1`-only self-hosted Docker profiles (**OpenBao**, **Mailpit + Rspamd**, **OpenSearch Security Analytics**, **Elastic Security**, **Wazuh**, **DFIR-IRIS**, **MISP**, **OpenCTI**, and **Splunk Core**) to exercise live wire-protocol integrations with zero SaaS accounts:

```bash
cp labs/e2e-free-soc/.env.example labs/e2e-free-soc/.env
chmod 0600 labs/e2e-free-soc/.env
# Edit labs/e2e-free-soc/.env to replace placeholder tokens (never commit .env)

# Example: start one profile at a time, run its live test, then tear down
set -a && source labs/e2e-free-soc/.env && set +a
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile openbao up -d
cargo test -p soclens-secrets --test live_e2e_pam -- --ignored --nocapture
docker compose -f labs/e2e-free-soc/docker-compose.yml --profile openbao down -v
```

See **[labs/e2e-free-soc/README.md](labs/e2e-free-soc/README.md)** and **[docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md](docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md)** for full profile matrices, RAM requirements, and all 46 integration setup guides.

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
cargo run -p soclens-cli -- leak-check
cargo audit
cargo deny check
gitleaks detect --no-banner --redact
actionlint && zizmor .github/workflows
```

---

## Contributing With Access to Paid / Enterprise Tools

If you are a security analyst, detection engineer, or SOC architect with access to a **non-production or sandbox tenant** for commercial tools — such as **CrowdStrike Falcon**, **Microsoft Defender XDR**, **Microsoft Sentinel**, **Palo Alto Cortex XDR**, **Wiz**, **Tenable VM**, **Proofpoint TAP**, **Splunk ES**, **SentinelOne**, **Recorded Future**, **Check Point Harmony Email**, **KnowBe4 PhishER / KMSAT**, **ServiceNow SecOps SIR**, commercial **Jira / PAM** instances, or **Microsoft Enterprise Copilot** — your real-world testing is one of the highest-impact ways to harden SOCLens.

### Running Opt-In Live Smoke Tests Against a Sandbox Tenant

All live tests are `#[ignore]` by default and cleanly skip when environment variables are unset. Use read-only or least-privilege sandbox credentials:

```bash
# 1. Cloud Free & Commercial BYOL connectors (14 tests; filter by connector name)
# Filters: crowdstrike, ms_defender_xdr, ms_sentinel, cortex_xdr, wiz, tenable_vm,
#          proofpoint_tap, servicenow, xmatters, slack, jira_cloud, okta, cloudflare, github_security
cargo test -p soclens-connectors --test live_e2e_cloud_byol crowdstrike -- --ignored --nocapture

# 2. PAM backends (OpenBao / HashiCorp Vault & Akeyless)
cargo test -p soclens-secrets --test live_e2e_pam -- --ignored --nocapture

# 3. Passive OSINT feeds (6 zero-key + optional keyed feeds)
cargo test -p soclens-connectors --test live_e2e_phase0 live_e2e_osint -- --ignored --nocapture

# 4. Desktop app live connector bootstrap check (incl. Splunk ES, SentinelOne, Recorded Future, etc.)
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

### Reporting Quirks & Submitting Sanitized Fixtures Safely

1. **Always test against a non-production / sandbox tenant** using minimum required permissions.
2. **Sanitize every payload before sharing:** Replace all real tenant IDs, org/customer domains, internal hostnames, IPs, emails, and API tokens with RFC 2606 domains (`.example`, `.example.com`) and RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
3. **Run the built-in anti-leak scanner** before committing fixtures or pasting logs into an issue/PR:
   ```bash
   cargo run -p soclens-cli -- leak-check
   gitleaks detect --no-banner --redact
   ```
4. **Open a [GitHub Issue](https://github.com/justsean9/soclens/issues) or Pull Request** noting the platform version/SKU, endpoint pagination or auth quirk, redacted response shape, or updated pure-Rust mock fixture in `crates/soclens-connectors/tests/`.

---

## Solo Developer & AI-Assisted Engineering Transparency

SOCLens is designed, built, and maintained by a **solo developer (`justsean9`)** working extensively with **AI coding tools**. Being upfront about that matters for two reasons:

1. **Why community validation on commercial stacks matters:** No solo open-source developer has enterprise licenses to 15+ commercial SIEM, EDR, CNAPP, email security, and PAM platforms simultaneously. Connectors for paid-only enterprise stacks are built carefully against vendor API specifications and tested via pure-Rust contract mocks, so hands-on verification from defenders with real sandbox tenants is genuinely essential to catch API version drift, SKU gating, and tenant-specific field quirks.
2. **How quality and security are enforced mechanically:** Rather than trusting AI-generated code by inspection alone, SOCLens pairs AI-assisted engineering with strict, deterministic guardrails:
   - **Compile-Time & Static Safety:** Pure Rust (`clippy --workspace --all-targets -- -D warnings`, zero `unsafe` blocks) and strict TypeScript checking.
   - **Automated Architecture & Security Fitness Suite (`crates/soclens-arch-tests`):** Mechanical tests verifying zero webservers/`TcpListener`, zero UI CDN URLs, zero DOM sinks, module LOC ceilings, Tauri least-privilege capabilities/CSP, RBAC + forensic audit coverage on privileged IPC commands, hardened outbound HTTP, zero hardcoded fallback keys, strong Argon2id/zeroize settings, zero invisible Unicode/BiDi, and Sigma/SPL/redaction fuzz regressions.
   - **Negative Security & Pure-Rust Contract Tests:** Tests explicitly proving fail-closed rejection on destructive SPL/KQL queries, private-IP OSINT egress, TLS downgrades, path traversal, and secret leakage.
   - **Fresh-Context Adversarial Reviews:** Clean-context security reviews run before merging security-sensitive changes.
   - **Continuous Supply-Chain Gates:** CodeQL (`rust`, `javascript-typescript`, `actions`), `cargo audit`, `cargo deny`, `osv-scanner`, `npm audit`, `soclens leak-check`, `gitleaks`, `actionlint`, `zizmor`, OpenSSF Scorecard, and cryptographically signed SLSA Level 3 / Cosign / CycloneDX SBOM releases.

---

## Documentation

Browse the complete documentation hub in **[docs/README.md](docs/README.md)**:

- **[Desktop UI, Shortcuts & Theme Guide](docs/DESKTOP_UI_GUIDE.md)** — Full walkthrough of all 6 native desktop views (`Alt+1`–`Alt+6`), Sigma Studio, Settings/PAM, keyboard shortcuts, and all 32 WCAG AA themes (including 6 retro themes)
- **[Solo-Developer Free Accounts, Trials & Live E2E Guide](docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md)** — Verified setup, rate limits, and live smoke-test matrix across all 25 SOC platforms, 16 OSINT feeds, and 5 PAM backends
- **[Free Self-Hosted Local Docker E2E SOC Labs](labs/e2e-free-soc/README.md)** — Loopback-only Compose profiles and live Cargo E2E commands
- **[SECURITY.md](SECURITY.md)** — Coordinated Vulnerability Disclosure, v4.0 security architecture, and official release verification commands
- **[CONTRIBUTING.md](CONTRIBUTING.md)** & **[CHANGELOG.md](CHANGELOG.md)** — Contributor workflow and versioned release notes

---

## Vendor Non-Affiliation Disclaimer

**SOCLens is an independent software project.** It is **not affiliated with, endorsed by, sponsored by, or officially connected to** any third-party vendor or trademark holder integrated with or referenced by this software — including, without limitation, **Splunk / Cisco**, **SentinelOne**, **Recorded Future / Mastercard**, **CrowdStrike**, **Microsoft**, **Palo Alto Networks**, **Wiz**, **Tenable**, **Check Point / Avanan**, **KnowBe4**, **Proofpoint**, **ServiceNow**, **Atlassian / Jira**, **Everbridge / xMatters**, **Slack / Salesforce**, **Elastic**, **OpenSearch**, **Wazuh**, **MISP**, **OpenCTI / Filigran**, **DFIR-IRIS**, **Okta**, **Cloudflare**, **GitHub**, **OpenAI**, **Google**, **Anthropic**, **Ollama**, **HashiCorp**, **OpenBao**, **1Password**, **Bitwarden**, **Delinea / Thycotic**, **Akeyless**, **VirusTotal**, **Shodan**, **GreyNoise**, **AbuseIPDB**, **AlienVault / LevelBlue**, **Pulsedive**, **urlscan.io**, or **abuse.ch**. All product names, logos, APIs, and trademarks are the property of their respective owners and are used solely to identify technical interoperability.

---

## Contributing, Security & License

- **Bug Reports, Connector Quirks & Feature Requests:** Open an issue on [GitHub Issues](https://github.com/justsean9/soclens/issues).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
- **Security:** Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- **Copyright & License:** Copyright © 2026 Sean (`justsean9`). Licensed under the **[GNU Affero General Public License v3.0 (`AGPL-3.0-only`)](LICENSE)** — see **[NOTICE](NOTICE)** for copyright and vendor non-affiliation notices.
