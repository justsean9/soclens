# SOCLens (`soclens`)

### Decentralized Agentic SOC Workbench — Open-Source-Driven Control Over Enterprise Security Software

[![Release](https://img.shields.io/github/v/release/justsean9/soclens)](https://github.com/justsean9/soclens/releases)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![Checked with mypy](https://img.shields.io/badge/mypy-checked-blue.svg)](https://mypy-lang.org/)
[![Last Commit](https://img.shields.io/github/last-commit/justsean9/soclens)](https://github.com/justsean9/soclens/commits/main)

[![CodeQL](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/codeql.yml?branch=main&label=CodeQL&logo=github)](https://github.com/justsean9/soclens/actions/workflows/codeql.yml)
[![CodeQL Alerts](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/justsean9/soclens/badges/codeql-alerts.json)](https://github.com/justsean9/soclens/tree/badges)
[![CodeQL Languages](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/justsean9/soclens/badges/codeql-coverage.json)](https://github.com/justsean9/soclens/actions/workflows/codeql.yml)
[![Dependabot](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/justsean9/soclens/badges/dependabot-updates.json)](https://github.com/justsean9/soclens/pulls?q=is%3Apr+author%3Aapp%2Fdependabot)
[![Dependabot Alerts](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/justsean9/soclens/badges/dependabot-alerts.json)](https://github.com/justsean9/soclens/tree/badges)
[![Leak Guard](https://img.shields.io/github/actions/workflow/status/justsean9/soclens/leak-guard.yml?branch=main&label=Leak%20Guard&logo=github)](https://github.com/justsean9/soclens/actions/workflows/leak-guard.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/justsean9/soclens/badge)](https://scorecard.dev/viewer/?uri=github.com/justsean9/soclens)

**SOCLens** is a local-first, **decentralized agentic SOC workbench** (standalone 6-view Web UI + full-featured CLI) that puts security analysts and defenders directly in control of enterprise security software — **Splunk & Splunk Enterprise Security**, **SentinelOne**, **Recorded Future**, **pluggable custom SIEM/EDR connectors**, **16 built-in passive OSINT feeds**, **5 PAM/Secret Managers**, and **8 local or cloud LLM / Anthropic / Microsoft Copilot providers** — without SaaS middlemen, cloud vendor lock-in, or giving external AI inbound access to internal tools.

Run solo on a single workstation with zero-config SQLite, or connect a team of workstations peer-to-peer over a self-hosted PostgreSQL/MySQL database for live collaborative AI triage, shared institutional SOC memory, and OCSF-mapped forensic audit logs.

---

## Visual Tour

### Unified Security Queue & Closeout (`Alt+2`)
Triage **Splunk ES**, **SentinelOne**, and **Recorded Future** alerts in one OCSF-normalized queue with tenant rollups, auto-hydrated notes, personal-token closeout, and shared contextual AI triage chats.

![SOCLens Unified Security Queue & Closeout](docs/screenshots/01_queue_closeout_dark.png)

### Free-Form AI Threat Hunt (`Alt+1`)
Run strictly read-only, multi-source threat hunts across local alert history, Splunk, SentinelOne, Recorded Future, and 16 passive OSINT feeds with a live **Knowledge & Tenants** sidebar overview, full tool-call visibility, Raw I/O inspection, and team-shareable threads.

![SOCLens AI Threat Hunt](docs/screenshots/02_ai_threat_hunt_dark.png)

### Per-Tenant SOC Knowledge Base & Environment Map (`Alt+6`)
Build durable, prompt-injection-guarded institutional memory with **Per-Tenant Knowledge Overview** KPIs and interactive tenant filter cards, pure factual synthesis, strict cross-tenant AI retrieval isolation, one-click **Map All to Tenants**, **Tab 5: Env Map (Splunk, S1 & Tenants)**, Admin-locked self-learning/scan controls, and cooperative Global AI Kill Switch (`F12`) abort.

![SOCLens Per-Tenant Knowledge Base & Environment Map](docs/screenshots/03_knowledge_base_dark.png)

### 32 WCAG AA Themes — Including 6 Retro Themes!
SOCLens ships with 26 modern dark/light themes plus **6 retro themes** (`Windows 98 Classic`, `Pip-Boy 3000`, `Green Phosphor CRT`, `Amber VT220 CRT`, `DOS / QBasic Blue`, and `Commodore 64`). Here is the Unified Queue in **Windows 98 Classic** — see **[docs/WEB_UI_GUIDE.md](docs/WEB_UI_GUIDE.md)** for all 6 views and the Pip-Boy 3000 showcase:

![SOCLens Windows 98 Classic Retro Theme](docs/screenshots/07_retro_win98.png)

---

## Why a Decentralized Agentic SOC?

Most AI-powered SOC platforms force you to ship SIEM credentials, EDR tokens, and sensitive telemetry into a centralized vendor cloud. SOCLens takes the opposite approach:

- **Inverted Client-Side Agentic Relay:** Your workstation executes all **32 strictly read-only tools** locally over outbound HTTPS and sends only curated context to your chosen LLM (air-gapped Ollama, OpenAI-compatible, Gemini, or Microsoft Copilot). Cloud AI **never** gets inbound network access to your SIEM or EDR.
- **Fail-Closed Read-Only Guardrails & `KILL AI`:** Every mutating/remediation API is excluded from the AI tool registry, a deterministic SPL lexer blocks destructive Splunk commands (`| delete`, `| outputlookup`, etc.), and a persistent **Global AI Kill Switch (`F12`)** halts AI runs instantaneously.
- **Zero SaaS Backend — Optional Peer-to-Peer PostgreSQL Sync:** Run completely standalone on embedded SQLite (WAL + FTS5), or point multiple workstations at a self-hosted PostgreSQL (`pg8000`) or MySQL (`PyMySQL`) database for distributed 15-minute polling leases, real-time cross-workstation AI streaming/presence, and shared SOC Knowledge Base memory.
- **Lightweight Local Runtime (Zero-Node / Zero-Electron):** Pure Python 3.12+ Starlette/Uvicorn server bound to `127.0.0.1` with a 256-bit session token, zero-CDN offline HTML/CSS/JS frontend, and native desktop wrappers (`WKWebView` / `WebKitGTK` / Edge & Chrome `--app`) — no Electron, no Node.js, no Qt, and no resident OS daemons.
- **Sovereign Credential & Secret Security:** Per-user **AES-256-GCM** encrypted `settings.json` (OS keystore auto-unlock or Scrypt Master Passphrase), **5 zero-dependency PAM/Secret Managers** (HashiCorp Vault, 1Password Connect, Bitwarden, Delinea Secret Server, Akeyless), and strict **Dual-Scope Credentials** (global tokens for cluster sync; personal tokens with zero fallback for analyst actions).
- **True Air-Gapped Portability:** Publishes verified multi-platform offline ZIP bundles (Python 3.12–3.14 on Windows x64, Linux x64, and macOS ARM64) with one-command offline installers and a reproducible `uv.lock`-pinned `wheelhouse/` builder (`scripts/build_wheelhouse.py`).

---

## Architecture at a Glance

```mermaid
flowchart LR
    subgraph WS["Analyst Workstation (127.0.0.1 — Zero-EXE Python 3.12+)"]
        UI["6-View Web UI\n32 Themes • Live SSE"]
        CLI["14-Command CLI\nsoclens"]
        AI["SocAgentOrchestrator\n32 Read-Only Tools • SPL Lexer • KILL AI"]
        KB["AI-First SOC Knowledge\nFTS5 • FP Baselines • Revisions"]
        SEC["AES-256-GCM Settings\n+ 5 PAM Secret Stores"]
    end

    subgraph STACK["Enterprise Security Stack (Outbound Only)"]
        SPL["Splunk Core & Splunk ES"]
        S1["SentinelOne EDR"]
        RF["Recorded Future (22+ APIs)"]
        OSINT["16 Passive OSINT Feeds"]
        PAM["Vault / 1Password / Bitwarden\nDelinea / Akeyless"]
    end

    subgraph LLM["Analyst-Chosen LLM (Outbound Only)"]
        LOC["Local Ollama / OpenAI-Compat"]
        CLD["Gemini / M365 Copilot /\nCopilot Studio / Security Copilot"]
    end

    subgraph TEAM["Optional Self-Hosted Peer DB"]
        PG["PostgreSQL / MySQL\nShared Queue • Live Chats • Leases"]
    end

    UI <--> AI
    CLI <--> AI
    AI <--> KB
    AI -- "Read-Only HTTPS" --> SPL & S1 & RF & OSINT
    SEC -- "In-Memory Hydration" --> PAM
    AI -- "Curated Context\n(Zero Inbound Access)" --> LOC & CLD
    WS <--> PG
```

---

## Core Capabilities

| Area | Highlights | Deep-Dive Guide |
|---|---|---|
| **6-View Standalone Web UI** | AI Threat Hunt (`Alt+1`), Unified Queue & Closeout (`Alt+2`), User Settings (`Alt+3`), 7-tab Admin Workbench (`Alt+4`), Expanded OCSF Forensic Logs (`Alt+5`), Knowledge Base (`Alt+6`), Command Palette (`Cmd+K`), Vim triage hotkeys (`?`), plus 32 WCAG AA themes | [docs/WEB_UI_GUIDE.md](docs/WEB_UI_GUIDE.md) |
| **Read-Only Agentic AI & Knowledge** | 32+ fail-closed read-only tools, deterministic SPL lexer, Dual-Chat feature parity, 8 pluggable LLM/Anthropic/Copilot providers, Global AI Kill Switch, AI-distilled takeaways, and configurable tenant detection | [docs/AGENTIC_AI_AND_KNOWLEDGE.md](docs/AGENTIC_AI_AND_KNOWLEDGE.md) |
| **Pluggable Connectors & AI SDK** | Drop-in `BaseSecurityConnector` & `BaseAIProvider` plugin registries (`soclens.connectors` / `soclens.ai_providers` entry points) to integrate any SIEM, EDR, SOAR, or LLM | [docs/EXTENDING_CONNECTORS_AND_AI.md](docs/EXTENDING_CONNECTORS_AND_AI.md) |
| **Unified Threat Research & OSINT** | Single-pane dossiers combining Recorded Future (22+ API families) with **16 built-in passive OSINT modules (18 live feeds — 13 zero-key + 3 optional free-key)** and automatic domain → IP chaining | [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) |
| **Security, Encryption & PAM** | AES-256-GCM encrypted profiles (`os_keystore` + Scrypt `N=65536` `passphrase`), 5 zero-dependency PAM/Secret Managers, `soclens doctor` health checks, dual-scope credentials, and automated anti-leak guardrails | [docs/CONFIGURATION_AND_SECURITY.md](docs/CONFIGURATION_AND_SECURITY.md) |
| **Offline Bundles & Mock Lab** | Pre-built air-gapped ZIP bundles (`wheelhouse/` for Python 3.12–3.14), one-command Linux PostgreSQL + pseudonymized Mock RF/S1 API Lab (`./scripts/launch_postgres_mock_lab.sh`) | [docs/DEPLOYMENT_AND_OFFLINE.md](docs/DEPLOYMENT_AND_OFFLINE.md) |

---

## Quick Start

### Option 1: Air-Gapped / Offline Release Bundle (Zero Internet)

Download the pre-packaged archive for your OS from [GitHub Releases](https://github.com/justsean9/soclens/releases):

#### Option A: Portable Device Apps & Always-On Scanner Container (No Python Required)

Download the portable app package for your device, extract/install, and launch directly:

```powershell
# Windows x64 (--onedir portable ZIP — extract and launch SOCLens.exe)
Expand-Archive .\soclens-v3.1.0-app-win_amd64.zip -DestinationPath .\soclens-app
.\soclens-app\SOCLens\SOCLens.exe
.\soclens-app\SOCLens\SOCLens.exe --help

# Verify Authenticode signature on SignPath-signed Windows releases:
Get-AuthenticodeSignature .\soclens-app\SOCLens\SOCLens.exe
```
```bash
# Linux x64: mark executable and launch directly (zero extraction / no _internal folder)
chmod +x soclens-v3.1.0-app-linux_x86_64
./soclens-v3.1.0-app-linux_x86_64
./soclens-v3.1.0-app-linux_x86_64 --help
```
```bash
# macOS Apple Silicon: prebuilt .dmg is temporarily disabled in CI;
# install from soclens-v3.1.0-offline-macosx_arm64.zip (Option B below) or build locally with:
# python3 scripts/build_device_apps.py
```
```bash
# Always-on headless background scanner container (Postgres sync, polling leases, env discovery)
docker run -d --name soclens-scanner \
  -e SOCLENS_DB_DSN="postgresql://user:pass@postgres-host:5432/soclens" \
  -v soclens-data:/data \
  ghcr.io/justsean9/soclens:v3.1.0
```

#### Option B: Air-Gapped Offline Source Bundles (Python 3.12–3.14 Route)

Can also be built locally with `python scripts/build_release_bundles.py`:
```powershell
# Windows PowerShell (5.1, 7+, or pwsh)
Expand-Archive .\soclens-v3.1.0-offline-win_amd64.zip -DestinationPath .\soclens
cd .\soclens
.\install_offline.ps1 -LaunchWeb

# Subsequent launches:
.\soclens.ps1 web
```

```bash
# Linux / macOS
unzip soclens-v3.1.0-offline-linux_x86_64.zip -d soclens
cd soclens
./install_offline.sh --launch-web
```

### Option 2: Install from Source (Python 3.12+)

```bash
# Online install from source:
pip install -e .

# Or build the offline wheelhouse from uv.lock first, then install offline:
python3 scripts/build_wheelhouse.py
pip install --no-index --find-links wheelhouse -e .

# Run pre-flight diagnostics and launch the standalone Web UI:
soclens doctor
soclens web --dry-run --admin
```

### Option 3: Try Locally with the Pseudonymized PostgreSQL + Mock API Lab (Linux)

Spin up an isolated local PostgreSQL-backed SOCLens instance with DB-derived, strictly pseudonymized Recorded Future and SentinelOne mock HTTP API endpoints in one command:

```bash
./scripts/launch_postgres_mock_lab.sh
```

---

## Documentation Index

Browse the complete documentation hub in **[docs/README.md](docs/README.md)**:

- **[Architecture & Decentralized Design](docs/ARCHITECTURE.md)** — Inverted relay, peer PostgreSQL sync, dual-scope credentials, 23-table schema, module map
- **[Web UI & Theme Guide](docs/WEB_UI_GUIDE.md)** — All 6 views, keyboard shortcuts, and 32 WCAG AA themes (including Windows 98 & Pip-Boy 3000)
- **[Agentic AI & SOC Knowledge Base](docs/AGENTIC_AI_AND_KNOWLEDGE.md)** — 32 read-only tools, 7 LLM/Copilot providers, Dual-Chat parity, AI-first self-learning
- **[CLI Reference](docs/CLI_REFERENCE.md)** — CLI subcommands, 16 passive OSINT feeds, Splunk/S1/RF operations, Watchlists & Brand Sync
- **[Configuration, Encryption & Security](docs/CONFIGURATION_AND_SECURITY.md)** — AES-256-GCM encryption, 5 PAM/Secret Managers, corporate SSL proxies, anti-leak guardrails
- **[Deployment, Air-Gapped & Offline Bundles](docs/DEPLOYMENT_AND_OFFLINE.md)** — Offline installers, reproducible `wheelhouse/`, custom bundles, multi-analyst PostgreSQL
- **[Extending Connectors & AI Providers](docs/EXTENDING_CONNECTORS_AND_AI.md)** — Step-by-step SDK guide for adding new EDR/SIEM connectors and LLM providers
- **[Microsoft Copilot Integration Guide](docs/MICROSOFT_COPILOT_GUIDE.md)** — Token-first M365 Copilot, Copilot Studio, and Security Copilot setup (zero Entra ID App Registration)
- **[Recorded Future API Reference](docs/RF_API_REVIEW.md)** — Full Recorded Future endpoint coverage and ProxySG notes
- **[PostgreSQL Mock Lab & Dev Splunk ES Guide](docs/POSTGRES_MOCK_LAB_AND_SPLUNK_DEV.md)** — Local lab launcher and Dev Splunk ES setup
- **[Brand Sync Automation Templates](scripts/README_AUTOMATION.md)** — Windows Task Scheduler and Linux `systemd` timer templates

---

## Vendor Non-Affiliation Disclaimer

**SOCLens is an independent software project.** It is **not affiliated with, endorsed by, sponsored by, or officially connected to** any third-party vendor or trademark holder integrated with or referenced by this software — including, without limitation, **Splunk / Cisco**, **SentinelOne**, **Recorded Future / Mastercard**, **Microsoft**, **OpenAI**, **Google**, **Anthropic**, **Ollama**, **HashiCorp**, **1Password**, **Bitwarden**, **Delinea / Thycotic**, **Akeyless**, **VirusTotal**, **Shodan**, **GreyNoise**, **AbuseIPDB**, **AlienVault / LevelBlue**, or **abuse.ch**. All product names, logos, APIs, and trademarks are the property of their respective owners and are used solely to identify interoperability.

---

## Contributing, Security & License

- **Bug Reports & Feature Requests:** Open an issue on [GitHub Issues](https://github.com/justsean9/soclens/issues) (public tracker and searchable archive for bug reports and feature requests).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
- **Security:** Report vulnerabilities or credential/leak concerns via [SECURITY.md](SECURITY.md).
- **Copyright & License:** Copyright © 2026 Sean (`justsean9`). Licensed under the **[GNU Affero General Public License v3.0 (`AGPL-3.0-only`)](LICENSE)** — see **[NOTICE](NOTICE)** for copyright and third-party vendor non-affiliation notices. Any modified versions distributed or hosted over a network must remain open source under the same AGPL-3.0 license.
