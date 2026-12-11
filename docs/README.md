# SOCLens Documentation Hub

Welcome to the **SOCLens** documentation. **SOCLens v4.0** is an open-source (`AGPL-3.0-only`), **single-executable, zero-webserver native desktop SOC workbench** built with **Rust**, **Tauri v2**, and **React 19** — giving analysts local-first control over **25 SOC platform connectors**, **16 passive OSINT feeds**, **5 PAM / Secret Managers**, **8 local or cloud LLM & Microsoft Enterprise Copilot providers**, **73 read-only agent tools**, and a **Native Rust Sigma Studio** over local **SQLite (WAL)** or optional shared **PostgreSQL (`LISTEN/NOTIFY`)**.

---

## Core v4.0 Guides

| Guide | Audience | What You'll Learn |
| :--- | :--- | :--- |
| **[Desktop UI, Shortcuts & Theme Guide](DESKTOP_UI_GUIDE.md)** | SOC Analysts, Threat Hunters, Admins | Full visual walkthrough of all 6 native desktop views (`Alt+1`–`Alt+6`), Unified Queue & Closeout, AI Threat Hunt with Dual-Chat parity, Native Rust Sigma Studio, Per-Tenant Knowledge Base, 7-tab Admin Workbench, Settings & PAM Hydration, OCSF v1.3.0 Forensic Logs, keyboard shortcuts, and all 32 WCAG AA themes (including 6 retro themes). |
| **[Solo-Developer Free Accounts, Trials & Live E2E Guide](SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md)** | Solo Developers, Contributors, Security Engineers | Verified (2025–2026) setup, licensing tiers, rate limits, Docker lab commands, and live E2E smoke-test instructions covering all 25 SOC platforms, 16 passive OSINT feeds, and 5 PAM backends (46 integrations total). |
| **[Free Self-Hosted Local Docker E2E SOC Labs](../labs/e2e-free-soc/README.md)** | Contributors, Connector Testers | Loopback-only (`127.0.0.1`) Docker Compose profiles for OpenBao, Mailpit + Rspamd, OpenSearch Security Analytics, Elastic Security, Wazuh, DFIR-IRIS, MISP, OpenCTI, and Splunk Core, plus exact `cargo test ... --ignored` wire-protocol commands. |
| **[Local BYO-LLM Dev Setup (`hermes proxy` / Google AI Ultra)](LOCAL_BYO_LLM_HERMES_PROXY.md)** | Solo Developers, Contributors, AI Testers | Opt-in loopback OpenAI-compatible proxy setup (`http://127.0.0.1:8645/v1`), Desktop UI isolated dev profile config, advertised Gemini models & 90s timeout tuning, opt-in live E2E test commands, non-ZDR synthetic-data governance, 7-day grant re-auth, and `NO_PROXY` hygiene. |

---

## Project Policies & Release History

- **[Main README](../README.md)** — Flagship overview, visual tour, 9-crate Rust architecture diagram, integrations matrix, honest live vs. mock testing status, paid-tool contributor guide, and quick start
- **[CHANGELOG.md](../CHANGELOG.md)** — Versioned release notes
- **[SECURITY.md](../SECURITY.md)** — Coordinated Vulnerability Disclosure (GitHub PVR), v4.0 desktop security architecture, and SLSA / Cosign / CycloneDX SBOM release verification commands
- **[CONTRIBUTING.md](../CONTRIBUTING.md)** — Contributor workflow and anti-leak checks
- **[Legacy SOC Repositories Consolidation & Archival Plan](legacy-audit/README.md)** — Master migration matrix, archival README notices, and cutover checklist for the 7 legacy SOC repositories
- **[LICENSE](../LICENSE)** — GNU Affero General Public License v3.0 (`AGPL-3.0-only`)
- **[NOTICE](../NOTICE)** — Copyright, AGPL-3.0 summary & vendor non-affiliation notice

---

## Legacy v3.x Reference Guides (v4.0 Refresh Pending)

> **Note:** The following deep-dive documents were authored for the **v3.x Python / Starlette / SQLAlchemy** architecture (`soclens web`, `pip`, etc.) and have **not yet been rewritten for the v4.0 Rust + Tauri v2 desktop architecture**. They remain here for historical API reference and design context while their v4.0 replacements are prepared. For authoritative v4.0 architecture, security invariants, connectors, and E2E setup, consult **[README.md](../README.md)**, **[DESKTOP_UI_GUIDE.md](DESKTOP_UI_GUIDE.md)**, **[SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md](SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md)**, and **[SECURITY.md](../SECURITY.md)**.

| Legacy Document | Original Topic (v3.x) |
| :--- | :--- |
| **[ARCHITECTURE.md](ARCHITECTURE.md)** | Legacy v3.x decentralized design, Starlette/Uvicorn runtime, and SQLAlchemy storage notes |
| **[AGENTIC_AI_AND_KNOWLEDGE.md](AGENTIC_AI_AND_KNOWLEDGE.md)** | Legacy v3.x agentic AI orchestrator, read-only tool concepts, and SOC knowledge base notes |
| **[CLI_REFERENCE.md](CLI_REFERENCE.md)** | Legacy v3.x Python CLI reference (v4.0 native CLI ships `sigma`, `leak-check`, and `doctor`) |
| **[CONFIGURATION_AND_SECURITY.md](CONFIGURATION_AND_SECURITY.md)** | Legacy v3.x configuration, encryption, and PAM notes |
| **[DEPLOYMENT_AND_OFFLINE.md](DEPLOYMENT_AND_OFFLINE.md)** | Legacy v3.x offline Python wheelhouse and deployment notes |
| **[EXTENDING_CONNECTORS_AND_AI.md](EXTENDING_CONNECTORS_AND_AI.md)** | Legacy v3.x Python connector and AI provider extension notes |
| **[MICROSOFT_COPILOT_GUIDE.md](MICROSOFT_COPILOT_GUIDE.md)** | Legacy v3.x Microsoft 365 Copilot, Copilot Studio, and Security Copilot setup notes |
| **[COPILOT_STUDIO_AGENT_INSTRUCTIONS.md](COPILOT_STUDIO_AGENT_INSTRUCTIONS.md)** | Legacy v3.x Copilot Studio agent prompt instructions |
| **[RF_API_REVIEW.md](RF_API_REVIEW.md)** | Recorded Future API endpoint notes and entitlement reference |
| **[POSTGRES_MOCK_LAB_AND_SPLUNK_DEV.md](POSTGRES_MOCK_LAB_AND_SPLUNK_DEV.md)** | Legacy v3.x PostgreSQL mock lab & Dev Splunk notes (superseded in v4.0 by [labs/e2e-free-soc/README.md](../labs/e2e-free-soc/README.md)) |

---

## Vendor Non-Affiliation Disclaimer

SOCLens is an **independent software project** and is **not affiliated with, endorsed by, sponsored by, or officially connected to** any third-party vendor or trademark holder referenced in this documentation, including without limitation **Splunk / Cisco**, **SentinelOne**, **Recorded Future / Mastercard**, **CrowdStrike**, **Microsoft**, **Palo Alto Networks**, **Wiz**, **Tenable**, **Check Point / Avanan**, **KnowBe4**, **Proofpoint**, **ServiceNow**, **Atlassian / Jira**, **Everbridge / xMatters**, **Slack / Salesforce**, **Elastic**, **OpenSearch**, **Wazuh**, **MISP**, **OpenCTI / Filigran**, **DFIR-IRIS**, **Okta**, **Cloudflare**, **GitHub**, **OpenAI**, **Google**, **Anthropic**, **Ollama**, **HashiCorp**, **OpenBao**, **1Password**, **Bitwarden**, **Delinea / Thycotic**, **Akeyless**, **VirusTotal**, **Shodan**, **GreyNoise**, **AbuseIPDB**, **AlienVault / LevelBlue**, **Pulsedive**, **urlscan.io**, or **abuse.ch**. All product names, logos, APIs, and trademarks are the property of their respective owners and are used strictly for technical interoperability and identification.
