# SOCLens Documentation Hub

Welcome to the **SOCLens** documentation. SOCLens is an **open-source (`AGPL-3.0-only`), decentralized agentic SOC workbench** (Web UI + CLI) built to put security analysts and defenders in direct, local-first control of enterprise security stacks — without SaaS middlemen, cloud vendor lock-in, or handing external AI inbound access to internal tools.

---

## Documentation Map

### Core Guides

| Guide | Audience | What You'll Learn |
|---|---|---|
| **[Architecture & Decentralized Design](ARCHITECTURE.md)** | Security Architects, SOC Engineers, Contributors | Decentralized peer-to-peer model, inverted client-side agentic relay, dual-scope credentials, zero-EXE Starlette/Uvicorn runtime, 23-table SQLAlchemy storage, and codebase layout. |
| **[Web UI & Theme Guide](WEB_UI_GUIDE.md)** | SOC Analysts, Threat Hunters | Visual walkthrough of all 6 Web UI views (`Alt+1`–`Alt+6`), Unified Queue & Closeout, AI Threat Hunt, Knowledge Base, Admin Workbench, Forensic Logs, and the 32 WCAG AA themes (including 6 retro themes). |
| **[Agentic AI & SOC Knowledge Base](AGENTIC_AI_AND_KNOWLEDGE.md)** | Analysts, AI Governance, SOC Leads | Strictly read-only 32-tool allowlist, deterministic SPL lexer, Global AI Kill Switch, 7 LLM & Copilot providers, Dual-Chat feature parity, and AI-first SOC self-learning. |
| **[CLI Reference](CLI_REFERENCE.md)** | Automation Engineers, Power Users | Complete reference for CLI subcommands (`web`, `watchlist`, `rf`, `research`, `splunk`, `s1`, `llm`, `settings`, `secrets`, `db`, `mock-api`, `bundle`) and 16 passive OSINT feeds. |
| **[Configuration, Encryption & Security](CONFIGURATION_AND_SECURITY.md)** | Security Engineers, Admins | Settings precedence, AES-256-GCM encryption at rest (`os_keystore` vs. Scrypt `passphrase`), 5 zero-dependency PAM/Secret Managers, corporate SSL proxies, database setup, and anti-leak guardrails. |
| **[Deployment, Air-Gapped & Offline Bundles](DEPLOYMENT_AND_OFFLINE.md)** | Operations, Air-Gapped Teams | Zero-internet installation (`install_offline.ps1` / `install_offline.sh`), reproducible offline `wheelhouse/`, custom bundle builds, multi-analyst PostgreSQL deployment, and unattended scheduled automation. |

### Specialized Integration & Lab Guides

| Guide | Focus |
|---|---|
| **[Extending Connectors & AI Providers](EXTENDING_CONNECTORS_AND_AI.md)** | Step-by-step developer guide for integrating any SIEM, EDR, SOAR, or LLM via `BaseSecurityConnector` and `BaseAIProvider`. |
| **[Microsoft Copilot Integration Guide](MICROSOFT_COPILOT_GUIDE.md)** | Token-first setup for M365 Copilot Chat, Copilot Studio (Direct-to-Engine & Direct Line), and Security Copilot with zero Entra ID App Registration. |
| **[Recorded Future API Reference](RF_API_REVIEW.md)** | Endpoint coverage across 22+ Recorded Future API families, entitlement probing, and ProxySG compatibility. |
| **[PostgreSQL + Mock API Lab & Dev Splunk ES](POSTGRES_MOCK_LAB_AND_SPLUNK_DEV.md)** | One-command Linux PostgreSQL + pseudonymized Recorded Future & SentinelOne mock API lab (`./scripts/launch_postgres_mock_lab.sh`) and local Dev Splunk ES setup. |
| **[Brand Sync Automation Templates](../scripts/README_AUTOMATION.md)** | Windows Task Scheduler / PowerShell and Linux `systemd` timer templates for unattended brand logo hash monitoring. |

### Project Policies & Release History

- **[Main README](../README.md)** — Quick overview, architecture diagram, and 5-minute quick start
- **[CHANGELOG.md](../CHANGELOG.md)** — Versioned release notes
- **[SECURITY.md](../SECURITY.md)** — Vulnerability reporting, encryption guarantees, and credential handling
- **[CONTRIBUTING.md](../CONTRIBUTING.md)** — Development setup, testing, and leak-guardrail workflow
- **[LICENSE](../LICENSE)** — GNU Affero General Public License v3.0 (`AGPL-3.0-only`)
- **[NOTICE](../NOTICE)** — Copyright, AGPL-3.0 summary & vendor non-affiliation notice

---

## Vendor Non-Affiliation Disclaimer

SOCLens is an **independent software project** and is **not affiliated with, endorsed by, sponsored by, or officially connected to** any third-party vendor or trademark holder referenced in this documentation, including but not limited to Splunk / Cisco, SentinelOne, Recorded Future / Mastercard, Microsoft, OpenAI, Google, Anthropic, Ollama, HashiCorp, 1Password, Bitwarden, Delinea / Thycotic, Akeyless, VirusTotal, Shodan, GreyNoise, AbuseIPDB, AlienVault / LevelBlue, or abuse.ch. All product names, logos, APIs, and trademarks are the property of their respective owners and are used strictly for technical interoperability and identification.
