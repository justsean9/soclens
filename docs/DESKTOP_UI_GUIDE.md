# SOCLens v4.0 Desktop UI, Shortcuts & Theme Guide

SOCLens v4.0 is a **pure Rust + Tauri v2 + React 19 native desktop workbench** with **zero embedded webservers and zero listening network ports**. All UI assets run locally via `tauri://localhost` over typed in-memory IPC inside a single-instance desktop window (`1440x900` default, `960x640` minimum, resizable, minimize-to-tray, and native OS notifications).

```bash
# Launch the native desktop workbench (built from source or installed package)
./target/release/soclens

# Optional: run headless bootstrap & live connector/sync diagnostics
./target/release/soclens --check-bootstrap --live --sync
```

---

## Unified Langdock Shell & Topbar

Every view shares one contextual **AppSidebar** and a `40px` **Topbar** designed for high-density SOC operations:

- **6 Primary Views (`Alt+1`–`Alt+6`):** Jump between `AI Threat Hunt`, `Queue & Closeout`, `Knowledge`, `Tools`, `Settings`, and `Swarm` from the left navigation rail (or collapse the rail for maximum canvas width).
- **First-Run Guided Onboarding Wizard:** New workstations walk through an 8-step setup rail (Deployment Mode, Vault & Auth, Database, Security/PAM/Network, Multi-Instance Integrations, AI & Copilot, Analyst Profile, and Review & Launch) before unlocking the main shell.
- **Keys Ready Badge & Analyst Identity Modal:** Verify credential/vault unlock status at a glance (`Keys Ready`) and manage your analyst attribution profile or role elevation (`analyst`, `tier2`, `admin`).
- **Live Clock & Timezone Modal:** Switch display timestamps across UTC and analyst local timezones without mutating raw event evidence.
- **Global AI Kill Switch (`AI Kill Switch: OFF / ON`):** Immediately cancels every in-flight AI orchestration run and blocks new AI calls across Threat Hunt, Queue Triage, and Swarms. Toggle directly from the Topbar button or via the Command Palette (`Ctrl/Cmd+K`).
- **Display & Zoom Controls:** Adjust UI zoom (`Ctrl/Cmd + + / - / 0`) and typography scale in Settings -> Appearance & Display.
- **Quick Actions:** Command Palette (`Ctrl/Cmd+K`), Keyboard Shortcut Cheat Sheet (`?`), Saved Commands, and live Refresh.

![SOCLens v4.0 First-Run Guided Onboarding Wizard](screenshots/07_onboarding_wizard_dark.png)

---

## 1. AI Threat Hunt (`Alt+1`)

**AI Threat Hunt** provides an interactive, multi-source investigation workspace sharing **100% Dual-Chat feature parity** with Queue Alert Triage threads (`scope_type = "channel"` and `scope_type = "queue"`).

![SOCLens AI Threat Hunt (Dark Theme)](screenshots/02_ai_threat_hunt_dark.png)

Key capabilities:
- **Collaborative Channels, Groups & Multi-Pane Canvas:** Organize investigations into channels and channel groups, share threads across a team PostgreSQL deployment, and tile channels side-by-side (`1`, `2`, `4`, `6`, `+ Tile`) in the workspace canvas.
- **90 Strictly Read-Only Agent Tools:** Query local alert history, Splunk Core/ES, SentinelOne, CrowdStrike, Defender XDR, Sentinel KQL, Cortex XDR, Wiz, Tenable, Okta, Cloudflare, Proofpoint TAP, Recorded Future, MISP, OpenCTI, DFIR-IRIS, ServiceNow, Jira, Salesforce, GitHub Security, xMatters, Slack, Teams, 16 passive OSINT feeds, and offline Sigma conversion — enforced by `crates/soclens-guards` and `ToolLoopGuard`.
- **Transparent Execution & Streaming Redaction:** Inspect live reasoning steps, individual read-only tool call arguments and outputs, tenant-scoped matched findings, and inline Sigma Conversion cards (`SPL`, `CIM`, `STANZA`, `S1QL`) — all filtered continuously through `StreamingSecretRedactor`.
- **Built-In `@persona` Handles & 14 Slash Commands:** Address 6 specialist personas (`@soc-investigator`, `@tier1-triage`, `@threat-hunter`, `@cti-profiler`, `@spl-engineer`, `@payload-auditor`) and invoke `/ioc`, `/triage`, `/hunt`, `/swarm`, `/research`, `/watch`, `/report`, `/sigma`, `/spl`, `/mitre`, `/decode`, `/learn`, `/help`, and `/clear`.

---

## 2. Unified Security Queue & Closeout (`Alt+2`)

The **Unified Security Queue & Closeout** view consolidates alerts from **Splunk ES**, **SentinelOne**, **CrowdStrike**, **Recorded Future**, **ServiceNow**, **Jira Cloud**, **Check Point Harmony Email**, **KnowBe4 PhishER**, **Proofpoint TAP**, **Grafana**, and more into one tenant-isolated triage workbench.

![SOCLens Unified Security Queue and Closeout (Dark Theme)](screenshots/01_queue_closeout_dark.png)

Key capabilities:
- **Contextual Sidebar Queues & Direct Source Toggling:** Filter by `All Open`, `Unassigned`, `My Queue`, `High / Critical`, `SLA At Risk`, `Closed`, AI Triage verdict buckets (`Ready (FP / Benign)`, `Flagged Threats`, `Needs Review`), and individual source toggles with `Off/All` controls and right-click context menus.
- **Clustered Alerts & Tenant Memory:** Surface related alert clusters automatically, inspect historical matches per tenant, and enforce fail-closed single-tenant safety modals when triaging across tenants.
- **5-Tab Alert Inspector:** Inspect every alert across **Details**, **Evidence**, **Graph**, **AI Chat** (embedded Dual-Chat copilot), and **Raw JSON** — with synced platform notes, Assign-to-Self (including the **Splunk ES owner picker**), and origin-validated **secure event deep-links**.
- **Response & Escalation Bar:** Trigger **Escalate to SNOW & Close**, **Escalate to ServiceNow** (ITSM Incident, CSM Case, RITM, or SecOps SIR with live field hydration), **Salesforce**, **Everbridge xMatters**, or outbound **Slack** / **Microsoft Teams** escalations.

---

## 3. Per-Tenant SOC Institutional Knowledge Base (`Alt+3`)

The **Unified SOC Knowledge Base** transforms validated findings into durable, prompt-injection-guarded team memory backed by local SQLite or shared PostgreSQL (`soclens_v4`).

![SOCLens Per-Tenant SOC Institutional Knowledge Base (Dark Theme)](screenshots/04_knowledge_base_dark.png)

Key capabilities:
- **AI Lessons, Static Reference, Entity Map & Tenant Overview:** Review approved/pending lessons, inspect `soc_static_context` reference baselines, reconcile entity drift, and monitor Frozen Prefix character budget usage per tenant.
- **Factual & Secret Guard Checks:** Passive and manual `/learn` entries strip speculative language, scan against prompt-injection signatures, redact sensitive strings, and enforce fail-closed cross-tenant isolation (`bind_queue_tenant_scope`).
- **Approval Workflows & Interactive Retrieval Simulator:** Approve or reject lessons, teach new lessons manually via **Teach Lesson** (or `/learn` in chat), simulate AI retrieval, and pivot directly into AI Threat Hunt.

---

## 4. Analyst Tools Hub (`Alt+4`)

The 4-tab **Analyst Tools** view (`Alt+4`) centralizes offline detection engineering, passive threat intelligence enrichment, ITSM case workflows, and MITRE ATT&CK coverage:

1. **Sigma Studio** — Compile **Sigma YAML** detection rules completely offline using pure Rust (`yaml-rust2`) into **Splunk SPL**, **Microsoft KQL**, **Grafana Loki LogQL**, **SentinelOne S1QL**, **Splunk CIM `tstats`**, and **Splunk ES `savedsearches.conf`**, with live target syntax validation against Splunk and Grafana Loki.

![SOCLens Native Rust Sigma Studio in Tools Hub](screenshots/05_sigma_studio_dark.png)

2. **IOC & OSINT Lookup** — Enrich IPs, domains, hashes, URLs, and CVEs across **16 passive OSINT feeds** and connected TI platforms (with fail-closed blocking of RFC 1918, loopback, link-local, CGNAT, and RFC 5737 IPs).

![SOCLens 16-Feed Passive OSINT Lookup Workbench in Tools Hub](screenshots/06_osint_workbench_dark.png)

3. **Cases & Tickets** — Inspect and update **ServiceNow** and **Salesforce** cases with live field hydration.
4. **ATT&CK Matrix** — Interactive MITRE ATT&CK coverage heatmap across active detections.

---

## 5. Unified Settings, AI Policy, OKLCH Themes & Forensic Logs (`Alt+5`)

**Settings** (`Alt+5`) projects personal preferences, workspace integrations, access/PAM governance, and observability into the unified contextual sidebar:

### Integrations Hub (`Workspace -> Integrations Hub`)

Browse and configure all **30+ integrations and OSINT feeds** with domain filter pills (`SIEM`, `EDR & XDR`, `Email Security`, `ITSM & Response`, `Threat Intel`, `Cloud & Identity`, `OSINT Feeds`), multi-instance editors, and live connection health tests.

![SOCLens Unified Settings Integrations Hub (Dark Theme)](screenshots/08_settings_integrations_dark.png)

### AI Models, Loop Guards & 90 Read-Only Tools (`Workspace -> AI Models & Policy`)

Configure LLM & Microsoft Enterprise Copilot providers, per-task model routing, autonomous step/loop guards, the **Global AI Kill Switch**, and granular allowlist checkboxes across all **90 read-only agent tools**.

![SOCLens Unified Settings AI Models and Policy (Dark Theme)](screenshots/09_settings_ai_policy_dark.png)

### Forensic Logs & OCSF v1.3.0 Inspector (`Observability -> Forensic Logs`)

Every AI tool call, blocked SPL/KQL/LogQL/PromQL statement, outbound HTTP wire trace, privileged IPC/UI action, and runtime event is recorded with automatic secret redaction and mapped to **OCSF v1.3.0** (`Category 6: Application Activity`, `Class 6003: API Activity`), with live streaming and `.jsonl` / OCSF export.

![SOCLens Unified Settings Forensic Logs and OCSF v1.3.0 Inspector (Dark Theme)](screenshots/11_settings_forensic_logs_dark.png)

### Vault & Memory-Only `pam://` Hydration

- **OS Keyring & Local Vault v4:** Stores personal credentials encrypted with **Argon2id** (`128 MiB`, `t=4`, `p=4`), **HKDF-SHA512**, and **AES-256-GCM-SIV** protected by macOS Keychain, Windows Credential Manager, Linux Secret Service, or an explicit Master Passphrase (fail-closed with zero hardcoded fallback passphrases).
- **5 PAM Backends:** Hydrate secrets directly into process memory from **HashiCorp Vault / OpenBao**, **1Password Connect**, **Bitwarden (`bw serve`)**, **Delinea Secret Server**, or **Akeyless** via `pam://<secret_path>[#<field_key>]` references — wiped on exit and never written plaintext to disk.

---

## 6. Investigation Swarm (`Alt+6`)

Role-gated (Tier 2 / Admin) multi-agent read-only investigations run from the **Swarm** view (`Alt+6`), coordinating specialist workers (`@siem-hunter`, `@skeptic-verifier`, etc.) on a scrolling **Live Board** with Evidence & Blast-Radius tracking, standing schedules, and an always-armed **Global AI Kill Switch**.

![SOCLens Investigation Swarm Mission Rail and Live Board (Dark Theme)](screenshots/03_swarm_board_dark.png)

---

## Keyboard Shortcuts Reference

Press `?` anywhere in the desktop app to open the live Keyboard Shortcut Cheat Sheet, or `Ctrl/Cmd+K` to open the Command Palette (including the **Global AI Kill Switch** toggle).

### Global Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl/Cmd + K` | Open Command Palette (quick view jump, channels, actions, Global AI Kill Switch) |
| `Alt + 1` – `Alt + 6` | Switch directly between the 6 primary views (`1` Hunt, `2` Queue, `3` Knowledge, `4` Tools, `5` Settings, `6` Swarm) |
| `?` | Open Keyboard Shortcut Cheat Sheet |
| `Esc` | Close active modal, popover, or inspector drawer |
| `Ctrl/Cmd + +` / `-` / `0` | Zoom UI in, out, or reset to `100%` |

### Dual-Chat Shortcuts (Hunt Channels & Queue Triage)

| Shortcut / Interaction | Action |
| :--- | :--- |
| `Enter` / `Shift + Enter` | Send message / insert newline |
| `@persona` | Invoke one of the 6 built-in or custom `@persona` specialists |
| `/skill` | Trigger any of the **14 slash commands** (`/ioc`, `/triage`, `/hunt`, `/swarm`, `/research`, `/watch`, `/report`, `/sigma`, `/spl`, `/mitre`, `/decode`, `/learn`, `/help`, `/clear`) |
| `/sigma <yaml>` | Compile Sigma YAML inline into SPL, KQL, LogQL, S1QL, CIM `tstats`, and `savedsearches.conf` |
| `/lookup <ioc>` | Enrich an IOC across enabled threat intel and passive OSINT feeds |
| `/spl <query>` | Validate and execute a read-only Splunk SPL query |
| Right-click row / message | Open context actions menu |

### Queue Velocity Shortcuts (`Alt+2`)

| Shortcut | Action |
| :--- | :--- |
| `j` / `k` | Move to next / previous alert row |
| `x` | Toggle selection checkbox for bulk actions |
| `a` | Assign alert to self (or open Splunk ES owner picker) |
| `r` | Run contextual AI Triage on selected alert |
| `e` | Focus the closeout note input |
| `1` – `4` | Select quick-closeout action pill |
| `Ctrl/Cmd + Enter` | Approve & Close alert with current note |
| `/` | Focus Queue search bar |

---

## 18 Curated OKLCH Themes + Custom Studio

SOCLens ships with a lightweight **OKLCH seed-driven token engine** (`ui/src/themes/oklchEngine.ts`) powering **18 curated, offline, WCAG AA/AAA contrast-verified presets** plus an inline **Custom OKLCH theme** (`Mode`, `Base`, `Accent`, `Contrast` slider + JSON share/paste) selectable in **Settings -> Appearance & Display**, with `Manual` or `Sync with system` OS light/dark switching.

![SOCLens Appearance and 18-Preset OKLCH Theme Studio (Tokyo Night)](screenshots/10_settings_appearance_themes_dark.png)

### Modern Light Theme Showcase — `GitHub Light`

Clean, high-legibility daylight palette for bright SOC operations floors:

![SOCLens GitHub Light Modern Theme on Unified Queue](screenshots/01_queue_closeout_light.png)

### Curated Theme Catalog (18 Presets + Custom)

| Category | Count | Included Themes |
| :--- | :---: | :--- |
| **Cyberpunk & Neon** | **6** | `Aura Dark`, `SynthWave '84`, `Cyberpunk Neon`, `Rosé Pine`, `Sakura Velvet`, `Shades of Purple` |
| **IDE & SOC** | **7** | `SOCLens Default`, `GitHub Dark`, `Tokyo Night`, `Dracula`, `Catppuccin Mocha`, `Nord`, `High Contrast (WCAG AAA)` |
| **Light** | **3** | `GitHub Light`, `Catppuccin Latte`, `Rosé Pine Dawn` |
| **Stylized** | **2** | `Midnight Matrix`, `Amber Phosphor` |
| **Custom** | **1** | `Custom OKLCH` (3-seed live editor + Copy/Paste JSON) |
