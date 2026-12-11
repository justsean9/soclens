# SOCLens v4.0 Desktop UI, Shortcuts & Theme Guide

SOCLens v4.0 is a **pure Rust + Tauri v2 + React 19 native desktop workbench** with **zero embedded webservers and zero listening network ports**. All UI assets run locally via `tauri://localhost` over typed in-memory IPC inside a single-instance desktop window (`1440x900` default, `960x640` minimum, resizable, minimize-to-tray, and native OS notifications).

```bash
# Launch the native desktop workbench (built from source or installed package)
./target/release/soclens

# Run built-in CLI subcommands from the same binary
./target/release/soclens sigma convert <RULE.yml> --pipeline splunk_windows
./target/release/soclens sigma export <INPUT_DIR> <OUTPUT_DIR> --split-by-index
./target/release/soclens leak-check
./target/release/soclens doctor

# Diagnostic live connector & sync check without opening the full workflow
./target/release/soclens --check-bootstrap --live --sync
```

---

## Persistent Desktop Chrome & Topbar

Every view shares a persistent Topbar and workspace chrome designed for high-density SOC operations:

- **7 Primary Views (`Alt+1`–`Alt+7`):** Switch between horizontal top navigation or a compact vertical navigation rail directly from the Topbar layout switcher.
- **Active AI Sessions Popover:** Monitor running hunt or triage sessions across channels and alerts, jump straight into an active session (`Open ->`), or stop an individual run.
- **Keys Ready Badge & Analyst Identity Modal:** Verify credential/vault unlock status at a glance and manage your analyst attribution profile.
- **Live Clock & Timezone Modal:** Switch display timestamps across UTC and analyst local timezones without mutating raw event evidence.
- **Global AI Kill Switch (`AI Kill Switch: OFF / ON`):** Immediately cancels every in-flight AI orchestration run and blocks new AI calls. Toggle directly from the Topbar button or via the Command Palette (`Ctrl/Cmd+K`).
- **Display & Zoom Controls:** Adjust UI zoom across 8 steps (`75%–150%` or `Ctrl/Cmd + + / - / 0`) and choose from 5 typography presets (`S`, `M`, `L`, `XL`, `2XL` — `90%–130%`).
- **Quick Actions:** Command Palette (`Ctrl/Cmd+K`), Keyboard Shortcut Cheat Sheet (`?`), and live Refresh.

---

## 1. Unified Security Queue & Closeout (`Alt+2`)

The **Unified Security Queue & Closeout** view consolidates alerts from **Splunk ES**, **SentinelOne**, **CrowdStrike**, **Recorded Future**, **ServiceNow**, **Jira Cloud**, **Check Point Harmony Email**, and other enabled connectors into a single triage workbench.

![SOCLens Unified Security Queue and Closeout (Dark Theme)](screenshots/01_queue_closeout_dark.png)

Key capabilities:
- **Presets & Filtering:** Switch across **6 built-in presets** (`All Open`, `AI Ready`, `High / Crit`, `Email Security`, `My Queue`, `Closed`) plus custom saved presets, source filter pills, search (`/`), and **3 table densities** (`compact`, `comfortable`, `spacious`).
- **Customizable Columns & High-Velocity Triage:** Show, hide, or reorder **11 table columns**, enable auto-advance after closeout, trigger bulk closeouts, or configure custom quick-close action buttons.
- **4-Tab Alert Inspector:** Inspect every alert across **Details**, **Evidence**, **AI Chat**, and **Raw JSON** tabs — with similar-alert correlation, synced platform notes, Assign-to-Self (including the **Splunk ES owner picker**), and origin-validated **secure event deep-links**.
- **Contextual Dual-Chat AI Copilot:** Open floating or docked triage chats directly on any alert (automatically docks on wide displays `>= 1960px`, toggle with `Ctrl/Cmd+Shift+D`) with AI verdict generation, tenant-scoped memory grounding, and closeout note refinement.
- **Response & Escalation Bar:** Trigger **Escalate to SNOW & Close** (`{AI Description}. Escalated via {NUMBER}`), **Escalate to ServiceNow** (ITSM Incident, CSM Case, RITM, or SecOps SIR with live field hydration), **Everbridge xMatters** on-call paging, or outbound **Slack** alert escalations and war room creation.

---

## 2. AI Threat Hunt (`Alt+1`)

**AI Threat Hunt** provides an interactive, multi-source investigation workspace sharing **100% Dual-Chat feature parity** with Queue Alert Triage threads (`scope_type = "channel"` and `scope_type = "queue"`).

![SOCLens AI Threat Hunt (Dark Theme)](screenshots/02_ai_threat_hunt_dark.png)

Key capabilities:
- **Collaborative Channels, Groups & Multi-Pane Canvas:** Organize investigations into channels and channel groups, share threads across a team PostgreSQL deployment, and **drag-to-tile** channels side-by-side in the workspace canvas.
- **73 Strictly Read-Only Agent Tools:** Query local alert history, Splunk Core/ES, SentinelOne, CrowdStrike, Defender XDR, Sentinel KQL, Cortex XDR, Wiz, Tenable, Okta, Cloudflare, Proofpoint TAP, Recorded Future, MISP, OpenCTI, DFIR-IRIS, ServiceNow, Jira, GitHub Security, xMatters, Slack, 16 passive OSINT feeds, and offline Sigma conversion — with a per-chat tool allowlist picker and `ToolLoopGuard`.
- **Transparent Execution & Streaming Redaction:** Inspect live reasoning steps, individual read-only tool call arguments and outputs, tenant-scoped matched findings, and inline Sigma cards — all filtered continuously through `StreamingSecretRedactor`.
- **Built-In `@persona` Handles & 10 Slash Skills:** Address 6 specialist personas (`@soc-investigator`, `@tier1-triage`, `@threat-hunter`, `@cti-profiler`, `@spl-engineer`, `@payload-auditor`) and invoke `/ioc` (alias `/lookup`), `/sigma`, `/spl`, `/learn`, `/triage`, `/hunt`, `/report`, `/mitre`, `/decode`, and `/help`, or export findings cleanly to Markdown.

---

## 3. Per-Tenant SOC Institutional Knowledge Base (`Alt+6`)

The **SOC Knowledge Base** transforms validated findings into durable, prompt-injection-guarded team memory backed by local SQLite or shared PostgreSQL (`soclens_v4`).

![SOCLens Per-Tenant SOC Institutional Knowledge Base (Dark Theme)](screenshots/03_knowledge_base_dark.png)

Key capabilities:
- **Per-Tenant KPI Overview & Strict Cross-Tenant Isolation:** Filter memories across individual tenants and `Global` baselines, track Frozen Prefix character budget usage, and enforce fail-closed authoritative tenant binding (`bind_queue_tenant_scope`) so one tenant's context never bleeds into another's alert triage.
- **Factual & Secret Guard Checks:** Passive chat learning strips speculative language, scans against 20 prompt-injection signatures, redacts sensitive strings, and stages unverified entries for analyst review.
- **Approval Workflows & Discovery Scans:** Review entries with single or batch Approve / Reject controls, capture lessons manually via the **Teach Lesson** modal (or `/learn` in chat), pivot directly into AI Threat Hunt, and gate background platform discovery behind per-platform `auto_<platform>_learning_enabled` switches.

---

## 4. Admin Workbench (`Alt+4`)

The **Admin Workbench** enforces fail-closed RBAC and forensic audit logging across **5 dedicated tabs**:

1. **`Diagnostics & DB`** — Database engine status (SQLite WAL vs. shared PostgreSQL `LISTEN/NOTIFY`), table health, migration status, and runtime diagnostics.
2. **`AI Policy & Tools`** — Centralized AI governance: autonomous step limits, identical-call loop guards, background learning toggles, Global AI Kill Switch controls, and granular checkboxes across all allowlisted read-only tools in 14 accordion groups.
3. **`Admin Locks & Sources`** — Manage team-wide database-synchronized settings pushed over PostgreSQL, including `pam://` secret references that lock read-only indicators in analyst settings.
4. **`Interface Branding`** — Customize workspace title, header branding, and deployment banners.
5. **`Personas Studio`** — View, customize, and manage built-in and team `@persona` prompts and default behaviors.

### AI Policy & Read-Only Tools (`Admin -> AI Policy & Tools`)

![SOCLens Admin Workbench AI Policy, Tool Accordions, and Kill Switch](screenshots/05_admin_workbench_dark.png)

---

## 7. Analyst Tools: Native Rust Sigma Studio & OSINT Lookup (`Alt+7`)

The **Tools** view (`Alt+7`) centralizes offline detection engineering and passive threat intelligence enrichment across two tabs:

1. **Sigma Studio** — Compile **Sigma YAML** detection rules completely offline using pure Rust (`yaml-rust2`, zero external runtime dependencies) into four production detection targets simultaneously: **Splunk SPL**, **Splunk CIM `tstats`**, **Splunk ES `savedsearches.conf`**, and **SentinelOne Deep Visibility S1QL**. Includes UI presets (`splunk_es`, `splunk_cim`, `sentinelone`), 3 built-in starter rules (Encoded PowerShell, LSASS Comsvcs MiniDump, DNS Tunneling), recursive folder scanning (bounded depth `<= 16`, symlink-safe), and bulk index-split export.
2. **IOC & OSINT Lookup** — IOC extraction, refanging, and passive enrichment across all 16 OSINT feeds (with automatic fail-closed blocking of RFC 1918, loopback, link-local, CGNAT, and RFC 5737 IPs).

![SOCLens Native Rust Sigma Studio in Tools Hub](screenshots/04_sigma_studio_dark.png)

---

## 5. User Settings, Connectors, PAM & Database (`Alt+3`)

**User Settings** centralizes personal encrypted credentials, multi-profile switching, PAM hydration, database backend selection, connector configuration, AI provider setup, and theme selection.

![SOCLens User Settings Integrations Hub and Status Cards (Dark Theme)](screenshots/06_settings_connectors_pam_dark.png)

Key capabilities:
- **Integrations Hub:** Domain filter pills and live readiness status cards across configured SIEM, EDR, TI, ITSM, AI, and database connections.
- **OS Keyring & Encrypted Local Vault v4:** Stores personal credentials encrypted with **Argon2id** (`128 MiB`, `t=4`, `p=4`), **HKDF-SHA512**, and **AES-256-GCM-SIV** protected by macOS Keychain, Windows Credential Manager, Linux Secret Service, or an explicit Master Passphrase (fail-closed with zero hardcoded fallback passphrases).
- **Memory-Only `pam://` Hydration:** Hydrate secrets directly into process memory from **HashiCorp Vault / OpenBao**, **1Password Connect**, **Bitwarden (`bw serve`)**, **Delinea Secret Server**, or **Akeyless** via `pam://<secret_path>[#<field_key>]` references — wiped on exit and never written plaintext to disk.
- **31 Structured Settings Categories Across 5 Sidebar Groups** (plus `0. User Profile & API Keys` and `Appearance & Theme`):
  - **Core SOC Platforms (5):** Recorded Future, Splunk Core/ES, SentinelOne, Check Point Harmony Email, KnowBe4 PhishER / KMSAT.
  - **Response Trio (SNOW · XM · Slack) (3):** ServiceNow, Everbridge xMatters, Slack (outbound Web API).
  - **Open & Free-Testable Integrations (10):** Wazuh, Elastic Security, OpenSearch Security Analytics, MISP, OpenCTI, DFIR-IRIS, Jira Cloud, Okta, Cloudflare, GitHub Security.
  - **Enterprise XDR, SIEM & Cloud (7):** CrowdStrike Falcon, Microsoft Defender XDR, Microsoft Sentinel, Palo Alto Cortex XDR, Wiz, Tenable VM, Proofpoint TAP.
  - **Platform & Runtime Services (6):** AI / LLM & Microsoft Copilot (`ai`), PAM / Secret Managers (`secret_manager`), 16 Passive OSINT Feeds (`osint`), Database (`database` — local SQLite / TLS-enforced PostgreSQL `LISTEN/NOTIFY`), Network / Proxy / CA Bundle (`network`), and Workspace & Desktop Preferences (`workspace`).

---

## 6. Expanded Forensic Logs (`Alt+5`)

Every AI tool call, blocked SPL/KQL statement, outbound HTTP wire trace, privileged IPC/UI action, and runtime diagnostic is recorded with automatic secret redaction and mapped to **OCSF v1.3.0** (`Category 6: Application Activity`, `Class 6003: API Activity`).

![SOCLens Expanded Forensic Logs with OCSF v1.3.0 Mapping (Dark Theme)](screenshots/07_forensic_logs_dark.png)

Key capabilities:
- **5 Unified Event Streams:** Filter live across `AI_AUDIT`, `UI_AUDIT`, `APP_RUNTIME`, `API_ERROR`, and `HTTP_WIRE` plus severity level and AI Run ID filters.
- **Forensic Inspector & Canonical OCSF v1.3.0 View:** Inspect actor, target, tool arguments, policy block rationale, redaction status, and structured OCSF v1.3.0 JSON payloads directly in the right-hand drawer.

---

## Keyboard Shortcuts Reference

Press `?` anywhere in the desktop app to open the live Keyboard Shortcut Cheat Sheet, or `Ctrl/Cmd+K` to open the Command Palette (including the **Global AI Kill Switch** toggle).

### Global Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl/Cmd + K` | Open Command Palette (quick view jump, channels, actions, Global AI Kill Switch) |
| `Alt + 1` – `Alt + 7` | Switch directly between the 7 primary views |
| `?` | Open Keyboard Shortcut Cheat Sheet |
| `Esc` | Close active modal, popover, or inspector drawer |
| `Ctrl/Cmd + +` / `-` / `0` | Zoom UI in, out, or reset to `100%` |

### Dual-Chat Shortcuts (Hunt Channels & Queue Triage)

| Shortcut / Interaction | Action |
| :--- | :--- |
| `Enter` / `Shift + Enter` | Send message / insert newline |
| `@persona` | Invoke one of the 6 built-in or custom `@persona` specialists |
| `/skill` | Trigger slash skill (`/ioc`, `/lookup`, `/sigma`, `/spl`, `/learn`, `/triage`, `/hunt`, `/report`, `/mitre`, `/decode`, `/help`) |
| `/sigma <yaml>` | Compile Sigma YAML inline into SPL, CIM `tstats`, `savedsearches.conf`, and S1QL |
| `/lookup <ioc>` | Enrich an IOC across enabled threat intel and passive OSINT feeds |
| `/spl <query>` | Validate and execute a read-only Splunk SPL query |
| Drag channel to canvas | Open side-by-side tiled multi-pane investigation |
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
| `i` | Toggle contextual AI Copilot panel |
| `Ctrl/Cmd + Shift + D` | Toggle AI Copilot between floating and docked modes |
| `/` | Focus Queue search bar |

---

## 32 Built-In WCAG AA Themes (Including 6 Retro Themes)

SOCLens ships with **32 built-in, offline, WCAG AA contrast-verified themes** (`26 dark`, `6 light`) selectable in **User Settings -> Appearance & Theme** (`ui/src/themes/`): **21 Modern Dark**, **5 Modern Light**, and **6 Retro Themes** (`5 dark`, `1 light`).

### Modern Light Theme Showcase — `GitHub Light`

Clean, high-legibility daylight palette for bright SOC operations floors:

![SOCLens GitHub Light Modern Theme on Unified Queue](screenshots/08_theme_light_modern.png)

### Retro Theme Showcase

#### Windows 98 Classic (`28. Windows 98 Classic (Retro)`)
Beveled 3D grey window controls, navy title bars, and crisp light triage tables for classic workstation nostalgia:

![SOCLens Windows 98 Classic Retro Theme on Unified Queue](screenshots/09_retro_win98.png)

#### Pip-Boy 3000 (`31. Pip-Boy 3000 (Retro)`)
Monochrome phosphor green terminal borders and high-contrast CRT aesthetics built for late-night shifts:

![SOCLens Pip-Boy 3000 Retro Theme on Knowledge Base](screenshots/10_retro_pipboy.png)

### Complete Theme Catalog (32 Themes)

| Category | Count | Included Themes |
| :--- | :---: | :--- |
| **Modern Dark** | **21** | `SOCLens Default`, `1. Dracula`, `2. Tokyo Night`, `3. Catppuccin Mocha`, `5. Nord`, `6. One Dark Pro`, `7. Gruvbox Dark`, `9. Solarized Dark`, `11. Monokai Pro`, `12. GitHub Dark`, `14. Rosé Pine`, `16. Kanagawa`, `17. Everforest Dark`, `18. Ayu Dark`, `19. Ayu Mirage`, `20. Night Owl`, `21. SynthWave '84`, `22. Material Palenight`, `23. Cobalt2`, `24. Horizon`, `25. Vesper` |
| **Modern Light** | **5** | `4. Catppuccin Latte (Light)`, `8. Gruvbox Light (Light)`, `10. Solarized Light (Light)`, `13. GitHub Light (Light)`, `15. Rosé Pine Dawn (Light)` |
| **Retro** *(5 Dark, 1 Light)* | **6** | `26. Green Phosphor CRT (Retro)` *(dark)*, `27. Amber VT220 CRT (Retro)` *(dark)*, `28. Windows 98 Classic (Retro)` *(light)*, `29. DOS / QBasic Blue (Retro)` *(dark)*, `30. Commodore 64 (Retro)` *(dark)*, `31. Pip-Boy 3000 (Retro)` *(dark)* |
