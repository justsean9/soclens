# SOCLens Web UI & Theme Guide

Launch the standalone, zero-CDN, zero-EXE browser workbench from any platform:

```bash
# Linux / macOS
soclens web

# Windows PowerShell
.\soclens.ps1 web

# Common options
soclens web --port 8765 --dry-run        # Read-only safe simulation mode
soclens web --admin                      # Unlock Admin Workbench (Alt+4)
soclens web --no-browser                 # Print tokenized localhost URL only
```

The Web UI is organized into **6 keyboard-accessible views** (`Alt+1` through `Alt+6`) with a persistent top bar containing the live clock & timezone switcher, analyst identity badge, layout toggle, and the **Global AI Kill Switch (`KILL AI`)**.

---

## 1. Queue & Closeout (`Alt+2`)

The **Unified Security Queue** brings **Splunk Enterprise Security**, **SentinelOne**, and **Recorded Future** alerts into a single OCSF-normalized triage stream — complete with tenant/site grouping, severity and lifecycle filters, auto-hydrated platform notes, one-click **Assign Me**, **Contextual AI Triage**, and native closeout workflows.

![SOCLens Unified Security Queue & Closeout (Default Dark Theme)](screenshots/01_queue_closeout_dark.png)

Key capabilities:
- **Multi-Source Filtering:** Toggle Splunk ES, SentinelOne, and Recorded Future independently or view all three together across configurable time windows (`Last 24h`, etc.).
- **Shared Contextual AI Triage Chats:** Open one or more named AI triage tabs directly on any alert. When connected to shared PostgreSQL, teammates see live typing indicators, active tool traces, and streaming tokens in real time.
- **Direct Notes & Attribution:** Auto-hydrates existing platform notes (preserving prior Recorded Future Classic notes), lets you post notes directly without closing, and enforces personal credentials for every write action.
- **Pop-Out AI Chat & Vertical/Horizontal Split:** Adapt the layout to ultrawide or multi-monitor SOC desks.

---

## 2. AI Threat Hunt (`Alt+1`)

**AI Threat Hunt** provides an ad-hoc, free-form agentic investigation workspace with full **Dual-Chat Feature Parity** alongside Queue Triage Chats. Sweep an IOC across 7 days of Splunk logs, cross-check SentinelOne endpoints, query Recorded Future Links Graph, and chain 16 passive OSINT feeds — all through the 32 strictly read-only tools.

![SOCLens AI Threat Hunt (Default Dark Theme)](screenshots/02_ai_threat_hunt_dark.png)

Key capabilities:
- **Per-User & Team-Shareable Threads:** Keep hunts private (`My Private`) or share them with the team (`Shared Team`) in one click.
- **Transparent Execution Visibility:** Toggle `Show Thinking Steps`, `Show All Tool Usage`, `Show Matched Findings`, and `Enable 32 Read-Only Tools` — synchronized across tabs and persisted per user.
- **Inline Raw I/O & Forensic Jump:** Inspect the exact read-only arguments and outputs of every tool call, or jump directly to the full run in **Expanded Logs** (`Inspect Run in Logs ->`).
- **Built-In `/learn` Hook:** Teach the SOC Knowledge Base directly from any hunt chat (`Tip: /learn <lesson>`).

---

## 3. SOC Knowledge Base (`Alt+6`)

The **Grounded SOC Knowledge & Self-Learning Engine** turns everyday investigations into durable, prompt-injection-guarded team memory backed by SQLite FTS5 / PostgreSQL full-text search and revision history.

![SOCLens Knowledge Base & Self-Learning Engine (Default Dark Theme)](screenshots/03_knowledge_base_dark.png)

Key capabilities:
- **Per-Tenant Knowledge Overview & Cross-Tenant Isolation:** Interactive tenant cards and KPIs (`Tenants`, `Mapped %`, `Global`, `Unmapped`, `Pending`), one-click **Map All to Tenants**, and strict cross-tenant AI retrieval isolation so one tenant's baselines never bleed into another's triage.
- **Pure Factual AI-First Capture & Non-Alert Staging:** Post-investigation takeaways are synthesized into clean, factual lessons (`synthesize_takeaway_lesson`), while non-alert telemetry is staged in `Pending` for analyst review before activation.
- **Tiered Prompt Injection & Budget Control:** Pin critical runbooks to Tier 1 Frozen Prefix (with live character budget meter) while dynamically retrieving Tier 2 FTS5 lessons per investigation.
- **Admin-Locked Self-Learning & Tab 5 Env Map:** Admin-gated Self-Learning Mode, Auto-Learn Splunk/S1 toggles, configurable `Tenant Fields` (`env_tenant_fields`), cooperative AI Kill Switch (`F12`) scan abort, and **Tab 5: Env Map (Splunk, S1 & Tenants)** showing per-tenant indexes, SentinelOne sites, hosts, and knowledge entries.
- **Revisions, Rollback & Retrieval Simulator:** Edit any lesson with full revision tracking, roll back changes, or test how the AI retrieval engine scores lessons against sample queries.

---

## 4. Admin Workbench (`Alt+4`)

Gated behind `--admin` / Admin Gate authentication, the **Admin Workbench** centralizes governance, diagnostics, and administrative operations across **7 sub-tabs**:

1. **Diagnostics & DB** — Health checks, database latency, preload status, and cache diagnostics.
2. **RF Watchlists (21 ListTypes)** — Browse, search, inspect, and manage Recorded Future watchlists.
3. **Brand Logo Sync & Audit** — Domain-scoped logo hash extraction, grace-period tracking, and issue diagnostics.
4. **Interface Branding** — Customize instance title, logo, and banner for team deployments.
5. **AI Policy & 32 Tools (DB)** — Database-backed AI governance: max autonomous steps, identical-call loop guards, per-source gates, Kill Switch behavior, `env_tenant_fields`, and individual enable/disable checkboxes for all **32 allowlisted read-only tools**.
6. **Admin Settings & DB Sync** — Manage team-wide Global API settings pushed via the shared database.
7. **Mock RF & S1 Lab** — Launch and control DB-derived, strictly pseudonymized local mock APIs with AI real-data isolation.

![SOCLens Admin Workbench — AI Policy & 32 Read-Only Tools](screenshots/04_admin_workbench_dark.png)

---

## 5. User Settings (`Alt+3`)

**User Settings** manages your personal encrypted credentials, named configuration profiles (`default`, `prod`, `lab`), PAM/Vault hydration, LLM/Copilot providers, OSINT free API keys, timezone preferences, and appearance themes.

![SOCLens User Settings & Personal Credential Vault](screenshots/05_settings_policy_dark.png)

Key capabilities:
- **Live Integration Status Bar:** See connection readiness at a glance for Recorded Future, Splunk Core, Splunk ES, SentinelOne, Database, and LLM Provider, with one-click **Test All Connections**.
- **Individual Encrypted Credential Vault:** Protect personal action tokens with AES-256-GCM encryption (`os_keystore` auto-unlock or Scrypt Master Passphrase) or map fields directly to 5 supported PAM/Secret Managers (**Hydrate PAM / Vault**).
- **127 Searchable Setting Keys:** Filter any setting key or environment variable name instantly without leaving the browser.

---

## 6. Expanded Logs & Forensic Audit (`Alt+5`)

Every AI tool call, policy block, UI navigation event, HTTP wire trace, and runtime log is captured with secret redaction, OCSF event classification, and one-click export to **JSONL** or **OCSF**.

![SOCLens Expanded Logs & Forensic Audit Inspector](screenshots/06_forensic_logs_dark.png)

Key capabilities:
- **5 Unified Event Streams:** `AI_AUDIT`, `UI_AUDIT`, `APP_RUNTIME`, `API_ERROR`, and `HTTP_WIRE` with live SSE streaming (`Live SSE: ON`).
- **4-Tab Forensic Inspector:** Drill into **Overview & Provenance** (including OCSF Class/Type, Analyst ID, Workstation), **Prompt, Thinking & Output**, **Tool, SPL & Result Rows**, and **HTTP Wire & Redaction**.
- **Blocked-Only Filter:** Instantly isolate every tool call or mutating SPL command rejected by the deterministic SPL lexer or AI policy.

---

## 32 WCAG AA Themes (Including 6 Retro Themes!)

SOCLens ships with **32 built-in, offline, WCAG AA contrast-verified themes** in `soclens/web/static/themes.js` — 26 modern dark & light palettes plus **6 nostalgia-powered retro themes** for late-night SOC shifts.

### Retro Theme Showcase

#### Windows 98 Classic (`retro-win98`)
Classic beveled 3D grey controls, navy title highlights, and crisp high-contrast light tables — triage Splunk ES, SentinelOne, and Recorded Future like it's 1998:

![SOCLens Windows 98 Classic Retro Theme](screenshots/07_retro_win98.png)

#### Pip-Boy 3000 (`retro-pipboy`)
Vault-Tec phosphor green borders and monochrome CRT aesthetics for threat hunting in the wasteland:

![SOCLens Pip-Boy 3000 Retro Theme](screenshots/08_retro_pipboy.png)

### Full Theme Catalog (32 Themes)

| Category | Included Themes |
|---|---|
| **Default** (1) | SOCLens Default |
| **Modern Dark** (20) | Dracula, Tokyo Night, Catppuccin Mocha, Nord, One Dark Pro, Gruvbox Dark, Solarized Dark, Monokai Pro, GitHub Dark, Rosé Pine, Kanagawa, Everforest Dark, Ayu Dark, Ayu Mirage, Night Owl, SynthWave '84, Material Palenight, Cobalt2, Horizon, Vesper |
| **Modern Light** (5) | Catppuccin Latte, Gruvbox Light, Solarized Light, GitHub Light, Rosé Pine Dawn |
| **Retro** (6) | **Windows 98 Classic** (`retro-win98`), **Pip-Boy 3000** (`retro-pipboy`), **Green Phosphor CRT** (`retro-green-crt`), **Amber VT220 CRT** (`retro-amber-crt`), **DOS / QBasic Blue** (`retro-dos-blue`), **Commodore 64** (`retro-c64`) |
