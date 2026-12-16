# SOCLens v4.0 `README.md` & Deterministic UI Screenshot Overhaul — Design Spec

**Date:** 2026-12-16
**Target Branch:** `redo_readme_version_four`
**Primary Audience:** Security practitioners, SOC analysts, and detection engineers landing on GitHub who want to **use SOCLens on their workstation and quickly understand how it works and why it is safe**.

---

## 1. Intent & Why

SOCLens v4.0 has evolved into a unified Langdock-style native desktop SOC workbench (`soclens` — pure Rust, Tauri v2, React 19) with a guided first-run Onboarding Wizard, 6 keyboard-driven views (`Alt+1`–`Alt+6`), an 18-preset + 3-seed Custom OKLCH theme engine, Multi-Swarm investigation boards, 90 read-only agent tools, 28 SOC connectors, 16 passive OSINT feeds, and 5 PAM backends.

Today's `README.md` (478 lines) and `docs/screenshots/` pipeline have two problems for someone who wants to **use it and understand it**:

1. **Comprehension & Conversion Friction in `README.md`:**
   - **17-badge wall** across 3 rows dilutes above-the-fold clarity.
   - **Quick Start is buried at line 221 (~6,000px down)** below 8 full-bleed stacked images, a Mermaid diagram, 9 Rust crates, and 28 connector rows — and source-build prerequisites only cover Ubuntu/Debian `apt`, omitting macOS, Windows, and Fedora/Arch Tauri v2 prerequisites.
   - **Triple screenshot repetition & vertical bloat:** The Queue & Closeout screen appears three separate times at 100% width (Hero dark, Visual Tour #1 dark, Theme #7 light), while new v4.0 surfaces (First-Run Onboarding Wizard, 18-Preset OKLCH Theme Studio, Langdock-shell AI Policy / 90-Tool Governance, and Langdock-shell OCSF Forensic Logs) are never shown.
   - **Maintainer noise mixed into user onboarding:** An 11-command CI/linter block (`clippy`, `zizmor`, `actionlint`) sits directly in the main reading flow, and lists of PAMs, AI providers, crypto parameters, and vendor names repeat 3–4 times in prose instead of scannable GFM alerts (`> [!IMPORTANT]`, `> [!TIP]`) and progressive `<details>` sections.

2. **Screenshot & Automated Capture Drift (`docs/screenshots/`, `e2e/`, `scripts/`):**
   - Three outdated PNGs (`05_admin_workbench_dark.png`, `06_settings_connectors_pam_dark.png`, `07_forensic_logs_dark.png`) still show the **old pre-Langdock horizontal top-tab bar** ("88 Allowlisted Read-Only Tools") and are still referenced by `docs/DESKTOP_UI_GUIDE.md` and `e2e/src/shots.ts`.
   - `scripts/regenerate-demo-assets.sh` checks for `09_theme_high_contrast.png` and `10_theme_tokyo_night.png` (which do not exist on disk) while ignoring the new Swarm, OSINT, Onboarding, and Appearance views.
   - Current v4.0 PNGs exhibit avoidable preview glitches:
     - `01_queue_closeout_dark.png` & `08_theme_light_modern.png` show red `SLA -214h 23m` / `9d ago` because Playwright's frozen clock (`2026-01-15` or live wall clock `2026-12-16`) was out of sync with `devPreviewSeed.ts` (`2026-12-06T14:10:00Z`).
     - `05_osint_workbench_dark.png` has an un-dismissed top banner (`OSINT lookup completed for 1.1.1.1 (ipv4)`).
     - `06_swarm_board_dark.png` displays a dev-only `Preview RBAC: analyst | tier2_analyst | admin` switcher bar (`data-testid="dev-preview-rbac-switcher"`).

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **User-First Comprehension Flow:** Enable a first-time visitor to understand *what SOCLens is*, *why its zero-webserver / fail-closed read-only AI design is safe*, *how to install and launch it in 2 minutes*, and *what daily workflows look like* within the first 90 seconds of reading.
- **Best-Practice GitHub & Tauri v2 Formatting (Firecrawl + Context7):**
  - Single compact badge row (**6 high-signal badges**: Release, Native Platforms, CI, OpenSSF Scorecard, SLSA L3 / Cosign / SBOM Supply Chain, AGPL-3.0 License).
  - Theme-aware `<picture>` (`prefers-color-scheme: light` / `dark`) for the above-the-fold Hero workbench.
  - Native GitHub Flavored Markdown Alerts (`> [!IMPORTANT]`, `> [!TIP]`) for critical trust guarantees and community sandbox testing callouts (never nested or consecutive).
  - Cross-platform Tauri v2 source-build prerequisites (macOS Xcode CLT, Windows MSVC + WebView2, Debian/Ubuntu `apt`, Fedora `dnf`, Arch `pacman` for `webkit2gtk-4.1`).
  - Progressive disclosure via `<details>` for source builds, Docker E2E labs, secondary Settings/Governance screenshots, the 63-backend validation matrix, and maintainer CI/smoke-test commands.
- **Complete, Glitch-Free v4.0 UI Screenshot Suite:**
  - Repair `e2e/src/shots.ts`, `e2e/tests/capture.spec.ts`, `e2e/src/helpers.ts`, and `scripts/regenerate-demo-assets.sh` so all 12 canonical v4.0 screenshots are deterministically regenerated at `1440×900` with synchronized demo clock (`2026-12-06T14:15:00Z`), zero dev-only RBAC bars, and zero transient toast banners.
  - Remove the 3 stale pre-Langdock PNGs and align `docs/DESKTOP_UI_GUIDE.md` (**Builder Call:** embed all 12 canonical v4.0 screenshots and update its outdated `Alt+1`–`Alt+7` / 73-tool headings to v4.0 `Alt+1`–`Alt+6` / 90 tools / 14 slash commands so readers clicking through from `README.md` see 100% consistent documentation).
- **100% Technical & Transparency Preservation:** Retain every v4.0 capability count (28 SOC platforms, 16 passive OSINT feeds, 8 AI/Copilot providers, 90 read-only agent tools, 5 PAM vaults, 18 OKLCH presets + Custom Studio, 9 Rust crates, OCSF v1.3.0 logs, SLSA L3/Cosign/SBOM, Solo-Dev + AI-Assisted Engineering Transparency, 63-backend testing matrix, and Vendor Non-Affiliation Disclaimer).

### Non-Goals
- Restructuring `docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md`, `SECURITY.md`, or `CONTRIBUTING.md` beyond verifying links from `README.md`.
- Changing any Rust backend logic, Tauri capabilities, or production runtime behavior.

### Anti-Goals (Failure Modes Even If Technically Valid)
- Turning `README.md` into shallow marketing fluff that hides the zero-webserver architecture, read-only AI guardrails, or honest 63-backend validation status.
- Leaving manual, non-reproducible screenshots in `docs/screenshots/` that get overwritten or broken the next time `./scripts/regenerate-demo-assets.sh` runs.
- Introducing external image hosts/CDNs, broken anchor links, banned terminology (`soclens-arch-tests`), real org/domain leaks (`leak_check`), or invisible Unicode.

---

## 3. Constraints

- Must pass `cargo test -p soclens-arch-tests` (including `workspace.rs` `zero_banned_old_code_terminology_in_workspace`, Unicode/BiDi, and zero-UI-CDN checks across `README.md`, `docs/**` including `docs/superpowers/**`, and `ui/`). Note: `docs/superpowers/` specs and plans are tracked in git in this repository and must never contain banned terminology enforced by `workspace.rs`.
- Must pass `cargo run --locked -p soclens-core --example leak_check` and `gitleaks detect --no-banner --redact` (strict RFC 2606 `.example`/`.example.com` domains and RFC 5737 documentation IPs in any examples or fixtures).
- All UI changes required for clean deterministic screenshot capture (e.g., hiding `dev-preview-rbac-switcher` when `data-e2e-capture="true"`) must be strictly scoped to E2E capture / dev-preview presentation and pass `npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build`.
- Every relative file, anchor, and image link in `README.md` and `docs/DESKTOP_UI_GUIDE.md` must resolve cleanly on disk.

---

## 4. Approaches Considered & Selected

1. **Approach A — User-First Showcase + Bento Visual Tour + Deterministic 12-Shot Suite *(Selected)***
   - *Summary:* Lead with clear purpose, 6 badges, theme-aware Hero `<picture>`, `[!IMPORTANT]` safety guarantee, *At a Glance* table, and *2-Minute Quick Start* above the fold; present daily workflows in a 2-column Bento Visual Tour (plus collapsible Governance & Theme Studio gallery) with zero duplicate screenshots; follow with the Mermaid zero-webserver architecture diagram, concise 9-crate & 28-connector matrices, Solo-Dev AI-Engineering Transparency, and collapsible 63-backend validation + maintainer verification drawers. Repair `e2e/` + `scripts/regenerate-demo-assets.sh` to deterministically capture all 12 v4.0 PNGs.
   - *Trade-off:* Slightly more upfront work to update `e2e/` and `docs/DESKTOP_UI_GUIDE.md`, in exchange for ~35% less scroll bloat, faster user comprehension, and 100% reproducible v4.0 screenshots.
   - *Why picked:* Directly serves the user's stated target reader ("someone who wants to use it and understand") while preserving full architectural and security substance on the main GitHub page.

2. **Approach B — Ultra-Lean ~180-Line Landing Page (Rejected)**
   - *Trade-off:* Offloads architecture diagrams, crate responsibilities, and the 63-backend testing matrix to `docs/`. Too thin for security practitioners who want to understand *how* SOCLens isolates credentials and restricts AI tools before downloading a binary.

3. **Approach C — Full-Width Stacked Dark/Light `<picture>` Pairs for Every Section (Rejected)**
   - *Trade-off:* Requires ~20–24 PNGs in git and preserves the 6,000px vertical image wall before readers reach installation or architecture explanations.

---

## 5. Detailed Design

### 5.1 Deterministic 12-Screenshot Canonical Set (`docs/screenshots/`)

Update `e2e/src/helpers.ts`, `e2e/src/shots.ts`, `e2e/tests/capture.spec.ts`, and `scripts/regenerate-demo-assets.sh` to capture and verify these 12 deterministic `1440×900` PNGs with `page.clock.install({ time: new Date("2026-12-06T14:15:00Z") })` (matching `devPreviewSeed.ts` so Queue SLAs display realistic active countdowns instead of `-214h`):

| # | Filename | View / Theme / State | Where Used |
| :- | :--- | :--- | :--- |
| 1 | `01_queue_closeout_dark.png` | `view=queue-chat` (Dark default), first row selected with `queue-inspector-drawer` open | `README.md` Hero `<picture>` (dark source & fallback) + `DESKTOP_UI_GUIDE.md` |
| 2 | `01_queue_closeout_light.png` | `view=queue-chat&theme=github-light` (`colorScheme: "light"`), first row selected with `queue-inspector-drawer` open | `README.md` Hero `<picture>` (light source) + Theme Showcase + `DESKTOP_UI_GUIDE.md` |
| 3 | `02_ai_threat_hunt_dark.png` | `view=free-chat` (Dark), Hunt channel with reasoning trace, SPL table & inline Sigma Conversion card | `README.md` Bento Tour (Row 1 Left) + `DESKTOP_UI_GUIDE.md` |
| 4 | `03_swarm_board_dark.png` | `view=swarm` (Dark), Multi-Swarm rail, Coordinator prompt & `@siem-hunter`/`@skeptic-verifier` Live Board (`dev-preview-rbac-switcher` hidden under `e2eCapture`) | `README.md` Bento Tour (Row 1 Right) + `DESKTOP_UI_GUIDE.md` |
| 5 | `04_knowledge_base_dark.png` | `view=knowledge` (Dark), Per-Tenant SOC Knowledge Base + Factual & Secret Guard Check | `README.md` Bento Tour (Row 2 Left) + `DESKTOP_UI_GUIDE.md` |
| 6 | `05_sigma_studio_dark.png` | `view=tools` -> `tools-tab-sigma` (Dark), Offline Rust Sigma YAML -> SPL + Live Splunk/Loki validation cards | `README.md` Bento Tour (Row 2 Right) + `DESKTOP_UI_GUIDE.md` |
| 7 | `06_osint_workbench_dark.png` | `view=tools` -> `tools-tab-osint` (Dark), enrich `1.1.1.1` across Shodan InternetDB, RIPEstat BGP & Recorded Future, with top completion banner dismissed | `README.md` Bento Tour (Row 3 Left) + `DESKTOP_UI_GUIDE.md` |
| 8 | `07_onboarding_wizard_dark.png` | `auth_phase=onboarding` (Dark), First-Run Guided Onboarding Wizard showing local SQLite / team PostgreSQL & integration setup rail | `README.md` Bento Tour (Row 3 Right) + `DESKTOP_UI_GUIDE.md` |
| 9 | `08_settings_integrations_dark.png` | `view=settings` -> `settings-nav-integrations` (Dark), Domain-filtered Integrations Hub (30+ cards & AI tool badges) | `README.md` Settings & Theme Gallery + `DESKTOP_UI_GUIDE.md` |
| 10 | `09_settings_ai_policy_dark.png` | `view=settings` -> `settings-nav-ai_policy` (Dark), AI Models, Loop Guards, Kill Switch & 90 Read-Only Tool Governance | `README.md` Settings & Theme Gallery + `DESKTOP_UI_GUIDE.md` |
| 11 | `10_settings_appearance_themes_dark.png` | `view=settings` -> `settings-nav-appearance` (`theme=tokyo-night`), 18 Curated WCAG AA/AAA OKLCH Theme Cards + Custom 3-Seed Studio | `README.md` Settings & Theme Gallery + `DESKTOP_UI_GUIDE.md` |
| 12 | `11_settings_forensic_logs_dark.png` | `view=settings` -> `settings-nav-forensic_logs` (Dark), OCSF v1.3.0 Forensic Audit Stream & Provenance Inspector | `README.md` Settings & Theme Gallery + `DESKTOP_UI_GUIDE.md` |

**Cleanup of obsolete files in `docs/screenshots/`:**
- Delete outdated pre-Langdock PNGs: `05_admin_workbench_dark.png`, `06_settings_connectors_pam_dark.png`, `07_forensic_logs_dark.png`, plus superseded old filenames (`03_knowledge_base_dark.png`, `04_sigma_studio_dark.png`, `05_osint_workbench_dark.png`, `06_swarm_board_dark.png`, `07_settings_integrations_dark.png`, `08_theme_light_modern.png`) once replaced by the clean `01`–`11` sequence above, and align `docs/DESKTOP_UI_GUIDE.md` headings (`Alt+1`–`Alt+6`, 90 tools, 14 slash commands) and image links in lockstep so zero orphan, contradictory, or broken references exist anywhere in the repo.
- Update the `@walkthrough` and `@themes` tests in `e2e/tests/capture.spec.ts` to match the Unified Langdock Shell selectors (`settings-nav-forensic_logs` instead of old top-tab `nav-tab-logs`, and `2026-12-06T14:15:00Z` clock) so the entire `e2e` Playwright suite passes 100%.

**UI E2E Polish Fixes (Builder Calls — Minimal, Non-Invasive):**
1. In `ui/src/views/SwarmView.tsx`, hide `data-testid="dev-preview-rbac-switcher"` when `isE2eCapture` (`window.location.search` contains `e2e=1` or `document.documentElement.dataset.e2eCapture === "true"`) so deterministic product screenshots never display a developer-only role toggle.
2. In `e2e/src/helpers.ts`, extend `buildCaptureUrl` to accept optional `authPhase` (for `?auth_phase=onboarding`) and `toolsTab` / `settingsSection` helpers if needed.
3. In `e2e/src/shots.ts`, for `06_osint_workbench_dark.png`, trigger the `1.1.1.1` enrichment in `prepare(page)`, wait for result cards to render, and click the top banner `Dismiss` button if visible before taking the screenshot.

---

### 5.2 `README.md` Information Architecture (User-First Flow)

Target length: **~330–370 lines** (concise, scannable, zero lost technical facts):

1. **Centered Hero Header**
   - `# SOCLens v4.0` + clear 1-line subtitle (`Local-First Native Desktop SOC Workbench — Pure Rust, Tauri v2 & React 19`).
   - 2-line plain-English value summary focused on what an analyst actually does in SOCLens.
   - Top navigation jump bar (`Quick Start · How It Works · Visual Tour · Integrations · Security & SLSA · Validation Matrix · Docs`).
   - **Single 6-badge row:** Release, Platforms (`macOS | Windows | Linux`), CI status, OpenSSF Scorecard, Supply Chain (`SLSA L3 · Cosign · CycloneDX SBOM`), and License (`AGPL-3.0-only`).
   - **Theme-Aware Hero `<picture>`:** `01_queue_closeout_light.png` (`prefers-color-scheme: light`) and `01_queue_closeout_dark.png` (`prefers-color-scheme: dark` + fallback `<img>`), showing the Unified Queue & Alert Inspector immediately.

2. **`> [!IMPORTANT]` Trust Guarantee & "At a Glance" Table**
   - One crisp GitHub `[!IMPORTANT]` callout explaining the **Zero-Webserver (`0` listening ports) + Fail-Closed Read-Only AI** guarantee.
   - **5-row "At a Glance" table** mapping *What You Do* -> *How SOCLens Handles It Locally* (Desktop Shell & 18 OKLCH Themes; Unified Queue & 28 SOC + 16 OSINT Connectors; 8 AI/Copilot Providers + 90 Read-Only Tools & Swarms; Offline Rust Sigma Studio & Per-Tenant Knowledge; OS Keyring / Vault v4 / 5 PAMs + SQLite or Team PostgreSQL Sync).

3. **Get Running in 2 Minutes (`## Quick Start`)** *(Moved up above the fold!)*
   - **1. Download Prebuilt Native Installer:** Direct table/bullets for **macOS** (`.dmg`), **Windows** (`.exe` NSIS), and **Linux** (`.AppImage` / `.deb`) from GitHub Releases + 1-line pointer to `SECURITY.md` for `SHA256SUMS.txt` / `gh attestation verify` / `cosign verify-blob` verification.
   - **2. First Launch (60-Second Guided Onboarding):** 3 short steps explaining what happens when you open `soclens` (choose standalone SQLite WAL or team PostgreSQL -> unlock OS Keyring or Argon2id Master Passphrase vault -> connect your first SIEM/EDR/OSINT feed or local Ollama model in the Onboarding Wizard, or explore offline tools right away).
   - **Collapsible `<details>`: Build from Source (macOS, Windows & Linux Tauri v2 Prerequisites):** Official Tauri v2 prerequisites for macOS (`xcode-select --install`), Windows (MSVC Build Tools + WebView2), Debian/Ubuntu (`apt` with `libwebkit2gtk-4.1-dev`), Fedora (`dnf` with `webkit2gtk4.1-devel`), and Arch (`pacman -S webkit2gtk-4.1`), followed by the `npm --prefix ui ci && npm --prefix ui run build && cargo build --release -p soclens-app` commands and `--check-bootstrap` flag.
   - **Collapsible `<details>`: Free Self-Hosted Local Docker SOC Lab (`127.0.0.1` only):** Quick commands to spin up OpenBao, Wazuh, OpenSearch, Elastic, MISP, OpenCTI, DFIR-IRIS, Mailpit, or Splunk Core locally without commercial SaaS accounts.

4. **Daily Analyst Workflow (`## Visual Tour`)**
   - Intro line listing the 6 keyboard shortcuts (`Alt+1` Threat Hunt · `Alt+2` Queue & Closeout · `Alt+3` Knowledge · `Alt+4` Tools Hub · `Alt+5` Settings · `Alt+6` Swarm · `Ctrl/Cmd+K` Command Palette).
   - **3×2 Bento Grid (6 distinct screenshots, zero duplicate Queue image):**
     - **AI Threat Hunt (`Alt+1`)** (`02_ai_threat_hunt_dark.png`) | **Investigation Swarm (`Alt+6`)** (`03_swarm_board_dark.png`)
     - **Per-Tenant Knowledge Base (`Alt+3`)** (`04_knowledge_base_dark.png`) | **Offline Rust Sigma Studio (`Alt+4`)** (`05_sigma_studio_dark.png`)
     - **16-Feed Passive OSINT Workbench (`Alt+4`)** (`06_osint_workbench_dark.png`) | **Guided First-Run Onboarding** (`07_onboarding_wizard_dark.png`)
   - **Collapsible `<details>` (or compact 2×2 grid — Builder Decision: keep **open 2×2 grid** for Settings, Governance, OKLCH Themes & OCSF Logs so readers immediately see the new Theme Studio and 90-Tool Governance without hidden clicks!):**
     - **Integrations Hub (`Alt+5`)** (`08_settings_integrations_dark.png`) | **90-Tool AI Policy & Kill Switch** (`09_settings_ai_policy_dark.png`)
     - **18-Preset OKLCH Theme Studio** (`10_settings_appearance_themes_dark.png`) | **OCSF v1.3.0 Forensic Audit Logs** (`11_settings_forensic_logs_dark.png`)

5. **How SOCLens Works Under the Hood (`## Architecture & Security Model`)**
   - Plain-language explanation of the single-binary `tauri://localhost` IPC boundary and outbound-only `rustls-tls` HTTPS model.
   - **Mermaid `flowchart LR` diagram** (quoted labels, GitHub dark/light neutral styling) showing Analyst Workstation (`UI <-> Tauri IPC <-> Guards / AI / Sigma / Secrets / SQLite`) -> Outbound HTTPS to SOC Stack, Passive OSINT, PAM Vaults, Local/Cloud LLMs, and optional TLS PostgreSQL (`LISTEN/NOTIFY`).
   - **4-Pillar Security Summary** (Least-Privilege Tauri CSP & Capabilities; Streaming Redaction, Untrusted Framing & AI Kill Switch; OS Keyring, Argon2id/AES-256-GCM-SIV Vault v4 & Memory-Only `pam://`; Hardened Transport TLS & Verifiable SLSA L3 / Cosign / CycloneDX SBOM Releases).
   - **Collapsible `<details>`: 9-Crate Rust Workspace Breakdown** (preserving the exact crate table for engineers inspecting the codebase without forcing casual users to read crate internals first).

6. **What Connects Today (`## Integrations & Capabilities`)**
   - **28 SOC Platform Connectors table** grouped across the 7 security domains (+ generic JSON, RFC-5322 `.eml`, and outbound webhooks).
   - Compact summary table for **16 Passive OSINT Feeds** (6 zero-key, 6 free-key, 4 `abuse.ch`), **8 AI / Microsoft Copilot Providers** (with 90 read-only tools & 14 slash commands), and **5 PAM Secret Managers**.

7. **Engineering Transparency & Community Validation (`## Solo-Dev Transparency & 63-Backend Validation Matrix`)**
   - Keep the standout **Solo Developer (`justsean9`) & AI-Assisted Engineering Transparency** section (why commercial sandbox validation matters + the 5 mechanical security enforcement layers).
   - `> [!TIP]` callout inviting practitioners with non-prod/sandbox access to commercial enterprise tools to help validate `❌` connectors.
   - **Collapsible `<details>`: Full Integration Testing Matrix (63 Backends — Mock/Unit · Live E2E · Human Validated)** (preserving all 63 rows accurately).
   - **Collapsible `<details>`: Maintainer Verification & Opt-In Live BYOL Smoke Tests** (consolidating the 11-line local CI verification suite + `live_e2e_cloud_byol` commands + RFC 2606/5737 sanitization checklist neatly in one contributor drawer).

8. **Documentation Hub, Vendor Non-Affiliation Disclaimer & License**
   - Direct links to `docs/README.md`, `docs/DESKTOP_UI_GUIDE.md`, `docs/SOLO_DEV_FREE_ACCOUNTS_AND_E2E_GUIDE.md`, `labs/e2e-free-soc/README.md`, `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`.
   - Complete **Vendor Non-Affiliation Disclaimer** and **AGPL-3.0-only License / NOTICE** footer.

---

## 6. What Is Left to the Builder

- Exact copy polish within each section while keeping prose direct, hype-free, and grounded in verified codebase facts.
- Exact Playwright locator waits in `e2e/src/shots.ts` (e.g., triggering OSINT `1.1.1.1` enrichment or waiting for pre-seeded preview state, scrolling `AppearanceSection` to display both curated OKLCH theme cards and Custom Studio controls cleanly within `1440×900`).
- Verification of all Markdown links, PNG byte sizes (`> 20 KiB`), `e2e` tests, `ui` tests/build, `soclens-arch-tests`, `leak_check`, and `gitleaks`.
