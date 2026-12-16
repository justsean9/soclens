# SOCLens v4.0 `README.md` & Deterministic UI Screenshot Overhaul Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Repair the deterministic Playwright screenshot pipeline to capture all 12 glitch-free v4.0 Unified Langdock Shell screenshots, align `docs/DESKTOP_UI_GUIDE.md`, and rewrite `README.md` into a user-first, scannable v4.0 showcase following GitHub Docs (GFM) and Tauri v2 best practices.

**Architecture:** First, hide the dev-only Swarm RBAC switcher during E2E capture (`?e2e=1` / `data-e2e-capture="true"`), then update `e2e/` and `scripts/regenerate-demo-assets.sh` to synchronize the synthetic clock (`2026-12-06T14:15:00Z`), support `auth_phase=onboarding` (`onboarding-shell`), and deterministically capture the 12 canonical `1440×900` PNGs while removing obsolete pre-Langdock PNGs. Finally, rewrite `README.md` and update `docs/DESKTOP_UI_GUIDE.md` against those 12 verified assets and run all workspace mechanical gates (`soclens-arch-tests`, `leak_check`, `gitleaks`, UI & E2E tests).

**Tech Stack:** React 19 / TypeScript 5.7 (Vite), Playwright (`@playwright/test`), Bash (`scripts/regenerate-demo-assets.sh`), GitHub Flavored Markdown (`<picture>`, Alerts, Mermaid), Cargo (`soclens-arch-tests`, `soclens-core` `leak_check`).

**Spec:** `docs/superpowers/specs/2026-12-16-readme-v4-redesign-design.md`

## Global Constraints

- Must pass `cargo test -p soclens-arch-tests` (including `workspace.rs` `zero_banned_old_code_terminology_in_workspace`, Unicode/BiDi, module `<= 1,100` LOC ceilings, and zero-UI-CDN checks across `README.md`, `docs/**` including `docs/superpowers/**`, and `ui/`). Never emit the 6-letter banned old-code word checked by `zero_banned_old_code_terminology_in_workspace`.
- Must pass `cargo run --locked -p soclens-core --example leak_check` and `gitleaks detect --no-banner --redact` (strict RFC 2606 `.example`/`.example.com` domains and RFC 5737 documentation IPs `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` in examples/docs).
- Must pass `npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build`.
- Every relative file link, anchor link, and image path in `README.md` and `docs/DESKTOP_UI_GUIDE.md` must resolve cleanly on disk, with all 12 screenshots `> 20480` bytes at `1440×900`.
- Preserve 100% of v4.0 capability facts: 28 SOC platforms, 16 passive OSINT feeds, 8 AI/Copilot providers, 90 read-only agent tools, 14 slash commands, 5 PAM vaults, 18 OKLCH presets + Custom Studio, 9 Rust crates, OCSF v1.3.0 logs, SLSA L3/Cosign/CycloneDX SBOM, Solo-Dev + AI-Assisted Engineering Transparency, 63-backend testing matrix, and Vendor Non-Affiliation Disclaimer.

## Review Focus

1. **Onboarding Wizard renders outside `app-shell`:** `App.tsx` returns `<OnboardingWizard />` (`data-testid="onboarding-shell"`) before `data-testid="app-shell"` when `auth_phase=onboarding`; `waitForDeterministicRender` and `capture.spec.ts` must accept per-shot `rootTestId` (`"onboarding-shell"`) instead of hardcoding `"app-shell"` (pinned in Task 2).
2. **OSINT lookup completion status banner pushes layout down:** Clicking sample `1.1.1.1` enrichment triggers `App.tsx`'s top status banner (`Dismiss` button); the OSINT shot `prepare` hook must dismiss that banner before taking the screenshot so chrome aligns cleanly (pinned in Task 2).
3. **Settings sidebar navigation replaces `primary-nav`:** Navigating into Settings replaces `nav-tab-*` with `settings-nav-*` items (`settings-nav-forensic_logs` rather than a top-level `nav-tab-logs`); `@walkthrough` in `capture.spec.ts` must click `settings-nav-forensic_logs` so the walkthrough test does not time out (pinned in Task 2).
4. **Orphan or broken screenshot paths after deleting old PNGs:** Removing superseded filenames (`03_knowledge_base_dark.png`, `04_sigma_studio_dark.png`, `05_admin_workbench_dark.png`, `05_osint_workbench_dark.png`, `06_settings_connectors_pam_dark.png`, `06_swarm_board_dark.png`, `07_forensic_logs_dark.png`, `07_settings_integrations_dark.png`, `08_theme_light_modern.png`) requires verifying zero broken Markdown image/link targets across both `README.md` and `docs/` (pinned in Task 3).
5. **GitHub Markdown Alert & Mermaid rendering pitfalls:** Consecutive or nested GFM alerts (`> [!IMPORTANT]`) fail to render properly on GitHub, and unquoted parentheses in Mermaid node labels cause syntax errors; every Mermaid node label must be quoted and alerts separated by standard blocks (pinned in Task 3).

---

### File Structure Map

- **Modify:** `ui/src/views/SwarmView.tsx` — suppress `data-testid="dev-preview-rbac-switcher"` when E2E capture mode (`?e2e=1` / `data-e2e-capture="true"`) is active.
- **Modify:** `ui/src/views/SwarmView.test.tsx` — unit test proving `dev-preview-rbac-switcher` is rendered in interactive dev preview and suppressed under E2E capture mode.
- **Modify:** `e2e/src/helpers.ts` — add `authPhase?: string` to `buildCaptureUrl` and `rootTestId = "app-shell"` to `waitForDeterministicRender`.
- **Modify:** `e2e/src/shots.ts` — define the 12 canonical v4.0 `SHOT_LIST` definitions (`01_queue_closeout_dark.png` through `11_settings_forensic_logs_dark.png`).
- **Modify:** `e2e/tests/capture.spec.ts` — pin clock to `2026-12-06T14:15:00Z`, pass `shot.authPhase` and `shot.rootTestId`, and update `@walkthrough` to use `settings-nav-forensic_logs` + Swarm/Tools Langdock selectors.
- **Modify:** `scripts/regenerate-demo-assets.sh` — remove stale PNGs prior to verification and assert all 12 canonical PNG filenames exist and exceed `20480` bytes.
- **Create / Update / Delete:** `docs/screenshots/*.png` — regenerate the 12 canonical v4.0 PNGs and remove the 9 superseded/outdated PNG filenames.
- **Modify:** `docs/DESKTOP_UI_GUIDE.md` — align view shortcuts (`Alt+1`–`Alt+6`), removed CLI subcommands, tool/skill counts (`90` tools, `14` slash skills), and embed all 12 canonical screenshots.
- **Modify:** `README.md` — rewrite to the user-first v4.0 showcase structure defined in Spec §5.2.

---

### Task 1: Hide Dev-Only Swarm RBAC Switcher During E2E Capture

**Files:**
- Modify: `ui/src/views/SwarmView.tsx:65-141`
- Test: `ui/src/views/SwarmView.test.tsx`

**Interfaces:**
- Consumes: `window.location.search` (`e2e=1` / `e2e=true`) and `document.documentElement.dataset.e2eCapture === "true"` (set by `useE2eCaptureDataset()` in `ui/src/hooks/useShellUiSync.ts` and `waitForDeterministicRender()` in `e2e/src/helpers.ts`).
- Produces: `SwarmView` omits `[data-testid="dev-preview-rbac-switcher"]` whenever E2E capture mode is active, while keeping it visible in normal `?preview=1` sessions.

- [ ] **Step 1: Add failing test in `ui/src/views/SwarmView.test.tsx`**

Add a test case asserting that when `devPreview={true}` and `document.documentElement.dataset.e2eCapture = "true"` (with cleanup in `afterEach`), `screen.queryByTestId("dev-preview-rbac-switcher")` is `null`, whereas without `e2eCapture` it remains in the document.

- [ ] **Step 2: Run UI unit test to verify it fails**

Run: `npm --prefix ui test -- src/views/SwarmView.test.tsx`
Expected: FAIL because `dev-preview-rbac-switcher` is still rendered when `dataset.e2eCapture === "true"`.

- [ ] **Step 3: Gate `dev-preview-rbac-switcher` in `ui/src/views/SwarmView.tsx`**

Compute `isE2eCapture` inside `SwarmView` (checking `document.documentElement.dataset.e2eCapture === "true"` or `new URLSearchParams(window.location.search).get("e2e")` in `["1", "true"]`) and render `data-testid="dev-preview-rbac-switcher"` only when `devPreview && !isE2eCapture`.

- [ ] **Step 4: Run UI tests & typecheck to verify pass**

Run: `npm --prefix ui run typecheck && npm --prefix ui test -- src/views/SwarmView.test.tsx`
Expected: PASS (0 type errors, all `SwarmView.test.tsx` assertions green).

- [ ] **Step 5: Commit Task 1**

```bash
git add ui/src/views/SwarmView.tsx ui/src/views/SwarmView.test.tsx
git commit -m "fix(ui,swarm): hide dev-preview RBAC switcher during deterministic E2E capture"
```

---

### Task 2: Update Deterministic 12-Shot Playwright Suite & Regenerate Clean v4.0 PNGs

**Files:**
- Modify: `e2e/src/helpers.ts`
- Modify: `e2e/src/shots.ts`
- Modify: `e2e/tests/capture.spec.ts`
- Modify: `scripts/regenerate-demo-assets.sh`
- Delete & Create: `docs/screenshots/*.png`

**Interfaces:**
- Consumes: Task 1's clean `SwarmView` E2E capture rendering; `auth_phase=onboarding` from `ui/src/ipc/devPreviewAuth.ts`; `2026-12-06T14:10:00Z` seed horizon from `ui/src/ipc/devPreviewSeed.ts`.
- Produces:
  - `buildCaptureUrl(baseUrl: string, opts?: { view?: string; theme?: string; authPhase?: string }): string` in `e2e/src/helpers.ts`
  - `waitForDeterministicRender(page: Page, rootTestId?: string): Promise<void>` in `e2e/src/helpers.ts` (defaults `rootTestId` to `"app-shell"`)
  - `ShotDefinition` in `e2e/src/shots.ts` with `view?: "free-chat" | "queue-chat" | "swarm" | "tools" | "settings" | "knowledge"`, `authPhase?: "onboarding"`, `rootTestId?: string`, and the exact 12 canonical filenames:
    1. `01_queue_closeout_dark.png`
    2. `01_queue_closeout_light.png`
    3. `02_ai_threat_hunt_dark.png`
    4. `03_swarm_board_dark.png`
    5. `04_knowledge_base_dark.png`
    6. `05_sigma_studio_dark.png`
    7. `06_osint_workbench_dark.png`
    8. `07_onboarding_wizard_dark.png`
    9. `08_settings_integrations_dark.png`
    10. `09_settings_ai_policy_dark.png`
    11. `10_settings_appearance_themes_dark.png`
    12. `11_settings_forensic_logs_dark.png`

- [ ] **Step 1: Update `e2e/src/helpers.ts` for `authPhase` and `rootTestId`**

Extend `buildCaptureUrl` to set `url.searchParams.set("auth_phase", opts.authPhase)` when `opts?.authPhase` is provided, and parameterize `waitForDeterministicRender(page: Page, rootTestId = "app-shell")` so onboarding shots wait on `page.getByTestId(rootTestId)`.

- [ ] **Step 2: Define the 12 canonical v4.0 shots in `e2e/src/shots.ts`**

Implement `SHOT_LIST` matching Spec §5.1:
- `01_queue_closeout_dark.png` (`view: "queue-chat"`, `colorScheme: "dark"`): click first `[data-testid^='queue-row-']`, wait for `queue-inspector-drawer`.
- `01_queue_closeout_light.png` (`view: "queue-chat"`, `theme: "github-light"`, `colorScheme: "light"`): click first `[data-testid^='queue-row-']`, wait for `queue-inspector-drawer`.
- `02_ai_threat_hunt_dark.png` (`view: "free-chat"`, `colorScheme: "dark"`): wait for `free-chat-view`.
- `03_swarm_board_dark.png` (`view: "swarm"`, `colorScheme: "dark"`): wait for `swarm-view`, assert `page.getByTestId("dev-preview-rbac-switcher")` has count `0`.
- `04_knowledge_base_dark.png` (`view: "knowledge"`, `colorScheme: "dark"`): wait for `knowledge-view`.
- `05_sigma_studio_dark.png` (`view: "tools"`, `colorScheme: "dark"`): wait for `sigma-studio-workbench`.
- `06_osint_workbench_dark.png` (`view: "tools"`, `colorScheme: "dark"`): click `tools-tab-osint`, wait for `osint-lookup-panel`, click `osint-sample-1.1.1.1` (and submit lookup if not auto-triggered), wait for `osint-results-section`, and if `page.getByRole("button", { name: "Dismiss" })` is visible, click it and wait for it to detach so zero top status banner remains.
- `07_onboarding_wizard_dark.png` (`authPhase: "onboarding"`, `rootTestId: "onboarding-shell"`, `colorScheme: "dark"`): wait for `onboarding-shell` and `onboarding-checklist-rail`.
- `08_settings_integrations_dark.png` (`view: "settings"`, `colorScheme: "dark"`): click `settings-nav-integrations`, wait for `integrations-hub`.
- `09_settings_ai_policy_dark.png` (`view: "settings"`, `colorScheme: "dark"`): click `settings-nav-ai_policy`, wait for `ai-task-routing-panel` or AI policy heading.
- `10_settings_appearance_themes_dark.png` (`view: "settings"`, `theme: "tokyo-night"`, `colorScheme: "dark"`): click `settings-nav-appearance`, wait for `theme-card-tokyo-night`.
- `11_settings_forensic_logs_dark.png` (`view: "settings"`, `colorScheme: "dark"`): click `settings-nav-forensic_logs`, wait for `forensic-logs-view`.

- [ ] **Step 3: Synchronize clock & Langdock selectors in `e2e/tests/capture.spec.ts` and update `scripts/regenerate-demo-assets.sh`**

In `e2e/tests/capture.spec.ts`:
- Change both `page.clock.install(...)` timestamps from `2026-01-15T14:30:00Z` to `2026-12-06T14:15:00Z`.
- Pass `{ view: shot.view, theme: shot.theme, authPhase: shot.authPhase }` to `buildCaptureUrl`, and `shot.rootTestId ?? "app-shell"` to `waitForDeterministicRender` and the post-screenshot visibility assertion.
- In `@walkthrough`, replace the obsolete `page.getByTestId("nav-tab-logs").click()` on line 169 with `await page.getByTestId("settings-nav-forensic_logs").click()`.

In `scripts/regenerate-demo-assets.sh`:
- Remove the 9 obsolete/superseded PNGs (`03_knowledge_base_dark.png`, `04_sigma_studio_dark.png`, `05_admin_workbench_dark.png`, `05_osint_workbench_dark.png`, `06_settings_connectors_pam_dark.png`, `06_swarm_board_dark.png`, `07_forensic_logs_dark.png`, `07_settings_integrations_dark.png`, `08_theme_light_modern.png`) before running capture, and set `EXPECTED_PNGS` to the 12 canonical filenames (`01_queue_closeout_dark.png` through `11_settings_forensic_logs_dark.png`).

- [ ] **Step 4: Run `./scripts/regenerate-demo-assets.sh` & full Playwright E2E suite, and visually inspect the generated PNGs**

Run: `./scripts/regenerate-demo-assets.sh`
Expected: Exit `0` with `[+] All 12 demo screenshots regenerated and verified.` Also run `E2E_BASE_URL=...` (or via a quick local Vite server) `npm --prefix e2e test` if `capture` only runs `@screenshots` so `@walkthrough` and `@themes` also pass 100%, then visually inspect key PNGs (`01_queue_closeout_dark.png`, `03_swarm_board_dark.png`, `06_osint_workbench_dark.png`, `07_onboarding_wizard_dark.png`, `10_settings_appearance_themes_dark.png`, `11_settings_forensic_logs_dark.png`) to confirm clean SLAs, zero banners, and zero dev RBAC switchers.

- [ ] **Step 5: Commit Task 2**

```bash
git add e2e/ scripts/regenerate-demo-assets.sh docs/screenshots/
git commit -m "test(e2e,screenshots): regenerate 12 deterministic v4.0 Langdock UI screenshots"
```

---

### Task 3: Rewrite `README.md` (User-First v4.0 Showcase) & Align `docs/DESKTOP_UI_GUIDE.md`

**Files:**
- Modify: `README.md`
- Modify: `docs/DESKTOP_UI_GUIDE.md`

**Interfaces:**
- Consumes: The 12 verified PNG files in `docs/screenshots/` produced by Task 2.
- Produces:
  - User-first `README.md` (~330–370 lines) implementing all 8 sections of Spec §5.2.
  - Updated `docs/DESKTOP_UI_GUIDE.md` aligned to v4.0 (`Alt+1`–`Alt+6`, 90 read-only tools, 14 slash skills, embedded Queue AI Chat tab, First-Run Onboarding, Investigation Swarm, 16-Feed OSINT Workbench, Unified Settings, and all 12 new `screenshots/*.png` paths).

- [ ] **Step 1: Update `docs/DESKTOP_UI_GUIDE.md` to v4.0 Langdock Shell & 12 Screenshots**

In `docs/DESKTOP_UI_GUIDE.md`:
- Remove the removed CLI subcommand examples (`sigma convert`, `sigma export`, `leak-check`, `doctor`), keeping `./target/release/soclens` and `./target/release/soclens --check-bootstrap --live --sync`.
- Align Persistent Chrome & View headings to the 6 primary v4.0 views (`Alt+1` AI Threat Hunt, `Alt+2` Queue & Closeout, `Alt+3` Knowledge, `Alt+4` Tools Hub, `Alt+5` Unified Settings, `Alt+6` Investigation Swarm) plus First-Run Guided Onboarding (`screenshots/07_onboarding_wizard_dark.png`).
- Update tool/skill counts (`90` read-only tools, `14` slash skills) and Queue Inspector copy (5 tabs including embedded `AI Chat` + `Graph`, removing removed `Ctrl/Cmd + Shift + D` floating/docked toggle).
- Embed all 12 canonical `screenshots/01_*.png`..`screenshots/11_*.png` images across their matching sections.

- [ ] **Step 2: Rewrite `README.md` following Spec §5.2**

Write `README.md` (~330–370 lines) with:
1. **Centered Hero:** `# SOCLens v4.0`, 1-line subtitle, 2-line analyst workflow value summary, top jump links, single 6-badge row (Release, Platforms, CI, OpenSSF Scorecard, SLSA L3/Cosign/SBOM, AGPL-3.0-only), and `<picture>` (`01_queue_closeout_light.png` light / `01_queue_closeout_dark.png` dark + fallback).
2. **`> [!IMPORTANT]` Trust Guarantee + 5-Row *At a Glance* Table:** Zero-webserver (`0` listening ports) + fail-closed read-only AI summary and 5-pillar table.
3. **`## Quick Start` (Above the Fold):** Option 1 Prebuilt Native Installers (macOS `.dmg`, Windows `.exe`, Linux `.AppImage`/`.deb` + `SECURITY.md` verification link); First-Launch 60-Second Onboarding steps; `<details>` Build from Source with official Tauri v2 prerequisites for macOS, Windows, Debian/Ubuntu, Fedora, and Arch; `<details>` Free Local Docker E2E SOC Lab (`127.0.0.1`-only).
4. **`## Visual Tour`:** Keyboard shortcut bar (`Alt+1`–`Alt+6`, `Ctrl/Cmd+K`) -> **3×2 Bento Grid** (`02_ai_threat_hunt_dark.png`, `03_swarm_board_dark.png`, `04_knowledge_base_dark.png`, `05_sigma_studio_dark.png`, `06_osint_workbench_dark.png`, `07_onboarding_wizard_dark.png`) -> **2×2 Unified Settings, Governance & OKLCH Theme Grid** (`08_settings_integrations_dark.png`, `09_settings_ai_policy_dark.png`, `10_settings_appearance_themes_dark.png`, `11_settings_forensic_logs_dark.png`).
5. **`## Architecture & Security Model`:** Single-binary `tauri://localhost` + outbound `rustls-tls` explanation, quoted-label Mermaid `flowchart LR`, 4-pillar security posture (Tauri CSP/capabilities, streaming redaction & Kill Switch, OS Keyring/Argon2id/AES-256-GCM-SIV + 5 PAMs, TLS & SLSA L3/Cosign/SBOM releases), and `<details>` 9-Crate Rust Workspace table.
6. **`## Integrations & Capabilities`:** 28 SOC Platform Connectors table across 7 domains (+ JSON, `.eml`, webhooks), plus concise breakdown of 16 Passive OSINT Feeds, 8 AI/Microsoft Copilot Providers (90 read-only tools, 14 slash commands, 6 `@persona` handles), and 5 PAM Backends.
7. **`## Solo-Dev Transparency & 63-Backend Validation Matrix`:** Solo developer (`justsean9`) + AI-assisted engineering transparency & 5 mechanical guardrail layers, `> [!TIP]` commercial sandbox testing callout, `<details>` Full 63-Backend Testing Matrix (63/63 Mock/Unit · 39/63 Live E2E · 31/63 Human Validated), and `<details>` Maintainer Verification & Opt-In Live BYOL Smoke Tests.
8. **`## Documentation, Disclaimer & License`:** Documentation links, complete Vendor Non-Affiliation Disclaimer, and `AGPL-3.0-only` / `NOTICE` footer.

- [ ] **Step 3: Verify all Markdown image/file/anchor links and run full repository verification gates**

Run a link & asset check script plus the repository mechanical gates:
```bash
python3 -c '
import pathlib, re, sys
root = pathlib.Path(".")
for md_rel in ["README.md", "docs/DESKTOP_UI_GUIDE.md"]:
    md_path = root / md_rel
    text = md_path.read_text(encoding="utf-8")
    headings = set()
    for line in text.splitlines():
        m = re.match(r"^#{1,6}\s+(.+)$", line)
        if m:
            slug = re.sub(r"[^\w\s-]", "", m.group(1).lower()).strip()
            slug = re.sub(r"\s+", "-", slug)
            headings.add(slug)
    for m in re.finditer(r"<a\s+id=\"([^\"]+)\"", text):
        headings.add(m.group(1))
    targets = re.findall(r"(?:!\[[^\]]*\]|\[[^\]]+\])\(([^)]+)\)|srcset=\"([^\"]+)\"|src=\"([^\"]+)\"|href=\"([^\"]+)\"", text)
    for tup in targets:
        raw = next(x for x in tup if x)
        if raw.startswith(("http://", "https://", "mailto:")):
            continue
        file_part, _, anchor = raw.partition("#")
        if file_part:
            resolved = (md_path.parent / file_part).resolve()
            if not resolved.exists():
                sys.exit(f"Broken path in {md_rel}: {raw} -> {resolved}")
        elif anchor and anchor not in headings:
            sys.exit(f"Broken anchor in {md_rel}: #{anchor}")
print("All local links, images, and anchors verified OK")
'
npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build
cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
gitleaks detect --no-banner --redact
```
Expected: `All local links, images, and anchors verified OK`, all UI tests & build green, `soclens-arch-tests` green, `leak_check` exit `0`, and `gitleaks` 0 leaks found.

- [ ] **Step 4: Commit Task 3 (and spec/plan docs)**

```bash
git add README.md docs/DESKTOP_UI_GUIDE.md docs/superpowers/specs/2026-12-16-readme-v4-redesign-design.md docs/superpowers/plans/2026-12-16-readme-v4-redesign.md
git commit -m "docs(readme,ui-guide): redesign v4.0 README for user comprehension with new UI tour"
```
