# Queue Triage Workbench Redesign (Unified Langdock + Linear/Datadog)

**Date:** 2026-12-19 (migrated 2026-12-18 from `docs/superpowers/specs/2026-12-14-queue-triage-workbench-design.md`; reconciled through `ae5abc6`)
**Status:** Implemented (Unified Workbench + Splunk ES 8.x+ Dynamic Workflow, Token Hydration, Notes Sync & Queue UX)
**Target Area:** SOCLens v4.0 Queue & Triage Stack (`crates/soclens-guards/src/spl/mod.rs`, `crates/soclens-core/src/alert_schema.rs`, `crates/soclens-connectors/src/splunk/**`, `crates/soclens-storage/src/{queue_repo,queue_notes_merge}.rs`, `src-tauri/src/commands/{es_workflow,splunk_sync,queue_v2,queue_v2_ops,chat_core}.rs`, `ui/src/components/shell/{AppSidebar,Topbar}.tsx`, `ui/src/views/QueueCloseoutView.tsx`, `ui/src/views/queue/**`, `ui/src/lib/{esWorkflow,queueFormatters,queueHydrate,queueGrouping,queueQueryParser}.ts`, `AGENTS.md`)

> [!NOTE]
> **Implementation & Reconciliation Status (audited against `ae5abc6`, 2026-12-19):** Core workbench redesign (`a5c593e`, `31e8f3f`, `3387b8f`, `1716d94`, `76ba254`) and Splunk ES 8.x+ dynamic workflow, token hydration, notes sync/dedupe, tenant mapping, grouping, quick workflow controls, and human-readable formatting (`1a28b50..ae5abc6`) are shipped. Per `AGENTS.md` Code Precedence:
> - **Intentionally superseded (do not re-add unless requested):** Floating/docked Queue Copilot modes, Topbar pop-out toggle, `Pop Out`/`Dock`/`Pin`, and `Cmd/Ctrl+Shift+D` were removed in favor of the embedded `AI Chat` tab (`cc52a63`); multi-thread tabs and `+ Tab` creation were removed (`d252581`); sidebar source plain-click was changed to direct multi-toggle with `Alt`-click solo (`76ba254`).
> - **Resolved since prior audit:** Native `popover="auto"` with `@supports (position-area: block-end)` anchor positioning and viewport-clamped JS fallback is now wired onto `Group`, `Filters`, `Display` (`QueueCommandPopovers.tsx`), and `Quick Close` (`QueueQuickClosePopover.tsx`).
> - **Remaining minor follow-ups:**
>   1. Wire native `popover="auto"` onto Inspector `More actions` (`QueueInspectorSheet.tsx` still uses a React conditional `div`, and its `Escape` listener does not stop propagation).
>   2. `Display` popover uses up/down move buttons instead of drag-order (drag-and-drop exists on `QueueTable` headers).
>   3. Align `QueueCloseoutModal.tsx`'s `distinctTenants` empty-`tenant_id` check with `isSingleTenantSelection` (already enforced fail-closed by `handleSafeBulkCloseout`/`handleOpenGroupCloseout`), and trim unused prior `copilotMode`/`copilotOpen` fields (`ui/src/types/queue.ts`, `ui/src/lib/alertProviders.ts`, `ui/src/hooks/useQueuePinnedCopilot.ts`). `QueueInspectorSheet.tsx` is 739 LOC (under the 1,100 LOC hard cap, above the 500 LOC target).

---

## 1. Intent & Why

SOC analysts spend most of their shift inside **Queue & Closeout** scanning multi-source alerts (SIEM, EDR, email security, threat intel), isolating specific customers or sites (such as SentinelOne `mdr-*` sites), correlating related detections, and triaging or escalating threats.

Two live browser audits at `1440x900` (including after syncing `dev` `0ba5f09` with the new Langdock left `AppSidebar` shell and Plane inline composer) showed six concrete problems:
1. **Shell mismatch:** While on `Queue & Closeout`, `AppSidebar` (`260px`) still mounts `AppSidebarHuntTree` underneath Primary Nav (leaving `General Threat Hunt` highlighted in blue simultaneously with `Queue & Closeout`), while `Topbar` (`40px`) stays mostly blank because `#topbar-view-slot` is hardcoded to `activeView === "free-chat"`.
2. **Severe split-pane cramping:** Inside the `1180px` workspace (`584px` left pane in 50/50 split), Queue's two-row header wraps to `134px` (`174px` with Topbar) with a stranded `|` divider, `SOURCE` overflows its `74px` column, and the Inspector's Meta+Tabs bar wraps to `70px`.
3. **Idle connector clutter & plain search:** Presets and sources expose `+20 idle` unconfigured connectors with no active state on `All Open`. Search only runs plain substring `.includes()` over 7 fields, missing SentinelOne `site_name`, `ProviderFieldMapping` fields, wildcards (`mdr-*`), structured tokens, and negation.
4. **No grouping or cluster awareness:** Alerts appear only as a flat list with no grouping by site, site prefix, rule, or related attack story, and no visual clue when alerts cluster around the same host, IOC, or campaign.
5. **Inspector redundancy & AI Chat chrome bloat:** The sticky closeout dock vanishes on `Evidence`, `Graph`, and `AI Chat`; `Details` and `Evidence` duplicate the same cards; `Graph` clips nodes outside `max-h-72`; and `AI Chat` stacks 5 chrome bars (`241px`), duplicates the alert title/source/tenant, keeps a redundant top `Tools (37/37)` button alongside the new Plane composer's `5 Suites`, and omits Hunt's inline model picker pill.
6. **UI & accessibility bugs:** Centered sortable headers over left-aligned cells, invalid `aria-sort="none"` on inactive headers, red SLA lines flattening `Low`/`Medium` severity contrast, right-skewed bulk bar (`left-1/2` without centering), invisible split resize handle, `Reset Filters` buried in `View & Actions`, `Escape` closing both a popover and the Inspector underneath, and hardcoded `⌘↵` on Linux/Windows.

This redesign integrates Queue natively into SOCLens's **unified Langdock shell** (`AppSidebar` contextual tree + `#topbar-view-slot` portal) and combines **Intercom's queue buckets**, **Datadog's Table vs. Split toggle and correlated work items**, and **Linear/Plain's narrow split card rail and keyboard-first triage speed**, while preserving SOCLens's floating pop-out AI Copilot, strict analyst-confirmed closeout safety, and single-tenant boundaries.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Native Langdock shell cohesion (and repo-wide standard):** Swap the lower contextual area of `AppSidebar` to `<AppSidebarQueueTree />` when `activeView === "queue-chat"` (zero double sidebars), generalize `#topbar-view-slot` in `Topbar.tsx` for all views, and codify this dynamic shell pattern in `AGENTS.md` so all future UIs follow the same architecture.
- **High-speed triage:** Land on a full-width, cleanly aligned Queue table; click any row to inspect in a right slide-over drawer with `↑`/`↓` stepping, or toggle into a Linear-style narrow card rail (`Table | Split`, shortcut `v`) for sustained side-by-side triage.
- **Active connectors only:** Display only enabled alert-producing connectors (plus any source with live alerts loaded in the queue) in the sidebar Sources list. Never show disabled/unconfigured connectors or `+N idle`.
- **Freeform structured + wildcard filtering:** Support bare wildcards (`mdr-*`), structured tokens (`site:mdr-*`, `sev:crit,high`, `verdict:tp`, `-verdict:fp`, `conf:>=90`), mapped `ProviderFieldMapping` fields, and 1-click Saved Views in the sidebar.
- **Flexible grouping + tenant-isolated auto-clustering:** Group by `Site`, `Site Prefix`, `Tenant`, `Source`, `Severity`, `AI Verdict`, `Rule / Title`, `Owner`, or `Auto-Clusters`, with actionable group headers (`Select`, `Review & Close FPs`, `Correlate in Copilot`) and non-destructive auto-cluster notifications even in flat mode.
- **Full Plane composer parity & preserved floating Copilot:** Retain all three Copilot modes (`floating` draggable/resizable/pinnable hover window, `docked` right rail, `embedded` `AI Chat` tab), strip duplicate chrome and redundant top `Tools (37/37)`, add Hunt's inline model picker pill to Queue's Plane composer, and fix 2-row wrapping inside the `440px` floating window.
- **Fix every browser-audit & accessibility defect:** Left-aligned headers, compliant `aria-sort`, calm SLA hierarchy, centered bulk bar with bottom scroll clearance, visible resize handle, persistent closeout dock across all Inspector tabs, deduplicated `Details` vs. `Evidence`, auto-fit `Graph`, native Popover API + `Escape` layering, and OS-aware shortcut hints (`Ctrl+↵` / `⌘↵`).

### Non-Goals
- Phase 1 UI shell, site resolution, grouping, and deterministic auto-clustering run client-side over loaded `AlertQueueItem[]` and `ProviderFieldMapping[]` without database schema migrations. (Phase 2 Splunk ES 8.x+ dynamic workflow, token hydration, and notes sync intentionally extend the Rust backend and IPC contract as documented in Sections 5.8–5.10.)
- Do not alter backend AI triage prompts or Hunt/Swarm orchestration logic as part of Queue workbench changes.

### Anti-Goals (Non-Negotiable Failure Conditions)
- **NEVER auto-close or 1-click instant closeout:** No button, hover action, keyboard shortcut without review, or AI verdict may ever close an alert upstream automatically. Every closeout path (row hover `Close Out...`, group header `Close Group…` / `Review & Close FPs`, Inspector `Close Out`, and the Action Dock `Quick Close` popover) MUST require explicit analyst review and confirmation of target End Status and valid Disposition (`QueueCloseoutDialog`, `QueueCloseoutModal`, or `QueueQuickClosePopover` submitting `Close as <Status>`). Safe non-closing workflow transitions (`Start (In-progress)` and `Reopen` preserving existing disposition) may execute in 1 click when permitted by `allowed_transitions`.
- **NEVER allow cross-tenant bulk closeout, clustering, or correlation:** Auto-clustering, AI Copilot correlation, multi-select bulk closeout, and group bulk closeout MUST all fail closed whenever target alerts span `> 1` distinct `tenant_id` (case-insensitive normalized).
- **NEVER mutate local DB state on rejected Splunk ES workflow transitions:** Any pre-flight policy violation or upstream `4xx` / HTTP 200 `Failure` rejection MUST abort before mutating `queue_items` or `notes_json`.
- **Zero ReDoS / UI freeze on freeform queries:** Wildcard (`*`, `?`) matching must never pass user strings to `new RegExp(...)`; matching runs via an iterative linear-time two-pointer glob matcher with bounded query length (max 512 chars) and token count (max 32 tokens).
- **Zero double sidebars or over-sized modules:** Never mount a second sidebar beside `AppSidebar`; keep every new/refactored module targeting `<= 500 LOC` (hard ceiling `<= 1,100 LOC`).
- **No shortcut regressions:** Keep existing shortcuts (`j`, `k`, `x`, `a`, `r`, `e`/`n`, `c`, `/`, `i`, `1-9`, `Cmd/Ctrl+Enter`, `Ctrl/Cmd+B`, `Esc`) intact.

---

## 3. Constraints, Security Invariants & Web Platform Policy

- **Zero-webserver & bounded frontend state:** All queue UI prefs persist via existing `QueueUiPrefs` (`onUpdateQueueUiPrefs`) and `workspaceUiState.ts` (`saveWorkspaceUiStatePatch("queue", ...)`), sanitized with strict allowlists and bounded lengths.
- **Zero Unsafe DOM Sinks:** No `dangerouslySetInnerHTML`, `innerHTML`, `eval`, or `new Function`.
- **Tauri v2 WebView Browser Support Policy (Modern Web Guidance):** SOCLens ships on WebView2 (Windows), WKWebView (macOS), and WebKitGTK (Linux). Use **Baseline Widely Available** web platform features directly (`@container` size queries, `inert`, `<dialog>`, `Intl.Collator`), and gate Newly/Limited features (`popover="auto"`, CSS Anchor Positioning `position-area` / `position-try-fallbacks`, `content-visibility: auto`, `@starting-style` + separate `transition-behavior: allow-discrete`) behind `@supports` or lightweight inline feature-detected fallbacks with zero extra npm polyfill dependencies.
- **Dual-Chat Parity & Knowledge Parity:** Embedded, floating, and docked Queue Copilot continue using `QueueCopilotShell` -> `DualChat` with identical redaction, tool audit, Kill Switch, Saved Commands, Plane composer controls, live streaming, and manual-only learning behavior.

---

## 4. Approaches Considered

| Approach | Summary | Trade-offs | Verdict |
| :--- | :--- | :--- | :--- |
| **A. Unified Langdock + Linear/Datadog Workbench** | Mount Queue's Intercom rail directly inside `AppSidebar` (`<AppSidebarQueueTree />`), project Queue title/controls into the `40px` `#topbar-view-slot`, single `40px` freeform query & grouping bar, Table + Slide-Over Drawer default, Linear compact card rail in Split mode, auto-cluster banner + grouping, Plane composer parity, preserved floating Copilot, and `AGENTS.md` shell rule. | Coordinates changes across `AppSidebar`, `Topbar`, `QueueCloseoutView`, `QueueTable`, and `QueueInspectorSheet`; updates existing shell/queue tests cleanly. | **Selected** |
| **B. Separate Inner Queue Sidebar (Double Sidebar)** | Adds a `216px` Intercom rail inside `QueueCloseoutView` beside the `260px` `AppSidebar`. | Consumes `476px` on the left, leaves `AppSidebarHuntTree` awkwardly mounted on Queue, and breaks Langdock shell cohesion. | Rejected |
| **C. Top-Bar Only (No Sidebar Tree)** | Keeps Queue views in top dropdowns/pills without using `AppSidebar`. | Loses always-visible bucket/source/saved-view counts and still leaves `AppSidebarHuntTree` orphaned on Queue. | Rejected |

---

## 5. Detailed Design

### 5.1 Unified Langdock Shell Integration (`AppSidebar`, `Topbar`, `AGENTS.md`)

#### Contextual `AppSidebar` (`ui/src/components/shell/AppSidebar.tsx`)
When expanded (`240–360px`, default `260px`, collapsible to `52px` via `Ctrl/Cmd+B`):
- **Top fixed section (unchanged):** Brand + collapse toggle, `New Hunt`, `Search (Ctrl+K)`, and Primary Nav (`Queue & Closeout`, `AI Threat Hunt`, `Knowledge`, `Swarm`, `Tools`, `Saved Commands`, `Settings`).
- **Bottom view-contextual section:**
  - `activeView === "free-chat"` -> renders `<AppSidebarHuntTree />`
  - `activeView === "queue-chat"` -> renders a portal target `<div id="sidebar-view-slot" data-testid="sidebar-view-slot" />` into which `QueueCloseoutView` portals `<AppSidebarQueueTree />` (keeping Queue state cleanly owned by `QueueCloseoutView` without bloating `AppSidebarProps`!)
  - `activeView === "settings"` -> continues swapping to `<SettingsSidebar embedded />` with `← Back to app`
  - Other views (`knowledge`, `swarm`, `tools`) -> render `#sidebar-view-slot` cleanly (empty when a view has no sidebar tree yet, never leaving `AppSidebarHuntTree` falsely active on non-Hunt views!).
- **Fix collapsed `52px` badge spacing:** Adjust badge right offset slightly (`-right-0.5 -top-0.5`) so `10` and `ADM` sit cleanly inside the `52px` icon rail without touching the border.

#### Generalized `40px` Global Topbar (`ui/src/components/shell/Topbar.tsx`)
- Change `#topbar-view-slot` from hardcoded `activeView === "free-chat"` to dynamic `portalHasContent`:
  - Always mount `<div id="topbar-view-slot" ... className={cn("min-w-0 items-center gap-2", portalHasContent ? "flex flex-1" : "hidden")} />`.
  - Render the default `VIEW_LABELS[activeView]` span only when `!portalHasContent`.
- `QueueCloseoutView` portals its compact view bar into `#topbar-view-slot`:
  - Left: `Queue & Closeout` title + compact count badge (`10` or `3 / 10`) + active triaging spinner badge (`triagingCount > 0`)
  - Right (before global `Ctrl+K` / `Kill Switch` / `User`): `Table | Split` segmented toggle (`v`), `AI Copilot` pop-out button (`i`), and `Refresh` button (collapses to icon-only via CSS `@container` when tight).

#### `AGENTS.md` UI Shell & Dynamic Adaptation Rule
Add a concise, verifiable bullet under `## Mandatory Parity & On-Demand Playbooks` in `AGENTS.md`:
> - **Unified Langdock Shell & Responsive UI Contract:** Every top-level view MUST integrate into the single `AppSidebar` (rendering view-contextual navigation/trees via `#sidebar-view-slot` rather than mounting a second inner sidebar or leaving another view's tree active) and project view-specific header actions into the `40px` `#topbar-view-slot` (avoiding duplicate stacked page title bars). Use CSS `@container` queries (`container-type: inline-size`) for dynamic pane adaptation, `content-visibility: auto` (with `contain` fallback) for reflow isolation, native `popover="auto"` + `@supports` progressive anchor positioning, and Baseline Widely Available platform APIs across Tauri v2 WebViews (WebView2/WKWebView/WebKitGTK) with zero extra npm polyfills.

### 5.2 Queue Contextual Sidebar Tree (`AppSidebarQueueTree.tsx`)

Portaled into `#sidebar-view-slot` inside `AppSidebar`. Every row displays a live badge count computed over `items` (respecting active connector scope) and uses clear `aria-pressed` / `aria-current` active styling.

**Selection & Composition Model (Builder-check call):**
- **Queues**, **AI Triage Buckets**, and **Saved Views** are mutually exclusive top-level inbox views (`activePresetId`). Clicking any view activates it cleanly (preventing invalid combinations like `Closed` + `Ready (FP/Benign)`).
- **Sources** and the **Freeform Query Bar** (plus `Timeframe`) compose via logical AND on top of the active inbox view.
- **`Reset Filters`** resets the query bar, source toggles, timeframe, and grouping, returning cleanly to `All Open` (`activePresetId = "all_open"`).

Sections (collapsible chevrons matching `AppSidebarHuntTree` styling):
1. **QUEUES:**
   - `All Open` (default active view; highlighted on load)
   - `Unassigned` (open alerts with empty `assignee`)
   - `My Queue` (open alerts assigned to `currentAnalystId`)
   - `High / Critical` (open alerts with `severity` in `["critical", "high"]`)
   - `SLA At Risk` (open alerts where `computeAlertSla` is `"at_risk"` or `"breached"`)
   - `Closed` (closed/resolved alerts)
2. **AI TRIAGE:**
   - `Ready (FP / Benign)` (open alerts with `ai_triage.status === "ready"`, verdict in `["false_positive", "clean", "benign_positive", "spam", "benign"]`, and `confidence >= 90` — strictly for fast *review*, never auto-closed)
   - `Flagged Threats` (open alerts with `ai_triage.status === "ready"` and verdict in `["true_positive", "threat", "suspicious"]`)
   - `Needs Review` (open alerts where untriaged or `confidence < 80`)
3. **TENANTS (Discovered + Live Queue Tenants):**
   - Collapsible section merging `bootstrap.discovered_tenants` and live queue alert `tenant_id` values with open-alert badge counts, case-insensitive deduplication (`pickPreferredTenantLabel` preferring mixed/canonical casing over all-lowercase), an `All Tenants` row, and an `All` reset button when filtered.
   - Selecting a tenant sets case-insensitive `tenantFilter` (re-clicking toggles back to `__all__`), composing via logical AND with Queues, Sources, and Query Bar tokens.
4. **SOURCES (Active Connectors Only):**
   - **Normalized inclusion rule (Builder-check call):** Map catalog integration IDs from `bootstrap.enabled_integrations` / `settings` to canonical `ProviderDescriptor.id` values via an explicit alias table (`"splunk" -> "splunk_es"`, `"sentinelone" -> "sentinel_one"`, `"checkpoint_email" -> "checkpoint_harmony_email"`, `"knowbe4" -> "knowbe4_phisher"`, etc., aligned with `INTEGRATION_CATALOG`'s `healthIds`). Preserve `undefined` when `enabledIntegrations` is omitted in standalone tests so fallback to `p.configured` still works.
   - Include provider `p` **if and only if**:
     - `counts.get(p.id) > 0` (live alerts from that source exist in the queue), **OR**
     - `p` is an **alert-producing connector** (excluding pure ticketing/chatops connectors like `servicenow`, `salesforce`, `slack`, `xmatters`, `jira`, `pagerduty`, `webhook` unless they have `count > 0`) AND `p.id` is active in the normalized enabled set.
   - **Never render** disabled/unconfigured connectors or any `+N idle` button.
   - Plain click toggles a source directly (multi-toggle); `Alt`-click solos a source; section header exposes `All` and `Off` actions plus a right-click context menu.
5. **SAVED VIEWS (`+` button):**
   - Lists user-saved `QueuePreset` entries (`label`, `searchQuery`, `groupBy`, `sources`, `severities`, `statuses`, `verdicts`) with live matching count, right-click menu, and hover delete (`×`).

### 5.3 Layout Modes: Table + Slide-Over Drawer (Default) & Focus Split Card Rail

Total top chrome above the queue drops from `174px` to **`80px`** (`40px` global Topbar + `40px` Query Command Bar):

1. **Table Mode (Default Landing, `viewMode === "table"`):**
   - **Landing behavior (Builder-check call):** On normal navigation into Queue or fresh reload while `viewMode === "table"`, `selectedAlert` starts as `null` so the full-width table (`1180px` expanded / `1388px` collapsed) is immediately visible. Explicit deep links (`onOpenAlert(alertId)` from Hunt, Swarm, or Knowledge) pass a transient deep-link intent so the target alert's Slide-Over Drawer opens directly.
   - **Slide-Over Inspector Drawer:** Clicking any row opens `QueueInspectorSheet` as a right-anchored slide-over drawer (`width: clamp(540px, 58%, 1040px)`, full height of queue body, subtle backdrop scrim over the table area that dismisses on click-outside when no closeout note draft is dirty).
   - **Docked Copilot Coexistence (Builder-check call):** When Copilot is `docked` on the far right (e.g., ultrawide `>= 1960px` or `Ctrl/Cmd+Shift+D`), the docked Copilot remains a flex sibling at the far right and the Slide-Over Drawer anchors cleanly to the left edge of the docked rail so both remain simultaneously visible without collision.

2. **Focus Split Mode (`viewMode === "split"`, shortcut `v`):**
   - Switches the queue into a **Linear/Plain-style virtualized narrow card rail** (`min-width: 300px`, default `350px`, resizable via a visible vertical grip handle `sl-resize-gutter` with a centered subtle pill indicator) beside the pinned Inspector (`~68%+` width, zero Meta+Tabs wrapping!).
   - If no alert is selected when entering Split Mode and `filtered.length > 0`, the first visible alert is automatically selected.
   - On viewports `< 1360px` with `AppSidebar` expanded, entering Split Mode shows a clean layout (and `Ctrl+B` collapses `AppSidebar` to `52px` on demand).

### 5.4 Single-Line Query Command Bar & Freeform Query Engine

#### Single-Line Command Bar (`QueueCommandBar.tsx` + `QueueCommandPopovers.tsx`, `h = 40px`, `container-type: inline-size`)
- **Flex-1 Freeform Query Input:** `placeholder="Filter queue: tenant:fi_*, site:mdr-*, sev:crit,high status:open -verdict:fp ... (/)"`, inline clear (`×`), keyboard-navigable autocomplete popover, and `+ Save` view trigger when non-empty.
- **Right controls (never wrap to a second line; `Group`, `Filters`, and `Display` use native `popover="auto"` via `NativePopoverSurface` with `@supports (position-area: block-end)` anchor positioning and viewport-clamped JS fallback):**
  - `Group: <mode> ▾` selector + compact **Expand All** / **Collapse All** icon buttons (`queue-expand-all-groups` / `queue-collapse-all-groups`) shown whenever `groupBy !== "none"`.
  - `Filters` popover (`popover="auto"`, multi-select checkboxes for Severity, AI Verdict, Site/Tenant, a **Tenant** select dropdown listing `All Tenants`, discovered/queue tenants, and `Unscoped`, Timeframe/Custom Range, and a prominent **Reset Filters** button. Severity, Verdict, and Site checkboxes use two-way token sync with the freeform query string via `setQueryToken(query, key, values)`; `Tenant` and `Timeframe` compose via logical AND.)
  - `Display ▾` popover (`popover="auto"`, Density, Auto-Advance toggle, optional 24h Activity Bar toggle, Columns visibility + up/down order with `(table mode)` tag in Split mode, Shift Handoff Summary).

#### Freeform Query Syntax (`ui/src/lib/queueQueryParser.ts`)
Pure, deterministic, ReDoS-safe parser (using `ReadonlyMap` lookups to avoid prototype-chain collisions):
- **Tokenization:** Whitespace-separated terms, double-quoted phrases (`"Encoded PowerShell"`), leading `-` or `!` negation (`-verdict:fp`, `-site:test-*`), comma-separated OR (`sev:crit,high`, `site:mdr-east*,mdr-west*`).
- **Wildcard Glob Matching:** Case-insensitive `*` and `?` implemented with an iterative two-pointer algorithm (zero `new RegExp(userInput)`). Bare terms without `*`/`?` perform case-insensitive substring matching; wildcard terms perform anchored glob matching against each field value and individual title/summary tokens.
- **Structured Keys:**
  - `site:` -> unified resolved `site` + `evidence.endpoint.site_name` + mapped `site` fields
  - `tenant:` / `fi:` -> case-insensitive matching over `item.tenant_id` + mapped `semantic_type === "tenant"` fields, plus `tenant:unscoped` / `unassigned` / `none` for alerts with no tenant
  - `source:` / `src:` -> `item.source`, `provider.short_badge`, `provider.display_name`
  - `sev:` / `severity:` -> `critical`/`crit`, `high`, `medium`/`med`, `low`
  - `verdict:` / `ai:` -> `tp`/`true_positive`/`threat`, `fp`/`false_positive`/`clean`, `benign`/`benign_positive`/`spam`, `susp`/`suspicious`, `untriaged`/`undetermined`/`inconclusive`, plus custom provider disposition labels/values via `classifyAlertVerdict` and `canonicalDispositionKeys`
  - `conf:` / `confidence:` -> numeric comparison (`>=90`, `>80`, `<80`, `<=70`, `=95`)
  - `status:` -> `open`, `closed` (honoring `isAlertClosed` including custom `end=1` End Statuses), or provider status value/code/label via `statusValuesEqual` and `normalizeStatusKey`
  - `owner:` / `assignee:` -> `me`, `unassigned`, or glob on `item.assignee`
  - `host:`, `ip:`, `user:` / `sender:`, `mitre:`, `id:`, `sla:` (`breached`, `at_risk`, `ok`)
  - `has:` -> `cluster`/`related`, `notes`, `ai`, `similar`
  - `field:<key>=<pattern>` or `<mapped_label_slug>:<pattern>` -> matches flattened `raw_json` keys or any `ProviderFieldMapping`.
- **Bare Freeform Terms (e.g., `mdr-*`):** Matched against a memoized per-alert search index covering `title`, `external_id`, `resolvedSite`, `tenant_id`, `assignee`, `summary`, `source`, `provider.short_badge`, `provider.display_name`, `evidence.network.rule_name`, priority raw template/rule strings (`_soclens_raw_rule_title`, `_soclens_raw_rule_description`, `rule_title`, `rule_description`, `description`, `orig_rule_title`, `orig_rule_description`), `entities[]`, `observables[].value`, `email.sender_email`, `email.subject`, `endpoint.hostname`, `endpoint.site_name`, `endpoint.process_name`, `mappedFieldValues[]`, and bounded `raw_json` leaf strings (first 80 scalar leaves, max 120 chars each).
- **Live Autocomplete:** Typing a key prefix or `site:` / `tenant:` / `source:` / `owner:` displays discovered live values from the queue (merging `discovered_tenants` for `tenant:` with case-normalized open counts).

#### Optional Collapsible 24h Volume Sparkline (`QueueVolumeSparkline.tsx`)
- Off by default (toggleable in `Display ▾` -> `Show 24h Activity Bar`).
- Compact `36px` hourly stacked severity bar strip; clicking a bar filters to that hour bucket, clicking again clears it.

### 5.5 Site Resolution, Grouping & Tenant-Isolated Auto-Clustering

#### Unified Site Resolver (`ui/src/lib/queueSiteResolver.ts`)
Priority chain for `resolvedSite`:
1. Any `ProviderFieldMapping` for `item.source` (or `"*"`) whose `display_label` matches `/\bsite\b/i` or whose `field_path` ends with `site_name` / `siteName` (read from `item.raw_json` via `lookupJsonPath`).
2. `item.evidence?.endpoint?.site_name` (SentinelOne site, etc.).
3. Common raw JSON site keys (`siteName`, `site_name`, `agentRealtimeInfo.siteName`, `agentDetectionInfo.siteName`, `site.name`).
4. Fallback to `item.tenant_id` (or `"unassigned-site"`).

Also computes `sitePrefix`: segment before first `-` or `_` + `-*` (e.g., `mdr-acme-east` -> `mdr-*`, `globex-eu-prod` -> `globex-*`), or `resolvedSite` if unhyphenated.

#### Manual Grouping (`QueueGroupBy`, `ui/src/lib/queueGrouping.ts` & `useQueueViewDerived.ts`)
Supported `groupBy` values (12 modes, persisted in `QueueUiState.groupBy`):
`"none"` | `"clusters"` | `"status"` | `"severity"` | `"tenant"` | `"entity"` | `"site"` | `"site_prefix"` | `"source"` | `"verdict"` | `"rule"` | `"owner"`.

- **Deterministic Group Semantics & Ordering:**
  - `status`: ordered by workflow rank (`getStatusWorkflowRank`: `Unassigned` -> `New`/`Open` -> `In-progress` -> `Pending`/other open -> custom End Statuses -> `Resolved`/`Dismissed` -> `Closed`) then collated label.
  - `severity`: ordered by descending `severityRank` (`Critical` -> `High` -> `Medium` -> `Low`), then collated label.
  - `entity`: groups by `resolvePrimaryEntity` (endpoint hostname -> src/dest host -> username -> sender -> src/dest IP -> non-MITRE `entities[]` -> common raw keys -> MITRE fallback, skipping sentinels like `unknown`/`unassigned`), placing `No Entity` (`__no_entity__`) last.
  - `verdict`: groups by `resolveAlertVerdictLabel` (AI triage verdict when ready, otherwise resolved custom/standard provider disposition label) with custom-disposition-aware summary classification (`classifyAlertVerdict` honoring `ProviderDispositionOption.tone` and custom labels).
  - `tenant`: case-normalized bucket keys (`toLowerCase()`) preserving preferred canonical casing from `discovered_tenants` / `pickPreferredTenantLabel`, placing `Unscoped` (`__unscoped__`) last.
- **Sparkline-Synced `displayGroups` & Collapse Controls:** `useQueueViewDerived` derives `displayGroups` from `displayAlerts` (after optional 24h sparkline hour-bucket filtering) so Table and Split Card groups stay synchronized with visible rows; Command Bar exposes `Expand All` and `Collapse All` buttons (resetting collapsed state when `groupBy` changes).
- **Actionable Group Headers (both Table & Split Card modes):**
  - Collapsible chevron + Group Title + count pill + worst severity badge + compact verdict breakdown (`3 TP · 1 FP · 2 Other`).
  - Inline group bulk actions:
    - `Select (N)` / `Deselect (N)` -> toggles all alerts in the group
    - `Start (M)` -> moves eligible alerts in the group to `In-progress` (`canQuickStartInProgress`, preserving disposition)
    - `Close Group…` -> shown **only** when alerts share a single `tenant_id`; opens `QueueCloseoutModal` for explicit analyst review
    - `Review & Close FPs (K)` -> shown **only** when `K > 0` open high-confidence (`>= 90%`) non-destructive FP/Benign alerts in the group **all share a single `tenant_id`**; opens `QueueCloseoutModal` pre-scoped to those `K` alerts (NEVER auto-closes!)
    - `Correlate` -> shown **only** when group has `>= 2` alerts from a **single `tenant_id`**; sends group to Copilot.

#### Auto-Grouping / Cluster Engine (`ui/src/lib/queueClustering.ts`, re-exported via `queueGrouping.ts`)
Pure, deterministic, tenant-isolated union-find clustering run over `filtered`:
- **Hard Tenant Partition:** Every union key is prefixed with `tenantKey = (item.tenant_id || "").trim().toLowerCase()`. Alerts from different tenants can **never** share a cluster.
- **Cluster Signals (within 24h window):**
  1. Explicit AI link (`ai_triage.similar_alert_ids` within same tenant)
  2. Shared Endpoint `hostname` (excluding empty / `localhost`)
  3. Shared High-Signal IOC (external non-RFC1918/non-loopback IP, SHA-256 hash, sender email/domain, or malicious/suspicious observable)
  4. Same normalized `rule_name` (or normalized email `subject` stripped of `Re:`/`Fwd:`/`[External]`) on the same `resolvedSite`.
- **Two UX Surfaces:**
  1. **Inform Mode (`groupBy !== "clusters"`):** Slim dismissible callout bar (`⚡ 2 related alert clusters detected (5 alerts) · WS-FIN-042 (2), Q4 Wire Transfer (3) -> [Group by Clusters]`) + compact `🔗 2 related` pill on clustered rows with keyboard/hover preview popover (Datadog style, never stealing focus on hover per WCAG 3.2.1).
  2. **Grouped Story Mode (`groupBy === "clusters"`):** Expandable parent story groups with reason badge, distinct source badges, count, and single-tenant group actions (`Select`, `Correlate`, `Review & Close FPs`).

### 5.6 Table Mode, Split Card Rail, Hover Actions & Single-Tenant Bulk Guard

- **Table Alignment, Semantics & Modern Web Standards (`QueueTable.tsx`):**
  - Left-align all sortable `<th>` buttons (`justify-start text-left`) and keep `border-collapse: separate; border-spacing: 0`.
  - **Accessible Sorting (`QueueSortBy`):** Supports 8 sortable columns (`time`, `source`, `severity`, `tenant`, `rule`, `status` via `getStatusWorkflowRank`, `assignee` via `owner_realname`/`assignee`, and `verdict` via `resolveAlertVerdictLabel`). Set `aria-sort="ascending"` or `aria-sort="descending"` **only** on the active sorted `<th>` (remove `aria-sort="none"` from inactive headers); add `aria-description="Sortable"` on sort `<button type="button">` elements; mark sort arrows `aria-hidden="true"`; announce sorts via one visually-hidden `role="status"` live region (`clip-path: inset(50%)`); sort text with a cached `Intl.Collator(undefined, { numeric: true, sensitivity: "base" })`.
  - **Accessible Scroll, Overflow & Containment:** Keep `role="region"`, `aria-labelledby` pointing to `<caption>`, and `tabindex="0"` on the scroll container; keep full text in DOM (no JS truncation), `min-inline-size: 0` on flex items, `outline-offset: -2px` inside clipped scrollers; use `@container` size queries for responsive column/label adaptation and `content-visibility: auto` (with `contain: layout style paint` fallback) on major panes.
  - **Calm Severity vs. SLA Hierarchy:** Keep severity colored (`Critical` red, `High` orange, `Medium` blue, `Low` slate); render SLA as a muted mono tag (`-198h`) in `text-dim` on `Low`/`Medium`, reserving amber/red emphasis for `Critical`/`High` or the `SLA At Risk` view.
  - **Tenant / Site Column:** Display `resolvedSite` prominently with a muted `tenant_id` sub-label when they differ.
  - **Centered Bulk Bar + Hard Cross-Tenant Guard:** Replace `sticky bottom-3 left-1/2` with a full-width centered flex wrapper (`sticky bottom-3 z-30 flex justify-center pointer-events-none`) + `pb-16` bottom scroll clearance when `checkedAlerts.length >= 2`. Includes `Mark In-progress` (when `startableChecked.length > 0`), `AI Correlate in Copilot`, `Bulk Approve AI Closeouts`, `Assign to Me`, and `Clear`. If checked alerts span `> 1` distinct `tenant_id`, disable `Bulk Approve AI Closeouts` and `AI Correlate in Copilot` with an explicit inline warning badge (`Multi-tenant selection: select 1 tenant to bulk close or correlate`), AND enforce the fail-closed guard inside `QueueCloseoutModal` and `handleSafeBulkCloseout`.
- **Safe Row Hover & Context-Menu Quick-Actions (NO Auto-Close):**
  - Hovering/focusing a row or split card (and right-clicking via `queueContextMenus.tsx`) reveals workflow-gated controls:
    1. `Start (In-progress)` (`Play`, when `canQuickStartInProgress(alert, provider)` is true; 1-click transition preserving disposition)
    2. `Reopen (In-progress)` (`RotateCcw`, when closed and `canQuickReopenInProgress(alert, provider)` is true; 1-click reopen)
    3. `Assign to me` icon button (when not already assigned to self)
    4. `Close Out...` icon button -> selects the alert and **opens `QueueCloseoutDialog`** for explicit analyst review (NEVER executes an instant/1-click closeout!).
- **Split Card Rail (`QueueCardList.tsx`):**
  - Virtualized via `useVirtualList`; compact 3-line cards with 3px left severity accent bar, checkbox, Source + Instance badge + Severity + Status badge + `<time>` Age + hover quick-actions, 2-line hydrated title (raw template tooltip), `resolvedSite` mono tag, AI/Disposition Verdict pill, optional `🔗 N related` pill, and formatted Owner (`formatOwnerDisplay`).

### 5.7 Deduplicated Inspector, Auto-Fit Graph & Plane Composer Copilot Parity

- **Visible Resize Handle:** Style `sl-resize-gutter` with a `1px` border line and centered `3px x 28px` muted grip pill that highlights on hover/drag.
- **Inspector Header Stepper (`QueueInspectorSheet.tsx`):** Add `↑` (`Previous alert (k)`), `↓` (`Next alert (j)`), and `3 / 10` counter beside Expand and Close.
- **Persistent Sticky Action Dock & Quick Workflow Controls (`QueueActionDock.tsx`, `QueueQuickClosePopover.tsx`):** `<QueueActionDock />` sits outside `<TabsContent>` so controls stay pinned across `Details`, `Evidence`, `Graph`, `AI Chat`, and `Raw JSON`:
  - `Start (In-progress)` (`dock-start-in-progress-btn`): 1-click transition for eligible open alerts (`canQuickStartInProgress`), preserving existing disposition (`disposition: ""`).
  - `Reopen` (`dock-reopen-btn`): 1-click transition back to `In-progress` for closed alerts when allowed by workflow (`canQuickReopenInProgress`).
  - `Quick Close ▾` (`dock-quick-close-btn` -> native `popover="auto"` `QueueQuickClosePopover` with `@supports (position-area: block-end)` anchor positioning + viewport-clamped JS fallback): displays allowed **Standard** End Statuses (e.g., `Closed`) and dynamic **Custom End Statuses** (`is_custom && is_closed`), inline **Disposition** selector with fail-closed validation (`getDispositionValidationError` rejecting empty/default/unlisted dispositions when `require_disposition_on_close` is active), optional quick note input, `Open Full Closeout…` handoff preserving seeded status/disposition/note, and explicit `Close as <Status>` confirmation button. Disabled with inline guidance (`Click Start (In-progress) first to unlock closeout statuses`) when `workflow_enforced` blocks direct closeout from `New`.
  - `Refresh ES Workflow` icon button (`dock-refresh-workflow-btn`, shown for `splunk_es` alerts) triggering `refresh_es_workflow_metadata`.
  - `Add Note` (opens `QueueCloseoutDialog` in `note` mode with isolated empty `noteDraft`), `Escalate & Close`, `Send Notification`, and `Close Out` / `Update Closeout` (opens full `QueueCloseoutDialog`, which always displays Status & Disposition pickers filtered by `allowed_transitions` and fails closed with `No permitted transitions for your role` when empty).
- **Deduplicated `Details` vs. `Evidence`:**
  - `Details`: Entity Drift Banner (if present) -> `AiTriageCloseoutCard` -> compact **Key Highlights** card (6–8 deduplicated formatted fields + `View full telemetry ->` jump to `Evidence`) -> **Clustered Alerts** -> **Synced Notes & Comments** (with `+ Add Note` modal trigger, inline quick-note composer, `Upstream Sync` / `Local Only` capability badge, and per-note `Synced` / `Local` badges).
  - `Evidence`: Full `SourceEvidenceCard` (`mode="full"`), `ProviderNativeSections`, Enriched IOCs & Entities, `DynamicFieldsExplorer` (with human-readable formatters, chips, and collapsible JSON/`_raw` KV previews), `FieldMappingPopover`. Update tab count badge to match actual visible observable + artifact count.
- **Auto-Fit Attack Graph (`AttackGraphTimelineTab.tsx`):** Compute tight node bounding box (`minX..maxX`, `minY..maxY` + `48px` padding) and bind dynamic `viewBox` + `preserveAspectRatio="xMidYMid meet"` inside `h-72` so all nodes fit at `100%` zoom with zero bottom clipping; add subtle directional arrowheads on edges.
- **Full Plane Composer Parity & Clean Copilot Chrome (`QueueCopilotShell.tsx`):**
  - **Embedded `AI Chat` tab:** Remove the duplicate `AI Copilot | SPLUNK | Encoded ... | acme-corp` header bar and redundant top `Tools (37/37)` button (superseded by the Plane composer's `5 Suites` + `+ -> Connectors`). Consolidate thread tabs (`Initial Triage`, `+ Tab`) + `Pop Out`, `Dock`, `Pin`, `Escalate to Swarm`, and `Open in Tile Workspace` into ONE crisp `34px` strip.
  - **Inline Model Picker Parity:** Wire Hunt's inline model picker pill (`provider · model ▾`) directly into Queue's Plane `ChatComposer` toolbar so Queue Copilot matches Hunt's composer 1:1.
  - **Preserved Floating & Docked Copilot:** Keep `floating` pop-out (draggable, resizable, pinnable, minimizable to pill, `i` toggle) and `docked` right rail (`Ctrl/Cmd+Shift+D`) 100% intact, and collapse the thread/actions strip cleanly so the `440px` floating window never wraps onto 2 rows.
- **Native Popovers & Strict `Escape` Layering:**
  - Use native `popover="auto"` where supported for `Filters`, `Display`, and `More actions` with `@supports (position-area: block-end)` edge-flipping and safe fallback. Remove mismatched `role="menu"` / `aria-haspopup="menu"` from `More actions` unless full arrow-key menu nav is wired.
  - Enforce strict top-down `Escape` order: Autocomplete/Popover -> Modal Dialog -> Floating Copilot -> Expanded Inspector -> Slide-Over Drawer.
- **OS-Aware Shortcuts:** Detect platform once (`isMacPlatform()`) to render `⌘↵` on macOS and `Ctrl+↵` on Linux/Windows.

### 5.8 Splunk ES 8.x+ Dynamic Workflow Ingestion, Multi-Instance Refresh & Fail-Closed Enforcement

SOCLens dynamically ingests Splunk ES 8.x+ workflow rules and enforces them fail-closed across backend commands and UI controls (`crates/soclens-core/src/alert_schema.rs`, `crates/soclens-connectors/src/splunk/{es_schema,mod,es_workflow/*}.rs`, `crates/soclens-storage/src/queue_repo/{mod,closeout}.rs`, `src-tauri/src/commands/{es_workflow/*,splunk_sync,queue_v2,queue_v2_ops,chat_core}.rs`, `ui/src/lib/esWorkflow/workflow.ts`).

#### Dynamic Workflow Schema & Policy Ingestion
- **`conf-reviewstatuses` discovery (`fetch_es_closing_schema_with_http_options`):** Queries `SA-ThreatIntelligence` first, then `SplunkEnterpriseSecuritySuite`, `missioncontrol`, any custom configured Splunk app, wildcard `-/-`, and `/services/configs/conf-reviewstatuses`.
- **Authoritative `SA-ThreatIntelligence` precedence & conflict-safe exclusion:** `parse_reviewstatuses_payload` and `parse_transitioners_payload` give `SA-ThreatIntelligence` stanzas priority over non-SA-TI stanzas for any status code, disposition ID, or transitioner role. Disabled (`disabled=1`, `enabled=0`) and hidden (`hidden=1`) statuses/dispositions and disabled transitioner stanzas are excluded conflict-safely (e.g., hiding disabled `Pending` / `Resolved`), and cross-type `investigation:*` stanzas are ignored.
- **Arbitrary End Statuses (`end=1`):** Closed classification is driven by explicit `end=1` (or `is_closed`) flags from `conf-reviewstatuses` rather than hardcoded custom numeric codes (prior hardcoded custom code `"9"` was removed from builtin/storage/ops fallback closed sets).
- **`alerts/log_review` policy merging:** Queries `/servicesNS/nobody/SA-ThreatIntelligence/alerts/log_review/disposition` and `/alerts/log_review/comment` (with fallbacks to `SA-ThreatIntelligence`/`-/-` `conf-log_review` and `conf-incident_review`) to populate `EsCommentPolicy` (`is_required`, `minimum_length`, `require_disposition`), failing closed on non-404 errors if policy verification fails.
- **Role-union `[transitioner:<role>]` enforcement:** Fetches caller roles from `/services/authentication/current-context` (`fetch_current_context_user_with_http_options`). `allowed_transitions_for_roles` and `validate_transition_and_disposition` compute allowed edges (`transition_reviewstatus-<from>_to_<to>`) as the logical OR across all verified caller roles (applying deny-wins on conflicting duplicate edges within the same role). When transitioner stanzas exist (`workflow_enforced() == true`) and caller roles are empty, enforcement fails closed (`EsWorkflowViolation::MissingCallerRoles` / empty allowed target list).
- **Disposition & comment enforcement on close:** When `require_disposition_on_close` (`comment_policy.require_disposition`) is active and the target status is an End Status (`is_closed = true`), `validate_transition_and_disposition` rejects empty dispositions (`DispositionRequired`), default dispositions (`is_default = true`, `default_disposition`, `disposition:6`, `undetermined` -> `DefaultDispositionDisallowed`), and unlisted dispositions (`UnknownDisposition`). Required closeout comments (`comment_policy.is_required` / `minimum_length`) are also enforced pre-flight.
- **Zero HTTP redirect following:** Every workflow, findings, sync, and writeback request rejects HTTP `3xx` responses fail-closed via `ensure_no_redirect_status`.

#### Writeback Validation, Fail-Closed Rejection & Storage Parity
- **ES 8.8 HTTP 200 `Failure` detection (`update_notable_with_http_options`, `validate_mc_bulk_update_response`):** Notable updates target Mission Control `POST /servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update`. HTTP `2xx` responses are inspected for logical failures (`status` in `failure`/`failed`/`error`, `success: false`, non-empty `error`/`errors`, non-zero `failed`/`failed_count`/`failure_count`, `messages` with `type: error|fatal`, failure `message` text, or per-item errors inside `results[]`/arrays) and normalized into `ConnectorError::Upstream { status: 400, ... }`.
- **Abort local DB writes on rejections:** `ConnectorError::is_client_rejection` flags non-transient `4xx` errors (excluding `408`/`429`) and `GuardBlocked` as `WritebackOutcome::ClientRejected`. Both `execute_provider_action` (`execute_provider_action_core`) and `closeout_alert` (`closeout_alert_inner`) run shared epoch-safe `prepare_and_validate_alert_transition` (auditing `es_workflow_transition_blocked`) and abort before mutating `queue_items` or `notes_json` on any pre-flight violation or `WritebackOutcome::ClientRejected` (auditing `es_workflow_upstream_rejected`).
- **SQLite & PostgreSQL closeout/upsert parity (`queue_repo/closeout.rs`, `queue_repo/mod.rs`):** `update_alert_closeout_with_labels` accepts explicit `is_closing: Option<bool>` so custom `end=1` End Statuses set `closed_at`/`closed_by` and non-closing transitions clear them. Queue upsert SQL protects locally closed alerts (`closed_at IS NOT NULL`) from regressing to initial open states (`new`/`open`/`active`/`acknowledged`/`unassigned`/`0`/`1`) while honoring explicit upstream reopens (`in_progress`/`in-progress`/`in progress`/`2`/`reopened`) and clearing `closed_at`/`closed_by`.

#### Multi-Instance Epoch-Safe Refresh IPC & Sync Enrichment
- **Provider schema contract (`ProviderDescriptor`):** Exposes `allowed_transitions`, `require_disposition_on_close`, `default_disposition`, `workflow_enforced`, plus `is_default` and `description` on `ProviderOption` / `ProviderDispositionOption`. `apply_es_schema_to_provider_descriptor` strips actions targeting disabled statuses and synthesizes `mark_in_progress`, conditional `reopen_in_progress`, and `close_es_status_<code>` custom End Status actions.
- **`refresh_es_workflow_metadata` IPC (`{ instanceId?: string } -> ProviderDescriptor[]`):** `AnalystVerified` command registered in `COMMAND_POLICY_ENTRIES` (`soclensApi.refreshEsWorkflowMetadata(instanceId?)`). Captures `start_epoch` via `require_unlocked_epoch` before async I/O, resolves enabled configured Splunk instances (all or targeted `instanceId`, returning `Not found` on unknown/disabled IDs), bypasses the TTL cache (`ES_SCHEMA_CACHE_TTL_SECS`), re-checks `is_unlocked_at_epoch(start_epoch)` across awaits and inside the `es_schema_cache` mutex guard (`commit_es_schema_at_epoch`, keyed by `es_schema_cache_key(instance_id, base_url)`, bounded to 32 entries), returns updated `ProviderDescriptor[]`, and emits `providers_updated`.
- **Sync enrichment & v2 findings client (`splunk_sync.rs`, `es_workflow/client.rs`):** `SPLUNK_ES_SYNC_LIMIT` is `200` for multi-tenant live queues. `sync_splunk_connectors` fetches notables and per-instance `EsClosingSchema` concurrently via `tokio::join!` with auth-epoch guards and enriches every notable via `enrich_notable_with_es_schema` (hydrating labels and `closed_at`/`closed_by` for arbitrary End Statuses). Splunk ES 8.x Mission Control v2 helpers (`fetch_es_findings_v2_with_http_options` capped `1..=100`, `fetch_es_finding_by_id_v2_with_http_options` validating/encoding finding IDs via `validate_es_finding_id`) enforce `ensure_no_redirect_status` and identical parsing/hydration.

### 5.9 Deterministic Single-Pass Token Hydration (`$field$` & `$result.<field>$`)

- **Read-only SPL `expandtoken` (`crates/soclens-guards/src/spl/mod.rs`):** `expandtoken` is allowlisted in `READONLY_SPL_ALLOWLIST` with dedicated hardening rejecting subsearches (`[...]`) and macros (`` `...` ``) inside `expandtoken` stage arguments.
- **Primary ES notable search (`build_es_notables_expandtoken_spl`):** Runs `` `notable` | fields - comment | expandtoken rule_title,rule_description | head {bounded} `` — stripping untrusted `comment` before `expandtoken` — falling back to `` `notable` | head {bounded} `` and `index=notable | head {bounded}` (and widening `-24h` -> `-7d` if empty), while propagating redirect-guard errors fail-closed.
- **Rust & UI O(n) client fallback (`crates/soclens-connectors/src/splunk/es_workflow/hydrate.rs`, `notable_parser.rs`, `ui/src/lib/queueHydrate.ts`):**
  - Single-pass linear `$field$` and `$result.<field>$` expander with strict identifier charset, zero recursive re-expansion, unknown/malformed token preservation, and bounded output (`MAX_HYDRATED_TEXT_BYTES = 4,096` in Rust with `16,384`-byte pre-redaction window; `8,192` chars in UI with `512`-char per-token cap, unsafe control/invisible/BiDi stripping, and prototype-segment blocking).
  - **Strict 18-key `_raw` telemetry allowlist anti-spoofing (`ALLOWED_RAW_TELEMETRY_KEYS`, 1:1 parity in Rust & UI):** `host`, `src`, `src_ip`, `dest`, `dest_ip`, `user`, `process`, `process_name`, `image`, `parent_process`, `parentimage`, `commandline`, `command_line`, `service_account`, `change_ticket`, `mitre_technique_id`, `events`, `payload`. Outer finding attributes and nested `fields`/`additional_fields` always win; `_raw` can never supply or overwrite `event_id`, `tenant_id`, `status`, `disposition`, or `owner`. Tenant extraction in `parse_es_notable_row` reads strictly from pre-merge `raw_row` and pre-hydration `raw_desc`/`raw_title`.
  - **Template preservation & post-hydration secret redaction:** When hydration alters text, original templates are stored (redacted and byte-capped) in `raw_json` under `_soclens_raw_rule_title` and `_soclens_raw_rule_description` (surfaced as hover tooltips via `getRawAlertTitleTemplate`). `expand_finding_text` runs `redact_secrets` before and after UTF-8 safe byte capping so secrets straddling byte 4,096 cannot leak partial prefixes.

### 5.10 Splunk ES Notes Sync, Transactional Deduplication & Notes UX

- **Connector notes fetch & timestamp parsing (`crates/soclens-connectors/src/splunk/notes.rs`):**
  - `list_notes_for_notable_with_http_options` queries `GET /servicesNS/nobody/missioncontrol/public/v2/investigations/{encoded}/notes?limit=50&offset=0&sort=update_time:1`, supplements with `mc_notes` KVStore (`notable_id`/`incident_id`) and `incident_review` KVStore (`SA-ThreatIntelligence`, `DA-ESS-ThreatIntelligence`), and falls back to classic `` `incident_review` `` SPL when earlier sources return empty.
  - `splunk_ts_to_rfc3339` and `parse_splunk_timestamp` normalize RFC 3339, Splunk ISO offsets, naive UTC, integer/fractional epoch seconds, 13-digit epoch milliseconds (`> 1e11`), and 16-digit epoch microseconds (`> 1e14` / `>= 1e14`).
- **Fail-closed `4xx` note writeback (`add_note_only_with_http_options`):** Enforces `1..=10,000` byte note bounds, rejects NUL/disallowed control/invisible/BiDi characters, redacts secrets, and rejects HTTP `3xx` redirects. Any non-2xx response other than `404 | 405 | 501` fails closed immediately with `ConnectorError::Upstream` without cascading to `bulk_update` or `/services/notable_update` fallbacks; fallbacks themselves validate HTTP 200 bodies via `validate_mc_bulk_update_response`.
- **Transactional storage merge & dedupe (`crates/soclens-storage/src/queue_notes_merge.rs`, `queue_repo/mod.rs`):**
  - Runs note merges inside DB transactions on both SQLite and PostgreSQL, acquiring a row lock on PostgreSQL via `SELECT notes_json FROM queue_items WHERE id = $1 FOR UPDATE` (`PG_SELECT_NOTES_SQL`).
  - Deduplicates by exact note ID, and merges by `(canonical_body, utc_timestamp_minute)` (or cross-minute for `es_inline_*` vs. authoritative remote) **only when at least one side carries an empty or synthetic ID** (`""`, `local_note_*`, `closeout_note_*`, `es_inline_*`). Distinct non-synthetic remote IDs are always preserved even when sharing identical text within the same minute; authoritative remote/`splunk_mc` entries outrank local/inline duplicates while backfilling missing metadata, redacting secrets, and sorting newest-first.
- **Inspector Notes UX (`AiTriageCloseoutCard.tsx`, `QueueCloseoutDialog.tsx`, `useQueueTriageActions.ts`):**
  - `Synced Notes & Comments` provides a `+ Add Note` modal button (`synced-notes-add-btn`) and an inline quick-note composer (`inline-quick-note-input` / `inline-quick-note-submit`), clearing on alert switch or successful submit.
  - Standalone `Add Note` dialog mode uses an isolated `noteDraft` state initialized empty per alert so AI-drafted `closeoutNote` never leaks into or overwrites standalone investigation notes.

### 5.11 Tenant Mapping & Human-Readable Queue Formatting

- **Splunk ES Tenant Field Mapping (`splunk_sync.rs`, `integrationFields.ts`):** Supports primary `splunk_es_tenant_field` (default `"tenant_id"`) and CSV `splunk_es_tenant_aliases` (default `"org_id,client_code,customer_id"`), merged with policy tenant fields (`collect_tenant_fields`) in precedence order during notable sync and inspected in `SourceEvidenceCard`.
- **Human-Readable Formatters (`ui/src/lib/queueFormatters.ts`, `QueueTableCells.tsx`, `QueueCardList.tsx`, `QueueInspectorSheet.tsx`, `AiTriageCloseoutCard.tsx`, `DynamicFieldsExplorer.tsx`, `ProviderNativeSections.tsx`):**
  - **Timezone-aware timestamps:** Renders semantic `<time dateTime={iso}>` elements formatted with cached `Intl.DateTimeFormat` (`formatHumanTimestamp`, respecting analyst timezone with UTC fallback) and `Intl.RelativeTimeFormat` (`formatRelativeTimestamp`), parsing ISO-8601, SQL UTC, and epoch seconds/ms/µs.
  - **Durations, bytes & entities:** `formatDuration` renders day-balanced durations (progressive `Intl.DurationFormat` with narrow fallback), `formatBytes` formats human byte units (`B`..`PB`), and `decodeSafeHtmlEntities` performs single-pass zero-DOM HTML entity decoding.
  - **Current-assignee-safe owner display (`formatOwnerDisplay`):** Displays `owner_realname` (from top-level or nested `fields`/`additional_fields` or `owner.realname`) **only when it matches the current `assignee`** (or when `assignee` is blank/unassigned), preventing stale `raw_json` owner names from hiding live reassignments.
  - **Compact Event IDs & structured previews:** `formatCompactExternalId` compacts Splunk `@@` IDs, UUIDs, and long IDs with full IDs preserved in `title`. `formatStructuredFieldValue` & `DynamicFieldsExplorer` render primitive arrays as multi-value chips (first 12 + collapsible `+N more items`) and structured JSON objects/arrays and `_raw` KV pairs as collapsible `<details>` previews after stripping prototype-pollution keys (`__proto__`, `constructor`, `prototype`).

### 5.12 State Persistence & Module Decomposition (`<= 500 LOC`)

Extend `QueueUiState` in `ui/src/lib/workspaceUiState.ts` with backward-compatible sanitized defaults:
- `viewMode: "table" | "split"` (default `"table"`)
- `groupBy: QueueGroupBy` (12 modes; default `"none"`)
- `sortKey: QueueSortBy` (8 sortable columns: `"time" | "source" | "severity" | "tenant" | "rule" | "status" | "assignee" | "verdict"`)
- `showVolumeSparkline: boolean` (default `false`)
- `activePresetId`: default `"all_open"`
- `collapsedGroups: Set<string>` in `useQueueViewState` (reset when `groupBy` changes)
- Extend `QueuePreset` in `ui/src/types/queue.ts` with optional `groupBy?: QueueGroupBy` and `aiBucket?: "safe_close" | "threats" | "needs_review"`.

| File | Responsibility | Target LOC |
| :--- | :--- | :--- |
| `crates/soclens-guards/src/spl/mod.rs` | Read-only SPL guard including `expandtoken` allowlist with subsearch/macro blocking | ~670 |
| `crates/soclens-connectors/src/splunk/es_workflow/{policy,client,hydrate}.rs` | Splunk ES dynamic transitioner/disposition policy, schema & v2 findings client, O(n) token hydrator | ~340–500 each |
| `crates/soclens-connectors/src/splunk/notes.rs` | Splunk ES MC v2 / KVStore / SPL notes sync, epoch parsing, and fail-closed `4xx` writeback | ~810 |
| `crates/soclens-storage/src/{queue_notes_merge.rs,queue_repo/closeout.rs}` | Transactional SQLite/PG (`FOR UPDATE`) note merge/dedupe & explicit `is_closing` closeout parity | ~135–500 each |
| `src-tauri/src/commands/es_workflow/{mod,enforcement}.rs` | Multi-instance epoch-safe `refresh_es_workflow_metadata` IPC, descriptor enrichment, pre-flight enforcement | ~265–340 each |
| `src-tauri/src/commands/splunk_sync.rs` | Multi-tenant `SPLUNK_ES_SYNC_LIMIT = 200` sync, concurrent schema enrichment, bulk note hydration | ~215 |
| `ui/src/lib/esWorkflow/workflow.ts` | Client transition/disposition validation, closed-state normalization, quick workflow helpers | ~500 |
| `ui/src/lib/queueFormatters.ts` | Timezone `<time>`, relative times, day-balanced durations, bytes, `owner_realname`, compact IDs, structured previews | ~585 |
| `ui/src/lib/queueHydrate.ts` | Client single-pass O(n) `$field$`/`$result.<field>$` hydrator with 18-key `_raw` allowlist | ~465 |
| `ui/src/lib/queueSiteResolver.ts` | Unified `site` / `sitePrefix` resolution (`ProviderFieldMapping` > `endpoint.site_name` > `raw_json` > `tenant_id`) | ~120 |
| `ui/src/lib/queueQueryParser.ts` | ReDoS-safe two-pointer glob matcher, structured token parser, two-way `setQueryToken`, search index, autocomplete | ~550 |
| `ui/src/lib/{queueGrouping,queueClustering}.ts` | Manual 12-mode `Group By` partitioning + tenant-isolated deterministic Auto-Cluster union-find | ~330–485 each |
| `ui/src/components/shell/{AppSidebar,Topbar}.tsx` | Unified Langdock `#sidebar-view-slot` & generalized `40px` `#topbar-view-slot` | ~325–340 each |
| `ui/src/views/queue/AppSidebarQueueTree.tsx` | Contextual Queue sidebar: Queues, AI Triage, Tenants, Active-Only Sources, Saved Views | ~510 |
| `ui/src/views/queue/{QueueCommandBar,QueueCommandPopovers}.tsx` | Single-line `40px` toolbar + native `popover="auto"` Group, Filters (with Tenant), and Display popovers | ~470 each |
| `ui/src/views/queue/{QueueActionDock,QueueQuickClosePopover}.tsx` | Persistent Action Dock (`Start`, `Reopen`, `Refresh ES Workflow`) + native `popover="auto"` Quick Close | ~290–390 each |
| `ui/src/views/queue/QueueVolumeSparkline.tsx` | Optional collapsible 24h hourly severity bar chart | ~120 |
| `ui/src/views/queue/{QueueTable,QueueTableCells,QueueCardList}.tsx` | Grouped Table & Split Card Rail, 8-column sort, group bulk actions, safe quick-actions, centered bulk bar | ~380–560 each |
| `ui/src/views/queue/{QueueInspectorSheet,AiTriageCloseoutCard}.tsx` | Slide-over drawer / pinned pane, `↑`/`↓` stepper, deduplicated `Details`, synced notes + inline composer | ~360–740 each |
| `ui/src/views/queue/QueueCopilotShell.tsx` | Single-strip embedded `AI Chat` header & Plane composer model picker parity | ~490 |
| `ui/src/views/QueueCloseoutView.tsx` | Coordinator wiring portals, query/grouping/collapse state, table/cards, drawer/split, Copilot, quick workflow | ~550 |
| `AGENTS.md` | Concise Unified Langdock Shell & Responsive UI Contract rule | ~52 |

### 5.13 Verification & Negative Security Testing Plan

- **Rust Backend & Storage Tests (`cargo test`):**
  - `crates/soclens-guards/tests/integration/spl_adversarial.rs`: Verifies read-only `expandtoken` allowlisting and rejection of embedded subsearches/macros.
  - `crates/soclens-connectors/src/splunk/es_workflow/{policy_tests,client_tests,hydrate_tests}.rs` & `notes_tests.rs`: Verifies `SA-ThreatIntelligence` precedence, role-union + empty-role fail-closed enforcement, `end=1` custom End Statuses, disabled/hidden exclusion, `require_disposition_on_close` rejection of empty/default/unlisted dispositions, HTTP `3xx` redirect blocking, ES 8.8 HTTP 200 `Failure` detection, 18-key `_raw` anti-spoofing, post-hydration secret redaction, epoch timestamp parsing, and `4xx` fail-closed note writeback.
  - `crates/soclens-storage/tests/es_workflow_queue_tests.rs` & `queue_notes_merge.rs`: Verifies SQLite/PG closeout/upsert parity, custom End Status `closed_at`/`closed_by`, PostgreSQL `FOR UPDATE` note locking, preservation of distinct remote note IDs, and synthetic-ID deduplication.
  - `src-tauri/src/commands/es_workflow/es_workflow_tests.rs`, `queue_v2_tests.rs`, and `src-tauri/tests/splunk_es_live_e2e.rs`: Verifies multi-instance epoch-safe `refresh_es_workflow_metadata`, fail-closed local DB abort on pre-flight / upstream `4xx` across both `execute_provider_action` and `closeout_alert`, and `SPLUNK_ES_SYNC_LIMIT` enrichment.
- **UI Unit & Component Tests (`vitest`):**
  - `esWorkflow/workflow.test.ts`, `queueFormatters.test.ts`, `queueHydrate.test.ts`, `queueQueryParser.test.ts`, `queueGrouping.test.ts`, `queue_es_workflow_ui.test.tsx`, and `queue_workbench_ui.test.tsx`: Cover ReDoS-safe globs, tenant-isolated clustering, 12-mode grouping + sparkline-synced `displayGroups`, 18-key `_raw` hydration parity, owner realname matching, native `popover="auto"` Quick Close disposition validation, isolated `noteDraft`, and negative safety tests (no instant closeout; cross-tenant bulk closeout/correlation blocked).
- **Static & Arch Gates:**
  - `cargo run --locked -p soclens-core --example leak_check`
  - `gitleaks detect --no-git --no-banner --redact`
  - `cargo test -p soclens-arch-tests` (including `COMMAND_POLICY_ENTRIES` parity and `zero_banned_old_code_terminology_in_workspace`)
  - `npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build`

---

## 6. Left to the Builder

- Exact Tailwind spacing, border opacities, and hover transition timings within SOCLens's existing semantic CSS tokens.
- Exact animation curve for the Slide-Over Drawer entrance/exit (respecting `prefers-reduced-motion`).
- Keyboard focus restoration when dismissing the Slide-Over Drawer back to the previously focused table row.
- Internal helper naming and memoization granularity inside `useQueueFilteringAndSort.ts`, keeping search/grouping fast on 500+ alerts.
