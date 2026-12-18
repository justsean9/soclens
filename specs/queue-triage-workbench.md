# Queue Triage Workbench Redesign (Unified Langdock + Linear/Datadog)

**Date:** 2026-12-15 (migrated 2026-12-18 from `docs/superpowers/specs/2026-12-14-queue-triage-workbench-design.md`)
**Status:** Partially Implemented (see Migration Status below)
**Target Area:** SOCLens v4.0 Desktop UI (`ui/src/components/shell/AppSidebar.tsx`, `ui/src/components/shell/Topbar.tsx`, `ui/src/views/QueueCloseoutView.tsx`, `ui/src/views/queue/**`, `AGENTS.md`)

> [!NOTE]
> **Migration Status (audited against `a2cfc5f`, 2026-12-18):** Core redesign shipped (`a5c593e`, `31e8f3f`, `3387b8f`, `1716d94`, `76ba254`). Per `AGENTS.md` Code Precedence, the following items in the sections below were either intentionally superseded in live code or remain open:
> - **Intentionally superseded (do not re-add unless requested):** Floating/docked Queue Copilot modes, Topbar pop-out toggle, `Pop Out`/`Dock`/`Pin`, and `Cmd/Ctrl+Shift+D` were removed in favor of the embedded `AI Chat` tab (`cc52a63`); multi-thread tabs and `+ Tab` creation were removed (`d252581`); sidebar source plain-click was changed to direct multi-toggle with `Alt`-click solo (`76ba254`).
> - **Remaining open items:**
>   1. Wire native `popover="auto"` onto `Filters`, `Display`, and `More actions` (`ui/src/index.css` defines the styles, while `QueueCommandBar.tsx` and `QueueInspectorSheet.tsx` still use React conditional `div`s; `More actions` `Escape` handler does not stop propagation).
>   2. `Display` popover uses up/down move buttons instead of drag-order (drag-and-drop exists on `QueueTable` headers).
>   3. Minor hardening/hygiene: align `QueueCloseoutModal.tsx` empty-`tenant_id` check with `isSingleTenantSelection` (already enforced by `handleSafeBulkCloseout`/`handleReviewGroupFps`), and trim unused legacy `copilotMode`/`copilotOpen` fields (`ui/src/types/queue.ts`, `ui/src/lib/alertProviders.ts`, `ui/src/hooks/useQueuePinnedCopilot.ts`). `QueueInspectorSheet.tsx` is 677 LOC (under the 1,100 LOC hard cap, above the 500 LOC target).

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
- No new Rust backend IPC endpoints, database schema migrations, or external network calls are required; all filtering, site resolution, grouping, and deterministic auto-clustering run purely client-side over loaded `AlertQueueItem[]` and `ProviderFieldMapping[]`.
- Do not redesign the Closeout Dialog (`QueueCloseoutDialog.tsx`) beyond OS-aware shortcut badges (`Ctrl+↵` on Linux/Windows, `⌘↵` on macOS) and subtle semantic border accents on False Positive vs. True Positive action cards.
- Do not alter backend AI triage prompts, connector sync pipelines, or Hunt/Swarm logic (only generalize `Topbar.tsx`'s existing `#topbar-view-slot` and `AppSidebar.tsx`'s view-contextual tree slot without regressing Hunt or Settings).

### Anti-Goals (Non-Negotiable Failure Conditions)
- **NEVER auto-close or 1-click instant closeout:** No button, hover action, keyboard shortcut without modal review, or AI verdict may ever close an alert upstream automatically. Every closeout path (row hover `Close Out`, group header `Review & Close FPs`, inspector dock) MUST open `QueueCloseoutDialog` or `QueueCloseoutModal` for explicit analyst review and confirmation.
- **NEVER allow cross-tenant bulk closeout, clustering, or correlation:** Auto-clustering, AI Copilot correlation, multi-select bulk closeout, and group bulk closeout MUST all fail closed whenever target alerts span `> 1` distinct `tenant_id` (case-insensitive normalized).
- **Zero ReDoS / UI freeze on freeform queries:** Wildcard (`*`, `?`) matching must never pass user strings to `new RegExp(...)`; matching runs via an iterative linear-time two-pointer glob matcher with bounded query length (max 512 chars) and token count (max 32 tokens).
- **Zero double sidebars or over-sized modules:** Never mount a second sidebar beside `AppSidebar`; keep every new/refactored module targeting `<= 500 LOC` (hard ceiling `<= 1,100 LOC`).
- **No shortcut regressions:** Keep existing shortcuts (`j`, `k`, `x`, `a`, `r`, `e`/`n`, `c`, `/`, `i`, `1-9`, `Cmd/Ctrl+Enter`, `Cmd/Ctrl+Shift+D`, `Ctrl/Cmd+B`, `Esc`) intact.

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
3. **SOURCES (Active Connectors Only):**
   - **Normalized inclusion rule (Builder-check call):** Map catalog integration IDs from `bootstrap.enabled_integrations` / `settings` to canonical `ProviderDescriptor.id` values via an explicit alias table (`"splunk" -> "splunk_es"`, `"sentinelone" -> "sentinel_one"`, `"checkpoint_email" -> "checkpoint_harmony_email"`, `"knowbe4" -> "knowbe4_phisher"`, etc., aligned with `INTEGRATION_CATALOG`'s `healthIds`). Preserve `undefined` when `enabledIntegrations` is omitted in standalone tests so fallback to `p.configured` still works.
   - Include provider `p` **if and only if**:
     - `counts.get(p.id) > 0` (live alerts from that source exist in the queue), **OR**
     - `p` is an **alert-producing connector** (excluding pure ticketing/chatops connectors like `servicenow`, `salesforce`, `slack`, `xmatters`, `jira`, `pagerduty`, `webhook` unless they have `count > 0`) AND `p.id` is active in the normalized enabled set.
   - **Never render** disabled/unconfigured connectors or any `+N idle` button.
   - Clicking a source scopes to that source (single-click toggle; Cmd/Ctrl-click multi-toggle lets analysts combine 2+ sources, with an `All` reset action on the section header when filtered).
4. **SAVED VIEWS (`+` button):**
   - Lists user-saved `QueuePreset` entries (`label`, `searchQuery`, `groupBy`, `sources`, `severities`, `statuses`, `verdicts`) with live matching count and hover delete (`×`).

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

#### Single-Line Command Bar (`QueueCommandBar.tsx`, `h = 40px`, `container-type: inline-size`)
- **Flex-1 Freeform Query Input:** `placeholder="Filter queue: mdr-*, site:globex-*, sev:crit,high -verdict:fp ... (/)"`, inline clear (`×`), keyboard-navigable autocomplete popover, and `+ Save` view trigger when non-empty.
- **Right controls (never wrap to a second line):**
  - `Group: <mode> ▾` selector
  - `Filters` popover (`popover="auto"`, multi-select checkboxes for Severity, Verdict, Site/Tenant, plus Timeframe/Custom Range, and a prominent **Reset Filters** button inside the popover. **Builder-check call:** Severity, Verdict, and Site/Tenant checkboxes use two-way token sync with the freeform query string via `setQueryToken(query, key, values)` so there is one single source of truth; `Timeframe` stays a dedicated facet state.)
  - `Display ▾` popover (`popover="auto"`, Columns & drag-order with `(table mode)` tag in Split mode, Density, Auto-Advance toggle, optional 24h Volume Sparkline toggle, Shift Handoff).

#### Freeform Query Syntax (`ui/src/lib/queueQueryParser.ts`)
Pure, deterministic, ReDoS-safe parser:
- **Tokenization:** Whitespace-separated terms, double-quoted phrases (`"Encoded PowerShell"`), leading `-` or `!` negation (`-verdict:fp`, `-site:test-*`), comma-separated OR (`sev:crit,high`, `site:mdr-east*,mdr-west*`).
- **Wildcard Glob Matching:** Case-insensitive `*` and `?` implemented with an iterative two-pointer algorithm (zero `new RegExp(userInput)`). Bare terms without `*`/`?` perform case-insensitive substring matching; wildcard terms perform anchored glob matching against each field value and individual title/summary tokens.
- **Structured Keys:**
  - `site:` -> unified resolved `site` + `evidence.endpoint.site_name` + mapped `site` fields
  - `tenant:` / `fi:` -> `item.tenant_id` + mapped `semantic_type === "tenant"` fields
  - `source:` / `src:` -> `item.source`, `provider.short_badge`, `provider.display_name`
  - `sev:` / `severity:` -> `critical`/`crit`, `high`, `medium`/`med`, `low`
  - `verdict:` / `ai:` -> `tp`/`true_positive`/`threat`, `fp`/`false_positive`/`clean`, `benign`/`spam`, `susp`/`suspicious`, `untriaged`/`undetermined`
  - `conf:` / `confidence:` -> numeric comparison (`>=90`, `>80`, `<80`, `<=70`, `=95`)
  - `status:` -> `open`, `closed`, or provider status label/value
  - `owner:` / `assignee:` -> `me`, `unassigned`, or glob on `item.assignee`
  - `host:`, `ip:`, `user:` / `sender:`, `mitre:`, `id:`, `sla:` (`breached`, `at_risk`, `ok`)
  - `has:` -> `cluster`/`related`, `notes`, `ai`, `similar` (**Builder-check call:** `has:drift` deferred out of Phase 1 to avoid adding an eager queue-wide `listEntitySuggestions` IPC fetch on mount)
  - `field:<key>=<pattern>` or `<mapped_label_slug>:<pattern>` -> matches flattened `raw_json` keys or any `ProviderFieldMapping`.
- **Bare Freeform Terms (e.g., `mdr-*`):** Matched against a memoized per-alert search index covering `title`, `external_id`, `resolvedSite`, `tenant_id`, `assignee`, `summary`, `source`, `provider.short_badge`, `entities[]`, `observables[].value`, `email.sender_email`, `email.subject`, `endpoint.hostname`, `endpoint.site_name`, `endpoint.process_name`, `mappedFieldValues[]`, and bounded `raw_json` leaf strings (first 80 scalar leaves, max 120 chars each).
- **Live Autocomplete:** Typing a key prefix or `site:` / `tenant:` / `source:` / `owner:` displays discovered live values from the queue with counts.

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

#### Manual Grouping (`QueueGroupBy`)
Supported `groupBy` values (persisted in `QueueUiState.groupBy`):
`"none"` | `"clusters"` | `"site"` | `"site_prefix"` | `"tenant"` | `"source"` | `"severity"` | `"verdict"` | `"rule"` | `"owner"`.

**Actionable Group Headers (both Table & Split Card modes):**
- Collapsible chevron + Group Title + count pill + worst severity badge + compact verdict breakdown (`3 TP · 1 FP`).
- Inline group actions (strictly single-tenant guarded!):
  - `Select (N)` -> checks all alerts in the group
  - `Review & Close FPs (K)` -> shown **only** when `K > 0` open high-confidence (`>= 90%`) non-destructive FP/Benign alerts in the group **all share a single `tenant_id`**; opens `QueueCloseoutModal` pre-scoped to those `K` alerts (NEVER auto-closes!)
  - `Correlate` -> shown **only** when group has `>= 2` alerts from a **single `tenant_id`**; sends group to Copilot.

#### Auto-Grouping / Cluster Engine (`ui/src/lib/queueGrouping.ts`)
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
  - **Accessible Sorting:** Set `aria-sort="ascending"` or `aria-sort="descending"` **only** on the active sorted `<th>` (remove `aria-sort="none"` from inactive headers); add `aria-description="Sortable"` on sort `<button type="button">` elements; mark sort arrows `aria-hidden="true"`; announce sorts via one visually-hidden `role="status"` live region (`clip-path: inset(50%)`); sort text with a cached `Intl.Collator(undefined, { numeric: true, sensitivity: "base" })`.
  - **Accessible Scroll, Overflow & Containment:** Keep `role="region"`, `aria-labelledby` pointing to `<caption>`, and `tabindex="0"` on the scroll container; keep full text in DOM (no JS truncation), `min-inline-size: 0` on flex items, `outline-offset: -2px` inside clipped scrollers; use `@container` size queries for responsive column/label adaptation and `content-visibility: auto` (with `contain: layout style paint` fallback) on major panes.
  - **Calm Severity vs. SLA Hierarchy:** Keep severity colored (`Critical` red, `High` orange, `Medium` blue, `Low` slate); render SLA as a muted mono tag (`-198h`) in `text-dim` on `Low`/`Medium`, reserving amber/red emphasis for `Critical`/`High` or the `SLA At Risk` view.
  - **Tenant / Site Column:** Display `resolvedSite` prominently with a muted `tenant_id` sub-label when they differ.
  - **Centered Bulk Bar + Hard Cross-Tenant Guard:** Replace `sticky bottom-3 left-1/2` with a full-width centered flex wrapper (`sticky bottom-3 z-30 flex justify-center pointer-events-none`) + `pb-16` bottom scroll clearance when `checkedAlerts.length >= 2`. If checked alerts span `> 1` distinct `tenant_id`, disable `Bulk Approve AI Closeouts` and `AI Correlate in Copilot` with an explicit inline warning badge (`Multi-tenant selection: select 1 tenant to bulk close or correlate`), AND enforce the exact same fail-closed guard inside `QueueCloseoutModal` and `handleBulkCloseout`.
- **Safe Row Hover Quick-Actions (NO Auto-Close):**
  - Hovering/focusing a row or split card reveals two safe controls:
    1. `Assign to me` icon button (when not already assigned to self)
    2. `Close Out...` icon button -> selects the alert and **opens `QueueCloseoutDialog`** for explicit analyst review (NEVER executes an instant/1-click closeout!).
- **Split Card Rail (`QueueCardList.tsx`):**
  - Virtualized via `useVirtualList`; compact 3-line cards with 3px left severity accent bar, checkbox, Source + Severity + Age, 2-line title, `resolvedSite` mono tag, AI Verdict pill, optional `🔗 N related` pill, and Owner.

### 5.7 Deduplicated Inspector, Auto-Fit Graph & Plane Composer Copilot Parity

- **Visible Resize Handle:** Style `sl-resize-gutter` with a `1px` border line and centered `3px x 28px` muted grip pill that highlights on hover/drag.
- **Inspector Header Stepper (`QueueInspectorSheet.tsx`):** Add `↑` (`Previous alert (k)`), `↓` (`Next alert (j)`), and `3 / 10` counter beside Expand and Close.
- **Persistent Sticky Action Dock Across All Tabs:** Move `<QueueCloseoutFooter />` outside `<TabsContent value="details">` so `Add Note`, `Escalate & Close`, `Send Notification`, and `Close Out` stay pinned across `Details`, `Evidence`, `Graph`, `AI Chat`, and `Raw JSON`.
- **Deduplicated `Details` vs. `Evidence`:**
  - `Details`: Entity Drift Banner (if present) -> `AiTriageCloseoutCard` -> compact **Key Highlights** card (6–8 deduplicated fields + `View full telemetry ->` jump to `Evidence`) -> **Clustered & Similar Alerts** -> **Synced Notes & Comments**.
  - `Evidence`: Full `SourceEvidenceCard` (`mode="full"`), `ProviderNativeSections`, Enriched IOCs & Entities, `DynamicFieldsExplorer`, `FieldMappingPopover`. Update tab count badge to match actual visible observable + artifact count.
- **Auto-Fit Attack Graph (`AttackGraphTimelineTab.tsx`):** Compute tight node bounding box (`minX..maxX`, `minY..maxY` + `48px` padding) and bind dynamic `viewBox` + `preserveAspectRatio="xMidYMid meet"` inside `h-72` so all nodes fit at `100%` zoom with zero bottom clipping; add subtle directional arrowheads on edges.
- **Full Plane Composer Parity & Clean Copilot Chrome (`QueueCopilotShell.tsx`):**
  - **Embedded `AI Chat` tab:** Remove the duplicate `AI Copilot | SPLUNK | Encoded ... | acme-corp` header bar and redundant top `Tools (37/37)` button (superseded by the Plane composer's `5 Suites` + `+ -> Connectors`). Consolidate thread tabs (`Initial Triage`, `+ Tab`) + `Pop Out`, `Dock`, `Pin`, `Escalate to Swarm`, and `Open in Tile Workspace` into ONE crisp `34px` strip.
  - **Inline Model Picker Parity:** Wire Hunt's inline model picker pill (`provider · model ▾`) directly into Queue's Plane `ChatComposer` toolbar so Queue Copilot matches Hunt's composer 1:1.
  - **Preserved Floating & Docked Copilot:** Keep `floating` pop-out (draggable, resizable, pinnable, minimizable to pill, `i` toggle) and `docked` right rail (`Ctrl/Cmd+Shift+D`) 100% intact, and collapse the thread/actions strip cleanly so the `440px` floating window never wraps onto 2 rows.
- **Native Popovers & Strict `Escape` Layering:**
  - Use native `popover="auto"` where supported for `Filters`, `Display`, and `More actions` with `@supports (position-area: block-end)` edge-flipping and safe fallback. Remove mismatched `role="menu"` / `aria-haspopup="menu"` from `More actions` unless full arrow-key menu nav is wired.
  - Enforce strict top-down `Escape` order: Autocomplete/Popover -> Modal Dialog -> Floating Copilot -> Expanded Inspector -> Slide-Over Drawer.
- **OS-Aware Shortcuts:** Detect platform once (`isMacPlatform()`) to render `⌘↵` on macOS and `Ctrl+↵` on Linux/Windows.

### 5.8 State Persistence & Module Decomposition (`<= 500 LOC`)

Extend `QueueUiState` in `ui/src/lib/workspaceUiState.ts` with backward-compatible sanitized defaults:
- `viewMode: "table" | "split"` (default `"table"`)
- `groupBy: QueueGroupBy` (default `"none"`)
- `showVolumeSparkline: boolean` (default `false`)
- `activePresetId`: default `"all_open"`
- Extend `QueuePreset` in `ui/src/types/queue.ts` with optional `groupBy?: QueueGroupBy` and `aiBucket?: "safe_close" | "threats" | "needs_review"`.

| File | Responsibility | Target LOC |
| :--- | :--- | :--- |
| `ui/src/lib/queueSiteResolver.ts` | Unified `site` / `sitePrefix` resolution (`ProviderFieldMapping` > `endpoint.site_name` > `raw_json` > `tenant_id`) | ~120 |
| `ui/src/lib/queueQueryParser.ts` | ReDoS-safe two-pointer glob matcher, structured token parser, two-way `setQueryToken`, search index, autocomplete | ~310 |
| `ui/src/lib/queueGrouping.ts` | Tenant-isolated deterministic Auto-Cluster union-find + manual `Group By` partitioning & single-tenant eligibility checks | ~270 |
| `ui/src/components/shell/AppSidebar.tsx` | Mount `#sidebar-view-slot` below Primary Nav for non-Hunt views (no double sidebars, no stale Hunt highlight) | ~340 |
| `ui/src/components/shell/Topbar.tsx` | Generalize `#topbar-view-slot` to display whenever any view portals content into it | ~325 |
| `ui/src/views/queue/AppSidebarQueueTree.tsx` | Contextual Queue sidebar portaled into `#sidebar-view-slot`: Queues, AI Triage, Active-Only Sources, Saved Views | ~240 |
| `ui/src/views/queue/QueueCommandBar.tsx` | Single-line `40px` toolbar: Freeform Query Input + autocomplete, `Group By`, `Filters` popover, `Display` popover | ~330 |
| `ui/src/views/queue/QueueVolumeSparkline.tsx` | Optional collapsible 24h hourly severity bar chart | ~120 |
| `ui/src/views/queue/QueueCardList.tsx` | Linear/Plain virtualized narrow card rail for Split Mode | ~260 |
| `ui/src/views/queue/QueueTable.tsx` | Grouped table, compliant `aria-sort`, calm SLA, safe hover actions, cluster hovercards, centered single-tenant bulk bar | ~430 |
| `ui/src/views/queue/QueueInspectorSheet.tsx` | Slide-over drawer / pinned pane, `↑`/`↓` stepper, persistent Action Dock across all tabs, deduplicated `Details` | ~410 |
| `ui/src/views/queue/QueueCopilotShell.tsx` | Single-strip embedded header, Plane composer model picker parity, clean `440px` floating layout | ~490 |
| `ui/src/views/QueueCloseoutView.tsx` | Coordinator wiring portals (`#topbar-view-slot`, `#sidebar-view-slot`), query/grouping, table/cards, drawer/split, Copilot | ~470 |
| `AGENTS.md` | Concise Unified Langdock Shell & Responsive UI Contract rule | ~52 |

### 5.9 Verification & Negative Security Testing Plan

- **Unit & Property Tests (`vitest`):**
  - `queueQueryParser.test.ts`: Globs (`mdr-*`, `?`, quotes, negation, comma-OR, `conf:>=90`, mapped fields, two-way `setQueryToken`), plus **adversarial ReDoS test** proving linear time on pathological wildcard patterns (`a*a*a*a*a*a*a*b`).
  - `queueGrouping.test.ts`: Site resolution precedence, `site_prefix` rollup, deterministic clustering, and **negative tenant-isolation test** proving alerts with identical IP/hostname across different `tenant_id`s are **never** clustered.
  - `queue_workbench_ui.test.tsx`:
    - Unified `AppSidebar` swaps Hunt tree for `AppSidebarQueueTree` on Queue (zero stale Hunt highlight, zero disabled/idle sources).
    - Topbar portal renders Queue controls cleanly inside the `40px` global Topbar.
    - Table + Slide-Over Drawer click/dismiss, Split Card Rail (`v`), `Escape` layering, persistent Action Dock across all tabs, Plane composer model picker + preserved floating Copilot.
    - **Negative safety tests:** Hover `Close Out` NEVER calls `onExecuteProviderAction` directly (always opens `QueueCloseoutDialog`); multi-tenant selection strictly blocks bulk closeout and group `Review & Close FPs` (and fails closed inside `QueueCloseoutModal`).
- **Static & Arch Gates:**
  - `npm --prefix ui run typecheck && npm --prefix ui test && npm --prefix ui run build`
  - `cargo test -p soclens-arch-tests`
- **Live Browser Verification:** Re-inspect at `1440x900` (sidebar expanded & collapsed) and `1280x800` via Chrome DevTools to confirm zero wrapping, crisp alignment, single-line Topbar + Query bar, auto-fit Graph, and floating Copilot behavior.

---

## 6. Left to the Builder

- Exact Tailwind spacing, border opacities, and hover transition timings within SOCLens's existing semantic CSS tokens.
- Exact animation curve for the Slide-Over Drawer entrance/exit (respecting `prefers-reduced-motion`).
- Keyboard focus restoration when dismissing the Slide-Over Drawer back to the previously focused table row.
- Internal helper naming and memoization granularity inside `useQueueFilteringAndSort.ts`, keeping search/grouping fast on 500+ alerts.
