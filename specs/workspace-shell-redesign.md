# Adaline Workspace Shell, Cyberpunk Pulse Theme, & Threat Workbench Specification

**Status:** Canonical (verified on branch `dev` at `ad213bd`)
**Crates & UI:** `crates/soclens-core`, `crates/soclens-guards`, `crates/soclens-storage`, `crates/soclens-connectors`, `crates/soclens-ai`, `src-tauri`, `crates/soclens-arch-tests`, `ui/`

## 1. Visual System & Default Theme (`Cyberpunk Pulse`)

- **3-Elevation Adaline Floating Stack:** Neutral blackout carbon surfaces with electric purple and neon pink reserved strictly for highlights (`ui/src/themes/presets.ts`, `ui/src/index.css`):
  - Elevation 0 outer L-shell: `--bg-shell: #050507`
  - Elevation 1 floating workspace sheet: `--bg-canvas: #0e0e12` (`1px` electric purple specular rim via `color-mix(in oklab, #c084fc 19%, transparent)`)
  - Elevation 2 hovering drawers/overlays: `--bg-drawer: #15151b` (`28%` purple rim with subtle pink top specular glint)
  - Typography & accents: `#ffffff`, `#eceef2`, `#a8acb8`, `#9196a6`; `#c084fc` purple highlight; `#ff5ec4` neon pink accent; `#c91878` primary CTA on `#ffffff`; `#1e1229` active pills; `#8b64bd` strong control borders.
- **Theme Catalog & CSS Injection Defense:** `Cyberpunk Pulse` is `id: "default"`; classic navy remains selectable as `soclens-navy` (19 presets total). `high-contrast` and `forced-colors` fallbacks are preserved. `isSafeCssColorValue` in `ui/src/themes/themeRegistry.ts` strictly allowlists safe color values and rejects `var(`, `url(`, and `color-mix(` in JS theme payloads (`color-mix(in oklab, ...)` stays exclusively in static CSS).
- **Keybindings & Toast Stack:**
  - `ui/src/components/redesign/keybindingsStore.ts` defaults Command Palette to `Mod+K`, persists custom bindings, rejects conflicting shortcuts and reserved IME sequences, defaults `showShortcutHints` to `false` (while always showing the bottom-bar `Commands` shortcut), and uses physical `e.code` for macOS Option+digit shortcuts.
  - `ui/src/components/redesign/toastStore.ts` and `ToastStackOverlay.tsx` cap visible toasts, clear the bottom-right tool dock (`bottom: 80px`), record notification bell history, and redact secrets via `maskOptimisticPrompt` before display.

## 2. Unified Shell, Navigation, & Contextual Tool Dock

- **5-View Single-Shell Layout:** `Hunt`, `Queue`, `Threat`, `Knowledge`, and `Swarm` share one `AppSidebar` (`#sidebar-view-slot`) and one `40px` `Topbar` (`#topbar-view-slot`, always-visible `AI Kill Switch`, and active SOC Clock). Standalone `Tools` and `Cases & Tickets` navigation routes are removed while preserving Queue closeout escalation IPC commands (`servicenow_*`, `salesforce_*`, `escalate_to_salesforce_and_close_source`, `export_investigation_bundle`).
- **Bottom Status Bar & Floating Settings Overlay:** Clean `StatusBar` (`● ADM`, `Settings`, `AI: Idle`, labeled `Commands <userKey>`, sync icon, `Recent Notifications` bell). Environment/engine status (`default · sqlite`, `Keys Ready`) lives in `Settings -> App Status`. `SettingsOverlayDialog.tsx` renders as a floating `<dialog>` overlay housing `Keybindings` and `App Status`.
- **Contextual Hover Tool Dock & Offline Decoders:**
  - `ui/src/components/redesign/tools/ContextualToolDock.tsx` and `ToolHoverWindow.tsx` detect highlighted/right-clicked IOCs and Base64 across views, cap bottom-right auto-scaling pills at `10` (`@container` responsive), support minimize/restore/close and `+ Tool` (`Mod+Shift+T`), and store `maskOptimisticPrompt`-redacted `lastOutput`.
  - `offlineDecoders.ts` and Rust `src-tauri/src/commands/threat/decode.rs` decode Base64, PowerShell UTF-16LE, URL-encoding, Hex, and unverified JWT header/payload offline (`<= 65,536` bytes input and output, zero HTML/DOM sinks, plain-text XSS escaping). Both layers flag/block RFC 1918, loopback, link-local, CGNAT, benchmarking, documentation, unspecified, multicast, IPv6 ULA/link-local/IPv4-mapped, `home.arpa`/`.home.arpa`, `localhost`/`.local`/`.internal`, single-label hosts, percent-encoded/obfuscated forms, multi-dot trailing suffixes, scheme-less paths, and credentialed URLs; JWT header/payload redaction normalizes keys (stripping non-alphanumeric chars) against 19 sensitive needles up to depth `32`.

## 3. Recorded Future `Threat` Workbench & Queue Decoupling

- **Dynamic Capability Probing (`crates/soclens-connectors/src/recorded_future/capabilities.rs`):**
  - Probes the 11 official RF Core APIs (`GET /alert/v3?limit=1`, `POST /playbook-alert/search`, `GET /v2/ip/203.0.113.1`, `GET /threat/maps`, `GET /v2/vulnerability/search?limit=1`, `POST /detection-rule/search`, `GET /analystnote/available-topics`, `POST /list/search`, `GET /links/metadata/entities`, `POST /identity/credentials/search`, `POST /collective-insights/search`) and reports static separate-auth cards for `ASI`, `Sandbox`, `PFI`, and `RiskRecon`.
  - Classifies `200 Active`, `401 Unauthorized`, `403 Missing API privileges`, `403 Missing Data permissions`, and `429 Rate Limited` with bounded retry/backoff (`RfProbeRetryConfig::default()` caps delay at `500 ms`, `2` retries).
  - `probe_capabilities_with_options_cancellable` wraps HTTP sends, body reads, and `429` backoff sleeps in `tokio::select! { biased; ... }`. `probe_rf_capabilities_inner` registers a `CancellationToken` in `state.swarm_cancel_tokens` (failing closed on mutex poison, with a `Drop` cleanup guard) before `authorize_analyst_or_admin(...).await` and re-checks `ensure_still_unlocked_at_epoch`.
- **Read-Only CTI Client & Structural Egress Scanner (`cti_queries.rs`, `parsers.rs`, `ioc_guards.rs`):**
  - Supports read-only `threat_maps`, `vulnerabilities_v2`, `detection_rules` (with Insikt Sigma YAML extraction and `Open in Sigma Studio` deep-link), `analyst_notes`, `lists`, `identity_credentials`, and `collective_insights` — all wrapped in untrusted data delimiters and scrubbed of `X-RFToken`.
  - `parse_rf_identity_credentials` normalizes keys (ASCII alphanumeric lowercase) across 19 sensitive needles and enforces `MAX_REDACT_DEPTH = 32` (`"[REDACTED:depth]"`).
  - `is_public_ipv6` (`crates/soclens-connectors/src/http_client/ioc_guards.rs`) enforces IANA IPv6 Global Unicast (`2000::/3`) after handling IPv4-mapped/compatible addresses; `check_host_blocklists` blocks exact `"home.arpa"` as well as `".home.arpa"`; `validate_scheme_tokens_in_text` trims `'{'`/`'}'` and checks `=`-split segments.
  - All 6 CTI search methods pass filters through the 5-stage `validate_cti_query_filter` scanner: (1) fullwidth `\u{FF01}..=\u{FF5E}`, `\u{3002}`, `\u{FF61}`, `\u{3000}` folding; (2) `%XX` and non-plain-percentage rejection; (3) recursive embedded `://` URL validation; (4) `[A-Za-z0-9._-]` host/IPv4/metadata/`url::Host::parse` span scan (plus `-`/`_` sub-parts including `0x` hex, `>= 16_777_216` decimal, `>= 8`-digit leading-zero octal, and `localhost`); and (5) `[0-9a-fA-F:.]` IPv6 span scan with `:` and `.` sub-slice boundaries (`sub.len() <= 45`) while preserving plain CTI keywords (`"ransomware metadata"`, `"CVE-2026-0001"`, `"CVE-2026-1234567"`, `"100%"`, `"aa:bb:cc:dd:ee:ff"`, `"2001:4860:4860::8888"`).
- **Queue Decoupling:** Recorded Future alerts and playbook alerts are excluded from main Queue sync (`src-tauri/src/commands/connectors.rs`) while RF health cards remain visible in Settings.

## 4. Tenant-First Knowledge & Splunk Telemetry Catalog (Schema v8)

- **Zero `"global"` Entities/IOCs Invariant:** `require_explicit_entity_tenant` rejects `""`, whitespace, `"global"`, and `"GLOBAL"` fail-closed across `soclens-core`, `entity_repo.rs`, and `src-tauri/src/commands/studios_entities.rs`. `"global"` remains strictly scoped to `soc_static_context` (Global Reference) and `Sigma Studio` (Shared Non-Tenant). Display-only alert observables use `extract_alert_display_entity_names` without persisting `"global"` graph rows.
- **Additive Schema v8 (`CURRENT_SCHEMA_VERSION = 8`):** `crates/soclens-storage/src/splunk_catalog/` adds `splunk_telemetry_catalog` with composite tenant indexes, non-destructive quarantine flagging of prior `"global"` entity rows, and SQL-pushed `list_tenant_summaries` supporting 50+ tenants with search, `silent_sources > 0` filtering, and pagination.
- **Fail-Closed Splunk `tstats` Sync:** `src-tauri/src/commands/splunk_catalog.rs` and `crates/soclens-core/src/splunk_catalog.rs` validate tenant field names and filter values (`validate_splunk_tenant_field`, `validate_splunk_tenant_filter_value`, `validate_readonly_spl`), refuse cluster-wide `tstats` with zero HTTP requests when both `seed_indexes` and configured `tenant_fields` are empty, and use `build_tenant_scoped_tstats_discovery_spl`. `row_matches_tenant` requires an explicit matching configured tenant field and fails closed on untagged rows, conflicting string fields, non-matching/non-string array elements, or non-string/non-null/non-array JSON types.
- **Knowledge UI:** `KnowledgeSidebarSlot`, `SplunkTelemetryTab`, and `KnowledgeDetailDrawer` provide live tenant search, `All / Issues / Pinned` filter pills, expandable tenant accordions, pinned `Shared (Non-Tenant)` footer, PlanetScale-style `Index -> Sourcetype -> Source -> CIM` hierarchy, and silent-source badges (`> 24h`).

## 5. Queue, Hunt, Swarm Redesign, & 97 Read-Only Tools

- **Queue Redesign:** 2-level Tenant-first + priority-weighted IOC-first Auto-Clustering (`SHA256` > `public IP` > `external domain/sender` > `user` > `endpoint host` > `rule title`), Splunk search-head/indexer hostname leak filtering in `splunk/notable_parser.rs`, SLA calculations/badges/presets removed, `AGE / TIME` synchronized to the SOC Clock, hovering Elevation 2 `QueueAttackMatrixModal` (`Combined / Queue Alerts / Sigma Rules`), and detached `QueueInspectorSheet`.
- **Hunt & 2-Window Floating Swarm:** `Hunt` removes manual Tenant selection (Lookback-only `Last 24h`), collapses `Saved Commands` at the bottom, removes `Personas` from the Hunt sidebar, auto-resumes the last active Hunt chat, and preserves full Dual-Chat parity (`dual-chat-parity`). `SwarmView` renders two independent Elevation 1 floating sheets separated by a `10px` shell gap with a draggable resizer clamped to `28%..=56%` in `ui_prefs.rs` (dropping obsolete `chat.tenantId`, `queue.slaConfig`, and `tools.activeTab` keys on both write and read).
- **Canonical Scope Enforcement & Tenant Isolation:**
  - `src-tauri/src/commands/chat_core.rs` (`ensure_scope_access`, `send_chat_message_with_stream_inner`) and `crates/soclens-ai/src/orchestrator/mod.rs` (`bind_queue_tenant_scope`) restrict `scope_type` strictly to `"channel"` or `"queue"` before run registration.
  - `ToolTenantScope::from_canonical_scope_and_tenant` (`crates/soclens-ai/src/tool_exec/tenant_filter.rs`) maps `"channel"` with empty/`"global"`/`"unscoped_hunt"` to `UnscopedHunt` (preserving explicit tenant as stricter `Scoped(tid)`) and fails closed on `"queue"` when `alert.tenant_id` is empty, `"global"`, or `"unscoped_hunt"`.
  - `swarm.rs` emits `"unscoped_hunt"` when `caller_tenant_id` is empty on channel Swarm while preserving `"global"` roundtrips for existing `useSwarmMissionState.ts` and `swarm_rbac_tests.rs` callers (`from_canonical_scope_and_tenant` maps both identically).
  - `turn_runner.rs` and `worker_runner.rs` enforce `RF_CAPABILITIES_CACHE_KEY` (`"rf_capabilities_report_json"`, 64 KiB cap) in both LLM tool declarations (`resolve_effective_llm_request_with_tools_and_rf_caps`) and `execute_native_tool_inner`.
  - `handlers_rf_cti.rs` removes hardcoded fallback tenant keys, matches strictly against `params.policy.env_tenant_fields`, rejects multi-field/array conflicts fail-closed, and excludes untagged/`"global"` RF playbook alerts in `Scoped(tid)` / `None` modes.
- **97 Canonical Read-Only Tools:** `ReadOnlyToolRegistry` registers `97` read-only tools (`core_builtin_tools()` = `8`, `recorded_future` = `16`), adding `local_lookup_splunk_catalog` and 6 net-new RF CTI tools alongside existing `rf_search_analyst_notes` and `rf_search_playbook_alerts`.
- **6 Locked IPC Commands** (verified 1:1 Rust <-> TypeScript by `ipc_contract.rs` and exhaustively classified in `fitness/tauri.rs`):
  1. `probe_rf_capabilities()` -> `RfCapabilitiesReport`
  2. `query_rf_cti(module, query, limit, tenantId)` -> `RfCtiQueryResult`
  3. `list_splunk_telemetry_catalog(tenantId, search, silentOnly)` -> `SplunkTelemetryCatalogResponse`
  4. `sync_splunk_telemetry_catalog(tenantId, instanceId)` -> `SplunkTelemetryCatalogResponse`
  5. `list_tenant_knowledge_summaries(search, issuesOnly, limit, offset)` -> `Vec<TenantKnowledgeSummary>`
  6. `decode_offline_payload(input, mode)` -> `OfflineDecodeResult`
- `BootstrapState` exposes `read_only_tool_count` and `redactor_active` with zero plaintext DSNs or secrets.

## 6. Adversarial Security Reviews & Verification

- Review #1 (`569db55..88adf21`): `BLOCK` (`HIGH-1`, `HIGH-2`, `MEDIUM-1`, `MEDIUM-2`, `LOW-1`) -> remediated in `41067e6`.
- Review #2 (`569db55..41067e6`): **`PASS`** (0 Critical / 0 High; flagged `NEW-MED-1`, `NEW-MED-2`, `LOW-1..LOW-8`) -> remediated in `63ce283` (`LOW-2` reverted to preserve live `useSwarmMissionState.ts` `"global"` roundtrip).
- Review #3 (`41067e6..63ce283`): `BLOCK` (`NEW-MED-2` bypasses + `threat/mod.rs` mutex-poison `LOW`) -> remediated in `adfcaf4` and structurally rewritten in `380ba95`.
- Review #4 (`adfcaf4..380ba95`): `BLOCK` (`validate_ipv6_spans` dot-boundary `MEDIUM` + 4 `LOW`s) -> remediated in `ad213bd`.
- Review #5 (`380ba95..ad213bd`): **`PASS`** (0 Critical / 0 High / 0 Medium; clean `leak_check`, `gitleaks`, invisible Unicode, `soclens-connectors`, `soclens-arch-tests` `49/49`, `clippy`).

## 7. Open Non-Blocking Follow-Ups & Flagged Stale Docs

### Non-Blocking Hardening & Integration Follow-Ups
- **NFKC normalization (`cti_queries.rs`):** Full Unicode NFKC folding (e.g., via `unicode-normalization` crate once dependency-approved) to close compatibility homoglyphs outside `\u{FF01}..=\u{FF5E}`, `\u{3002}`, `\u{FF61}`, and `\u{3000}`.
- **Inner non-`=` delimiters (`ioc_guards.rs:507-516`):** Split `validate_scheme_tokens_in_text` on `,`, `;`, `&`, `|`, quotes, brackets, and parens to block compact `{"u":"http:metadata"}` / `a,http:metadata` tokens.
- **`2000::/3` bit-15 mutation vector (`http_client_tests.rs`):** Add `"a000::1"` (and `"1fff::1"`) to `non_public` to kill `(seg[0] & 0x6000) != 0x2000`.
- **5+-label embedded IPv4 (`cti_queries.rs`):** Sliding 4-label check for tokens like `a.169.254.169.254` or octal IPv4-mapped `0:0:0:0:0:ffff:010.0.0.1.a`.
- **RF capability cache write-back (`threat/mod.rs`):** Persist `probe_rf_capabilities_inner` output to `admin_settings_repo` under `RF_CAPABILITIES_CACHE_KEY`; add direct `execute_native_tool` 401/403 unit test and consider failing closed on malformed/oversized cache JSON or omitted `cap_id` (`LOW-4`).
- **Swarm & Entity sentinel cleanup:** Reserve `"unscoped_hunt"` in `require_explicit_entity_tenant` (`LOW-3`), migrate `useSwarmMissionState.ts:73` and `swarm_rbac_tests.rs` off `"global"` before mapping explicit `"global"` -> `"unscoped_hunt"` in `swarm.rs` (`LOW-2`), and compare `alert.workspace_id` against the active workspace in `chat_core.rs::ensure_scope_access`.
- **Splunk `tstats` live tenant grouping (`LOW-6`):** Include tenant fields in live `tstats` `BY` clauses (or skip HTTP when `tenant_fields` is empty), and align `repo.rs` display-only `discovery_spl`.
- **Remaining `overrides.tenant_scope` handlers:** Thread `overrides.tenant_scope` in `handlers_trio.rs`, `handlers_free10.rs`, `handlers_comm7.rs`, `handlers_grafana.rs`, `handlers_salesforce.rs`, `handlers_s1.rs`, `handlers_s1_threats.rs`, `handlers_core_extra.rs`, and `handlers_external.rs`.
- **Bare `home.arpa` in untouched URL guards & IPv6 zone IDs:** Add exact `== "home.arpa"` in `url_guards.rs:397` and `webhooks/ssrf.rs:263`; handle zone-qualified IPv6 (e.g., `fe80::1%eth0`) in `threat/decode.rs`; note `metadata.goog`/`metadata.azure` exact-vs-subdomain matching in `http_guards.rs`.
- **Storage note:** Track `M-NEW-01` (PG concurrent first-insert TOCTOU in `batch_ingest.rs`) alongside `specs/storage-performance.md`.

### Stale Docs Flagged (Untouched in This Scope)
- `specs/queue-triage-workbench.md` — still describes SLA badges/presets, RF ingestion into main Queue, and hard-bordered layout seams.
- `specs/investigation-swarm.md` — still describes manual tenant scoping on standalone Swarm launches and single-box board layout.
- `AGENTS.md` — lists `90` canonical read-only tools in `ReadOnlyToolRegistry`; live count is `97`.
