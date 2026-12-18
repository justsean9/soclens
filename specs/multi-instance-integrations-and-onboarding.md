# Multi-Instance Integrations & Full Onboarding Pipeline Design

**Date:** 2026-12-15 (migrated 2026-12-18 from `docs/superpowers/specs/2026-12-15-multi-instance-integrations-and-onboarding-design.md`)  
**Status:** Partially Implemented (see Migration Status below)  
**Scope:** Project (Cross-crate Rust backend + Tauri IPC + React 19 UI + Security Threat Model)

> [!NOTE]
> **Migration Status (audited against `a2cfc5f`, 2026-12-18):** Core multi-instance engine, alert provenance, fail-closed writeback/AI routing, Browserbase-style onboarding wizard, shared `IntegrationInstancesEditor`, and `T-01`--`T-07` tests shipped (`5952ca2` through `a0d64ea`). Remaining open defects/gaps:
> 1. **PAM `secret_provider` mismatch:** `ui/src/views/onboarding/OnboardingOrgSecretsStep.tsx` (and `SETTING_SPECS` / `src-tauri/src/state.rs`) use `"hashicorp_vault"` and `"onepassword_connect"`, while `src-tauri/src/commands/onboarding.rs` (`populate_onboarding_settings_and_secrets`) only accepts `"vault"` and `"1password"`.
> 2. **`webhooks` onboarding field mismatch:** `ui/src/lib/integrationFields.ts` defines `webhook_default_url` and `webhook_signing_secret`, which do not match `crates/soclens-core/src/settings_specs/specs_webhooks.rs` (`webhook_targets_json` / `webhook_target_<id>_*`) and fail validation when a secret is submitted.
> 3. **Stubbed onboarding connection probes:** `src-tauri/src/commands/onboarding_probes.rs` returns a placeholder `"settings validated"` message instead of running a hardened live probe for `grafana`, `salesforce`, `webhooks`, and `teams`.
> 4. **Settings `Test Instance` & `list_alert_providers` edge cases:** `ui/src/views/settings/SettingsMultiInstanceCard.tsx` omits `allowInsecureCerts` from `networkConfig` and only passes unsaved draft secrets (not already-vaulted secrets); `list_alert_providers_inner` (`src-tauri/src/commands/queue_v2.rs`) only reads the default primary Splunk ES closing schema rather than named instances.
> 5. **Missing team onboarding backend tests:** `src-tauri/src/commands/onboarding_tests.rs` lacks backend round-trip tests covering `team_admin` `admin_settings_repo` seeding and `team_join` `personal_overrides` persistence.

---

## 1. Intent & Why

SOCLens v4.0 currently leaves a newly installed workstation half-configured after onboarding:

1. **Silently dropped onboarding fields:** `OnboardingWizard.tsx` collects analyst display name, timezone, personal Splunk/SentinelOne overrides, starter AI provider/key, and PAM token, but `CompleteOnboardingPayload` in `src-tauri/src/commands/onboarding.rs` omits all of them, so they are discarded on submit.
2. **No integration or full AI setup at first run:** Analysts cannot configure Splunk, SentinelOne, Recorded Future, additional integrations, AI model/provider/base URL, or Network/CA/Proxy settings during onboarding, nor test credentials before launching the app.
3. **Single-instance limitation on 26 of 30 integrations:** Only Grafana and Salesforce (plus multi-target Webhooks) support multiple instances. Real SOC teams routinely operate multiple instances of the same platform — for example, **2 SentinelOne consoles** (e.g., Prod + MSSP/Lab), **1 Splunk ES**, and **1 Recorded Future** — and need every multi-instanceable integration to support multiple named instances uniformly.
4. **Strict instance-targeted writeback:** When alerts/notables/threats arrive from multiple instances, fetching notes, posting notes, assigning, closing, fetching closing schemas, and generating deep-links must target the **exact originating instance** and fail closed rather than silently falling back to `"default"` and mutating or leaking data to the wrong tenant/console.

**Success criteria:**
- A fresh workstation can complete a focused, Browserbase-inspired stepped onboarding flow that configures Vault, Database, Role/Org/Network/PAM, any number of named integration instances (with quick-start cards for SentinelOne, Splunk, and Recorded Future plus the full catalog and live connection testing), AI & Copilot, and Analyst Profile — with **zero silently dropped fields**.
- All **28 multi-instanceable integrations** (the 26 currently single-instance connectors plus existing Grafana & Salesforce; `osint` remains a single passive-feed key bundle and `webhooks` keeps its multi-target model) support multiple named instances via a single, fail-closed engine.
- Every queue sync, health card, event deep-link, note fetch/add, alert closeout/writeback, user directory lookup, and AI tool invocation targets the exact intended instance and fails closed on missing/disabled/ambiguous instances.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Universal multi-instance engine:** One shared, security-hardened instance metadata & secret-key projection layer (`IntegrationInstanceMeta` / `resolve_integration_instances`) in `soclens-core` / `soclens-connectors`, preserving 100% backwards compatibility with existing `"default"` keys and Grafana/Salesforce schemas.
- **Exact instance-targeted alert lifecycle:** Stamp `instance_id` + `instance_name` on ingested `AlertQueueItem`s, namespace non-default alert IDs to prevent cross-instance ID collisions, display instance provenance in Queue/Triage UI, and enforce fail-closed instance routing on notes, assignment, closeout, schema fetch, deep-links, and AI tools.
- **Browserbase-style Onboarding Wizard:** Clean split-layout stepped flow (`Step X of Y`, top-left Back, focused single-column form on the left, live workspace setup checklist & contextual guidance rail on the right) using Modern Web Guidance accessibility and validation patterns.
- **Pre-launch connection testing:** Dedicated onboarding test IPC commands (`test_onboarding_integration_connection`, `test_onboarding_ai_connection`) gated to `AuthPhase::OnboardingRequired | AuthPhase::Unlocked` that validate credentials in-memory without persisting plaintext secrets to disk.
- **Settings UI parity:** Reuse the exact same multi-instance editor component inside `IntegrationDetailView` so analysts manage multiple instances identically in both Onboarding and Settings.

### Non-Goals
- Multi-instance support for `osint` (single bundle of 16 passive feed API keys).
- Replacing existing multi-target/multi-instance schemas on `grafana` (`grafana_instances_json`), `salesforce` (`salesforce_instances_json`), `webhooks` (`webhook_targets_json`), `slack` (`slack_targets_json`), or `teams` (`teams_targets_json`) — those 5 keep their existing validated schemas and continue working alongside the 24 integrations wired into the new generic `<integration>_instances_json` engine (all 30 integrations are configurable during onboarding).
- Auto-discovering credentials from external networks or bypassing TLS/SSRF guards.

### Anti-Goals (Failure Conditions)
- **Silent cross-instance fallback on writeback:** Posting a note or closing an alert on `"default"` when the alert originated from instance `"s1-mssp"` (or when `"s1-mssp"` is disabled/deleted) is a critical bug and security defect.
- **Secrets in JSON metadata:** Storing any API token, password, client secret, or bearer header inside `*_instances_json` (instead of encrypted vault keys `<integration>_instance_<slug>_<field>`) is forbidden.
- **Breaking existing single-instance configs or tests:** Existing settings stores, PAM mappings, and `"default"` alert IDs must continue to work with zero manual migration.
- **Wall-of-fields onboarding:** Dumping 30 integration forms onto one screen or blocking launch when an analyst chooses to skip optional integrations.

---

## 3. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **A: Shared Generic Multi-Instance Projection Engine + Full Onboarding Overhaul** | One hardened `IntegrationInstanceStore` + `resolve_integration_instances` projection layer shared across all 26 single-instance connectors (alongside Grafana/Salesforce), plus unified Browserbase-style onboarding and shared Settings UI. | Slightly more upfront design in the projection layer, but zero 26x code duplication, uniform security invariants, and clean parallelization across workstreams. | **Selected** |
| **B: Per-Connector Bespoke Multi-Instance Modules** | Copy Grafana/Salesforce `instances.rs` and custom UI 26 times. | Allows arbitrary per-connector schema quirks, but creates ~26x duplicated validation/secret-scanning/UI code and high maintenance drift. | Rejected |
| **C: Generic Engine + Core Trio Only (Wave 1), Remaining 23 in Wave 2** | Wire only SentinelOne, Splunk, and RF first; defer other 23 connectors. | Faster initial PR, but leaves 23 integrations single-instance contrary to the requirement to wire all possible integrations. | Rejected |

---

## 4. Architecture & Detailed Design

### 4.1 Universal Multi-Instance Data Model & Projection Layer (`soclens-core` + `soclens-connectors`)

1. **Metadata Setting Spec (`<integration>_instances_json`):**
   - For each of the **24** currently single-instance integrations in `INTEGRATION_REGISTRY` (all 30 minus `osint`, `grafana`, `salesforce`, `webhooks`, `slack`, and `teams`), register a non-secret `text` setting `<integration>_instances_json` in `SETTING_SPECS` (default `""`, category `<integration>`, scope `admin`). *(Builder call: `slack` and `teams` retain their existing `*_targets_json` notification routing models.)*
   - **Primary (`"default"`) instance behavior *(Builder call)*:** The primary instance uses existing flat top-level keys and is active whenever `<integration>_enabled` is true and its base endpoint/credentials are configured. It does not add separate `*_primary_name` / `*_primary_enabled` keys; its display label defaults to `"Primary"` (or the configured URL host when shown in badges), and users who want two custom-named instances (e.g., `prod` and `mssp`) can either use `Primary` + `mssp` or leave primary blank and define two named entries in `<integration>_instances_json`.
   - Canonical JSON schema (`Vec<ConnectorInstanceMeta>` with `#[serde(deny_unknown_fields)]`):
     ```json
     [
       {
         "id": "mssp-eu",
         "name": "SentinelOne MSSP EU",
         "enabled": true,
         "settings": {
           "s1_console_url": "https://eu.sentinelone.example.com",
           "s1_verify_ssl": "true"
         }
       }
     ]
     ```
   - **Hardened validation (`validate_integration_instances_json`):**
     - Max `64 KiB` raw JSON, max nesting depth `16`, max `16` additional instances per integration.
     - Strict slug regex on `id`: lowercase ASCII `[a-z0-9][a-z0-9_-]{0,31}`, rejecting `"default"`, `"all"`, `"primary"`, duplicates, and path/URL control chars.
     - **Zero-secret enforcement:** Reject any key in `settings` that is marked `secret: true` in `SETTING_SPECS` OR matches forbidden secret key names (`token`, `password`, `secret`, `apikey`, `authorization`, `bearer`, `cookie`, `privatekey`, etc.) OR whose value triggers `redact_secrets(v) != v` or known token prefixes.
     - Only allow non-secret setting keys belonging to that `integration_id`'s category in `SETTING_SPECS` (reject unknown or cross-category keys).
     - Validate URL-typed fields via the existing hardened URL validator.

2. **Per-Instance Encrypted Secret Keys:**
   - Primary (`"default"`) instance uses existing canonical secret keys (e.g., `s1_api_token`, `splunk_token`, `rf_api_token`).
   - Additional instance `<slug>` uses `<integration>_instance_<slug>_<canonical_secret_key>` (e.g., `sentinelone_instance_mssp-eu_s1_api_token`, `splunk_instance_corp_splunk_token`).
   - Register dynamic secret key recognition in `src-tauri/src/secret_keys.rs`, `settings_store_guard`, `rbac_settings`, and `settings_db/save.rs` so all `<integration>_instance_<slug>_<secret_key>` keys are treated identically to static secret specs (encrypted in vault, never written to plaintext config, masked in IPC reads, zeroized in memory).

3. **Zero-Regression Projection (`resolve_integration_instances`):**
   - Returns `Vec<ResolvedIntegrationInstance>`:
     - `instance_id: String` (`"default"` or `<slug>`)
     - `instance_name: String` (e.g., `"Primary"` or user-provided `name`)
     - `enabled: bool`
     - `settings: ConnectorSettings` (cloned base settings with this instance's non-secret keys overlaid into both top-level struct fields like `s1_base_url`/`splunk_base_url`/`rf_base_url` AND `custom_fields`)
     - `secrets: HashMap<String, String>` (cloned global non-integration secrets + THIS instance's secrets remapped to canonical key names, with OTHER instances' secrets **stripped** to guarantee origin-bound credential isolation!)
   - Because each resolved instance produces a standard `(ConnectorSettings, HashMap<String, String>)`, **every existing connector builder** (`build_s1_connector`, `build_splunk_connector`, `build_rf_connector`, and all 20 builders in `connectors_top25.rs`, plus `checkpoint_email` and `knowbe4`) works across all instances with zero connector-client rewrites!

### 4.2 Alert Provenance, Notes, Closeout & Writeback Targeting

1. **Alert Provenance (`AlertQueueItem` + Storage):**
   - Add two backwards-compatible fields to `AlertQueueItem` (`#[serde(default)]`):
     - `instance_id: String` (empty or `"default"` for primary/unscoped alerts; `<slug>` for additional instances)
     - `instance_name: String` (human display label, e.g., `"SentinelOne · Prod"`)
   - Persist `instance_id` and `instance_name` in `alert_queue` (additive `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` migration in both SQLite and PostgreSQL `queue_repo`), AND mirror `soclens_instance_id` / `soclens_instance_name` inside `raw_json` for defense-in-depth and compatibility with Grafana's existing `grafana_instance_id` / `instance_id` lookup.
   - **Collision-free Alert IDs during sync:**
     - Primary (`"default"`) instance keeps its existing ID format (e.g., `s1_<threat_id>`, `splunk_<event_id>`, `rf_<alert_id>`).
     - Additional instance `<slug>` namespaces `item.id` as `<prefix>_<slug>_<external_id>` (preserving `item.external_id` as the unmodified remote platform ID for API calls) and formats `item.source_label` as `"<Platform> · <instance_name>"`.

2. **Canonical Fail-Closed Instance Resolver (`pick_integration_instance_for_alert`):**
   - Shared helper used by **all** alert-targeted operations:
     - `dispatch_fetch_alert_notes` and `dispatch_add_alert_note` (`src-tauri/src/commands/platform_notes.rs`)
     - Alert closeout, status update, assignment, and bulk closeout (`src-tauri/src/commands/queue_v2_ops.rs` & `queue_v2.rs`)
     - Splunk ES closing schema fetch (`get_or_fetch_es_closing_schema` in `connectors.rs` — keyed by `(instance_id, base_url, app)`)
     - Event deep-links (`crates/soclens-connectors/src/event_links.rs`)
     - Integration user directory lookup (`src-tauri/src/commands/integration_users.rs`)
     - Active containment actions (`src-tauri/src/commands/containment.rs` if applicable)
   - **Fail-closed resolution rules:**
     1. Extract target `wanted_id` from `alert.instance_id` (falling back to `raw_json["soclens_instance_id"]`, `raw_json["<integration>_instance_id"]`, `raw_json["instance_id"]`).
     2. If `wanted_id` is present and non-empty:
        - Find the enabled instance whose `instance_id` matches `wanted_id` (case-insensitive) and has valid endpoint/credentials.
        - If not found, disabled, or missing credentials: **return `Err(...)` immediately** (`"<Platform> instance '<id>' is not configured, disabled, or lacks credentials (refusing cross-instance writeback)."`). **NEVER fall back to `"default"`.**
     3. If `wanted_id` is empty (unscoped pre-upgrade alert):
        - Route to `"default"` ONLY if `"default"` is configured & enabled (or if exactly one enabled instance exists for that integration).
        - If `"default"` is unconfigured and 2+ named instances exist: **return `Err(...)`** refusing ambiguous cross-instance writeback.
   - **Audit logging:** Include `instance_id` in forensic audit log targets/details for all note syncs, closeouts, and containment actions.

3. **Multi-Instance Queue Sync, Health Cards, and AI Tools:**
   - **Queue Sync (`connectors.rs` + `connectors_top25_sync.rs`):** Iterate over all enabled resolved instances for each enabled integration; stamp `instance_id`, `instance_name`, namespaced `id`, and `source_label` on every ingested alert; report per-instance sync counts in `ConnectorSyncReport` (`source: "<integration>:<instance_id>"` for non-default).
   - **Health Cards (`connectors.rs`, `connectors_extra.rs`, `connectors_top25_health.rs`):** Emit one `ConnectorHealthCard` per configured instance with `id = "<integration>"` for `"default"` and `id = "<integration>:<instance_id>"` for additional instances, with `name = "<Label> · <instance_name>"`. Update `matchIntegrationHealthCards` in `ui/src/views/settings/integrationCatalog.ts` to match both `id` and `${id}:*` universally.
   - **AI Tools (`crates/soclens-ai/src/tool_exec/` & Dual-Chat orchestrator) *(Builder call)*:** Accept optional `instance_id: String` parameter on integration tools (`s1_*`, `splunk_*`, `rf_*`, and top-25 integration tools).
     - **Queue Alert Triage (`scope_type = "queue"`):** When the model omits `instance_id`, the Dual-Chat orchestrator automatically binds `instance_id` to the active alert's originating `alert.instance_id` (failing closed if that instance is disabled/unconfigured).
     - **Hunt Channels (`scope_type = "channel"`, no alert context):** When `instance_id` is omitted, route to `"default"` if enabled & configured, or to the sole enabled named instance if only one exists; if `"default"` is unconfigured and 2+ named instances are enabled, **fail closed** with an actionable error listing the available `instance_id` slugs.
     - When `instance_id` is explicitly provided, resolve that exact instance via `resolve_integration_instances` and fail closed if unknown/disabled.

### 4.3 Browserbase-Style Onboarding Pipeline & Backend Persistence

1. **Wizard Layout & Flow (Browserbase-Inspired):**
   - Split-panel responsive layout (`container-type: inline-size` with `@container` query collapsing the right rail below `720px`):
     - **Left column (primary):** Compact header (`Back` link + `Step X of Y`), clear heading & one-line description, focused single-column `<form>` with `<fieldset>`/`<legend>` sections, and bottom action bar (`Continue` / `Skip for now` where optional).
     - **Right column (contextual rail):** Live **Setup Checklist** showing completed/active/skipped items, counts of configured integration instances (e.g., `SentinelOne (2)`, `Splunk (1)`, `Recorded Future (1)`), selected AI provider, and non-blocking security/readiness tips.
   - **Steps:**
     1. **Welcome & Deployment Mode** (`local_sqlite` | `team_admin` | `team_join`)
     2. **System Auth & Local Vault** (OS Native vs. Master Passphrase)
     3. **Database Connection** (SQLite + demo seed, or Team PostgreSQL + live `probe_onboarding_database`)
     4. **Org Secrets, PAM & Network** *(hidden in `local_sqlite` for role passwords, or collapsed optional Network/CA/Proxy & PAM drawer available in all modes so enterprise TLS/proxy works before testing integrations!)* — **Builder call:** place optional Network (Custom CA Bundle / HTTPS Proxy) & PAM inside this step (labeled `"Security, PAM & Network"` in `local_sqlite` as an optional skippable step, or `"Role, Org Secrets & Network"` in team modes) so custom CA/proxy is ready before Step 5 connection tests.
     5. **Integrations** *(skippable; shown in `local_sqlite` and `team_admin`; omitted in `team_join` since team workstations inherit org integrations from PostgreSQL upon unlock — Builder call)*:
        - **Pinned Quick-Start Cards:** SentinelOne EDR, Splunk & Splunk ES, Recorded Future — each with a Basedash-style **Instances list** showing configured instances (`Primary`, `+ Add another instance`), live status pill (`Untested` / `Connected · 142ms` / `Failed`), inline **Test Connection** button, and Edit/Remove controls.
        - **Add Any Other Integration:** Searchable picker over the full 30-integration catalog (grouped by domain: SIEM, EDR/XDR, Email, ITSM, Threat Intel, Cloud/Identity, OSINT), using the same dynamic spec-driven instance form (`SETTING_SPECS` metadata).
     6. **AI & Copilot** *(skippable; shown in `local_sqlite` and `team_admin`; omitted in `team_join`)*:
        - Provider selector (`OpenAI`, `Anthropic`, `Google Gemini`, `Ollama (Local)`, `Microsoft Copilot`), model input (with optional live model discovery when key/URL is provided), optional custom base URL, API key / Copilot auth fields, and **Test AI Connection** button.
     7. **Analyst Profile & Preferences**:
        - Display Name (`soclens_analyst_id`), IANA Timezone (`soclens_timezone`), and in `team_join` mode optional personal primary token overrides (`splunk_token`, `s1_api_token`, `rf_api_token`; per-instance personal overrides remain editable in Settings after unlock without exposing a pre-unlock Postgres read IPC — *Builder call*).
     8. **Review & Launch**:
        - Complete summary of Mode, Vault, Database, Network/PAM, every configured Integration & its named instances, AI provider/model, and Analyst Profile, plus `"Complete Setup & Unlock"`.

2. **Modern Web Guidance Form & Accessibility Contract:**
   - Every form group uses `<fieldset>` + `<legend>`; all helper/test/add/remove/reveal buttons explicitly set `type="button"`.
   - Validation runs on `blur` (after interaction) and `submit`; errors clear immediately on `input`; Next/Submit buttons are never disabled to block validation (only disabled while an async submission is in flight); invalid submit focuses the first invalid control and announces via `aria-live="polite"`.
   - URL, host, ID, and token inputs set `autocorrect="off" autocapitalize="none" spellcheck="false"`; secret inputs use `autocomplete="new-password"`, allow paste, and provide an accessible unmask toggle with `aria-pressed`.

3. **Backend Onboarding IPC (`src-tauri/src/commands/onboarding.rs`):**
   - Extend `CompleteOnboardingPayload` (with `Drop` zeroizing ALL secret strings, maps, and nested instance secret values) to include:
     - `display_name: Option<String>` -> persisted to `soclens_analyst_id`
     - `timezone: Option<String>` -> persisted to `soclens_timezone`
     - `network: Option<OnboardingNetworkConfig>` (`ca_bundle`, `https_proxy`, `verify_ssl`)
     - `pam: Option<OnboardingPamConfig>` (`secret_provider`, provider URL, provider token)
     - `integrations: Vec<OnboardingIntegrationEntry>` (each entry: `integration_id`, `enabled`, `instances: Vec<OnboardingInstanceEntry>` where `id`, `name`, `enabled`, `settings: HashMap<String, String>`, `secrets: HashMap<String, String>`)
     - `ai: Option<OnboardingAiConfig>` (`provider`, `model`, `base_url`, `api_key`, Copilot fields)
     - `personal_overrides: HashMap<String, String>` (for `team_join` personal tokens like `splunk_token`, `s1_api_token`, `rf_api_token`)
   - **Persistence rules in `complete_onboarding_inner` *(Builder call for `team_admin` sharing)*:**
     - Validate all non-secret settings and `*_instances_json` via the same strict validators used by `save_settings`.
     - Write non-secret settings to the encrypted local `SettingsStore` and write ALL secret values (primary connector tokens, `<integration>_instance_<slug>_<secret_key>`, AI API keys, PAM token, personal overrides) into the encrypted local `vault.enc.json` (never plaintext settings files or plaintext DB columns), zeroizing all temporary buffers on drop.
     - In `team_admin` mode, also seed shared `admin_settings_repo` rows in PostgreSQL: non-secret admin-scoped settings as shared rows (`locked_for_analysts = true`), and shared org secrets encrypted with the workspace `AdminSettingsKey` (never plaintext; `locked_for_analysts = false` for `SETTING_SCOPE_PERSONAL` token keys so `team_join` analysts can override them, `locked_for_analysts = true` for `admin`-scoped org secrets). Local-only PAM tokens and DB DSNs are never written to `admin_settings_repo`.
   - **Pre-launch connection test IPCs:**
     - `test_onboarding_integration_connection(payload)` and `test_onboarding_ai_connection(payload)`:
       - Allowed ONLY when `auth.phase == AuthPhase::OnboardingRequired || auth.phase == AuthPhase::Unlocked`.
       - Constructs an ephemeral, in-memory `(ConnectorSettings, HashMap<String, String>)` with the user's supplied network CA/proxy options, runs the existing hardened connector health/auth probe (TLS >= 1.2, `redirect::Policy::none()`, timeouts, SSRF/URL validation), redacts any error output via `redact_secrets`, zeroizes secret inputs on drop, and returns `{ ok, latency_ms, detail, error }`.

4. **Shared Multi-Instance UI Component (Onboarding + Settings):**
   - Extract a reusable `IntegrationInstancesEditor` component used by both `OnboardingIntegrationsStep.tsx` and `ui/src/views/settings/IntegrationDetailView.tsx` so multi-instance management (Primary + N named instances, per-instance secret inputs, per-instance enable toggle, per-instance test connection) is identical everywhere.

---

## 5. Threat Model & Executable Acceptance Criteria (STRIDE + MAESTRO)

| Threat ID | Boundary & Attack Vector | Fail-Closed Control | Negative Security Test | AST / CI Invariant |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | Cross-instance note/closeout writeback: alert from `s1-mssp` is closed or annotated when `s1-mssp` is disabled/deleted, or unscoped alert with ambiguous instances | `pick_integration_instance_for_alert` fails closed with explicit error; never falls back to `"default"` or another instance | `test_writeback_rejects_disabled_or_missing_instance_without_fallback` (for S1, Splunk, RF, and generic top-25) | Unit/integration test suite across `platform_notes` & `queue_v2_ops` |
| **T-02** | Cross-instance credential leakage: Instance A's API token sent to Instance B's origin | `resolve_integration_instances` strips all other instances' secrets and binds only instance-scoped secrets to the projected `ConnectorSettings` | `test_resolved_instance_strips_other_instance_secrets` | Origin-bound credential isolation in `resolve_integration_instances` |
| **T-03** | Plaintext secrets smuggled into `<integration>_instances_json` | `validate_integration_instances_json` recursively rejects secret key names, `SETTING_SPECS` secret keys, and `redact_secrets`-matched values | `test_instances_json_rejects_inline_secrets_and_unknown_keys` | Canonical validator enforced on both `complete_onboarding` and `save_settings` |
| **T-04** | Unauthorized/locked caller invokes `test_onboarding_*` or `complete_onboarding` | Both IPC commands fail closed unless `AuthPhase::OnboardingRequired` (or `Unlocked` for probe/test); `complete_onboarding` strictly requires `OnboardingRequired` | `test_onboarding_probe_and_complete_reject_locked_phase` | IPC phase guard assertions in Rust tests |
| **T-05** | SSRF / TLS downgrade / secret leakage in onboarding connection test | Ephemeral test probes route exclusively through centralized hardened `reqwest` (`rustls-tls`, `redirect::Policy::none()`, TLS >= 1.2, `verify_ssl=true` default) and `redact_secrets` all errors; payload `Drop` zeroizes secrets | `test_onboarding_connection_test_redacts_secrets_and_blocks_bad_schemes` | `soclens-arch-tests` banned raw client / `verify_ssl` checks |
| **T-06** | Path traversal or key injection via malicious instance `id` slug (e.g., `../`, `default`, `foo:bar`) | Strict `[a-z0-9][a-z0-9_-]{0,31}` slug allowlist rejecting reserved IDs (`default`, `all`, `primary`) and duplicates | `test_instance_slug_rejects_traversal_and_reserved_names` | Shared slug validator in `soclens-core` |
| **T-07** | AI tool cross-instance / prompt-injection confusion (`instance_id` tampered by untrusted alert text) | AI tools validate `instance_id` strictly against enabled instances, wrap untrusted alert data in explicit delimiters, and enforce tenant isolation | `test_ai_tool_rejects_unknown_or_disabled_instance_id` | Existing prompt-safety + tool-gating integration tests |

---

## 6. Decisions Made vs. Left to the Builder

### Decided by User
- **Approach A:** Universal generic multi-instance engine for all possible integrations (not just SentinelOne/Splunk/RF).
- **UX style:** Browserbase-inspired stepped onboarding layout with live setup checklist, pinned quick-start cards (SentinelOne, Splunk, Recorded Future), searchable catalog for all other integrations, AI onboarding, and live connection testing.
- **Writeback accuracy:** Notes and alert closing must accurately target the exact originating instance and fail closed rather than misrouting.

### Left to the Builder (Implementation Details)
- Exact CSS/Tailwind token classes and `@container` breakpoints matching SOCLens's existing theme variables (`bg-canvas`, `bg-panel`, `bg-card`, `border-border`).
- Exact file splitting to stay within `<= 500` target LOC (`<= 1,100` hard ceiling) per Rust/TS module.
- Exact parallel workstream breakdown for subagent execution (e.g., Core multi-instance engine -> Connector/Sync/Health/Writeback fan-out -> AI tool `instance_id` routing -> Onboarding backend IPC -> Onboarding + Settings UI -> Security & verification suite).
