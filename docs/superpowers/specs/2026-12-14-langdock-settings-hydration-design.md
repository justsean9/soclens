# SOCLens Langdock Settings Overhaul & Strict Hydration Design

**Date:** 2026-12-14  
**Scope:** Approach 1 — Complete Langdock Settings UI mapping across all 18 Settings sections + unified strict backend hydration (`list_integration_users`, `list_grafana_datasources`, `list_known_analysts`, `ai_task_routing`, and live configured-provider model/embedding discovery).

## 1. Visual & Layout Grammar (Langdock Mapping)
- **4-Group Left Navigation Rail**:
  - **Account**: Profile & Identity, Credentials & Vault, Appearance & Display, Notifications & Chat, Workflow Defaults, Connected Services.
  - **Workspace**: Database & Storage, Profiles & Storage, plus admin-only Integrations Hub, AI Models & Policy, Personas Studio, Network & PKI, Interface Branding.
  - **Access & Governance** (admin-only): Role Access & Lockout, Secret Manager (PAM), Admin Locks & Sources.
  - **Observability**: Forensic Logs, plus admin-only Diagnostics & Doctor.
- **Borderless Horizontal `SettingsRow` Layout**:
  - Left column: concise setting label, optional status badge, optional technical key (only when "Show Technical Keys" is enabled), and 1-line description.
  - Right column: compact right-aligned control (`SearchableCombobox`, `MultiSelectCombobox`, `TimezoneCombobox`, `Select`, `Switch`, or `HydratedUserPicker`) separated by hairline dividers (`SettingsGroup`), preserving SOCLens's 83 themes and CSS tokens.
- **Zero Duplicate / Raw Controls**:
  - Remove duplicate `Display Timezone` in Workflow Defaults (link to Profile & Identity).
  - Remove duplicate raw `<form>` fields in Grafana, Salesforce, and Outbound Webhooks.
  - Replace all `<datalist>` and raw `<select>` controls (PAM Secret Map, Admin DB Setting Key & Category, Pluggable Sources Category & Card Type, Field Mapping Provider, Appearance Preview, Forensic Logs Filters) with styled `SearchableCombobox` / Radix `Select`.
  - Add native color swatch picker + hex input for Interface Branding Accent Color.

## 2. Strictly Hydrated-Only User & Analyst Pickers
- **Zero Manual Typing / Zero Manual Click-to-Load**: `HydratedUserPicker` and `Tier-2 Swarm Operators` NEVER render free-text `<Input>` fallbacks or "Manual" toggles. They auto-hydrate on mount and whenever credentials/settings update.
- **Directory-Capable Integrations (13)**: `splunk`, `dfir_iris`, `opencti`, `salesforce`, `servicenow`, `elastic_security`, `misp`, `slack`, `jira_cloud`, `okta`, `sentinelone`, `recorded_future`, `grafana`. Non-user integrations (e.g. Passive OSINT, Outbound Webhooks) are excluded from Integration Identity & Assignee Mappings.
- **Unconnected Empty State**: Disabled `SearchableCombobox` displaying `"Connect & configure <Integration> to hydrate users"` plus an icon-only refresh button. Previously saved values not present in the live directory remain visible as labeled `(saved — not in current directory)` options so they can be inspected or cleared.
- **Tier-2 Swarm Operators**: Strictly hydrated `MultiSelectCombobox` (`allowCustomTags={false}`) populated from `list_known_analysts` (expanded to include `user_credentials`, `admin_controlled_settings` allowlists, and non-system login `pg_roles` in PostgreSQL mode).

## 3. AI Task & Swarm Role Routing & Model Hydration
- **Canonical Persistence Key**: Unify UI and Rust on `ai_task_routing` (with backward-compatible fallback read for `ai_task_routing_json`) and register `ai_task_routing` and `soclens_tier2_analysts` in `specs_platform.rs` with `SETTING_SCOPE_ADMIN` and `is_privileged_setting_key` enforcement.
- **Configured-Only Live Model & Embedding Hydration**: Auto-probe configured providers concurrently on mount (`list_ai_models(..., probe=true)` + `list_swarm_accessible_models`), partition chat vs. embedding models per configured provider, and populate the 6 chat/reasoning task slots and Embeddings slot strictly from configured providers (no cross-provider leakage from unconfigured providers, no hardcoded `nomic-embed-text` when Ollama is unconfigured).

## 4. Security Invariants & Threat Model
- **T-01**: `list_integration_users` and `list_grafana_datasources` enforce `require_unlocked` + `authorize_analyst_or_admin` and are registered in `soclens-arch-tests` (`CommandPolicy::AnalystVerified`).
- **T-02**: `integration_id` validated against `DIRECTORY_CAPABLE_INTEGRATIONS`; all HTTP clients use centralized `build_http_client_with_options` (`redirect::Policy::none()`, TLS >= 1.2, `verify_ssl = true`, `read_bounded_json`).
- **T-03 / T-06**: `soclens_tier2_analysts` and `ai_task_routing` enforce admin-only RBAC, 16 KiB JSON cap, and reject embedding/non-chat models in chat/swarm slots.
- **T-04 / T-05**: `list_known_analysts` uses parameterized queries excluding `system`, `soclens ai`, `postgres`, and `pg_*`; all upstream error strings pass through `redact_secrets` / `scrub_secret`.
