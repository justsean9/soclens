# Legacy SentinelOne Repositories Audit (`S1-update-packages` & `s1-automate`)

- **Audit Task:** `t_0d2b3cc2` (parent of `t_63a028ea`, `t_9694392c`, `t_a0ad767b`)
- **Repositories Audited:**
  - `justsean9/S1-update-packages` (`main` @ `53f6f4a`, 1 commit, private)
  - `justsean9/s1-automate` (`main` @ `0d754ec`, 13 commits, private)
- **Target Baseline:** SOCLens v4.0 (`origin/dev` @ `5b2892b`, pure Rust + Tauri v2 + React/TS)

---

## 1. Executive Summary & High-Level Dispositions

Both repositories target the **SentinelOne Management REST API v2.1** (`/web/api/v2.1/...`) using `ApiToken` authentication. Much of the foundational SentinelOne threat ingestion, closeout writeback, S1QL Sigma compilation, and hardened HTTP/vault infrastructure already exists in SOCLens v4.0 (`crates/soclens-connectors/src/sentinelone.rs`, `crates/soclens-sigma/src/s1ql_backend.rs`, `crates/soclens-secrets`, `src-tauri/src/commands/rbac.rs`).

However, the audit uncovered **two high-value migration opportunities** and **several critical security hygiene issues** in the legacy repos:

1. **SOCLens AI Tool & Connector Gaps (`soclens-connectors` + `soclens-ai`):** In SOCLens v4.0, several declared read-only AI tools (`s1_dv_query`, `s1_list_agents`, `s1_get_agent`, `s1_list_activities`, `s1_get_threat_timeline`) are currently aliased onto `fetch_threats` / `fetch_sites`, and `SentinelOneConnector` lacks cursor pagination (`pagination.nextCursor`) and HTTP `429` `Retry-After` backoff. `s1-automate/hunt.py` and `s1-automate/src/client.py` provide exact SentinelOne v2.1 endpoint contracts for **async Deep Visibility querying (`/dv/init-query` -> `/dv/query-status` -> `/dv/events`)**, **cursor pagination**, and **agent/package/unified-exclusion schemas**.
2. **Legacy Script Archival & Secret Remediation:** Both repositories should be **archived** once reusable patterns are migrated. `s1-automate` contains a **committed ES256 SentinelOne JWT** in `config/config.yaml` and inside a 1.8 MB `s1-automate.tar.gz` archive (which also bundles `.git/`), hardcoded LDAP passwords, and unescaped LDAP/S1QL query construction; `S1-update-packages` embeds tenant console URLs/account IDs in CSV/scripts and uses `verify=False` with interactive Basic Auth against Splunk.

### Summary Matrix

| Repository | Primary Purpose | Recommended Disposition | Key SOCLens Target(s) |
|---|---|---|---|
| `S1-update-packages` | Fetch S1 agent packages to CSV + upload CSV to Splunk Lookup Editor | **Archive repo** (port optional read-only package catalog endpoint only) | Optional `fetch_agent_packages` in `crates/soclens-connectors/src/sentinelone.rs` |
| `s1-automate` | MSSP site onboarding, SKU/exclusion drift sync, service-user rotation, user offboarding, DV hunt script | **Selective Migrate -> Archive repo** | `crates/soclens-connectors/src/sentinelone.rs`, `crates/soclens-ai/src/tool_exec/`, optional future Admin module |

---

## 2. Full Inventory & Component Dispositions

### 2.1 `justsean9/S1-update-packages`

| File / Component | Purpose & Endpoints | Disposition | Rationale & Target |
|---|---|---|---|
| `s1-packages-list-to-splunk/s1-api-to-csv.py` | Calls `GET /web/api/v2.1/update/agent/packages` (`limit=100`, `nextCursor` pagination) and writes `s1_packages.csv`. | **Migrate Pattern (Read-Only Optional) -> Archive** | Cursor pagination pattern + `/update/agent/packages` schema are useful if SOCLens adds read-only fleet agent version/currency checks (`s1_list_agent_packages`). Script itself has no timeouts, silently truncates on network error, and hardcodes tenant URL. |
| `s1-packages-list-to-splunk/upload-splunk.py` | Modified third-party script (`mthcht/lookup-editor_scripts`) posting CSV rows to Splunk `/services/data/lookup_editor/lookup_contents` via Basic Auth (`getpass`) with `verify=False`. | **Archive (Do Not Port)** | SOCLens already has hardened Splunk connector architecture (`crates/soclens-connectors/src/splunk/`) using Bearer tokens and mandatory TLS verification. `verify=False` + `disable_warnings(InsecureRequestWarning)` violates SOCLens security invariants. |
| `s1-packages-list-to-splunk/s1_packages.csv` | Static 123-row package export (`23.1`–`25.3`; `windows`, `linux`, `linux_k8s`, `macos`; `Agent` & `AgentAndRanger`). | **Archive (Scrub Tenant URLs/IDs)** | Static snapshot; leaks tenant console hostname and numeric account ID in download links. |
| `s1-packages-list-to-splunk/requirments.txt` | Misspelled dependency file (`requests>=2.31.0`). | **Archive** | Replaced by Rust `Cargo.toml` / `reqwest`. |

> **Note on Agent Upgrades:** Despite the repository name `S1-update-packages`, this repo does **not** perform agent software upgrades (`POST /web/api/v2.1/agents/actions/update-software` is not implemented); it only inventories available installer packages into a Splunk lookup.

---

### 2.2 `justsean9/s1-automate`

| File / Component | Purpose & Endpoints | Disposition | Rationale & Target |
|---|---|---|---|
| `hunt.py` (`S1ThreatHunter`) & `s1_deep_visibility_hunting_guide.md` | Async Deep Visibility workflow (`POST /web/api/v2.1/dv/init-query`, poll `GET /web/api/v2.1/dv/query-status`, fetch `GET /web/api/v2.1/dv/events`) + 8 S1QL 1.0 hunting presets + PowerQuery vs. S1QL 1.0 reference. | **Migrate (High Priority)** | Directly fixes SOCLens `s1_dv_query` (currently stubbed to `fetch_threats` in `crates/soclens-ai/src/tool_exec/handlers_core_extra.rs`). Port async DV polling into `SentinelOneConnector` with bounded poll budget, result cap, and `soclens-sigma` S1QL escaping. Hunting presets can become curated read-only hunt templates/knowledge seeds. |
| `src/client.py` (`S1Client` — pagination & error parsing) | Cursor pagination (`limit=100`, `nextCursor`) + structured S1 `errors[].detail` extraction across `/accounts`, `/sites`, `/service-users`, `/unified-exclusions`, `/users`. | **Migrate Pattern** | `SentinelOneConnector::fetch_sites` and `fetch_threats` currently only fetch page 1 (`limit={limit}`). Adopt cursor pagination (with max-page guard) and S1 `errors[]` detail parsing in `crates/soclens-connectors/src/sentinelone.rs`. |
| `src/client.py` (`get_unified_exclusions`, `apply_unified_exclusion`, `delete_unified_exclusions`) & `src/models.py` (`ExclusionRow`) | Unified Exclusions API (`/web/api/v2.1/unified-exclusions`) handling `suppression` vs `agent_interoperability` (`disable_*`) modes and Pydantic enum constraints (`white_hash`, `path`, `certificate`, `browser`, `file_type`). | **Migrate Read-Only Audit; Gate Writes Behind Admin RBAC** | Useful for read-only exclusion inspection (`GET /unified-exclusions`) during alert triage. If exclusion sync is ported to a future Admin workbench, it must use non-destructive dry-run diffing + explicit UI confirmation + Admin RBAC (never blind deletion of extra site exclusions). |
| `src/client.py` (legacy `/web/api/v2.1/exclusions` methods) | `apply_exclusion`, `get_exclusions`, `delete_exclusions` on older `/exclusions` endpoint. | **Archive (Deprecated)** | Superseded within `s1-automate` itself by `/web/api/v2.1/unified-exclusions`. |
| `src/rotation.py` (`check_and_rotate_service_users`) | Scans `GET /web/api/v2.1/service-users` for expiring `apiToken.expiresAt` and calls `POST /web/api/v2.1/service-users/{id}/generate-api-token`. | **Refactor Concept (Monitor Only) -> Archive CLI** | Expiration monitoring (`GET /service-users` warning in `soclens doctor` / connector health) is valuable. Automatic token rotation printing plaintext tokens to stdout must NOT be ported; any future rotation must integrate with `soclens-secrets` / PAM writeback under Admin RBAC. |
| `src/deploy.py` (`deploy_new_site`, `validate_and_sync_site`, `swap_site_type`) | MSSP site provisioning coupled to org-specific `MDR-*` (`Complete`) / `IWK-*` (`Control`) naming, dynamic Windows groups, Splunk `Viewer` service user creation, SKU drift checks. | **Archive (Optional Future Admin Blueprint)** | Tightly coupled to MSSP-specific naming (`MDR-####`/`IWK-####`) and billing SKUs. Not core to SOCLens analyst investigation; archive unless MSSP multi-tenant provisioning is explicitly scoped as an Admin feature later. |
| `src/users.py` (`manage_users_workflow`, `verify_users_in_ldap`) | Lists S1 console users (`GET /web/api/v2.1/users`), checks against email file or LDAP (`ldap3`), bulk-deletes via `POST /web/api/v2.1/users/delete-users`. | **Archive (Do Not Port)** | Out of scope for SOCLens workbench; identity lifecycle/deprovisioning belongs in enterprise IdP/SCIM/SSO tooling, and implementation has LDAP injection + plaintext LDAP defaults. |
| `src/cli.py`, `src/main.py` | Interactive `rich` terminal shell + `argparse` CLI + `CONFIRM ALL` stdin prompts. | **Archive** | Superseded by SOCLens Tauri v2 desktop UI and `crates/soclens-cli`. |
| `tests/test_deploy.py`, `tests/test_users.py` | `pytest` + `responses` mocked HTTP unit tests (note S1 payload fixtures for `sites.data.sites`, `unified-exclusions`, `service-users`, `users`). | **Extract Test Fixtures -> Archive** | Reuse verified S1 response JSON shapes when writing pure-Rust in-memory mock tests in `crates/soclens-connectors`. |
| `swagger_2.1.json` (14 MB) & `graphql.json` (252 KB) | S1 MGMT API v2.1 Swagger 2.0 (680 paths) and unused GraphQL SDL schema. | **Archive** | SOCLens already maintains a newer 686-path spec at `docs/api_specs/s1_swagger.json`. Keep `graphql.json` only as external reference if Singularity Data Lake GraphQL is ever adopted. |
| `Dockerfile`, `docker-compose.yml`, `config/*`, `emails.txt`, `.DS_Store`, `s1-automate.tar.gz` | Containerized OpenLDAP test harness, sample CSVs, committed `.DS_Store`, and 1.8 MB tarball containing `.git/` and `config.yaml`. | **Archive & Purge Sensitive Artifacts** | Contains exposed JWT, LDAP credentials, and personal domain data. |

---

## 3. Comparison with Existing SOCLens v4.0 Capabilities

### 3.1 What SOCLens Already Implements (Stronger)

| Capability | SOCLens v4.0 Location | Notes |
|---|---|---|
| **Hardened Outbound HTTP & TLS** | `crates/soclens-connectors/src/http_client.rs` | `rustls-tls`, TLS >= 1.2, `redirect::Policy::none()`, `verify_ssl = true` fail-closed default, custom CA bundle, HTTPS proxy, bounded payloads (`5 MiB`), URL-encoded path segments, `validate_outbound_url`. |
| **Threat Ingestion, Closeout & Notes** | `crates/soclens-connectors/src/sentinelone.rs`, `src-tauri/src/commands/queue_v2_ops.rs` | `check_connection` (`/system/info`), `fetch_sites` (`/sites`), `fetch_threats` (`/threats`), `resolve_threat` (`/threats/analyst-verdict`, `/threats/incident`, `/threats/notes`), `list_threat_notes`, `add_threat_note`. Enforces secret redaction (`redact_secrets`) on notes and errors. |
| **Sigma -> S1QL Compiler** | `crates/soclens-sigma/src/s1ql_backend.rs` | Pure-Rust compilation of Sigma YAML to S1QL with field identifier validation and quote/backslash/newline escaping (`escape_s1ql_str`). |
| **Secret Storage & PAM** | `crates/soclens-secrets/`, `crates/soclens-core/src/settings_specs/specs_core.rs` | `s1_console_url`, `s1_api_token`, `s1_verify_ssl` stored via OS keyring + `Argon2id`/`HKDF-SHA512`/`AES-256-GCM-SIV` vault or 5 PAM integrations. |
| **Fail-Closed RBAC & Forensic Audit** | `src-tauri/src/commands/rbac.rs` | `is_caller_admin`, `resolve_verified_identity`, and `ForensicAuditLog` persistence. |
| **API Spec Coverage** | `docs/api_specs/s1_swagger.json` | 686 paths (superset of `s1-automate/swagger_2.1.json` at 680 paths). |

### 3.2 Concrete Backend Gaps Identified for `t_63a028ea`

1. **Stubbed AI Read-Only Tools in `crates/soclens-ai`:**
   - `crates/soclens-ai/src/tool_exec/handlers_core_extra.rs` (lines 215–303) and `handlers_external.rs` (lines 373–397) declare 7 SentinelOne AI tools (`s1_dv_query`, `s1_get_agent`, `s1_get_threat_timeline`, `s1_list_activities`, `s1_list_agents`, `s1_list_cloud_alerts`, `s1_list_threats`), but:
     - `s1_dv_query` currently calls `fetch_threats_with_site_map_and_http_options(...)` instead of the async Deep Visibility workflow (`/web/api/v2.1/dv/init-query` -> `/dv/query-status` -> `/dv/events`) documented in `s1-automate/hunt.py`.
     - `s1_list_agents` calls `fetch_sites_with_http_options(...)` instead of `GET /web/api/v2.1/agents`.
     - `s1_get_agent` calls `fetch_threats_with_site_map_and_http_options(...)` instead of `GET /web/api/v2.1/agents` filtered by `ids` / `computerName__contains`.
     - `s1_list_activities` (when `threat_id` is omitted) and `s1_get_threat_timeline` call `fetch_threats_with_site_map_and_http_options(...)` instead of `GET /web/api/v2.1/activities`.
2. **Missing Cursor Pagination & Rate-Limit Backoff in `SentinelOneConnector`:**
   - `fetch_sites` and `fetch_threats` do not follow `pagination.nextCursor`, risking truncated tenant discovery and missed threats on accounts with >100 sites or alerts.
   - `SentinelOneConnector` has no HTTP `429` `Retry-After` / exponential backoff handling (noted as a standard requirement in SOCLens `RF_API_REVIEW.md` and v3 changelog).
3. **Optional Read-Only Fleet & Exclusion Visibility:**
   - `GET /web/api/v2.1/update/agent/packages` (from `S1-update-packages`) and `GET /web/api/v2.1/unified-exclusions` (from `s1-automate`) are not yet exposed in `SentinelOneConnector` for read-only agent currency or exclusion context during triage.

---

## 4. SentinelOne API Versions, Auth & RBAC / Safety Constraints

### 4.1 API Versions & Endpoints

- **Active REST API:** SentinelOne Management API **v2.1** (`/web/api/v2.1/...`, Swagger 2.0). All endpoints used in both legacy repos remain present in `docs/api_specs/s1_swagger.json`:
  - **Read-Only Investigation / Inventory:**
    - `GET /web/api/v2.1/system/info` (already in SOCLens)
    - `GET /web/api/v2.1/sites` (already in SOCLens; needs cursor pagination)
    - `GET /web/api/v2.1/threats` (already in SOCLens; needs cursor pagination)
    - `GET /web/api/v2.1/threats/{id}/notes` (already in SOCLens)
    - `GET /web/api/v2.1/agents` (needed for `s1_list_agents` / `s1_get_agent`)
    - `GET /web/api/v2.1/activities` (needed for `s1_list_activities` / `s1_get_threat_timeline`)
    - `POST /web/api/v2.1/dv/init-query`, `GET /web/api/v2.1/dv/query-status`, `GET /web/api/v2.1/dv/events` (needed for `s1_dv_query`)
    - `GET /web/api/v2.1/update/agent/packages` (optional read-only fleet package catalog)
    - `GET /web/api/v2.1/unified-exclusions` (optional read-only exclusion inspection)
    - `GET /web/api/v2.1/service-users` (optional token-expiry health check)
  - **Deprecated Endpoint in Legacy Code:**
    - `/web/api/v2.1/exclusions` (`s1-automate/src/client.py` lines 185–204, 279–306) — superseded by `/web/api/v2.1/unified-exclusions`. Do **not** migrate `/exclusions`.
  - **Note on S1QL Dialect:** `s1-automate/hunt.py` uses **S1QL 1.0** (`ProcessName`, `TargetFilename`, `RegistryKeyPath`), whereas SOCLens `crates/soclens-sigma/src/pipelines.rs` maps Sigma rules to **Deep Visibility / Singularity field paths** (`tgt.process.image.path`, `tgt.process.cmdline`). Keep `soclens-sigma`'s field taxonomy authoritative and validate any S1QL query input before submitting to `/dv/init-query`.

### 4.2 Authentication & Credential Handling

- **Header:** `Authorization: ApiToken <token>` (user or scoped service-user API token).
- **Least-Privilege Token Scoping:**
  - Read-only SOC analysis & DV hunting only require `Viewer` / `SOC` read permissions.
  - Threat closeout (`resolve_threat`) requires analyst threat-action permissions.
  - Any future Admin operations (`unified-exclusions`, `service-users`, `sites`) require Account/Site Admin scopes and must **never** be bundled into default analyst read tokens without explicit warning.
- **Storage:** Must live strictly in `soclens-secrets` (encrypted local vault or PAM) and be attached origin-bound in `SentinelOneConnector`; never store in YAML, CSV, environment variables in repo files, or print to stdout/logs.

### 4.3 RBAC, Tenant Isolation & Safety Guardrails for Migrated Actions

1. **AI Tools Strictly Read-Only (`AGENTS.md` invariant):**
   - `s1_dv_query`, `s1_list_agents`, `s1_get_agent`, `s1_list_activities`, `s1_get_threat_timeline`, and any future `s1_list_agent_packages` or `s1_list_exclusions` MUST remain strictly read-only.
   - Reject control characters, newlines, and overly long queries in `s1_dv_query`; enforce bounded `timeFrame`, `limit` (`<= 100`), bounded polling iterations/timeout (e.g., max 30s–60s), and bounded response payload size (`MAX_PAYLOAD_BYTES`).
   - Filter all returned threats/agents/activities/DV events by active `tenant_id` / `site_id` scope to prevent cross-tenant leakage.
2. **Mutating Admin Actions (if ever scoped beyond this audit):**
   - Must gate behind `is_caller_admin(state)` in `src-tauri/src/commands/rbac.rs` (fail-closed).
   - Must require dry-run diff preview + explicit UI confirmation (`ConfirmActionModal` / exact site-name confirmation) and emit a redacted `ForensicAuditLog` entry.
   - **Never** replicate `validate_and_sync_site`'s blind `DELETE /unified-exclusions` behavior against all `source == "user"` exclusions; require an explicit allowlist or per-rule confirmation so tenant-specific exclusions are not silently wiped.
3. **Transport & Resilience:**
   - Route all requests through `crates/soclens-connectors/src/http_client.rs` (`rustls-tls`, TLS >= 1.2, `verify_ssl = true`, `redirect::Policy::none()`, URL-encoded path segments via `validate_and_encode_path_segment`).
   - Add `429` `Retry-After` + jittered exponential backoff (capped attempts, e.g., max 3 retries) and cap cursor pagination depth (e.g., max 20–50 pages) to prevent infinite loops or API quota exhaustion.

---

## 5. Security Risks & Brittle Patterns Flagged

| Severity | Finding | Location | Remediation |
|---|---|---|---|
| **CRITICAL** | **Committed SentinelOne ES256 JWT (378 chars)** detected by `gitleaks` (`jwt` rule) | `s1-automate/config/config.yaml:5` AND inside `s1-automate/s1-automate.tar.gz` (plus `.git/` bundled in tarball) | **Revoke/rotate token immediately** in SentinelOne console; rewrite git history (`git filter-repo`) to purge `config/config.yaml` token and `s1-automate.tar.gz` before archival. |
| **HIGH** | **TLS verification disabled (`verify=False`)** + `InsecureRequestWarning` suppressed | `S1-update-packages/s1-packages-list-to-splunk/upload-splunk.py:30,68` | Do not port; SOCLens enforces `verify_ssl = true` + custom CA bundle via `http_client.rs`. |
| **HIGH** | **Hardcoded LDAP credentials, cleartext LDAP default, and personal domain data** | `s1-automate/config/config.yaml:20-27`, `docker-compose.yml:20-25`, `config/bootstrap.ldif:1-12`, `emails.txt` | Rotate any reused credentials; scrub personal domain/emails before archival. |
| **HIGH** | **LDAP filter injection** — unescaped `{email}` / `{username}` interpolated into search filter | `s1-automate/src/users.py:35` | Do not port LDAP user deletion; if LDAP is ever queried elsewhere, escape with `escape_filter_chars`. |
| **HIGH** | **S1QL string-literal injection** — raw CLI `argument` interpolated inside double quotes without escaping | `s1-automate/hunt.py:142` | Use `soclens_sigma::s1ql_backend::escape_s1ql_str` and strict validation in SOCLens. |
| **HIGH** | **Plaintext API tokens printed to stdout / JSON** after creation or rotation | `s1-automate/src/cli.py:107,243,390,514,536,645`, `src/rotation.py:102` | Never print raw tokens to stdout/logs; route secrets exclusively through `soclens-secrets` and `redact_secrets`. |
| **MEDIUM** | **Real tenant console URL, account ID, and corporate commit email exposed** | `S1-update-packages/.../s1-api-to-csv.py:6`, `s1_packages.csv` (123 rows), `s1-automate/config/config.yaml:4`, git commit author | Scrub tenant URLs/account IDs from CSV/configs before archival. |
| **MEDIUM** | **No HTTP timeouts, no `429` rate-limit handling, infinite DV polling loop** | `s1-api-to-csv.py:26`, `s1-automate/src/client.py:28`, `s1-automate/hunt.py:62,72-95` | Use `http_client.rs` timeouts, `429` `Retry-After` backoff, and bounded polling deadlines. |
| **MEDIUM** | **Destructive operations lack consistent safety gates & audit trails** (`delete-site` CLI has no confirm prompt; `validate` deletes un-listed user exclusions; `s1-api-to-csv.py` overwrites CSV with truncated data on error and exits `0`) | `s1-automate/src/cli.py:138-158`, `src/deploy.py:153-173`, `s1-api-to-csv.py:41-43`, `upload-splunk.py:78-81` | Enforce fail-closed RBAC, confirmation modals, non-destructive diffing, and forensic audit logs in SOCLens. |
| **LOW** | **Fragile timestamp parsing & silent error swallowing** (`split("+")` crashes on `-00:00` or triggers unintended rotation; `except Exception: pass` on YAML load; `requirments.txt` typo; `.DS_Store` committed) | `s1-automate/src/rotation.py:12,54-58`, `src/cli.py:1019`, `s1-automate/.DS_Store`, `S1-update-packages/.../requirments.txt` | Use `chrono::DateTime::parse_from_rfc3339` in Rust; clean up repo artifacts during archival. |

---

## 6. Recommended Action Plan for Downstream Tasks

- **For `t_63a028ea` (SOCLens Rust Backend Migration):**
  1. Implement cursor pagination (`nextCursor`, bounded max pages) and HTTP `429` `Retry-After` / transient retry handling in `crates/soclens-connectors/src/sentinelone.rs`.
  2. Implement real read-only methods on `SentinelOneConnector` to replace the current threat-aliased stubs in `crates/soclens-ai/src/tool_exec/`:
     - `run_deep_visibility_query` (`/dv/init-query` -> bounded poll `/dv/query-status` -> `/dv/events`) for `s1_dv_query`
     - `fetch_agents` (`/agents`) for `s1_list_agents` and `s1_get_agent`
     - `fetch_activities` (`/activities`) for `s1_list_activities` and `s1_get_threat_timeline`
  3. Optionally add read-only `fetch_agent_packages` (`/update/agent/packages`) and `fetch_unified_exclusions` (`/unified-exclusions`) with strict tenant scoping and pure-Rust in-memory mock tests (reusing JSON shapes from `s1-automate/tests/`).
- **For `t_9694392c` (Deprecation & Archival Plan):**
  1. Revoke/rotate the SentinelOne JWT found in `s1-automate/config/config.yaml` and `s1-automate.tar.gz`, plus any LDAP/Splunk creds associated with these repos.
  2. Scrub secrets, `s1-automate.tar.gz`, `.DS_Store`, and tenant `s1_packages.csv` URLs/IDs from git history (`git filter-repo`) if the archived repos remain readable internally.
  3. Add archival README banners pointing to SOCLens (`docs/CONFIGURATION_AND_SECURITY.md`, `crates/soclens-connectors/src/sentinelone.rs`, `crates/soclens-sigma/`) and mark both GitHub repositories **Archived (read-only)**.
