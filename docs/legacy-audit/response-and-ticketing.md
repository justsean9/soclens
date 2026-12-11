# Legacy Response, Containment & Ticketing Repositories Audit (`servicenow-unified-script`, `m365-email-block`, `ipblocking`)

- **Audit Task:** `t_df99e92c` (parent of `t_63a028ea`, `t_9694392c`, `t_a0ad767b`)
- **Repositories Audited:**
  - `justsean9/servicenow-unified-script` (`main` @ `30b56c7`, 6 commits, private)
  - `justsean9/m365-email-block` (`main` @ `5bebcc5`, 3 commits, private)
  - `justsean9/ipblocking` (`main` @ `421f479`, 2 commits, private)
- **Target Baseline:** SOCLens v4.0 (`origin/dev` @ `5b2892b`, pure Rust + Tauri v2 + React/TS)

---

## 1. Executive Summary & High-Level Dispositions

All three repositories represent 2024-era standalone SOC workflow scripts or early web prototypes built around **ServiceNow ticketing/change control**, **Microsoft 365 sender blocking**, and **perimeter/firewall IP blocklisting**. None should be kept as active operational codebases: SOCLens v4.0 already implements significantly stronger, zero-webserver Rust infrastructure for ServiceNow (`incident`, `sn_customerservice_case`, `sc_req_item`, `sn_si_incident`), Slack escalation/webhooks, Cloudflare IP Access Rules, Wazuh Active Response, Microsoft Defender XDR (`graph.microsoft.com` + `api.security.microsoft.com`), `soclens-secrets` vault/PAM storage, fail-closed RBAC, and `ForensicAuditLog` persistence.

However, the audit identified **four concrete capability/guardrail gaps** to fold into SOCLens v4.0 (`t_63a028ea`) and **several critical credential/safety findings** requiring remediation before archival (`t_9694392c`):

1. **Protected Org Allowlist Guardrail Missing on IP Block Actions:** `ipblocking` explicitly blocks private IPs *plus* an organization's own public CIDR ranges before creating a block. SOCLens's `validate_public_blocklist_ip` (`crates/soclens-connectors/src/cloudflare.rs`) rejects RFC 1918/loopback/reserved IPs, but has no admin-locked **protected CIDR/domain allowlist** to prevent analysts from blocking org-owned public egress, VPN, or SaaS IP space.
2. **Containment Unblock/Rollback & TTL Persistence Missing:** `ipblocking` tracks expiration epochs (`--duration`, default 90 days) and `remove` operations, whereas SOCLens's `CloudflareConnector` implements `create_ip_access_rule` (`block_ip`) with **no `delete_ip_access_rule` (`unblock_ip`)** and no durable blocklist state/TTL table in `soclens-storage`.
3. **ServiceNow `change_request` Table Not Yet Allowlisted:** Both `servicenow-unified-script` (`ChangeControlCreate`) and `ipblocking` create ServiceNow `change_request` records for network/containment changes, while SOCLens's `SNOW_RECORD_TABLES` (`crates/soclens-connectors/src/servicenow/query.rs`) currently covers `incident`, `sn_customerservice_case`, `sc_req_item`, and `sn_si_incident` only.
4. **M365 Sender Blocking Prototype Uses Non-Existent Graph Endpoint & Mock Mode:** `m365-email-block` never calls M365 in its API router (returns `"Mock Mode"`), calls a non-existent `v1.0` endpoint (`/v1.0/security/threatIntelligence/blockedSenders`), and stores client secrets in an unauthenticated in-memory FastAPI service. Real M365 Tenant Allow/Block List (TABL) automation belongs inside SOCLens (extending `MsDefenderXdrConnector`) using Microsoft Graph Beta Threat Submission or Exchange Online PowerShell v3+ App-Only Certificate Auth—never legacy Exchange Basic Auth/RPS or a standalone web server.

### Summary Matrix

| Repository | Primary Purpose | Recommended Disposition | Key SOCLens Target(s) |
|---|---|---|---|
| `servicenow-unified-script` | FastAPI "Email Pull Request" web form + ServiceNow/Slack clients (evolved from Splunk custom command + Ansible Vault) | **Selective Migrate (`change_request` schema only) -> Archive repo** | `crates/soclens-connectors/src/servicenow/` (add `change_request` support); archive FastAPI/HTML/Splunk scripts |
| `m365-email-block` | Prototype FastAPI + React/MUI multi-tenant M365 email sender blocker (`Mock Mode`) | **Archive repo** (extract modern Graph/MDO TABL design spec only) | Future action in `crates/soclens-connectors/src/ms_defender_xdr.rs` + `src-tauri/src/commands/closeout_top25_ext.rs` |
| `ipblocking` | Legacy Splunk/CLI scripts for ThreatStop (SSH), Fortinet flat-file IP block/unblock, ServiceNow `change_request`, and Slack webhook | **Selective Migrate (allowlist guardrail + TTL/unblock lifecycle) -> Archive & scrub secrets** | `crates/soclens-connectors/src/http_client.rs`, `cloudflare.rs`, `soclens-storage`, `settings_specs/` |

---

## 2. Full Inventory & Component Dispositions

### 2.1 `justsean9/servicenow-unified-script`

The repository pivoted across 6 commits from a Splunk/Ansible CLI script (`679ae13`, `dae2bdb`, `95b7f5d`, `c62e1dd`) to a standalone FastAPI + vanilla HTML/JS "Email Pull Request" app (`30b56c7`).

| File / Component | Purpose & Endpoints | Disposition | Rationale & Target |
|---|---|---|---|
| `app/servicenow.py` (`ServiceNowClient`) | Async `aiohttp` client with `BasicAuth` and `tenacity` retry (`3` attempts, exp backoff) targeting `POST {base_url}/incident` and `POST {base_url}/change_request`. | **Selective Migrate (`change_request` only) -> Archive** | SOCLens already has `ServiceNowConnector` (`crates/soclens-connectors/src/servicenow/`) with OAuth2 `client_credentials`, OAuth2 `password`, Basic auth, `rustls-tls`, and `u_*` field validation. Port `change_request` table/payload support into `servicenow/`; discard `aiohttp` Basic-only client. |
| `app/models.py` (`IncidentCreate`, `ChangeControlCreate`, `Priority`, `ChangeType`) | Pydantic models for `Email Inbox Pull` incident fields (`email_sender`, `recipients`, `email_date`, `requestor`, `splunk_query`) and `change_request` fields (`type`, `category`, `state`, `backout_plan`, `implementation_plan`, `test_plan`, `close_code`, `close_notes`, `risk_impact_analysis`). | **Migrate Schema -> Archive** | Map `ChangeControlCreate` fields into `ServiceNowCreateRecordRequest` / `ServiceNowRecordType::ChangeRequest`; model email-pull requests via ServiceNow Catalog RITM (`sc_req_item`) or structured escalation templates in SOCLens UI. Note `format_description()` is dead code (defined, never called in `main.py`). |
| `app/notifications.py` (`SlackNotifier`) | Async `aiohttp` Slack webhook client posting `{"cn_data": message}` with 3 retries. | **Archive** | Superseded by `SlackConnector::post_webhook_message_with` and `post_alert_escalation_with` (`crates/soclens-connectors/src/slack/client.rs`) using `soclens-secrets`. |
| `app/main.py`, `app/config.py`, `static/{index.html,main.js,styles.css}`, `requirements.txt` | Unauthenticated FastAPI web server (`GET /`, `/api/groups`, `/api/incidents`, `/api/priorities`) + HTML form with default creds (`admin`/`password`). | **Archive (Do Not Port)** | Violates SOCLens zero-webserver invariant (`AGENTS.md`). Also broken on `HEAD`: `main.js:9` references missing `#group` DOM element, `main.py` silently swallows exceptions and never invokes `SlackNotifier` or `ChangeControlCreate`, and `config.py` defaults to `admin`/`password`. |
| `README.md`, `.vscode/settings.json` | Ansible Vault deployment instructions referencing removed `ansible/` playbooks. | **Archive** | Outdated relative to `HEAD`; superseded by `soclens-secrets` / PAM. |
| **Git History Artifacts** (`679ae13`–`95b7f5d`: `unified.py`, `ansible/playbooks/*`, `bin/*`, `default/*`, `servicenow_app/lib/`) | Earlier Splunk search command (`splunklib`) + Ansible Vault playbook + 1,133 vendored macOS `.so`/`.pyc` files (subsequently deleted in `c62e1dd`). | **Archive & Scrub History** | `unified.py` exposes corporate ServiceNow prod/dev hostnames, `verify=False`, and prints plaintext password to stdout; `set_env_prod.yml` writes secrets to `0644` `/etc/profile.d/splunk_env.sh` (with bug overwriting `SNOW_ENV` with `SLACK_URL`) and contains `$ANSIBLE_VAULT` blobs; `servicenow_app/lib` bloats git history to 7.35 MB. |

---

### 2.2 `justsean9/m365-email-block`

An unfinished multi-tenant FastAPI + React/MUI prototype (`Mock Mode` only) for blocking email senders across M365 tenants.

| File / Component | Purpose & Endpoints | Disposition | Rationale & Target |
|---|---|---|---|
| `backend/src/utils/m365_client.py` (`M365Client`) | Acquires Entra OAuth2 `client_credentials` token (`login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token`, scope `https://graph.microsoft.com/.default`) and POSTs `{"emailAddress", "blockType": "block"}` to `https://graph.microsoft.com/v1.0/security/threatIntelligence/blockedSenders`. | **Archive Code; Correct API Target for Future SOCLens Feature** | **Critical Finding:** `/v1.0/security/threatIntelligence/blockedSenders` does **not** exist in Microsoft Graph v1.0. SOCLens already has hardened Entra `client_credentials` token acquisition (`acquire_entra_token` in `crates/soclens-connectors/src/ms_defender_xdr.rs:32-71`). Real M365 TABL blocking requires Graph Beta `/beta/security/threatSubmission/emailThreats` or Exchange Online PowerShell v3+ (`New-TenantAllowBlockListItems`) via App-Only CBA. |
| `backend/src/api/routers/blocks.py` (`POST /api/v1/blocks/block`) | Iterates `request.tenant_ids`, appends all IDs to `blocked_tenants`, logs to Splunk HEC (`log_to_splunk`), and returns `"Sender blocked successfully (Mock Mode)"`. Never calls `M365Client`. | **Archive (Do Not Port)** | Stub/mock only; zero authentication/RBAC, zero email validation, zero allowlist checks, no unblock/expiration endpoint. Audit logging must use SOCLens `ForensicAuditLog` rather than silent-fail Splunk HEC. |
| `backend/src/api/routers/clients.py` & `backend/src/api/routes/clients.py` | Two conflicting client CRUD routers (`routers/clients.py` uses an in-memory Python list + `print()` of encrypted secrets; `routes/clients.py` is unmounted and fails due to undefined `clients`/`List`/`HTTPException` imports). | **Archive (Do Not Port)** | Unauthenticated API exposing tenant metadata; tenant credentials belong strictly in `soclens-secrets` / PAM and `AdminSettings` with RBAC. |
| `backend/src/api/utils/encryption.py` | Wraps `cryptography.fernet.Fernet`; generates a fresh ephemeral `ENCRYPTION_KEY` in `os.environ` at startup if unset. | **Archive (Do Not Port)** | Ephemeral key makes persisted ciphertexts undecryptable on restart. Superseded by SOCLens `crates/soclens-secrets` (`Argon2id`/`HKDF-SHA512`/`AES-256-GCM-SIV` + OS keyring + 5 PAM providers). |
| `backend/src/core/config.py`, `backend/src/database/{database.py,models.py}`, `backend/src/models/{client.py,m365.py}`, `backend/src/utils/logging_config.py` | Pydantic `BaseSettings` (`secret_key = "your-secret-key-here"`), unused SQLAlchemy SQLite `clients.db` model, `M365Credentials`/`BlockRequest`/`BlockResponse` schemas, Splunk HEC logger (`verify=True`). | **Archive** | Replaced by `crates/soclens-core/src/settings_specs/`, `crates/soclens-storage`, and `crates/soclens-storage/src/audit_repo.rs`. |
| `backend/src/api/main.py`, `backend/tests/test_clients.py`, `backend/Dockerfile`, `docker-compose.yml`, `setup.sh` | FastAPI server with `CORS allow_origins=["*"]` + `allow_credentials=True`, unauthenticated `/api/v1/*`, basic `TestClient` test, dev Dockerfiles. | **Archive** | Violates SOCLens zero-webserver invariant and CORS/auth standards (`Allow-Origin: *` + credentials). |
| `frontend/src/*` (`App.jsx`, `BlockForm.jsx`, `ClientSelector.jsx`, `Navigation.jsx`, `Clients.jsx`), `frontend/Dockerfile` | React 18 + MUI prototype hardcoded to `http://localhost:8000/api/v1/*`; `BlockForm.jsx` isn't even routed in `App.jsx` (`/blocks` renders `"Block List Coming Soon"`). | **Archive** | Superseded by SOCLens Tauri v2 + React/TS UI (`ui/src/`). |

---

### 2.3 `justsean9/ipblocking`

Three standalone Python CLI scripts (`421f479`) designed to run from Splunk or CLI to maintain IP blocklists, push changes to ThreatStop (via SSH) or Fortinet (via flat file), open auto-closed ServiceNow `change_request` records, and notify Slack.

| File / Component | Purpose & Endpoints | Disposition | Rationale & Target |
|---|---|---|---|
| `ipblocking.py` (219 LOC) | CLI IP blocker validating external non-private, non-org CIDRs (`22` hardcoded CIDRs), creating a closed ServiceNow `change_request` (`verify=False`, empty creds `""`), posting to a **hardcoded Slack workflow webhook**, appending `ipblocklist.txt` & `ip_tracking_file.txt` (`epoch` TTL), and pruning expired IPs (`remove_expired_ips`). | **Migrate Guardrail & TTL Pattern -> Archive & Scrub** | Port the **protected org-CIDR allowlist check** + **TTL-tracked containment state** into SOCLens; archive the script and purge leaked Slack webhook + org metadata. |
| `ipblock.py` (325 LOC) | Evolved Splunk app script (`/opt/splunk/etc/apps/ipblock_soc`) adding `argparse` (`add` / `remove`, `--duration` default `90`), `process_ip_deletion()`, `deletedips.txt`, **hardcoded ServiceNow credentials (`svc_splunk_api`)**, and **2 hardcoded Slack workflow webhooks**. | **Migrate Unblock Lifecycle Pattern -> Archive & Scrub** | Highlights the need for first-class **unblock/rollback (`delete_ip_access_rule`)** and centralized ServiceNow/Slack audit writebacks in SOCLens (`CloudflareConnector`, `ServiceNowConnector`). Script itself has critical secret leaks, `verify=False`, JSON injection, and file truncation bugs. |
| `threatstopblock.py` (147 LOC) | Runs `ssh -i .../key splunk@<internal-ip> "sudo su -c \"echo ... >> /var/log/ip.db\""`, posts ServiceNow `change_request` (`verify=False`, placeholder `"USER"`/`"temppassword"`), and posts to a **hardcoded Slack workflow webhook**. | **Archive & Scrub (Do Not Port SSH Flow)** | Remote `ssh` + `sudo su -c` appending `/var/log/ip.db` violates SOCLens invariants (no unauthenticated shell/SSH containment). If ThreatStop or Fortinet FortiGate is ever integrated into SOCLens, use native vendor HTTPS REST APIs via `http_client.rs`. |

---

## 3. Comparison with Existing SOCLens v4.0 Capabilities

### 3.1 What SOCLens Already Implements (Stronger)

| Capability | SOCLens v4.0 Location | Notes |
|---|---|---|
| **ServiceNow ITSM / CSM / Catalog / SecOps SIR** | `crates/soclens-connectors/src/servicenow/` (`auth.rs`, `client.rs`, `models.rs`, `models_extended.rs`, `payloads.rs`, `query.rs`), `src-tauri/src/commands/trio_actions_snow.rs`, `closeout_top25.rs` | Supports OAuth2 `client_credentials` (with zeroized token cache), OAuth2 `password`, and `Basic` auth; compile-time table allowlists; `sysparm_query` sanitization; strict `u_*` `extra_fields` guard; `sys_id`/ticket validation; `rustls-tls` + `verify_ssl = true`; `Confirmed` gate for `sn_si_incident`; and `ForensicAuditLog` entries. |
| **Slack Escalation & Webhooks** | `crates/soclens-connectors/src/slack/client.rs`, `src-tauri/src/commands/trio_actions_slack.rs` | Supports both Bot Token Web API (`chat.postMessage`, `conversations.create`) and Incoming Webhooks with secret scrubbing and `ForensicAuditLog` persistence. |
| **IP & Endpoint Containment** | `crates/soclens-connectors/src/cloudflare.rs`, `crates/soclens-connectors/src/wazuh.rs`, `crates/soclens-connectors/src/ms_defender_xdr.rs`, `crates/soclens-connectors/src/crowdstrike.rs`, `crates/soclens-connectors/src/cortex_xdr.rs`, `src-tauri/src/commands/closeout_top25*.rs` | `CloudflareConnector::create_ip_access_rule` blocks public IPs (`validate_public_blocklist_ip` rejects RFC 1918/loopback/link-local/obfuscated IPs); `WazuhConnector::trigger_active_response` supports `firewall-drop`; all containment actions require `has_destructive_confirmation(extra)` and verified identity. |
| **Microsoft Entra OAuth2 & Defender XDR** | `crates/soclens-connectors/src/ms_defender_xdr.rs` | Implements `acquire_entra_token` (`client_credentials`, `Zeroizing<String>`, `scrub_secret_err`), Graph Security `/v1.0/security/incidents`, and MDE `/api/machines/{id}/isolate|unisolate`. |
| **Secret Management & RBAC** | `crates/soclens-secrets/`, `src-tauri/src/commands/rbac.rs` | OS keyring + `Argon2id`/`HKDF-SHA512`/`AES-256-GCM-SIV` vault + 5 PAM integrations; fail-closed `is_caller_admin`, `require_admin`, and `redacted_audit_log`. |

### 3.2 Concrete Backend Gaps Identified for `t_63a028ea`

1. **Protected Org CIDR & Domain Allowlist Safeguards (`http_client.rs`, `cloudflare.rs`, `settings_specs/`):**
   - `validate_public_blocklist_ip` (`crates/soclens-connectors/src/cloudflare.rs:359-368`) blocks private/loopback/reserved IPs via `validate_external_ioc_target`, **but does not check an org-specific protected CIDR allowlist** (such as the 22 corporate CIDRs protected in `ipblocking`).
   - Adding an admin-locked `protected_blocklist_cidrs` (and `protected_email_domains`) setting + shared containment guard prevents an analyst from inadvertently blocking corporate egress gateways, VPN concentrators, or internal SaaS/mail domains.
2. **IP Containment Unblock / Rollback & TTL Tracking (`cloudflare.rs`, `soclens-storage`, `closeout_top25_ext.rs`):**
   - `CloudflareConnector` creates IP Access Rules (`POST /zones/{zone}/firewall/access_rules/rules` or `/accounts/{account}/...`) and returns the `rule_id` inside a human string (`cloudflare.rs:274-284`), **but has no `delete_ip_access_rule` (`unblock_ip`) method**, no structured `rule_id` persistence, and no TTL/expiration tracking (`expires_at`) like `ipblock.py`.
   - Note also: `WazuhConnector::trigger_active_response` (`wazuh.rs:296-336`) supports `active_response_block` (`firewall-drop`), and could optionally expose an explicit `active_response_unblock` (`!firewall-drop` / delete) or record active containment state in `soclens-storage`.
3. **ServiceNow `change_request` Support (`crates/soclens-connectors/src/servicenow/`):**
   - `SNOW_RECORD_TABLES` (`query.rs:9-14`) omits `change_request`. Adding `ServiceNowRecordType::ChangeRequest` (`change_request`) with validated `type` (`Standard`, `Normal`, `Emergency`), `category`, `state`, `justification`, `backout_plan`, `implementation_plan`, `test_plan`, `risk_impact_analysis`, `close_code`, and `close_notes` (gated behind explicit UI confirmation, mirroring `sn_si_incident`) unifies ServiceNow change-control workflows from both `servicenow-unified-script` and `ipblocking` (e.g., auto-opening a Change Control record when executing an IP block/unblock).
4. **Microsoft 365 Email Sender/Domain Containment (`crates/soclens-connectors/src/ms_defender_xdr.rs`):**
   - SOCLens currently has no M365 Defender for Office 365 Tenant Allow/Block List (TABL) or email-threat submission action. When prioritized, this should live in `ms_defender_xdr.rs` (not a separate FastAPI app) using verified Microsoft APIs with domain allowlist protection and rollback/expiry support.

---

## 4. Modern APIs, Secret Management & RBAC Guardrails

### 4.1 Required Modern APIs (Replacing Deprecated / Broken Flows)

| Workflow | Legacy Pattern (Deprecated / Broken) | Required Modern API in SOCLens v4.0 |
|---|---|---|
| **ServiceNow Ticketing & Change Control** | Hardcoded Basic Auth (`svc_splunk_api` / `admin:password`), `verify=False`, raw JSON string concatenation, `/api/now/table/case` ("hypothetical URL"). | **ServiceNow Table API** (`/api/now/table/{incident,sn_customerservice_case,sc_req_item,sn_si_incident,change_request}`) authenticated via **OAuth2 `client_credentials`** (`/oauth_token.do`) through `ServiceNowConnector` + `ReqwestTransport` (`rustls-tls`, TLS >= 1.2, `verify_ssl = true`). |
| **M365 Email Sender / Domain Blocking** | Non-existent Graph v1.0 `/v1.0/security/threatIntelligence/blockedSenders`; legacy Exchange Online Basic Auth / Remote PowerShell (`New-PSSession`, retired by Microsoft). | **Option A (Native HTTPS Graph Beta):** `POST https://graph.microsoft.com/beta/security/threatSubmission/emailThreats` (or `GET`/`DELETE` submissions) with `tenantAllowOrBlockListAction` using Entra OAuth2 `client_credentials` (`ThreatSubmission.ReadWrite.All`).<br>**Option B (Defender for Office 365 TABL):** Exchange Online Management v3+ REST cmdlets (`New-TenantAllowBlockListItems`, `Get-TenantAllowBlockListItems`, `Remove-TenantAllowBlockListItems` with `-ListType Sender` and mandatory `-ExpirationDate`) authenticated via **Entra App-Only Certificate-Based Auth (CBA)** or Managed Identity—never Basic Auth. |
| **Perimeter / Firewall IP Blocking & Rollback** | `ssh -i key splunk@host "sudo su -c ... >> /var/log/ip.db"` and local `ipblocklist.txt` / `ip_tracking_file.txt` flat files. | **Cloudflare API v4** (`POST` / `DELETE` `/zones/{zone_id}/firewall/access_rules/rules` or `/accounts/{account_id}/...`) and **Wazuh Manager REST API** (`PUT /active-response`) already in SOCLens; any future Fortinet FortiGate or ThreatStop integration must use **native HTTPS REST APIs** (`/api/v2/cmdb/firewall/address` + `addrgrp`, or ThreatStop REST API) over `http_client.rs`. |
| **SOC Notifications** | Hardcoded Slack workflow webhook URLs in Python scripts (`{"cn_data": ...}`). | **Slack Web API** (`chat.postMessage`) or **Vaulted Incoming Webhook** via `SlackConnector` (`crates/soclens-connectors/src/slack/`). |

### 4.2 Secret Management Patterns

1. **Zero Repo/Env-File Plaintext Secrets:** Store all ServiceNow OAuth2 client secrets/passwords, Entra ID `client_secret` / certificate private keys, Cloudflare tokens, and Slack tokens/webhooks exclusively in `soclens-secrets` (OS keyring + `Argon2id`/`HKDF-SHA512`/`AES-256-GCM-SIV` local vault or PAM: HashiCorp Vault, 1Password Connect, Bitwarden, Delinea, Akeyless).
2. **In-Memory Zeroization & Redaction:** Wrap tokens and credentials in `Zeroizing<String>` / `ZeroizeOnDrop` (as in `ServiceNowConfig`, `MsDefenderXdrConfig`, `CloudflareConfig`), attach headers origin-bound, and scrub all errors, UI messages, and audit details via `redact_secrets` / `scrub_secret_err`.
3. **Fail-Closed TLS:** Remove all `verify=False` and `urllib3.disable_warnings` patterns; require `verify_ssl = true` with optional custom PEM `ca_bundle` via `crates/soclens-connectors/src/http_client.rs`.

### 4.3 RBAC, Input Validation & Containment Safety Guardrails

1. **Fail-Closed RBAC & Admin-Locked Policy:**
   - **Privileged Settings (`is_privileged_setting_key` in `src-tauri/src/commands/rbac.rs`):** Lock `protected_blocklist_cidrs`, `protected_email_domains`, `max_ip_block_duration_days`, and M365 tenant credential mappings behind `require_admin(state, ...)` / `is_caller_admin(state)` so non-admin analysts cannot weaken allowlists or tamper with tenant scope.
   - **Verified Actor Identity:** Every ticketing or containment IPC command must resolve the actor via `resolve_verified_identity(state)` (preventing spoofed `socanalyst` / `requestor` CLI parameters).
   - **Explicit UI Confirmation Gate:** Require `confirmed == true` (via `has_destructive_confirmation` / modal confirmation) for `block_ip`, `unblock_ip`, `block_email_sender`, `unblock_email_sender`, `change_request`, and `sn_si_incident` escalation.
   - **AI Tools Strictly Read-Only:** Never expose IP blocking, email sender blocking, or ServiceNow ticket/change creation as AI-invocable tools (`crates/soclens-core/src/tools/`).
2. **Strict Input Validation & Allowlist Safeguards:**
   - **IP / CIDR Blocking:** Parse strictly via Rust `IpAddr` / `ipnet::IpNet`; reject non-public IPs (`is_public_ip`), obfuscated notations (`validate_external_ioc_target`), **and any IP overlapping `protected_blocklist_cidrs`** (plus reject overly broad CIDRs such as `/0`–`/23` if CIDR blocking is ever added).
   - **Email Sender / Domain Blocking:** Validate canonical RFC 5322 email / FQDN syntax (no control chars, no wildcards `*`, no whitespace, no empty local/domain parts); reject blocking any domain matching `protected_email_domains`, organization domains, or major platform/provider domains unless explicitly overridden by an Admin policy.
   - **ServiceNow Payloads:** Serialize exclusively with `serde_json` (never string concatenation); enforce `validate_servicenow_table`, `validate_snow_hex_sys_id`, `validate_extra_field_name` (`u_*` only), and `ChangeType` / `Priority` enum validation.
3. **Rollback, Expiration & Forensic Audit Trail:**
   - Persist every containment action (`action_id`, `provider`, `target`, `external_rule_id`, `actor`, `reason`, `ticket_number`, `created_at`, `expires_at`, `status`: `active` / `expired` / `unblocked`) in `soclens-storage` SQLite/PostgreSQL instead of race-prone flat files (`ip_tracking_file.txt`, `ipblocklist.txt`).
   - Emit redacted `ForensicAuditLog` entries (`redacted_audit_log`) for every block, unblock, denial, allowlist rejection, and ServiceNow/Slack writeback—never silently swallow failures.

---

## 5. Security Risks, Exposed Data & Brittle Patterns Flagged

> **Sanitization Note:** Sensitive credentials, Slack webhook tokens, internal hostnames, corporate domains, and org CIDR ranges discovered in these private repositories are masked/described below and **must not** be copied into SOCLens source or tests.

| Severity | Finding | Repository & Location | Remediation |
|---|---|---|---|
| **CRITICAL** | **4 Committed Slack Workflow Webhook URLs** detected by `gitleaks` (`slack-webhook-url`) | `ipblocking`: `threatstopblock.py:137`, `ipblocking.py:158`, `ipblock.py:172`, `ipblock.py:271` | **Revoke/rotate Slack workflow webhook immediately**; purge from git history (`git filter-repo`) before archiving `ipblocking`. |
| **CRITICAL** | **Hardcoded ServiceNow service-account credentials (`svc_splunk_api` + plaintext password)** (plus placeholder creds `"USER"`/`"temppassword"`, `"admin"`/`"password"`) | `ipblocking/ipblock.py:131-132,217-218`; `threatstopblock.py:54-55`; `servicenow-unified-script/app/config.py:5-6` | **Rotate `svc_splunk_api` credentials immediately** in ServiceNow; scrub `ipblock.py` history; migrate to OAuth2 `client_credentials` in `soclens-secrets`. |
| **HIGH** | **TLS verification disabled (`verify=False`)** + `InsecureRequestWarning` suppressed on ServiceNow & Slack calls | `ipblocking`: `ipblocking.py:12,148,160`, `ipblock.py:12,161,174,260,275`, `threatstopblock.py:126,139`; `servicenow-unified-script` history (`679ae13:unified.py:42`) | Do not port; SOCLens enforces `verify_ssl = true` + custom PEM `ca_bundle` in `http_client.rs`. |
| **HIGH** | **Hardcoded corporate ServiceNow URLs, internal proxy, RFC 1918 server IP, SSH key path, internal `assignment_group` sys_id, corporate email suffix, and 22 org public CIDR blocks** | `ipblocking`: `ipblocking.py:18-40,106,114-118,145`, `ipblock.py:18-40,121,129-133`, `threatstopblock.py:20-42,53,57,59,103,121`; `servicenow-unified-script` (`679ae13:unified.py:11`) | Scrub org infrastructure/CIDRs from history before archival; parameterize org CIDRs in admin-locked SOCLens settings (`protected_blocklist_cidrs`). |
| **HIGH** | **Raw JSON string concatenation injection** — `ip`, `reason`/`comment`, `socanalyst`, `analyst_email` interpolated unescaped into ServiceNow JSON payload string | `ipblocking`: `ipblocking.py:148`, `ipblock.py:161,260`, `threatstopblock.py:127` | Always serialize structured Rust structs via `serde_json` (`ServiceNowConnector`). |
| **HIGH** | **Unauthenticated web servers, wildcard CORS (`*` + `allow_credentials=True`), ephemeral Fernet key, and secret printouts** | `m365-email-block`: `main.py:13-19`, `routers/clients.py:24-28`, `encryption.py:5-6`, `config.py:20`; `servicenow-unified-script`: `app/main.py`, `679ae13:unified.py:232` | Archive both web apps; never run HTTP servers or print secrets in SOCLens. |
| **HIGH** | **Remote SSH + `sudo su -c` command execution & bare `except:` error swallowing** | `ipblocking/threatstopblock.py:120-121,141` | Do not port SSH containment; use authenticated HTTPS APIs with typed error handling and forensic audit logging. |
| **MEDIUM** | **Non-existent Microsoft Graph v1.0 endpoint + silent Mock Mode + zero email/domain allowlist protection** | `m365-email-block`: `m365_client.py:68`, `routers/blocks.py:27-44` | Implement real Graph Beta / EXO v3+ TABL APIs with RFC 5322 validation and protected domain allowlist before enabling M365 blocking. |
| **MEDIUM** | **Encrypted Ansible Vault blobs, `0644` `/etc/profile.d/splunk_env.sh` bug (`SNOW_ENV` overwritten by `SLACK_URL`), and bloated 7.35 MB binary history** | `servicenow-unified-script` git history (`679ae13:ansible/playbooks/set_env_prod.yml:7-30`, `95b7f5d:servicenow_app/lib/`) | Purge Ansible/lib history with `git filter-repo` before archiving; rotate any vault-encrypted secrets. |
| **MEDIUM** | **Flat-file race conditions, destructive `"w"` overwrite, and CLI crash bugs** (`deletedips.txt` opened with `"w"` wiping prior deletions; `ticket_success` `UnboundLocalError`; `ipblocking.py:206` `IndexError` on `sys.argv[5]`; `remove_expired_ips()` never syncs unblocks to firewall/ServiceNow; `ipblocking.py:135` crashes if `ip_tracking_file.txt` missing) | `ipblocking`: `ipblocking.py:135,197-206`, `ipblock.py:163-173,253,262-274` | Replace flat files with atomic SQLite/PostgreSQL persistence in `soclens-storage` and transactional unblock state sync. |
| **LOW** | **Broken UI/API wiring & dead code** (`#group` missing in `index.html`; `format_description()` unused; `m365-email-block` `routes/clients.py` broken imports & `/blocks` placeholder; `ipblocking` `pandas` unused import + `exec_anaconda`) | `servicenow-unified-script/static/main.js:9`, `app/models.py:27`; `m365-email-block/backend/src/api/routes/clients.py`, `frontend/src/App.jsx:16`; `threatstopblock.py:2,12` | Cleanly archive repos; no code needs preservation as-is. |

---

## 6. Recommended Action Plan for Downstream Tasks

- **For `t_63a028ea` (SOCLens Rust Backend Migration):**
  1. **Protected Org Allowlist (`http_client.rs` + `settings_specs/`):** Add `protected_blocklist_cidrs` (and `protected_email_domains`) as admin-locked settings (`is_privileged_setting_key` in `src-tauri/src/commands/rbac.rs`) and enforce overlap checks inside `validate_public_blocklist_ip` (or a shared `validate_containment_ip` helper used by `CloudflareConnector` and `WazuhConnector`).
  2. **IP Containment Unblock & TTL Tracking (`cloudflare.rs`, `soclens-storage`, `closeout_top25_ext.rs`):** Add `delete_ip_access_rule_with_transport` (`DELETE /zones/{zone}/firewall/access_rules/rules/{id}` / `/accounts/...`) + `unblock_ip` action on `CloudflareConnector`, persist active containment blocks with `expires_at` / `rule_id` / `ticket_number` in `soclens-storage`, and test with pure-Rust in-memory mocks.
  3. **ServiceNow `change_request` Support (`crates/soclens-connectors/src/servicenow/`):** Add `ServiceNowRecordType::ChangeRequest` (`change_request`) to `SNOW_RECORD_TABLES` (`query.rs`), `models.rs`, and `payloads.rs` (including `type`, `backout_plan`, `implementation_plan`, `test_plan`, `risk_impact_analysis`, `justification`), gated behind explicit confirmation (`confirmed_snow == Some(true)`).
  4. **M365 Email Sender Blocking (Scoped/Optional):** If M365 TABL blocking is included in `t_63a028ea` or tracked as a follow-up card, implement it on `MsDefenderXdrConnector` via Graph Beta `/beta/security/threatSubmission/emailThreats` (or documented EXO v3+ CBA bridge) with strict email/domain validation, `protected_email_domains` allowlist, expiration TTL, rollback/unblock, confirmation gate, and `ForensicAuditLog`.
- **For `t_9694392c` (Deprecation & Archival Plan):**
  1. **Immediate Secret Rotation:** Revoke/rotate the Slack workflow webhook URL (`ipblocking`), ServiceNow `svc_splunk_api` password (`ipblock.py`), and any secrets encrypted in `servicenow-unified-script`'s Ansible Vault history.
  2. **History Scrubbing (`git filter-repo`):** Before marking private repos read-only/archived, strip Slack webhooks, `svc_splunk_api` credentials, corporate hostnames/CIDRs/proxies from `ipblocking`, and strip `ansible/playbooks/set_env_prod.yml`, `unified.py`, and `servicenow_app/lib/` from `servicenow-unified-script`.
  3. **Archival Banners & GitHub Archive:** Add deprecation READMEs pointing to SOCLens (`crates/soclens-connectors/src/servicenow/`, `cloudflare.rs`, `slack/`, `ms_defender_xdr.rs`) and set all three repositories to **Archived (read-only)** on GitHub.
