# Legacy SOC Repositories: Consolidation Index, Migration Matrix & Archival Plan

This document consolidates the security and architecture audits of all **seven legacy SOC repositories** (`Detection-Rules`, `TA-sysmon-install`, `S1-update-packages`, `s1-automate`, `servicenow-unified-script`, `m365-email-block`, and `ipblocking`) against **SOCLens v4.0** (pure Rust + Tauri v2 + React/TypeScript, zero-webserver native desktop workbench).

> [!IMPORTANT]
> **Zero-Secret & Sanitization Policy:** Credentials, webhook URLs, internal hostnames, and corporate CIDR ranges identified during the legacy audits are intentionally omitted from this repository. Any secret listed in [Phase 0](#phase-0-immediate-secret-revocation--rotation-pre-scrub-blocker) must be revoked and scrubbed from legacy git history **before** setting those repositories to archived/read-only.

---

## 1. Source Audit Reports

| Audit Area | Repositories Covered | Audit Report | Upstream Audit Branch & Commit |
| :--- | :--- | :--- | :--- |
| **Detection & Telemetry** | `justsean9/Detection-Rules`, `justsean9/TA-sysmon-install` | [`detection-and-sysmon.md`](./detection-and-sysmon.md) | `soclens/t_f2b497fc-audit-detection-sysmon` @ `15df8ee` |
| **SentinelOne Automation** | `justsean9/S1-update-packages`, `justsean9/s1-automate` | [`sentinelone-repos.md`](./sentinelone-repos.md) | `soclens/t_0d2b3cc2-audit-sentinelone-repos` @ `81e3e96` |
| **Response, Containment & Ticketing** | `justsean9/servicenow-unified-script`, `justsean9/m365-email-block`, `justsean9/ipblocking` | [`response-and-ticketing.md`](./response-and-ticketing.md) | `soclens/t_df99e92c-audit-response-ticketing` @ `77a6eb5` |

*(Merge Ordering Dependency: Relative links `./detection-and-sysmon.md`, `./sentinelone-repos.md`, and `./response-and-ticketing.md` resolve only after the upstream audit branches (`t_f2b497fc` / `soclens/t_f2b497fc-audit-detection-sysmon`, `t_0d2b3cc2` / `soclens/t_0d2b3cc2-audit-sentinelone-repos`, and `t_df99e92c` / `soclens/t_df99e92c-audit-response-ticketing`) are merged into `dev` ahead of or alongside this branch. Similarly, links to refactored connector and containment modules (`sentinelone/mod.rs`, `cloudflare/mod.rs`, `wazuh/mod.rs`, `ms_defender_xdr/mod.rs`, `ms_defender_xdr/email_threats.rs`, `containment_guard.rs`, `closeout_containment.rs`, `containment_blocks_repo.rs`) assume `soclens/t_63a028ea-fold-legacy-soc-logic` is merged into `dev`. Canonical copies of all three audit reports are preserved in the Kanban board attachments for `t_f2b497fc`, `t_0d2b3cc2`, and `t_df99e92c`.)*

---

## 2. Master Consolidation & Migration Matrix (All 7 Repositories)

| Legacy Repository (`justsean9/*`) | Baseline Inspected | Final Disposition | What Moves to SOCLens v4.0 | What Is Retired / Out of Scope | SOCLens v4.0 Equivalent(s) | Pre-Archival Security Action | Archival README Draft |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`Detection-Rules`** | `main` @ `dc340f5` *(in-flight: `ci/sigma-validate-convert`, `ci/secret-ioc-scan`, `ci/attack-coverage-matrix`)* | **Selective Migrate -> Archive** *(optional standalone Sigma YAML pack only if `ci/*` branches merge & real `LICENSE` added)* | Sigma starter rules (`powershell_encoded`, `lnx_auditd_cron_modification`, `aws_cloudtrail_stop_logging` normalized to `T1562.008`) and multi-SIEM logsource routing (`targets.yml` patterns). | Empty `.gitkeep` scaffolds (`yara/`, `other-rules/`), 0-byte `LICENSE`, stub docs, Python `pySigma` CLI runners. | [`crates/soclens-sigma/src/library.rs`](../../crates/soclens-sigma/src/library.rs), [`pipelines.rs`](../../crates/soclens-sigma/src/pipelines.rs), [`splunk_backend.rs`](../../crates/soclens-sigma/src/splunk_backend.rs), [`SigmaStudioPanel.tsx`](../../ui/src/views/admin/SigmaStudioPanel.tsx), [`CLI_REFERENCE.md`](../CLI_REFERENCE.md) | Verify `0` leaks (`gitleaks` passed); normalize `T1685.002` -> `T1562.008`; decide if standalone Sigma pack stays active or folds completely. | [`Detection-Rules.md`](./archival-readmes/Detection-Rules.md) |
| **`TA-sysmon-install`** | `master` @ `f0a3cea` (5 commits) | **Migrate Schemas & Rules -> Archive** | Sysmon EventCode mappings (`3, 5-8, 10-15, 17-23, 25-26`), field pipelines (`TargetObject`, `Details`, `SourceImage`, `PipeName`, `Hashes`), and 4 modernized behavioral Sigma rules. | Broken `inputs.conf` (`index=1000_winmachinedata`, stray `aaa`), mismatched `app.conf`, brittle `sysmonupdate.ps1` (`C:\temp`, missing binary), 2020 `schemaversion=4.22` XML (`md5`, EOL exclusions). | [`crates/soclens-sigma/src/pipelines.rs`](../../crates/soclens-sigma/src/pipelines.rs), [`splunk_backend.rs`](../../crates/soclens-sigma/src/splunk_backend.rs), [`cim_backend.rs`](../../crates/soclens-sigma/src/cim_backend.rs), [`library.rs`](../../crates/soclens-sigma/src/library.rs) | `0` credential leaks (`gitleaks` passed); decommission from Splunk Deployment Server and replace endpoint rollout with modern `sysmon-modular` via GPO/MDM. | [`TA-sysmon-install.md`](./archival-readmes/TA-sysmon-install.md) |
| **`S1-update-packages`** | `main` @ `53f6f4a` (1 commit) | **Selective Migrate -> Archive** | Read-only `GET /web/api/v2.1/update/agent/packages` schema and `nextCursor` pagination implemented in `SentinelOneConnector::fetch_agent_packages` (`t_63a028ea`). | `s1-api-to-csv.py` (no timeout, silent CSV truncation), `upload-splunk.py` (`verify=False` + Basic Auth), static `s1_packages.csv`. | [`crates/soclens-connectors/src/sentinelone/mod.rs`](../../crates/soclens-connectors/src/sentinelone/mod.rs) ([`client.rs`](../../crates/soclens-connectors/src/sentinelone/client.rs), [`models.rs`](../../crates/soclens-connectors/src/sentinelone/models.rs)), [`crates/soclens-connectors/src/splunk/`](../../crates/soclens-connectors/src/splunk/), [`http_client.rs`](../../crates/soclens-connectors/src/http_client.rs) | **Scrub history (`git filter-repo`):** remove `s1_packages.csv` and tenant console URL / numeric account ID before archival. | [`S1-update-packages.md`](./archival-readmes/S1-update-packages.md) |
| **`s1-automate`** | `main` @ `0d754ec` (13 commits) | **Selective Migrate -> Archive** | Async Deep Visibility (`/dv/init-query` -> `/dv/query-status` -> `/dv/events`), `/agents` & `/activities` read endpoints, `nextCursor` pagination, `429` `Retry-After` backoff, and read-only `/unified-exclusions` (`fetch_unified_exclusions`, `t_63a028ea`); optional `/service-users` expiry check only. | MSSP site deploy/swap (`MDR-*`/`IWK-*`), LDAP user deletion (`users.py`), deprecated `/exclusions`, `rich`/stdin CLI, OpenLDAP Docker harness, `s1-automate.tar.gz`. | [`crates/soclens-connectors/src/sentinelone/mod.rs`](../../crates/soclens-connectors/src/sentinelone/mod.rs) ([`client.rs`](../../crates/soclens-connectors/src/sentinelone/client.rs), [`deep_visibility.rs`](../../crates/soclens-connectors/src/sentinelone/deep_visibility.rs)), [`handlers_core_extra.rs`](../../crates/soclens-ai/src/tool_exec/handlers_core_extra.rs), [`s1ql_backend.rs`](../../crates/soclens-sigma/src/s1ql_backend.rs), [`crates/soclens-secrets/`](../../crates/soclens-secrets/) | **CRITICAL:** Revoke/rotate committed 378-char SentinelOne ES256 JWT (`config/config.yaml:5` & `s1-automate.tar.gz`) + LDAP creds; scrub `config/`, `tar.gz`, `emails.txt`, `.DS_Store` from history. | [`s1-automate.md`](./archival-readmes/s1-automate.md) |
| **`servicenow-unified-script`** | `main` @ `30b56c7` (6 commits) | **Selective Migrate -> Archive** | `ChangeControlCreate` (`change_request` table schema, change type/plans/risk fields) folded into ServiceNow connector (`ServiceNowRecordType::ChangeRequest`). | Unauthenticated FastAPI + HTML/JS form (`admin`/`password`), `aiohttp` Basic-only client, Slack webhook notifier, legacy Splunk command & Ansible Vault playbooks. | [`crates/soclens-connectors/src/servicenow/`](../../crates/soclens-connectors/src/servicenow/mod.rs) ([`query.rs`](../../crates/soclens-connectors/src/servicenow/query.rs)), [`slack/client.rs`](../../crates/soclens-connectors/src/slack/client.rs), [`crates/soclens-secrets/`](../../crates/soclens-secrets/) | **HIGH/MEDIUM:** Rotate any secrets encrypted in git history (`679ae13:ansible/playbooks/set_env_prod.yml`); scrub `ansible/`, `unified.py`, and `servicenow_app/lib/` (7.35 MB) via `git filter-repo`. | [`servicenow-unified-script.md`](./archival-readmes/servicenow-unified-script.md) |
| **`m365-email-block`** | `main` @ `5bebcc5` (3 commits) | **Selective Migrate -> Archive** | M365 TABL email sender/domain blocking & unblocking via Graph Beta `/beta/security/threatSubmission/emailThreats` (`submit_email_threat_block` / `delete_email_threat_block`), admin-locked `protected_email_domains` allowlist, and durable TTL tracking (`t_63a028ea`). | Mock Mode FastAPI backend, non-existent Graph v1.0 `/security/threatIntelligence/blockedSenders` call, wildcard CORS + credentials, ephemeral Fernet keys, React/MUI prototype. | [`crates/soclens-connectors/src/ms_defender_xdr/mod.rs`](../../crates/soclens-connectors/src/ms_defender_xdr/mod.rs) ([`email_threats.rs`](../../crates/soclens-connectors/src/ms_defender_xdr/email_threats.rs)), [`containment_guard.rs`](../../crates/soclens-connectors/src/containment_guard.rs), [`closeout_containment.rs`](../../src-tauri/src/commands/closeout_containment.rs), [`containment_blocks_repo.rs`](../../crates/soclens-storage/src/containment_blocks_repo.rs), [`crates/soclens-secrets/`](../../crates/soclens-secrets/) | No live production credentials reported; confirm dev Entra test apps are disabled/rotated and set repo to archived. | [`m365-email-block.md`](./archival-readmes/m365-email-block.md) |
| **`ipblocking`** | `main` @ `421f479` (2 commits) | **Selective Migrate -> Archive & Scrub** | Admin-locked `protected_blocklist_cidrs` org allowlist guardrail, containment unblock (`delete_ip_access_rule`), durable SQLite/PostgreSQL TTL tracking (`expires_at`), and ServiceNow/Slack audit writebacks. | `ipblocking.py`, `ipblock.py`, `threatstopblock.py` (`ssh` + `sudo su -c` to `/var/log/ip.db`, flat-file `.txt` race/overwrite bugs, `verify=False`, raw JSON string concatenation). | [`crates/soclens-connectors/src/cloudflare/mod.rs`](../../crates/soclens-connectors/src/cloudflare/mod.rs), [`wazuh/mod.rs`](../../crates/soclens-connectors/src/wazuh/mod.rs), [`containment_guard.rs`](../../crates/soclens-connectors/src/containment_guard.rs), [`http_client.rs`](../../crates/soclens-connectors/src/http_client.rs), [`closeout_containment.rs`](../../src-tauri/src/commands/closeout_containment.rs), [`containment_blocks_repo.rs`](../../crates/soclens-storage/src/containment_blocks_repo.rs), [`rbac.rs`](../../src-tauri/src/commands/rbac.rs) | **CRITICAL:** Revoke/rotate **4 Slack workflow webhook URLs** + **ServiceNow `svc_splunk_api` credentials**; scrub webhooks, creds, corporate URLs/proxies, RFC 1918 host, SSH key path, and 22 org CIDRs via `git filter-repo`. | [`ipblocking.md`](./archival-readmes/ipblocking.md) |

---

## 3. Migration & Follow-Up Tracking in SOCLens v4.0

1. **Implemented Backend Migration (`t_63a028ea` on `soclens/t_63a028ea-fold-legacy-soc-logic`, pending remediation/merge via `t_515ed892`):**
   - `crates/soclens-sigma/`: Expand `splunk_backend.rs`, `pipelines.rs`, `cim_backend.rs`, `s1ql_backend.rs`, and `library.rs` with Sysmon EventCode/field mappings and modernized Sigma starter rules from `Detection-Rules` & `TA-sysmon-install`.
   - `crates/soclens-connectors/src/sentinelone/{mod.rs,client.rs,deep_visibility.rs,models.rs}` & `crates/soclens-ai/src/tool_exec/`: Implement real async Deep Visibility querying, `/agents`, `/activities`, `nextCursor` pagination, `429` `Retry-After` backoff, plus connector-level read-only `/update/agent/packages` (`fetch_agent_packages`) and `/unified-exclusions` (`fetch_unified_exclusions`).
   - `crates/soclens-connectors/src/servicenow/`: Add `ServiceNowRecordType::ChangeRequest` (`change_request`) behind explicit UI confirmation.
   - `crates/soclens-connectors/src/ms_defender_xdr/{mod.rs,email_threats.rs}`, `containment_guard.rs`, `src-tauri/src/commands/closeout_containment.rs`, `src-tauri/src/commands/rbac.rs`: Implement M365 TABL email sender/domain blocking & unblocking via Graph Beta `/beta/security/threatSubmission/emailThreats` (`submit_email_threat_block` / `delete_email_threat_block`), admin-locked `protected_email_domains` allowlist, explicit confirmation gates, and durable `containment_blocks` TTL tracking.
   - `crates/soclens-connectors/src/cloudflare/mod.rs`, `wazuh/mod.rs`, `containment_guard.rs`, `http_client.rs`, `crates/soclens-storage/src/containment_blocks_repo.rs`, `src-tauri/src/commands/{closeout_containment.rs,rbac.rs}`: Add admin-locked `protected_blocklist_cidrs`, `delete_ip_access_rule` (`unblock_ip`), Wazuh active response guard, and durable TTL containment persistence.
2. **Optional / Scoped Future Enhancements (Not Blockers for Legacy Archival):**
   - **SentinelOne `/service-users` Token-Expiry Checks & AI/CLI Surfacing:** Connector-level `fetch_agent_packages` (`/update/agent/packages`) and `fetch_unified_exclusions` (`/unified-exclusions`) are already implemented in `t_63a028ea`; optional future exposure in `soclens doctor` / `READONLY_TOOL_CATALOG` and `/service-users` token-expiry health checks remain non-blocking enhancements.
   - **Exchange Online PowerShell v3+ CBA Fallback (Optional):** Graph Beta `/beta/security/threatSubmission/emailThreats` (`ms_defender_xdr/email_threats.rs`) is already implemented in `t_63a028ea`; an Exchange Online PowerShell v3+ App-Only CBA (`New-TenantAllowBlockListItems`) fallback is optional for environments without Graph Beta `ThreatSubmission.ReadWrite.All`.
   - **MSSP Site Provisioning:** Only if multi-tenant site onboarding is explicitly scoped as an Admin workbench feature.

---

## 4. Operational Cutover, Secret Rotation & GitHub Archival Checklist

Execute these phases **in order** so no active SOC alerts, Splunk jobs, or analyst workflows break during archival, and no live credentials remain exposed in archived git histories.

### Phase 0: Immediate Secret Revocation & Rotation (Pre-Scrub Blocker)

Complete **every** rotation before scrubbing git history or archiving repositories:

- [ ] **`justsean9/s1-automate` — SentinelOne API Token (CRITICAL):** Revoke the 378-character ES256 JWT committed in `config/config.yaml:5` and `s1-automate.tar.gz` inside the SentinelOne Management Console; issue a scoped replacement token into `soclens-secrets` / PAM if still required for SOCLens.
- [ ] **`justsean9/s1-automate` — LDAP Credentials (HIGH):** Rotate any reused LDAP bind passwords from `config/config.yaml:20-27`, `docker-compose.yml:20-25`, and `config/bootstrap.ldif:1-12` (even if originally scoped to a test OpenLDAP container).
- [ ] **`justsean9/ipblocking` — 4 Slack Workflow Webhooks (CRITICAL):** Revoke/regenerate all 4 Slack workflow webhook URLs committed in `threatstopblock.py:137`, `ipblocking.py:158`, and `ipblock.py:172,271`; move active SOC notification webhooks into `soclens-secrets` for `SlackConnector`.
- [ ] **`justsean9/ipblocking` — ServiceNow `svc_splunk_api` Account (CRITICAL):** Rotate the `svc_splunk_api` password committed in `ipblock.py:131-132,217-218`; transition SOCLens ServiceNow connectivity to OAuth2 `client_credentials` stored in `soclens-secrets` / PAM.
- [ ] **`justsean9/servicenow-unified-script` — Historical Ansible Vault Secrets (MEDIUM):** Rotate any ServiceNow or Slack credentials previously encrypted in git history (`679ae13:ansible/playbooks/set_env_prod.yml`).
- [ ] **`justsean9/m365-email-block` — Entra / Splunk Test Credentials:** Verify any Entra ID app registrations (`client_secret`) or Splunk HEC tokens created while testing the prototype are expired or rotated.
- [ ] **Verification Gate:** Confirm revoked legacy tokens return `HTTP 401/403` and no active SOC integration uses the old static values.

### Phase 1: Verify Zero Active CI, Cron, Splunk & Endpoint Dependencies

- [ ] **Splunk Deployment Server (`TA-sysmon-install`):** Confirm no server class still pushes `TA-sysmon-install` (note mismatched `id = TA-sysmon-deploy`). Cut over endpoint Sysmon management to GPO/MDM + modern `sysmon-modular` (`Sysmon64.exe`), and confirm Splunk Universal Forwarders ingest `[WinEventLog://Microsoft-Windows-Sysmon/Operational]` cleanly.
- [ ] **Splunk Custom Alert Actions / Scheduled Searches (`ipblocking`, `servicenow-unified-script`, `S1-update-packages`):**
  - Search Splunk saved searches, alert actions, and `/opt/splunk/etc/apps/ipblock_soc` on search heads/indexers for references to `ipblock.py`, `ipblocking.py`, `threatstopblock.py`, `unified.py`, `s1-api-to-csv.py`, or `upload-splunk.py`.
  - Confirm whether any downstream dashboard/correlation search still depends on the `s1_packages.csv` Splunk lookup.
- [ ] **Host Cron Jobs & Containers (`s1-automate`, `servicenow-unified-script`, `m365-email-block`):**
  - Audit host crontabs, systemd timers, and Docker hosts for `s1-automate` (`rotate-service-users`, `deploy`), `servicenow-unified-script` FastAPI (`uvicorn`), or `m365-email-block` containers.
  - Ensure any ThreatStop/Fortinet firewall blocklist automation has transitioned to SOCLens (`CloudflareConnector` / `WazuhConnector`) or documented manual vendor console procedures.
- [ ] **GitHub Actions, Webhooks & Deploy Keys (All 7 Repos):**
  - Check `gh api repos/justsean9/<repo>/hooks` and `gh api repos/justsean9/<repo>/keys` for active webhooks/deploy keys.
  - For `Detection-Rules`, confirm whether unmerged branches (`ci/sigma-validate-convert`, `ci/secret-ioc-scan`, `ci/attack-coverage-matrix`) should be merged into a retained Sigma-pack repo or folded into SOCLens before archiving.

### Phase 2: SOCLens v4.0 Cutover & Operational Validation

- [ ] **Verify Upstream Audit & Backend Branches Merged (`t_f2b497fc`, `t_0d2b3cc2`, `t_df99e92c`, `t_63a028ea` + `t_515ed892`):** Confirm `dev` includes the three source audit reports (so relative links in Section 1 resolve) as well as the migrated Sigma rules/pipelines, SentinelOne DV/agents/activities tools + `/update/agent/packages` & `/unified-exclusions` + pagination, ServiceNow `change_request`, M365 TABL email sender block/unblock (`ms_defender_xdr/email_threats.rs`), and Cloudflare/Wazuh `protected_blocklist_cidrs` + `unblock_ip` + TTL tracking.
- [ ] **Configure Secrets & Admin Guardrails in SOCLens:**
  - Populate Splunk, SentinelOne, ServiceNow (OAuth2 `client_credentials`), Slack, Cloudflare, and Defender XDR credentials in `soclens-secrets` / PAM (Admin Settings).
  - Populate `protected_blocklist_cidrs` (replacing the 22 hardcoded corporate CIDRs from `ipblocking`) and `protected_email_domains` as admin-locked settings (`is_privileged_setting_key`).
- [ ] **Smoke-Test Replacement Workflows:**
  - Run `cargo run -p soclens-cli -- doctor` and verify connector health checks.
  - Test Sigma compilation (`soclens sigma convert`) against `splunk`, `cim_tstats`, and `s1ql`.
  - Verify SentinelOne DV hunt (`s1_dv_query`), Threat Closeout, ServiceNow `change_request` creation (with confirmation modal), M365 TABL `block_email_sender`/`unblock_email_sender`, and Cloudflare IP block/unblock (verifying protected allowlist rejection + `ForensicAuditLog` entry).

### Phase 3: Scrub Sensitive Data from Git History (`git filter-repo`)

Perform history rewriting on fresh mirror clones **after** Phase 0 rotation and **before** archival, because GitHub archived repositories remain readable to anyone with repo access (or if ever made public):

```bash
# Example template per affected repository (run against a mirror backup first!)
git clone --mirror git@github.com:justsean9/<repo>.git <repo>-mirror.git
cd <repo>-mirror.git
```

- [ ] **`justsean9/s1-automate`:**
  - Remove `config/config.yaml`, `s1-automate.tar.gz`, `config/bootstrap.ldif`, `docker-compose.yml`, `emails.txt`, and `.DS_Store` across all history (`git filter-repo --invert-paths --path config/config.yaml --path s1-automate.tar.gz --path config/bootstrap.ldif --path docker-compose.yml --path emails.txt --path .DS_Store`).
  - Replace with sanitized example templates (`config/config.example.yaml`, `emails.example.txt`) only if needed, or leave clean archival README.
- [ ] **`justsean9/S1-update-packages`:**
  - Remove `s1-packages-list-to-splunk/s1_packages.csv` and scrub tenant console URL / account ID strings (`git filter-repo --invert-paths --path s1-packages-list-to-splunk/s1_packages.csv` + `--replace-text` for tenant hostname/account ID).
- [ ] **`justsean9/ipblocking`:**
  - Scrub all 4 Slack webhook URLs, `svc_splunk_api` credentials, corporate ServiceNow URLs, internal proxy, RFC 1918 host, SSH key path, internal `assignment_group` `sys_id`, corporate email suffix, and 22 org CIDR blocks via `git filter-repo --replace-text replacements.txt` (or `--invert-paths` if keeping only the archival README).
- [ ] **`justsean9/servicenow-unified-script`:**
  - Purge `ansible/`, `unified.py`, and `servicenow_app/lib/` from history (`git filter-repo --invert-paths --path ansible --path unified.py --path servicenow_app/lib`).
- [ ] **Verify Clean History:** Run `gitleaks detect --no-banner --redact` across the entire rewritten repo history and confirm **0 findings** before force-pushing (`git push --force --mirror`).

### Phase 4: Commit Archival READMEs, Tag Final Releases & Archive on GitHub

For each repository designated for archival:

1. **Copy the corresponding archival README** from [`docs/legacy-audit/archival-readmes/`](./archival-readmes/) to `<repo>/README.md`.
2. **Verify no leaks in the archival commit:** Run `gitleaks protect --staged --redact --no-banner`.
3. **Commit and push** to the default branch (`main`, or `master` for `TA-sysmon-install`).
4. **Tag the final archival snapshot** (using signed tags if `gpg.format=ssh` is configured):
   ```bash
   git tag -s v-final-archived-2026-12 -m "Final state before archiving in favor of SOCLens v4.0"
   git push origin v-final-archived-2026-12
   ```
5. **Disable active GitHub Workflows / Webhooks** (Actions -> Disable actions for repo, or delete `.github/workflows/*.yml` prior to archival so stale scheduled workflows do not fail).
6. **Archive the repository on GitHub (read-only):**
   ```bash
   gh repo archive justsean9/<repo> --yes
   ```

### Phase 5: Post-Archival Verification

- [ ] Run `gh repo list justsean9 --limit 50 --json name,isArchived,isPrivate` and confirm `isArchived: true` for every archived repository.
- [ ] Confirm SOCLens v4.0 detection/triage/containment/ticketing pipelines operate cleanly over a 48-hour burn-in window with zero dependency on the archived repos.
- [ ] Document completion in the root portfolio tracking issue (`t_a0ad767b` / GitHub `#16`).
