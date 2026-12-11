# ipblocking (ARCHIVED)

> [!CAUTION]
> **DEPRECATED & ARCHIVED — IMMEDIATE SECRET ROTATION & HISTORY SCRUB REQUIRED:** This repository has been superseded by **[SOCLens v4.0](https://github.com/justsean9/soclens)** (`crates/soclens-connectors/src/cloudflare/mod.rs`, `wazuh/mod.rs`, `containment_guard.rs`, `servicenow/`, `slack/`, `crates/soclens-storage/`, and `src-tauri/src/commands/closeout_containment.rs`) and is **unmaintained**. Do not run any scripts from this repository.

---

## What Moved to SOCLens v4.0

- **Protected Org-CIDR Allowlist Guardrail:** The org-CIDR safety check protecting internal/egress IP ranges maps to an admin-locked `protected_blocklist_cidrs` policy (`is_privileged_setting_key` in [`src-tauri/src/commands/rbac.rs`](https://github.com/justsean9/soclens/blob/dev/src-tauri/src/commands/rbac.rs)) enforced inside [`crates/soclens-connectors/src/containment_guard.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/containment_guard.rs), [`http_client.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/http_client.rs), and [`cloudflare/mod.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/cloudflare/mod.rs).
- **IP Block, Unblock/Rollback & TTL Tracking:** Edge/endpoint IP containment and rollback (`create_ip_access_rule` / `delete_ip_access_rule`, Wazuh active response) with durable SQLite/PostgreSQL expiration tracking replace local `.txt` state files inside [`crates/soclens-connectors/src/cloudflare/mod.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/cloudflare/mod.rs), [`wazuh/mod.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/wazuh/mod.rs), [`containment_guard.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/containment_guard.rs), [`crates/soclens-storage/src/containment_blocks_repo.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-storage/src/containment_blocks_repo.rs), [`src-tauri/src/commands/closeout_containment.rs`](https://github.com/justsean9/soclens/blob/dev/src-tauri/src/commands/closeout_containment.rs), and [`src-tauri/src/commands/closeout_top25_ext.rs`](https://github.com/justsean9/soclens/blob/dev/src-tauri/src/commands/closeout_top25_ext.rs).
- **ServiceNow Change Control & Slack Audit Writeback:** Replaced raw JSON string concatenation, `verify=False`, and hardcoded webhooks with OAuth2/vaulted [`ServiceNowConnector`](https://github.com/justsean9/soclens/tree/dev/crates/soclens-connectors/src/servicenow) (`change_request`) and [`SlackConnector`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/slack/client.rs) backed by `ForensicAuditLog`.

## What Was Retired

- `threatstopblock.py` (unauthenticated remote `ssh -i ... sudo su -c "echo ... >> /var/log/ip.db"` shell execution).
- `ipblocking.py` and `ipblock.py` (flat-file `ipblocklist.txt` / `ip_tracking_file.txt` / `deletedips.txt` race conditions and `"w"` overwrite bug, `verify=False`, hardcoded org CIDRs/proxies/credentials).

## Remaining Manual Runbook Steps

1. **Mandatory Pre-Archival Security Remediation:**
   - Immediately **revoke and rotate** all **4 Slack workflow webhook URLs** (`threatstopblock.py`, `ipblocking.py`, `ipblock.py`) and the **ServiceNow `svc_splunk_api` account credentials** (`ipblock.py`).
   - Scrub webhooks, `svc_splunk_api` credentials, corporate ServiceNow URLs, internal proxy settings, RFC 1918 host IP, SSH key path, internal `assignment_group` `sys_id`, corporate email suffix, and the 22 org CIDR blocks from git history (`git filter-repo`) and verify with `gitleaks detect` before archiving.
2. **Decommission Splunk / Cron Hooks:** Remove `/opt/splunk/etc/apps/ipblock_soc` and verify no Splunk alert action or cron job invokes `ipblock.py`, `ipblocking.py`, or `threatstopblock.py`.
3. **Populate SOCLens Allowlist:** Configure your organization's protected egress/VPN CIDR ranges in SOCLens Admin Settings (`protected_blocklist_cidrs`) before authorizing analyst IP containment.
4. **ThreatStop / Fortinet Appliances Without Native Connectors:** For perimeter firewalls or ThreatStop feeds not yet managed through SOCLens (`CloudflareConnector` / `WazuhConnector`), apply and expire IP blocks directly in the vendor console (or via authenticated HTTPS REST APIs) and log the `change_request` / ticket reference in SOCLens.
