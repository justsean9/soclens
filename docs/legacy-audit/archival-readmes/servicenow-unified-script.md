# servicenow-unified-script (ARCHIVED)

> [!WARNING]
> **DEPRECATED & ARCHIVED:** This repository has been superseded by **[SOCLens v4.0](https://github.com/justsean9/soclens)** (`crates/soclens-connectors/src/servicenow/` and `crates/soclens-connectors/src/slack/`) and is now **read-only / unmaintained**.

---

## What Moved to SOCLens v4.0

- **ServiceNow Change Control (`change_request`) Schema:** `ChangeControlCreate` fields (`type`, `category`, `state`, `justification`, `backout_plan`, `implementation_plan`, `test_plan`, `risk_impact_analysis`, `close_code`, `close_notes`) map into `ServiceNowConnector` (`ServiceNowRecordType::ChangeRequest` in [`crates/soclens-connectors/src/servicenow/`](https://github.com/justsean9/soclens/tree/dev/crates/soclens-connectors/src/servicenow)) gated behind explicit confirmation and `ForensicAuditLog`.
- **Incident, Case, RITM & SecOps SIR Ticketing:** Replaced `app/servicenow.py` (`aiohttp` Basic-only client) with SOCLens's OAuth2 `client_credentials` / `rustls-tls` `ServiceNowConnector` ([`mod.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/servicenow/mod.rs), [`query.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/servicenow/query.rs)) supporting `incident`, `sn_customerservice_case`, `sc_req_item`, `sn_si_incident`, and `change_request`.
- **Slack Notifications & Secret Management:** Replaced `app/notifications.py` and Ansible Vault env scripts with [`crates/soclens-connectors/src/slack/client.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/slack/client.rs) and [`crates/soclens-secrets/`](https://github.com/justsean9/soclens/tree/dev/crates/soclens-secrets).

## What Was Retired

- **Standalone FastAPI Web App (`app/main.py`, `app/config.py`, `static/*`):** Retired per SOCLens's zero-webserver invariant (also had default `admin`/`password` credentials, unauthenticated endpoints, and broken `#group` DOM wiring).
- **Legacy Splunk Custom Search Command & Ansible Playbooks (git history `679ae13`-`95b7f5d`):** Retired `unified.py` (`verify=False`, plaintext password stdout print), `ansible/playbooks/set_env_prod.yml` (`0644` `/etc/profile.d/splunk_env.sh`), and 7.35 MB of vendored macOS `.so`/`.pyc` binaries.

## Remaining Manual Runbook Steps

1. **Pre-Archival Security Scrub:** Rotate any ServiceNow or Slack credentials ever encrypted inside historical `ansible/playbooks/set_env_prod.yml` commits, and purge `ansible/`, `unified.py`, and `servicenow_app/lib/` from git history (`git filter-repo`) before locking the repo.
2. **Verify Zero Active Deployments:** Confirm no host runs `uvicorn app.main:app` or Splunk scheduled searches referencing `unified.py`.
3. **Email Inbox Pull Requests:** Analysts should create ServiceNow incidents/SIR/changes from SOCLens Unified Queue & Closeout UI or submit Email Inbox Pull requests directly in the **ServiceNow Service Catalog** until a dedicated `sc_req_item` template is enabled for your instance.
