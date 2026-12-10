# S1-update-packages (ARCHIVED)

> [!WARNING]
> **DEPRECATED & ARCHIVED:** This repository has been superseded by **[SOCLens v4.0](https://github.com/justsean9/soclens)** (`crates/soclens-connectors/src/sentinelone.rs` and `crates/soclens-connectors/src/splunk/`) and is now **read-only / unmaintained**.

---

## What Moved to SOCLens v4.0

- **SentinelOne & Splunk Connectivity:** Replaced by native, TLS-verified (`rustls-tls`, `verify_ssl = true`) Rust connectors in [`crates/soclens-connectors/src/sentinelone.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/sentinelone.rs) and [`crates/soclens-connectors/src/splunk/`](https://github.com/justsean9/soclens/tree/dev/crates/soclens-connectors/src/splunk), backed by [`crates/soclens-secrets/`](https://github.com/justsean9/soclens/tree/dev/crates/soclens-secrets).
- **Package Catalog API Pattern:** The read-only `GET /web/api/v2.1/update/agent/packages` endpoint schema and `nextCursor` pagination pattern are documented as an optional fleet-visibility extension in `SentinelOneConnector` (`s1_list_agent_packages`).

## What Was Retired

- `s1-packages-list-to-splunk/s1-api-to-csv.py` (no request timeout, silent truncation on API failure, hardcoded tenant URL).
- `s1-packages-list-to-splunk/upload-splunk.py` (interactive `getpass` Basic Auth, `verify=False`, suppressed `InsecureRequestWarning`).
- Static `s1_packages.csv` snapshot and `requirments.txt`.

## Remaining Manual Runbook Steps

1. **Verify No Active Cron / Splunk Jobs:** Confirm no scheduled scripts or Splunk inputs invoke `s1-api-to-csv.py` or `upload-splunk.py` and confirm whether any legacy Splunk dashboard still reads the `s1_packages.csv` lookup.
2. **Agent Package Upgrades & Downloads:** Despite its name, this repository never triggered agent upgrades—it only exported available packages to CSV. Perform all SentinelOne agent upgrades and installer downloads directly in the **SentinelOne Management Console** (`Sentinels -> Packages` / `Endpoints -> Actions -> Update Agent`).
3. **Pre-Archival Scrub Notice:** Ensure `s1_packages.csv` and any tenant console URLs or account IDs are purged from git history (`git filter-repo`) before locking the repository.
