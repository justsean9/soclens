# s1-automate (ARCHIVED)

> [!CAUTION]
> **DEPRECATED & ARCHIVED — SECRET ROTATION REQUIRED BEFORE READ-ONLY LOCK:** This repository has been superseded by **[SOCLens v4.0](https://github.com/justsean9/soclens)** (`crates/soclens-connectors/src/sentinelone/mod.rs`, `crates/soclens-ai`, and `crates/soclens-sigma`) and is **unmaintained**. Do not run or deploy scripts from this repository.

---

## What Moved to SOCLens v4.0

- **Async Deep Visibility Hunting (`hunt.py`):** The `/web/api/v2.1/dv/init-query` -> `/dv/query-status` -> `/dv/events` async query flow and S1QL hunting patterns move to [`crates/soclens-connectors/src/sentinelone/mod.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/sentinelone/mod.rs) and [`deep_visibility.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/sentinelone/deep_visibility.rs), paired with the read-only `s1_dv_query` tool in [`crates/soclens-ai/src/tool_exec/handlers_core_extra.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-ai/src/tool_exec/handlers_core_extra.rs) and native Rust S1QL compilation/escaping in [`crates/soclens-sigma/src/s1ql_backend.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-sigma/src/s1ql_backend.rs).
- **Read-Only Agent, Activity & Exclusion Investigation:** `/web/api/v2.1/agents`, `/activities`, `nextCursor` pagination, HTTP `429` `Retry-After` backoff, structured `errors[].detail` parsing, and read-only `/unified-exclusions` (`fetch_unified_exclusions` in [`client.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/sentinelone/client.rs) / [`models.rs`](https://github.com/justsean9/soclens/blob/dev/crates/soclens-connectors/src/sentinelone/models.rs)) are implemented in `SentinelOneConnector` (`t_63a028ea`); `/service-users` token-expiry monitoring remains an optional `soclens doctor` health-check pattern.
- **Vaulted Credential Management:** Replaced `config/config.yaml` and stdout token printouts with [`crates/soclens-secrets/`](https://github.com/justsean9/soclens/tree/dev/crates/soclens-secrets) (OS keyring + Argon2id/AES-256-GCM-SIV vault + 5 PAM integrations).

## What Was Retired

- **MSSP Site Provisioning & Swap (`src/deploy.py`):** Hardcoded `MDR-####` (`Complete`) / `IWK-####` (`Control`) SKU workflows and destructive blind `DELETE /unified-exclusions` sync.
- **LDAP User Audit & Bulk Deletion (`src/users.py`):** Out-of-scope user deprovisioning with unescaped LDAP filter construction (`ldap3`).
- **Legacy `/web/api/v2.1/exclusions` Endpoints:** Deprecated in favor of `/unified-exclusions`.
- **Interactive `rich`/stdin CLI & OpenLDAP Docker Harness (`src/cli.py`, `src/main.py`, `Dockerfile`, `docker-compose.yml`, `s1-automate.tar.gz`).**

## Remaining Manual Runbook Steps

1. **Mandatory Pre-Archival Security Remediation:**
   - Immediately **revoke and rotate** the SentinelOne ES256 JWT previously committed in `config/config.yaml` and `s1-automate.tar.gz`, plus any reused LDAP credentials.
   - Scrub `config/config.yaml`, `s1-automate.tar.gz` (which bundles `.git/`), `config/bootstrap.ldif`, `docker-compose.yml`, `emails.txt`, and `.DS_Store` from git history via `git filter-repo` and verify with `gitleaks detect` before archiving.
2. **MSSP Site Onboarding & Exclusion Sync:** Perform new-site creation, SKU updates, and exclusion authoring directly in the **SentinelOne Management Console** (unless multi-tenant MSSP provisioning is explicitly scoped as an RBAC-gated SOCLens Admin feature in the future).
3. **User Lifecycle & Offboarding:** Manage SOC/console user provisioning and deprovisioning through your enterprise **IdP / SCIM / SSO** provider rather than ad-hoc LDAP deletion scripts.
4. **Service User Token Rotation:** Rotate service-user API tokens directly in SentinelOne (or via PAM writeback) and store updated tokens in SOCLens `soclens-secrets` / PAM.
