# SOCLens v4.0 Deterministic E2E Demo Contract

This document defines the exact environment variables, startup/teardown entrypoints, RBAC roles, fixed epoch, and seeded entity IDs produced by the `soclens-postgres` E2E harness for automated UI screenshot and walkthrough generation.

## Architecture Note (Zero-Webserver Invariant)

SOCLens v4.0 is a pure Rust + Tauri v2 desktop application with **zero HTTP servers or `TcpListener`s** in Rust crates. The E2E harness honors this invariant completely:

1. Boots an isolated `postgres:16-alpine` container (`soclens-e2e-postgres`, bound strictly to `127.0.0.1:5443`) using `tmpfs` so each run starts clean and never collides with a developer's local `soclens-postgres` on port `5433`.
2. Applies PostgreSQL RBAC roles (`soclens_admin`, `soclens_analyst`, and synthetic login roles) via `scripts/e2e-demo/init-rbac.sql`.
3. Runs `soclens-cli e2e-seed --reset --export-json <path>` to execute `soclens-storage` migrations (`soclens_v4` + `public.admin_controlled_settings`), insert the deterministic synthetic dataset anchored to `2026-01-15T14:30:00Z`, and export a verified live-DB JSON snapshot (`E2eBootstrapSnapshot`).
4. Starts the Vite UI preview server (`http://127.0.0.1:1420/?preview=1`) and waits on an HTTP `200` health check.

---

## Quickstart Commands

```bash
# Single command: boot isolated Postgres + RBAC + migrations + seed + snapshot + UI preview
./scripts/e2e-demo/up.sh

# CI / external Postgres mode (e.g., GitHub Actions services: postgres)
E2E_PG_HOST=127.0.0.1 E2E_PG_PORT=5432 E2E_PG_DB=soclens_e2e \
  E2E_PG_USER=postgres E2E_PG_PASSWORD=demo-pass \
  ./scripts/e2e-demo/up.sh --external-pg --db-only

# Re-seed idempotently against an already-running Postgres (byte-identical DB state and snapshot)
SOCLENS_E2E_DATABASE_URL="$E2E_PG_URL" \
  cargo run -p soclens-cli -- e2e-seed --reset --export-json .soclens_cache/e2e-demo/bootstrap-snapshot.json

# Clean teardown (stops UI server and removes ephemeral Postgres container)
./scripts/e2e-demo/down.sh
```

---

## Environment Variables

Defaults are documented in `scripts/e2e-demo/.env.example`:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `E2E_PG_CONTAINER` | `soclens-e2e-postgres` | Isolated Docker container name |
| `E2E_PG_HOST` | `127.0.0.1` | Loopback-only PostgreSQL bind host |
| `E2E_PG_PORT` | `5443` | Loopback PostgreSQL port (avoids `5433` dev DB) |
| `E2E_PG_DB` | `soclens_e2e` | Target PostgreSQL database name |
| `E2E_PG_USER` | `soclens_e2e` | Bootstrap PostgreSQL superuser for migrations/seed |
| `E2E_PG_PASSWORD` | `demo-pass` | Synthetic local-only password (allowlisted placeholder) |
| `E2E_UI_PORT` | `1420` | Vite UI preview server port |
| `E2E_BASE_URL` | `http://127.0.0.1:1420/?preview=1` | Base URL consumed by Playwright capture suite |
| `E2E_USERNAME` | `carol_admin` | Default synthetic RBAC admin login |
| `E2E_PASSWORD` | `demo-pass` | Synthetic password for all E2E demo roles |
| `SOCLENS_ADMIN_ANALYSTS` | `carol.admin,bob.lead` | Admin analyst allowlist for Tauri RBAC |
| `E2E_SNAPSHOT_PATH` | `.soclens_cache/e2e-demo/bootstrap-snapshot.json` | Verified live-DB JSON snapshot exported after seeding |

---

## Synthetic RBAC Users & Roles

All roles are created idempotently by `scripts/e2e-demo/init-rbac.sql` and match `probe_postgres_session_identity()` in `src-tauri/src/state_persistence.rs`:

| PostgreSQL Login | Analyst ID | PG Role | Admin (`is_caller_admin`) | Channel Visibility |
| :--- | :--- | :--- | :--- | :--- |
| `carol_admin` | `carol.admin` | `soclens_admin` | `true` | All 4 channels (including private `ch_sigma_tuning`) |
| `bob_lead` | `bob.lead` | `soclens_admin` | `true` | `ch_ir_bridge`, `ch_powershell_hunt`, `ch_phishing_triage` |
| `alice_analyst` | `alice.analyst` | `soclens_analyst` | `false` | `ch_ir_bridge`, `ch_powershell_hunt`, `ch_phishing_triage` |

---

## Fixed Canonical Timestamp & Seeded Entity IDs

- **Fixed Epoch:** `2026-01-15T14:30:00Z` (all record timestamps use fixed negative minute offsets from this epoch; zero `Utc::now()` calls).
- **Workspace:** `ws_default` (`SOCLens Demo SOC`, backend `postgres`)
- **Discovered Tenants (3):** `contoso-prod`, `fabrikam-eu`, `acme-corp`
- **Personas (6):** `balanced_investigator`, `tier1_rapid_triage`, `deep_threat_hunter`, `cti_adversary_profiler`, `spl_detection_engineer`, `untrusted_payload_auditor`

### Chat Groups (3) & Channels (4)

- Groups: `grp_active_incidents`, `grp_threat_hunting`, `grp_detection_eng`
- Channels:
  - `ch_ir_bridge` (Team, pinned, IncidentChannel, messages `msg_e2e_001`..`msg_e2e_002` with Sigma embed card & learning proposal)
  - `ch_powershell_hunt` (Team, HuntChannel, messages `msg_e2e_003`..`msg_e2e_004`)
  - `ch_phishing_triage` (Users-shared with `alice.analyst`, `bob.lead`)
  - `ch_sigma_tuning` (Private to `carol.admin`)

### Alert Queue Items (8) & Triage Threads (2)

| ID | Source | External ID | Severity | Status | Tenant |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `alert_e2e_001` | `sentinel_one` | `S1-THREAT-9014` | `critical` | `in_progress` | `fabrikam-eu` |
| `alert_e2e_002` | `splunk_es` | `ES-NOTABLE-4821` | `high` | `new` | `contoso-prod` |
| `alert_e2e_003` | `checkpoint_harmony_email` | `CP-HEC-7710` | `high` | `new` | `contoso-prod` |
| `alert_e2e_004` | `recorded_future` | `RF-ALERT-3309` | `medium` | `new` | `acme-corp` |
| `alert_e2e_005` | `knowbe4_phisher` | `KB4-PAB-6102` | `low` | `closed` | `acme-corp` |
| `alert_e2e_006` | `grafana` | `GRAF-ALERT-551` | `medium` | `in_progress` | `contoso-prod` |
| `alert_e2e_007` | `okta` | `OKTA-EVT-8820` | `high` | `new` | `fabrikam-eu` |
| `alert_e2e_008` | `demo` | `DEMO-SCAN-1008` | `low` | `closed` | `contoso-prod` |

- Triage Threads: `thread_e2e_001` (`alert_e2e_001`, messages `msg_e2e_005`..`msg_e2e_006`), `thread_e2e_002` (`alert_e2e_002`)
- SOC Knowledge Entries (5): `kn_e2e_001`..`kn_e2e_005`
- Forensic Audit Logs (8): `audit_e2e_001`..`audit_e2e_008`
- Admin Controlled Settings (5, non-secret): `soclens_admin_analysts`, `learning_mode`, `max_tool_steps`, `soclens_timezone`, `splunk_es_tenant_field`

## Data Hygiene Guarantee

- Zero real customer domains, IPs, credentials, tokens, or PII.
- All synthetic domains use RFC 2606 (`*.example`, `*.example.com`, `*.example.org`, `*.contoso.com`, `*.fabrikam.com`, `*.acme.com`).
- All synthetic external IPs use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
