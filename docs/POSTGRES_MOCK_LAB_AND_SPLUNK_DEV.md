# PostgreSQL + Mock Lab Quickstart & Dev Splunk ES Guide

This guide explains how to:
1. Launch SOCLens with **PostgreSQL** and **DB-derived Mock Recorded Future (RF) & SentinelOne (S1) API endpoints** on Linux in one command (or manually step by step).
2. Protect real production data with strict **AI & DB Real-Data Isolation** while still exercising live Unified Queue triage, Dual-Chat AI search, closeout workflows, and screenshots.
3. Spin up a local **Splunk Enterprise** dev container and install **Splunk Enterprise Security (ES)** (with licensing requirements and alternatives for public contributors).
4. Build configurable mock endpoints for all other SOCLens integrations using the repository's `.agents/skills/` guides.

---

## 1. One-Command Linux Setup: PostgreSQL + Mock RF & S1 Endpoints

On Linux with Docker (or Podman) and Python 3.12+ installed, run the repository launcher:

```bash
./scripts/launch_postgres_mock_lab.sh
```

### What It Configures Automatically

1. **Python Environment:** Reuses `./.venv` or `uv` if present, or runs `./install_offline.sh` when `wheelhouse/*.whl` is populated.
2. **PostgreSQL 16 Container:** Starts `postgres:16-alpine` bound strictly to `127.0.0.1` (default port `5433`, automatically choosing the next available port up to `5499` if `5433` is busy) with persistent volume `soclens_mock_pgdata`.
3. **Random Ephemeral Credentials (`0600`):** Generates random PostgreSQL and initial DB Admin passwords (if not already present) and stores them solely inside the gitignored directory `.soclens_cache/postgres_mock_lab/pg.env`. Nothing secret is ever written to tracked files.
4. **Two Isolated PostgreSQL Databases:**
   - Primary database (`soclens`, configured on your `default` profile) initialized cleanly with `soclens db setup`.
   - Isolated Mock Lab database (`soclens_mock`, configured on your `mock-lab` profile) so Mock Lab runs on full PostgreSQL (multi-user chat sync, full-text search, advisory leases, OCSF audit logs) with **zero shared rows** from `soclens`.
5. **Sanitized Mock Endpoints (`soclens mock-api`):**
   - Reads current RF/S1 rows and `s1_site_mappings` from the `default` profile read-only (or seeds rich baseline data if empty).
   - Pseudonymizes every real identifier, hostname, domain, IP, email, username, hash, filename, URL, and screenshot (`audit.verified_clean == true, leaks_detected == 0`) and shifts timestamps to live UTC.
   - Configures `mock-lab` with `rf_base_url=http://127.0.0.1:18443`, `s1_console_url=http://127.0.0.1:18444`, `mock_ai_real_data_isolation=true`, and `auto_start=true`.
6. **Starts Web UI:** Executes `soclens web --admin` against the `mock-lab` profile, automatically starting both mock HTTP servers in-process on launch.

### Useful Launcher Flags

```bash
# Provision containers, DB schemas, and mock-lab profile without opening the browser/server yet
./scripts/launch_postgres_mock_lab.sh --setup-only

# Use an already-running PostgreSQL server instead of Docker/Podman
./scripts/launch_postgres_mock_lab.sh --external-pg --pg-host 127.0.0.1 --pg-port 5432 \
  --pg-user postgres --pg-db soclens --mock-db soclens_mock --pg-password "<your-password>"

# Force all historical alerts to Open/Unresolved states and pick custom ports
./scripts/launch_postgres_mock_lab.sh --pg-port 5435 --rf-port 18443 --s1-port 18444 --force-open

# Run headless / keep browser closed (prints localhost bootstrap URL to stdout)
./scripts/launch_postgres_mock_lab.sh --no-browser

# Check container health, active profile, and mock endpoint leak audit status
./scripts/launch_postgres_mock_lab.sh --status

# Stop and remove the Postgres container (add --purge to also wipe volume & pg.env)
./scripts/launch_postgres_mock_lab.sh --teardown
./scripts/launch_postgres_mock_lab.sh --teardown --purge
```

---

## 2. Manual Step-by-Step Setup (PostgreSQL + Mock Endpoints)

If you prefer managing PostgreSQL or profiles manually:

### Step 1: Start PostgreSQL

Create a local gitignored `.env` (never commit `.env` or passwords):

```env
POSTGRES_DB=soclens
POSTGRES_USER=soclens
POSTGRES_PASSWORD=replace-with-strong-random-password
```

And a local Compose file (for example in `.soclens_cache/postgres/compose.yaml`):

```yaml
services:
  soclens-postgres:
    image: postgres:16-alpine
    container_name: soclens-postgres
    restart: unless-stopped
    environment:
      POSTGRES_DB: ${POSTGRES_DB}
      POSTGRES_USER: ${POSTGRES_USER}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    ports:
      - "127.0.0.1:5433:5432"
    volumes:
      - soclens_pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER} -d ${POSTGRES_DB}"]
      interval: 5s
      timeout: 5s
      retries: 15

volumes:
  soclens_pgdata:
```

Bring it up and optionally create the isolated mock database `soclens_mock`:

```bash
docker compose up -d
docker exec -it soclens-postgres psql -U soclens -d soclens -c "CREATE DATABASE soclens_mock;"
```

### Step 2: Configure SOCLens Database & Schema

```bash
# Configure your source ('default') profile
soclens settings set db_backend postgres
soclens settings set db_host 127.0.0.1
soclens settings set db_port 5433
soclens settings set db_name soclens
soclens settings set db_user soclens
soclens settings set db_password "<your-postgres-password>"
soclens settings set db_ssl_mode disable

# Initialize PostgreSQL tables and DB Admin password (minimum 20 characters)
soclens db setup
```

### Step 3: Generate Mock RF & S1 Dataset and Switch Profile

```bash
# Generate sanitized mock bundle from your source DB (or baseline if empty)
soclens mock-api generate --source-profile default --live-shift

# Point 'mock-lab' at local fake RF/S1 ports + isolated Postgres DB 'soclens_mock' + auto-start
soclens mock-api apply-profile \
  --profile mock-lab \
  --rf-port 18443 \
  --s1-port 18444 \
  --pg-host 127.0.0.1 \
  --pg-port 5433 \
  --pg-db soclens_mock \
  --pg-user soclens \
  --pg-password "<your-postgres-password>" \
  --pg-ssl-mode disable \
  --auto-start

# Initialize schema on the isolated mock database
SOCLENS_PROFILE=mock-lab soclens db setup

# Launch Web UI (mock endpoints start automatically when auto_start is enabled)
SOCLENS_PROFILE=mock-lab soclens web --admin
```

To expose the fake RF/S1 HTTP endpoints independently (for CLI testing or external tools):

```bash
soclens mock-api serve --rf-port 18443 --s1-port 18444 --from-db --source-profile default
```

To configure everything interactively inside the Web UI, unlock **Admin Workbench** and open **`7. Mock RF & S1 Lab`** to customize host/port/token/auth/latency, inject live synthetic events, inspect sanitized JSON previews, view HTTP request wire logs, or switch back and forth between `mock-lab` and your source profile (`soclens mock-api restore-profile`).

> **How AI Isolation Works:** While `mock_ai_real_data_isolation` is active (or RF/S1 target active mock endpoints), `WebRuntimeState`, `SocAgentOrchestrator`, `S1SiteResolver`, Free-Form Chat, and Queue Triage block fallback to the `default` RF key, block unmocked external SIEM tools, route local alert/IOC tools strictly to the sanitized mock bundle unless already isolated on `soclens_mock` / `mock_soclens.db`, and display a **Mock Isolation** indicator in both chat headers.

---

## 3. Starting a Dev Splunk Container & Installing Enterprise Security (ES)

> **IMPORTANT LICENSE CAVEAT — READ BEFORE PROCEEDING:**
> **Splunk Enterprise Security (ES)** is a proprietary, separately licensed Splunk commercial product.
> - **License Required:** Splunk Free / expired evaluation licenses **cannot** run Splunk Enterprise Security. You must hold a valid **Splunk Enterprise + Enterprise Security** license (or an authorized Splunk Developer / Partner license) and import it via Splunk Web (`Settings -> Licensing`).
> - **ES Package Not Included:** The public `splunk/splunk` Docker image contains **Core Splunk Enterprise only**. To install ES, you must obtain the official `splunk-enterprise-security_<version>.spl` installer archive directly from Splunkbase / your licensed Splunk customer portal. This repository does not distribute Splunk binaries or licenses.
> - **No License?** If you only want Core SPL testing, you can skip ES setup and still use Splunk Search in SOCLens; if you have no Splunk license at all, use the repository's local mock servers (`tests/e2e_v28/mocks.py`) or build a custom mock endpoint using [`.agents/skills/mock-splunk-es-api/SKILL.md`](../.agents/skills/mock-splunk-es-api/SKILL.md).

### Step 1: Start a Local Dev Splunk Enterprise Container

Create a gitignored `compose.yaml` in a local dev folder (outside git or inside `.soclens_cache/splunk_dev/`):

```yaml
services:
  splunk-dev:
    image: splunk/splunk:latest
    container_name: soclens-splunk-dev
    restart: unless-stopped
    shm_size: "2gb"
    ulimits:
      nofile:
        soft: 65536
        hard: 65536
      nproc:
        soft: 16384
        hard: 16384
    environment:
      SPLUNK_START_ARGS: "--accept-license"
      SPLUNK_PASSWORD: "${SPLUNK_ADMIN_PASSWORD:?Set SPLUNK_ADMIN_PASSWORD in .env}"
    ports:
      - "127.0.0.1:8000:8000" # Splunk Web UI
      - "127.0.0.1:8089:8089" # Splunk Management REST API (used by SOCLens)
    volumes:
      - splunk_dev_etc:/opt/splunk/etc
      - splunk_dev_var:/opt/splunk/var

volumes:
  splunk_dev_etc:
  splunk_dev_var:
```

Start the container and wait for provisioning (`Ansible playbook complete` usually takes 1–3 minutes on first boot):

```bash
export SPLUNK_ADMIN_PASSWORD="<choose-dev-password>"
docker compose up -d
docker logs -f soclens-splunk-dev
```

Verify the REST API responds cleanly:

```bash
curl -sk https://127.0.0.1:8089/services/server/info | head -n 20
```

### Step 2: Connect Core Splunk Search to SOCLens (Works Before/Without ES)

1. Open Splunk Web at `http://127.0.0.1:8000` and log in as `admin`.
2. Generate an API Bearer Token: **Settings -> Tokens -> New Token** (Audience e.g. `soclens-dev`), and ensure token authentication is enabled in Splunk (**Settings -> Tokens -> Token Settings -> Enable Token Authentication**).
3. Configure SOCLens (either in **Settings -> Integrations** or CLI on a non-isolated dev profile):

```bash
soclens settings set splunk_host "https://127.0.0.1:8089"
soclens settings set splunk_token "<your-splunk-dev-token>"
soclens settings set splunk_verify_ssl false
```

### Step 3: Install Splunk Enterprise Security (Requires Valid ES License & `.spl`)

Once you have verified your license covers Splunk Enterprise Security:

1. **Apply Your License:** In Splunk Web, go to **Settings -> Licensing -> Add license** and upload your license XML file.
2. **Download Official ES Installer:** Download `splunk-enterprise-security_<version>.spl` from Splunkbase into a temporary local path (never commit `.spl` archives into git).
3. **Install ES Into the Container:**

```bash
# Copy your licensed ES .spl installer into the container
docker cp /path/to/splunk-enterprise-security_8xx.spl soclens-splunk-dev:/tmp/es.spl

# Option A — CLI install & restart:
docker exec -u splunk soclens-splunk-dev /opt/splunk/bin/splunk install app /tmp/es.spl -update 1 -auth "admin:${SPLUNK_ADMIN_PASSWORD}"
docker exec -u splunk soclens-splunk-dev /opt/splunk/bin/splunk restart
docker exec soclens-splunk-dev rm -f /tmp/es.spl
```

*(Option B: Open Splunk Web -> **Apps -> Manage Apps -> Install app from file**, upload the `.spl`, and restart Splunk when prompted.)*

4. **Run ES Post-Install Configuration:**
   - Open Splunk Web -> **Splunk Enterprise Security** -> follow the first-run **ES Setup** prompts (or run Splunk's documented `essinstall` setup command for your ES version) so `SA-ThreatIntelligence`, `SplunkEnterpriseSecuritySuite`, Mission Control / Incident Review, and KV Store notable collections initialize properly.
   - Ensure the `notable` index exists and test sample correlation searches / notable events populate Incident Review.
5. **Connect SOCLens ES Integration:** In SOCLens **Settings -> Splunk**, set `splunk_app` (usually `SplunkEnterpriseSecuritySuite`) and test Queue ingestion & closeouts. Keep mock-isolation disabled on your live Splunk profile and enabled (`mock-lab`) when testing synthetic RF/S1 only.

---

## 4. Extending Mock APIs Across All SOCLens Integrations (Agent Skills)

SOCLens ships reusable Agent Skills in [`.agents/skills/`](../.agents/skills/) documenting exact HTTP contracts, pseudonymization requirements, isolated profile wiring, and leak-check verification for every external API integrated into SOCLens:

| Skill | Covered Integrations | Location |
| :--- | :--- | :--- |
| **Mock API Builder (Meta-Skill)** | Shared server architecture, HMAC pseudonymizer, timestamp shifting, AI/DB isolation, Admin UI + CLI + leak audit | [`.agents/skills/mock-api-builder/SKILL.md`](../.agents/skills/mock-api-builder/SKILL.md) |
| **Splunk Core & Splunk ES Mock API** | `/services/search/jobs`, `/services/notable_update`, `conf-reviewstatuses`, KV Store, Mission Control v2 (`/public/v2/*`) | [`.agents/skills/mock-splunk-es-api/SKILL.md`](../.agents/skills/mock-splunk-es-api/SKILL.md) |
| **Passive OSINT Feeds Mock API** | All 21 `OSINTClient.DEFAULT_ENDPOINTS` across 16 free & API-keyed OSINT feeds (`soclens/osint.py`) | [`.agents/skills/mock-osint-feeds-api/SKILL.md`](../.agents/skills/mock-osint-feeds-api/SKILL.md) |
| **LLM & Microsoft Copilot Mock API** | Ollama, OpenAI, Anthropic, Gemini, M365 Graph, Copilot DirectLine, Copilot Studio D2E, Security Copilot | [`.agents/skills/mock-llm-copilot-api/SKILL.md`](../.agents/skills/mock-llm-copilot-api/SKILL.md) |
| **Secret Managers Mock API** | HashiCorp Vault, 1Password Connect, Bitwarden Serve, Delinea Secret Server, Akeyless | [`.agents/skills/mock-secret-managers-api/SKILL.md`](../.agents/skills/mock-secret-managers-api/SKILL.md) |
