# Deployment, Air-Gapped & Offline Bundles

SOCLens is built to deploy cleanly on **Windows, Linux, and macOS** — including completely **air-gapped networks** with zero internet access and minimal-footprint analyst workstations.

---

## 1. Quick Download: Compiled Standalone Apps & Offline Bundles

Compiled standalone desktop/CLI packages (no Python installation required) and air-gapped Python source/wheelhouse bundles (Python 3.12, 3.13, and 3.14) are published on the GitHub Releases page:

- **GitHub Releases:** [github.com/justsean9/soclens/releases](https://github.com/justsean9/soclens/releases)

### Option A: Portable Device Apps & Headless Container (No Python Required)

- **Windows x64 (`soclens-v3.1.0-app-win_amd64.zip`):** Extract (`Expand-Archive .\soclens-v3.1.0-app-win_amd64.zip -DestinationPath .\soclens-app`) and double-click `.\soclens-app\SOCLens\SOCLens.exe` (CLI flags like `.\soclens-app\SOCLens\SOCLens.exe --help` also work). On SignPath-signed releases, verify Authenticode with `Get-AuthenticodeSignature .\soclens-app\SOCLens\SOCLens.exe`.
- **Linux x64 (`soclens-v3.1.0-app-linux_x86_64`):** Download, run `chmod +x soclens-v3.1.0-app-linux_x86_64 && ./soclens-v3.1.0-app-linux_x86_64` (CLI: `./soclens-v3.1.0-app-linux_x86_64 --help`).
- **macOS Apple Silicon (Offline Bundle / Local Build):** Prebuilt `.dmg` builds are temporarily disabled in CI; use `soclens-v3.1.0-offline-macosx_arm64.zip` (Option B below) or build `SOCLens.app` locally on Apple Silicon with `python3 scripts/build_device_apps.py`.
- **Headless Background Scanner Container (`ghcr.io/justsean9/soclens:v3.1.0`):** Runs `soclens web --headless-backend --no-browser --port 8080 --workspace /data/workspace` continuously against your shared Postgres DB (`SOCLENS_DB_DSN`).

### Option B: Air-Gapped Python Source & Wheelhouse Bundles

#### Windows (PowerShell 5.1, PowerShell 7+, or `pwsh`)
```powershell
Expand-Archive .\soclens-v3.1.0-offline-win_amd64.zip -DestinationPath .\soclens
cd .\soclens
.\install_offline.ps1 -LaunchWeb

# Subsequent launches:
.\soclens.ps1 web
```

#### Linux / macOS (Bash / Zsh)
```bash
unzip soclens-v3.1.0-offline-linux_x86_64.zip -d soclens
cd soclens
./install_offline.sh --launch-web

# Subsequent launches:
soclens web
```

---

## 2. Building & Installing from a Local `wheelhouse/`

The pre-packaged GitHub Release offline ZIPs already contain a populated, SHA-256-verified `wheelhouse/`. On a raw git clone (which omits binary `.whl` files from git history), populate `wheelhouse/` from `uv.lock` once on an internet-connected host and install offline:

```bash
# Populate and verify wheelhouse/*.whl from uv.lock (stdlib-only builder)
python3 scripts/build_wheelhouse.py
python3 scripts/build_wheelhouse.py --verify

# Offline pip install
pip install --no-index --find-links wheelhouse -e .

# Offline uv install
uv pip install --offline --no-index --find-links wheelhouse -e .
```

### Online / Source Installation
```bash
pip install -e .
# Or with dev/test tooling:
pip install -e ".[dev]"
```

---

## 3. Building & Verifying Custom Air-Gapped Bundles

`soclens bundle` packages the toolkit (and optionally the verified offline `wheelhouse/`) into a portable ZIP archive while strictly excluding `settings.json`, `.settings.key`, `apikey.key`, `.log`, `.git`, and `.venv`:

```bash
soclens bundle --output soclens_bundle.zip
soclens bundle --wheelhouse --output soclens_airgap_all.zip
soclens bundle --wheelhouse --target-platform win_amd64 --output soclens_win64.zip
soclens bundle --wheelhouse --target-platform manylinux2014_x86_64 --output soclens_linux64.zip
soclens bundle --target-platform pure --output soclens_pure.zip

# Verify wheelhouse SHA-256 checksums, ZIP integrity, and lockfile completeness offline
python scripts/build_wheelhouse.py --verify

# Build and verify all pre-packaged release bundles
python scripts/build_release_bundles.py
python scripts/build_release_bundles.py --verify
```

---

## 4. Decentralized Multi-Analyst PostgreSQL Deployment

To share Unified Security Queues, live streaming AI chats, presence indicators, SOC Knowledge Base entries, and forensic audit logs across multiple analyst workstations without deploying a central SaaS server:

1. Provision a self-hosted **PostgreSQL** (recommended, uses bundled pure-Python `pg8000`) or **MySQL/MariaDB** (`PyMySQL`) database with TLS enabled.
2. Configure each analyst workstation in **User Settings (`Alt+3`) -> Database** (or `soclens settings set db_backend postgres` + `db_dsn` / PAM reference).
3. On first launch, SOCLens automatically creates and verifies all **23 SQLAlchemy tables** and enables peer-elected 15-minute distributed polling (`sync_leases`).
4. Configure Admin Gate authentication in **Admin Workbench (`Alt+4`)** so Global API credentials and AI Policy changes sync cleanly across the team while each analyst retains their own personal action tokens.

For a **one-command local PostgreSQL + Pseudonymized Mock RF/S1 Lab** on Linux (and Dev Splunk ES setup), see **[docs/POSTGRES_MOCK_LAB_AND_SPLUNK_DEV.md](POSTGRES_MOCK_LAB_AND_SPLUNK_DEV.md)**:

```bash
./scripts/launch_postgres_mock_lab.sh
```

---

## 5. Unattended Scheduled Automation

For continuous brand logo hash monitoring via **Windows Task Scheduler / PowerShell** (`scripts/soclens-brand-sync.ps1`, `scripts/soclens-brand-sync-task.xml`) or **Linux `systemd` timers** (`scripts/soclens-brand-sync.service`, `scripts/soclens-brand-sync.timer`), see **[scripts/README_AUTOMATION.md](../scripts/README_AUTOMATION.md)**.
