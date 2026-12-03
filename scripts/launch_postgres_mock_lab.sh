#!/usr/bin/env bash
set -euo pipefail

# Public one-command Linux launcher for SOCLens + PostgreSQL + Mock RF/S1 APIs.
# Stores all generated local secrets and Compose files strictly inside gitignored
# <workspace>/.soclens_cache/postgres_mock_lab/ with 0600 permissions.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORKSPACE_DIR="${REPO_ROOT}"

PG_HOST="${SOCLENS_PG_HOST:-127.0.0.1}"
PG_PORT="${SOCLENS_PG_PORT:-}"
PG_USER="${SOCLENS_PG_USER:-soclens}"
PG_PASSWORD="${SOCLENS_PG_PASSWORD:-}"
PG_DB="${SOCLENS_PG_DB:-soclens}"
MOCK_PG_DB="${SOCLENS_MOCK_PG_DB:-soclens_mock}"
PG_SSL_MODE="${SOCLENS_PG_SSL_MODE:-disable}"
SINGLE_DB=0

CONTAINER_NAME="${SOCLENS_PG_CONTAINER:-soclens-postgres-mock}"
PG_IMAGE="${SOCLENS_PG_IMAGE:-postgres:16-alpine}"
VOLUME_NAME="${SOCLENS_PG_VOLUME:-soclens_mock_pgdata}"
EXTERNAL_PG=0

SOURCE_PROFILE="${SOCLENS_SOURCE_PROFILE:-default}"
MOCK_PROFILE="${SOCLENS_MOCK_PROFILE:-mock-lab}"
RF_PORT="${SOCLENS_MOCK_RF_PORT:-}"
S1_PORT="${SOCLENS_MOCK_S1_PORT:-}"
WEB_PORT="${SOCLENS_WEB_PORT:-0}"
ADMIN_PASSWORD="${SOCLENS_ADMIN_PASSWORD:-}"
AUTO_START=1
LIVE_SHIFT=1
FORCE_OPEN=0

NO_BROWSER=0
HEADLESS_BACKEND=0
SETUP_ONLY=0
STATUS_ONLY=0
TEARDOWN=0
PURGE=0
SKIP_INSTALL=0

usage() {
    cat <<'EOF'
Usage: ./scripts/launch_postgres_mock_lab.sh [options]

One-command Linux setup and launcher for SOCLens with PostgreSQL and local
DB-derived mock Recorded Future & SentinelOne API endpoints.

By default, this script:
  1. Ensures a Python virtual environment with soclens + psycopg installed
     (reuses ./.venv or uv, or runs ./install_offline.sh offline).
  2. Starts a PostgreSQL 16 Docker/Podman container bound to 127.0.0.1
     (default port 5433, auto-selecting an available port if busy) and generates
     random local credentials saved in .soclens_cache/postgres_mock_lab/pg.env.
  3. Configures your source profile ('default') with Postgres and initializes
     its schema ('soclens db setup').
  4. Synthesizes sanitized mock RF & S1 data from the current DB (or baseline
     mock data if empty) and configures an isolated mock profile ('mock-lab')
     backed by a dedicated 'soclens_mock' Postgres DB + mock RF/S1 endpoints.
  5. Launches 'soclens web --admin' with auto-started mock endpoints.

Options:
  --workspace DIR         Workspace path (default: repository root)
  --pg-host HOST          PostgreSQL host (default: 127.0.0.1)
  --pg-port PORT          PostgreSQL port (default: auto 5433..5499)
  --pg-user USER          PostgreSQL username (default: soclens)
  --pg-password PASS      PostgreSQL password (default: random in pg.env)
  --pg-db NAME            Primary PostgreSQL DB name (default: soclens)
  --mock-db NAME          Isolated mock PostgreSQL DB name (default: soclens_mock)
  --pg-ssl-mode MODE      SSL mode (default: disable)
  --single-db             Keep --pg-db on both profiles instead of separate mock DB
  --external-pg           Use an existing Postgres server instead of Docker/Podman
  --container-name NAME   Container name (default: soclens-postgres-mock)
  --pg-image IMAGE        Postgres container image (default: postgres:16-alpine)
  --volume-name NAME      Container volume name (default: soclens_mock_pgdata)
  --source-profile NAME   Source profile to configure & sample (default: default)
  --mock-profile NAME     Mock Lab profile to configure & activate (default: mock-lab)
  --rf-port PORT          Mock RF HTTP port (default: auto starting 18443)
  --s1-port PORT          Mock S1 HTTP port (default: auto starting 18444)
  --web-port PORT         SOCLens Web UI port (default: 0 = ephemeral loopback)
  --admin-password PASS   Admin password (min 20 chars; auto-generated if unset)
  --force-open            Force all synthesized alerts to Open/Unresolved states
  --no-live-shift         Preserve original DB timestamps instead of shifting to now
  --no-auto-start         Do not auto-start mock endpoints inside 'soclens web'
  --no-browser            Pass --no-browser to 'soclens web'
  --headless-backend      Pass --headless-backend to 'soclens web'
  --setup-only            Provision Postgres, schema, and mock profile, then exit
  --status                Show Postgres container, profile, and mock API status
  --teardown              Stop and remove the mock Postgres container
  --purge                 With --teardown, also remove volume and local pg.env state
  --skip-install          Do not attempt ./install_offline.sh if .venv is missing
  -h, --help              Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --workspace)
            WORKSPACE_DIR="$2"
            shift 2
            ;;
        --pg-host)
            PG_HOST="$2"
            shift 2
            ;;
        --pg-port)
            PG_PORT="$2"
            shift 2
            ;;
        --pg-user)
            PG_USER="$2"
            shift 2
            ;;
        --pg-password)
            PG_PASSWORD="$2"
            shift 2
            ;;
        --pg-db)
            PG_DB="$2"
            shift 2
            ;;
        --mock-db)
            MOCK_PG_DB="$2"
            shift 2
            ;;
        --pg-ssl-mode)
            PG_SSL_MODE="$2"
            shift 2
            ;;
        --single-db)
            SINGLE_DB=1
            shift
            ;;
        --external-pg)
            EXTERNAL_PG=1
            shift
            ;;
        --container-name)
            CONTAINER_NAME="$2"
            shift 2
            ;;
        --pg-image)
            PG_IMAGE="$2"
            shift 2
            ;;
        --volume-name)
            VOLUME_NAME="$2"
            shift 2
            ;;
        --source-profile)
            SOURCE_PROFILE="$2"
            shift 2
            ;;
        --mock-profile)
            MOCK_PROFILE="$2"
            shift 2
            ;;
        --rf-port)
            RF_PORT="$2"
            shift 2
            ;;
        --s1-port)
            S1_PORT="$2"
            shift 2
            ;;
        --web-port)
            WEB_PORT="$2"
            shift 2
            ;;
        --admin-password)
            ADMIN_PASSWORD="$2"
            shift 2
            ;;
        --force-open)
            FORCE_OPEN=1
            shift
            ;;
        --no-live-shift)
            LIVE_SHIFT=0
            shift
            ;;
        --no-auto-start)
            AUTO_START=0
            shift
            ;;
        --no-browser)
            NO_BROWSER=1
            shift
            ;;
        --headless-backend)
            HEADLESS_BACKEND=1
            shift
            ;;
        --setup-only)
            SETUP_ONLY=1
            shift
            ;;
        --status)
            STATUS_ONLY=1
            shift
            ;;
        --teardown)
            TEARDOWN=1
            shift
            ;;
        --purge)
            PURGE=1
            shift
            ;;
        --skip-install)
            SKIP_INSTALL=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[-] Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

mkdir -p "${WORKSPACE_DIR}"
WORKSPACE_DIR="$(cd "${WORKSPACE_DIR}" && pwd)"
LAB_DIR="${WORKSPACE_DIR}/.soclens_cache/postgres_mock_lab"
ENV_FILE="${LAB_DIR}/pg.env"
COMPOSE_FILE="${LAB_DIR}/compose.yaml"

if [[ "${EXTERNAL_PG}" -eq 0 ]]; then
    unset SOCLENS_DB_BACKEND SOCLENS_DB_DSN DATABASE_URL SOCLENS_DB_SQLITE_PATH \
          SOCLENS_DB_HOST SOCLENS_DB_PORT SOCLENS_DB_NAME SOCLENS_DB_USER \
          SOCLENS_DB_PASSWORD SOCLENS_DB_SSL_MODE || true
fi

validate_identifier() {
    local val="$1"
    local kind="$2"
    if [[ ! "${val}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
        echo "[-] Invalid ${kind} '${val}'. Must match ^[A-Za-z_][A-Za-z0-9_]*$." >&2
        exit 2
    fi
}

detect_container_runtime() {
    if command -v docker >/dev/null 2>&1; then
        echo "docker"
        return 0
    fi
    if command -v podman >/dev/null 2>&1; then
        echo "podman"
        return 0
    fi
    return 1
}

find_python_cmd() {
    local cand
    for cand in "${WORKSPACE_DIR}/.venv/bin/python" "${REPO_ROOT}/.venv/bin/python"; do
        if [[ -x "${cand}" ]] && "${cand}" -c 'import soclens, psycopg' >/dev/null 2>&1; then
            echo "${cand}"
            return 0
        fi
    done
    if command -v uv >/dev/null 2>&1 && [[ -f "${REPO_ROOT}/pyproject.toml" ]]; then
        if uv run --project "${REPO_ROOT}" python -c 'import soclens, psycopg' >/dev/null 2>&1; then
            echo "uv run --project ${REPO_ROOT} python"
            return 0
        fi
    fi
    for cand in python3.14 python3.13 python3.12 python3; do
        if command -v "${cand}" >/dev/null 2>&1; then
            if "${cand}" -c 'import sys, soclens, psycopg; sys.exit(0 if sys.version_info >= (3, 12) else 1)' >/dev/null 2>&1; then
                echo "$(command -v "${cand}")"
                return 0
            fi
        fi
    done
    return 1
}

ensure_python_env() {
    local py_cmd
    if py_cmd="$(find_python_cmd)"; then
        echo "${py_cmd}"
        return 0
    fi
    if [[ "${SKIP_INSTALL}" -eq 0 && -x "${REPO_ROOT}/install_offline.sh" ]] && compgen -G "${REPO_ROOT}/wheelhouse/*.whl" >/dev/null; then
        echo "[*] Initializing Python virtual environment from offline wheelhouse..." >&2
        "${REPO_ROOT}/install_offline.sh" --venv "${REPO_ROOT}/.venv" --skip-verify >&2
        if py_cmd="$(find_python_cmd)"; then
            echo "${py_cmd}"
            return 0
        fi
    fi
    echo "[-] Could not locate a Python 3.12+ environment with soclens and psycopg installed." >&2
    echo "    Run ./install_offline.sh (or 'uv sync') in ${REPO_ROOT} first." >&2
    exit 1
}

find_free_port() {
    local py_runner="$1"
    local start_port="$2"
    local end_port="$3"
    local host="${4:-127.0.0.1}"
    ${py_runner} - "${host}" "${start_port}" "${end_port}" <<'PY'
import socket, sys
host, start_p, end_p = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
for port in range(start_p, end_p + 1):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, port))
        print(port)
        sys.exit(0)
    except OSError:
        continue
    finally:
        s.close()
sys.exit(1)
PY
}

gen_random_token() {
    local py_runner="$1"
    local nbytes="${2:-20}"
    ${py_runner} - "${nbytes}" <<'PY'
import secrets, sys
print(secrets.token_urlsafe(int(sys.argv[1])))
PY
}

if [[ "${TEARDOWN}" -eq 1 ]]; then
    if CONTAINER_RT="$(detect_container_runtime)"; then
        if "${CONTAINER_RT}" ps -a --format '{{.Names}}' 2>/dev/null | grep -Fxq "${CONTAINER_NAME}"; then
            echo "[*] Stopping and removing container '${CONTAINER_NAME}'..."
            "${CONTAINER_RT}" rm -f "${CONTAINER_NAME}" >/dev/null
        else
            echo "[*] Container '${CONTAINER_NAME}' is not present."
        fi
        if [[ "${PURGE}" -eq 1 ]]; then
            if "${CONTAINER_RT}" volume inspect "${VOLUME_NAME}" >/dev/null 2>&1; then
                echo "[*] Removing volume '${VOLUME_NAME}'..."
                "${CONTAINER_RT}" volume rm "${VOLUME_NAME}" >/dev/null
            fi
            if [[ -d "${LAB_DIR}" ]]; then
                echo "[*] Removing local config dir '${LAB_DIR}'..."
                rm -rf "${LAB_DIR}"
            fi
        fi
    else
        echo "[-] Neither Docker nor Podman found; nothing to tear down." >&2
        exit 1
    fi
    echo "[+] Teardown complete."
    exit 0
fi

PY_RUN="$(ensure_python_env)"
echo "[*] Using Python runner: ${PY_RUN}"

# Load previously persisted pg.env if present so reruns reuse the same credentials & ports
if [[ -f "${ENV_FILE}" ]]; then
    # shellcheck disable=SC1090
    set -a
    source "${ENV_FILE}"
    set +a
    PG_HOST="${PG_HOST:-${SAVED_PG_HOST:-127.0.0.1}}"
    PG_PORT="${PG_PORT:-${SAVED_PG_PORT:-}}"
    PG_USER="${PG_USER:-${SAVED_PG_USER:-soclens}}"
    PG_PASSWORD="${PG_PASSWORD:-${SAVED_PG_PASSWORD:-}}"
    PG_DB="${PG_DB:-${SAVED_PG_DB:-soclens}}"
    MOCK_PG_DB="${MOCK_PG_DB:-${SAVED_MOCK_PG_DB:-soclens_mock}}"
    RF_PORT="${RF_PORT:-${SAVED_RF_PORT:-}}"
    S1_PORT="${S1_PORT:-${SAVED_S1_PORT:-}}"
    ADMIN_PASSWORD="${ADMIN_PASSWORD:-${SAVED_ADMIN_PASSWORD:-}}"
fi

if [[ "${STATUS_ONLY}" -eq 1 ]]; then
    if [[ "${EXTERNAL_PG}" -eq 0 ]] && CONTAINER_RT="$(detect_container_runtime)"; then
        echo "Container Runtime : ${CONTAINER_RT}"
        "${CONTAINER_RT}" ps -a --filter "name=^${CONTAINER_NAME}$" --format "Container Status  : {{.Names}} | {{.Status}} | {{.Ports}}" || true
    fi
    ${PY_RUN} -m soclens.cli mock-api status --workspace "${WORKSPACE_DIR}" || true
    ${PY_RUN} -m soclens.cli db status --workspace "${WORKSPACE_DIR}" || true
    exit 0
fi

validate_identifier "${PG_USER}" "PostgreSQL username"
validate_identifier "${PG_DB}" "PostgreSQL database"
if [[ "${SINGLE_DB}" -eq 0 ]]; then
    validate_identifier "${MOCK_PG_DB}" "Mock PostgreSQL database"
fi

if [[ -z "${PG_PASSWORD}" ]]; then
    PG_PASSWORD="$(gen_random_token "${PY_RUN}" 21)"
fi
if [[ -z "${ADMIN_PASSWORD}" ]]; then
    ADMIN_PASSWORD="$(gen_random_token "${PY_RUN}" 24)"
fi

if [[ "${EXTERNAL_PG}" -eq 0 ]]; then
    if ! CONTAINER_RT="$(detect_container_runtime)"; then
        echo "[-] Neither Docker nor Podman is installed. Install Docker or re-run with --external-pg." >&2
        exit 1
    fi

    container_exists=0
    if "${CONTAINER_RT}" ps -a --format '{{.Names}}' 2>/dev/null | grep -Fxq "${CONTAINER_NAME}"; then
        container_exists=1
    fi

    if [[ "${container_exists}" -eq 1 && -z "${PG_PORT}" ]]; then
        mapped_port="$("${CONTAINER_RT}" port "${CONTAINER_NAME}" 5432/tcp 2>/dev/null | head -n 1 | awk -F: '{print $NF}' || true)"
        if [[ -n "${mapped_port}" ]]; then
            PG_PORT="${mapped_port}"
        fi
    fi

    if [[ -z "${PG_PORT}" ]]; then
        PG_PORT="$(find_free_port "${PY_RUN}" 5433 5499 "${PG_HOST}")" || {
            echo "[-] Could not find an open PostgreSQL port between 5433 and 5499." >&2
            exit 1
        }
    fi

    mkdir -p "${LAB_DIR}"
    chmod 700 "${LAB_DIR}"

    cat > "${COMPOSE_FILE}" <<EOF
services:
  soclens-postgres:
    image: ${PG_IMAGE}
    container_name: ${CONTAINER_NAME}
    restart: unless-stopped
    environment:
      POSTGRES_DB: \${SAVED_PG_DB}
      POSTGRES_USER: \${SAVED_PG_USER}
      POSTGRES_PASSWORD: \${SAVED_PG_PASSWORD}
    ports:
      - "${PG_HOST}:${PG_PORT}:5432"
    volumes:
      - ${VOLUME_NAME}:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U \${SAVED_PG_USER} -d \${SAVED_PG_DB}"]
      interval: 5s
      timeout: 5s
      retries: 15

volumes:
  ${VOLUME_NAME}:
EOF

    if [[ "${container_exists}" -eq 0 ]]; then
        echo "[*] Starting PostgreSQL container '${CONTAINER_NAME}' on ${PG_HOST}:${PG_PORT}..."
        "${CONTAINER_RT}" run -d \
            --name "${CONTAINER_NAME}" \
            --restart unless-stopped \
            -e "POSTGRES_DB=${PG_DB}" \
            -e "POSTGRES_USER=${PG_USER}" \
            -e "POSTGRES_PASSWORD=${PG_PASSWORD}" \
            -p "${PG_HOST}:${PG_PORT}:5432" \
            -v "${VOLUME_NAME}:/var/lib/postgresql/data" \
            "${PG_IMAGE}" >/dev/null
    else
        if ! "${CONTAINER_RT}" ps --format '{{.Names}}' 2>/dev/null | grep -Fxq "${CONTAINER_NAME}"; then
            echo "[*] Starting existing PostgreSQL container '${CONTAINER_NAME}'..."
            "${CONTAINER_RT}" start "${CONTAINER_NAME}" >/dev/null
        else
            echo "[*] Reusing running PostgreSQL container '${CONTAINER_NAME}' on ${PG_HOST}:${PG_PORT}."
        fi
    fi

    echo "[*] Waiting for PostgreSQL health check..."
    pg_ready=0
    for _ in $(seq 1 40); do
        if "${CONTAINER_RT}" exec "${CONTAINER_NAME}" pg_isready -U "${PG_USER}" -d "${PG_DB}" >/dev/null 2>&1; then
            pg_ready=1
            break
        fi
        sleep 1
    done
    if [[ "${pg_ready}" -ne 1 ]]; then
        echo "[-] PostgreSQL did not become ready in time. Inspect logs: ${CONTAINER_RT} logs ${CONTAINER_NAME}" >&2
        exit 1
    fi
else
    PG_PORT="${PG_PORT:-5432}"
    mkdir -p "${LAB_DIR}"
    chmod 700 "${LAB_DIR}"
fi

# Resolve mock HTTP ports cleanly (picking defaults 18443 / 18444 when free)
if [[ -z "${RF_PORT}" ]]; then
    RF_PORT="$(find_free_port "${PY_RUN}" 18443 18499 127.0.0.1)" || RF_PORT=0
fi
if [[ -z "${S1_PORT}" ]]; then
    S1_PORT="$(find_free_port "${PY_RUN}" 18444 18499 127.0.0.1)" || S1_PORT=0
fi

# Ensure pg_db and (when multi-db) mock_pg_db exist on Postgres via psycopg
echo "[*] Verifying PostgreSQL connection and databases..."
${PY_RUN} - "${PG_HOST}" "${PG_PORT}" "${PG_USER}" "${PG_PASSWORD}" "${PG_DB}" "${MOCK_PG_DB}" "${SINGLE_DB}" <<'PY'
import re, sys, time
import psycopg

host, port, user, password, primary_db, mock_db, single_db = (
    sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], int(sys.argv[7])
)
for label, ident in (("user", user), ("pg_db", primary_db), ("mock_db", mock_db)):
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", ident):
        raise SystemExit(f"Unsafe identifier for {label}: {ident!r}")

# Retry briefly right after container start while pg listens on published port
last_exc = None
conn = None
for _ in range(15):
    try:
        conn = psycopg.connect(host=host, port=port, user=user, password=password, dbname=primary_db, connect_timeout=5)
        break
    except Exception as exc:
        last_exc = exc
        time.sleep(0.5)
if conn is None:
    raise SystemExit(f"Could not connect to PostgreSQL {host}:{port}/{primary_db}: {last_exc}")

try:
    conn.autocommit = True
    cur = conn.cursor()
    if single_db == 0 and mock_db != primary_db:
        cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (mock_db,))
        if cur.fetchone() is None:
            cur.execute(f'CREATE DATABASE "{mock_db}"')
            print(f"[+] Created isolated mock database '{mock_db}'.")
finally:
    conn.close()
PY

# Persist local runtime metadata atomically with 0600 permissions
umask 077
cat > "${ENV_FILE}" <<EOF
SAVED_PG_HOST='${PG_HOST}'
SAVED_PG_PORT='${PG_PORT}'
SAVED_PG_USER='${PG_USER}'
SAVED_PG_PASSWORD='${PG_PASSWORD}'
SAVED_PG_DB='${PG_DB}'
SAVED_MOCK_PG_DB='${MOCK_PG_DB}'
SAVED_RF_PORT='${RF_PORT}'
SAVED_S1_PORT='${S1_PORT}'
SAVED_ADMIN_PASSWORD='${ADMIN_PASSWORD}'
EOF
chmod 600 "${ENV_FILE}"
umask 022

# Step 1: Configure source profile with PostgreSQL settings cleanly
echo "[*] Configuring source profile '${SOURCE_PROFILE}' for PostgreSQL (${PG_HOST}:${PG_PORT}/${PG_DB})..."
${PY_RUN} - "${SOURCE_PROFILE}" "${PG_HOST}" "${PG_PORT}" "${PG_DB}" "${PG_USER}" "${PG_PASSWORD}" "${PG_SSL_MODE}" <<'PY'
import sys
from soclens.core_config.settings import get_profile_settings, save_profile_settings
prof, host, port, db_name, user, password, ssl_mode = sys.argv[1:8]
existing = get_profile_settings(profile=prof)
existing.update(
    {
        "db_backend": "postgres",
        "db_sqlite_path": "",
        "db_dsn": "",
        "db_host": host,
        "db_port": port,
        "db_name": db_name,
        "db_user": user,
        "db_password": password,
        "db_ssl_mode": ssl_mode,
    }
)
save_profile_settings(existing, profile=prof, replace=True)
PY

# Step 2: Initialize primary schema & admin password if unset
echo "[*] Initializing schema on '${SOURCE_PROFILE}' (${PG_DB})..."
SRC_HAS_ADMIN="$(SOCLENS_PROFILE="${SOURCE_PROFILE}" ${PY_RUN} -m soclens.cli db status --workspace "${WORKSPACE_DIR}" --json | ${PY_RUN} -c 'import json,sys; print("1" if json.load(sys.stdin).get("password_configured") else "0")' 2>/dev/null || echo "0")"
if [[ "${SRC_HAS_ADMIN}" == "0" ]]; then
    SOCLENS_PROFILE="${SOURCE_PROFILE}" ${PY_RUN} -m soclens.cli db setup --workspace "${WORKSPACE_DIR}" --admin-password "${ADMIN_PASSWORD}" </dev/null
else
    SOCLENS_PROFILE="${SOURCE_PROFILE}" ${PY_RUN} -m soclens.cli db setup --workspace "${WORKSPACE_DIR}" </dev/null
fi

# Step 3: Synthesize sanitized mock RF & S1 data from source DB (or baseline if empty)
GEN_FLAGS=(--workspace "${WORKSPACE_DIR}" --source-profile "${SOURCE_PROFILE}")
if [[ "${LIVE_SHIFT}" -eq 1 ]]; then
    GEN_FLAGS+=(--live-shift)
else
    GEN_FLAGS+=(--no-live-shift)
fi
if [[ "${FORCE_OPEN}" -eq 1 ]]; then
    GEN_FLAGS+=(--force-open)
fi
echo "[*] Synthesizing sanitized mock RF & SentinelOne dataset (read-only from '${SOURCE_PROFILE}')..."
${PY_RUN} -m soclens.cli mock-api generate "${GEN_FLAGS[@]}"

# Step 4: Configure isolated mock profile pointing RF & S1 at fake endpoints + mock Postgres DB
APPLY_FLAGS=(
    --workspace "${WORKSPACE_DIR}"
    --profile "${MOCK_PROFILE}"
    --rf-port "${RF_PORT}"
    --s1-port "${S1_PORT}"
)
if [[ "${AUTO_START}" -eq 1 ]]; then
    APPLY_FLAGS+=(--auto-start)
else
    APPLY_FLAGS+=(--no-auto-start)
fi
if [[ "${SINGLE_DB}" -eq 1 ]]; then
    APPLY_FLAGS+=(--no-isolate-db)
else
    APPLY_FLAGS+=(
        --pg-host "${PG_HOST}"
        --pg-port "${PG_PORT}"
        --pg-db "${MOCK_PG_DB}"
        --pg-user "${PG_USER}"
        --pg-password "${PG_PASSWORD}"
        --pg-ssl-mode "${PG_SSL_MODE}"
    )
fi

echo "[*] Configuring isolated Mock Lab profile '${MOCK_PROFILE}'..."
${PY_RUN} -m soclens.cli mock-api apply-profile "${APPLY_FLAGS[@]}"

# Step 5: Ensure schema + admin password on the isolated mock Postgres DB too
TARGET_DB_LABEL="${PG_DB}"
if [[ "${SINGLE_DB}" -eq 0 ]]; then
    TARGET_DB_LABEL="${MOCK_PG_DB}"
    echo "[*] Initializing schema on '${MOCK_PROFILE}' (${MOCK_PG_DB})..."
    MOCK_HAS_ADMIN="$(SOCLENS_PROFILE="${MOCK_PROFILE}" ${PY_RUN} -m soclens.cli db status --workspace "${WORKSPACE_DIR}" --json | ${PY_RUN} -c 'import json,sys; print("1" if json.load(sys.stdin).get("password_configured") else "0")' 2>/dev/null || echo "0")"
    if [[ "${MOCK_HAS_ADMIN}" == "0" ]]; then
        SOCLENS_PROFILE="${MOCK_PROFILE}" ${PY_RUN} -m soclens.cli db setup --workspace "${WORKSPACE_DIR}" --admin-password "${ADMIN_PASSWORD}" </dev/null
    else
        SOCLENS_PROFILE="${MOCK_PROFILE}" ${PY_RUN} -m soclens.cli db setup --workspace "${WORKSPACE_DIR}" </dev/null
    fi
fi

echo ""
echo "========================================================================"
echo "  SOCLens PostgreSQL + Mock Lab Ready"
echo "========================================================================"
echo "  Active Profile    : ${MOCK_PROFILE} (restore: soclens mock-api restore-profile)"
echo "  Source Profile    : ${SOURCE_PROFILE} (${PG_HOST}:${PG_PORT}/${PG_DB})"
echo "  Active Postgres   : ${PG_HOST}:${PG_PORT}/${TARGET_DB_LABEL}"
echo "  Mock RF Endpoint  : http://127.0.0.1:${RF_PORT} (auto_start=${AUTO_START})"
echo "  Mock S1 Endpoint  : http://127.0.0.1:${S1_PORT}/web/api/v2.1 (auto_start=${AUTO_START})"
echo "  Credentials File  : ${ENV_FILE} (mode 0600)"
if [[ "${EXTERNAL_PG}" -eq 0 ]]; then
    echo "  Compose Template  : ${COMPOSE_FILE}"
fi
echo "========================================================================"
echo ""

if [[ "${SETUP_ONLY}" -eq 1 ]]; then
    echo "[+] Setup complete (--setup-only). Launch Web UI anytime with:"
    echo "    SOCLENS_PROFILE=${MOCK_PROFILE} ${PY_RUN} -m soclens.cli web --admin --workspace \"${WORKSPACE_DIR}\""
    exit 0
fi

WEB_ARGS=(web --admin --workspace "${WORKSPACE_DIR}" --port "${WEB_PORT}")
if [[ "${NO_BROWSER}" -eq 1 ]]; then
    WEB_ARGS+=(--no-browser)
fi
if [[ "${HEADLESS_BACKEND}" -eq 1 ]]; then
    WEB_ARGS+=(--headless-backend)
fi

export SOCLENS_PROFILE="${MOCK_PROFILE}"
exec ${PY_RUN} -m soclens.cli "${WEB_ARGS[@]}"
