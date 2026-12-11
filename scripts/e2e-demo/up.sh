#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CACHE_DIR="${REPO_ROOT}/.soclens_cache/e2e-demo"
mkdir -p "${CACHE_DIR}"

EXTERNAL_PG=0
DB_ONLY=0
NO_BUILD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --external-pg) EXTERNAL_PG=1; shift ;;
    --db-only) DB_ONLY=1; shift ;;
    --no-build) NO_BUILD=1; shift ;;
    -h|--help)
      cat <<'USAGE'
Usage: ./scripts/e2e-demo/up.sh [OPTIONS]

Boots an isolated soclens-postgres container, applies RBAC roles & migrations,
loads the deterministic E2E seed dataset, exports a verified live-DB snapshot,
and starts the SOCLens UI preview server with a readiness health check.

Options:
  --external-pg   Skip Docker Compose and use E2E_PG_URL (or E2E_PG_* env vars)
  --db-only       Only start/seed PostgreSQL and export snapshot (skip Vite UI)
  --no-build      Reuse existing target/debug/soclens-cli binary if present
USAGE
      exit 0
      ;;
    *) echo "[-] Unknown flag: $1" >&2; exit 2 ;;
  esac
done

export E2E_PG_CONTAINER="${E2E_PG_CONTAINER:-soclens-e2e-postgres}"
export E2E_PG_HOST="${E2E_PG_HOST:-127.0.0.1}"
export E2E_PG_PORT="${E2E_PG_PORT:-5443}"
export E2E_PG_DB="${E2E_PG_DB:-soclens_e2e}"
export E2E_PG_USER="${E2E_PG_USER:-soclens_e2e}"
export E2E_PG_PASSWORD="${E2E_PG_PASSWORD:-demo-pass}"
export E2E_UI_PORT="${E2E_UI_PORT:-1420}"
export E2E_BASE_URL="${E2E_BASE_URL:-http://127.0.0.1:${E2E_UI_PORT}/?preview=1}"
export E2E_SNAPSHOT_PATH="${E2E_SNAPSHOT_PATH:-${CACHE_DIR}/bootstrap-snapshot.json}"
export SOCLENS_ADMIN_ANALYSTS="${SOCLENS_ADMIN_ANALYSTS:-carol.admin,bob.lead}"

E2E_PG_URL="${E2E_PG_URL:-postgresql://${E2E_PG_USER}:${E2E_PG_PASSWORD}@${E2E_PG_HOST}:${E2E_PG_PORT}/${E2E_PG_DB}?sslmode=disable}"

if [[ "${EXTERNAL_PG}" -eq 0 ]]; then
  echo "[*] Starting isolated soclens-postgres container (${E2E_PG_CONTAINER} on 127.0.0.1:${E2E_PG_PORT})..."
  docker compose -f "${SCRIPT_DIR}/docker-compose.yml" up -d --wait
  echo "[*] Applying PostgreSQL RBAC roles (soclens_admin / soclens_analyst)..."
  docker exec -i "${E2E_PG_CONTAINER}" psql -v ON_ERROR_STOP=1 -v "demo_pass=${E2E_PG_PASSWORD}" -U "${E2E_PG_USER}" -d "${E2E_PG_DB}" < "${SCRIPT_DIR}/init-rbac.sql" >/dev/null
else
  echo "[*] Using external PostgreSQL (${E2E_PG_HOST}:${E2E_PG_PORT}/${E2E_PG_DB})..."
  if command -v psql >/dev/null 2>&1; then
    PGPASSWORD="${E2E_PG_PASSWORD}" psql -h "${E2E_PG_HOST}" -p "${E2E_PG_PORT}" -U "${E2E_PG_USER}" -d "${E2E_PG_DB}" -v ON_ERROR_STOP=1 -v "demo_pass=${E2E_PG_PASSWORD}" -f "${SCRIPT_DIR}/init-rbac.sql" >/dev/null
  fi
fi

echo "[*] Running SOCLens migrations + deterministic E2E seed + snapshot export..."
if [[ "${NO_BUILD}" -eq 1 && -x "${REPO_ROOT}/target/debug/soclens-cli" ]]; then
  SOCLENS_E2E_DATABASE_URL="${E2E_PG_URL}" "${REPO_ROOT}/target/debug/soclens-cli" e2e-seed --reset --export-json "${E2E_SNAPSHOT_PATH}"
else
  SOCLENS_E2E_DATABASE_URL="${E2E_PG_URL}" cargo run --manifest-path "${REPO_ROOT}/Cargo.toml" -p soclens-cli -- e2e-seed --reset --export-json "${E2E_SNAPSHOT_PATH}"
fi

if [[ "${EXTERNAL_PG}" -eq 0 ]]; then
  echo "[*] Granting table privileges to RBAC roles and verifying role probes..."
  docker exec -i "${E2E_PG_CONTAINER}" psql -v ON_ERROR_STOP=1 -U "${E2E_PG_USER}" -d "${E2E_PG_DB}" >/dev/null <<'SQL'
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA soclens_v4 TO soclens_admin;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA soclens_v4 TO soclens_analyst;
GRANT ALL PRIVILEGES ON TABLE public.admin_controlled_settings TO soclens_admin;
GRANT SELECT ON TABLE public.admin_controlled_settings TO soclens_analyst;
SQL
  ADMIN_OK="$(docker exec "${E2E_PG_CONTAINER}" psql -tAc "SELECT pg_has_role('carol_admin', 'soclens_admin', 'MEMBER');" -U "${E2E_PG_USER}" -d "${E2E_PG_DB}")"
  ANALYST_OK="$(docker exec "${E2E_PG_CONTAINER}" psql -tAc "SELECT pg_has_role('alice_analyst', 'soclens_admin', 'MEMBER');" -U "${E2E_PG_USER}" -d "${E2E_PG_DB}")"
  if [[ "${ADMIN_OK}" != "t" || "${ANALYST_OK}" != "f" ]]; then
    echo "[-] RBAC role verification failed (carol_admin=${ADMIN_OK}, alice_analyst=${ANALYST_OK})" >&2
    exit 1
  fi
  echo "[+] RBAC verified: carol_admin=soclens_admin (admin), alice_analyst=soclens_analyst (non-admin)"
fi

if [[ "${DB_ONLY}" -eq 1 ]]; then
  echo "[+] E2E PostgreSQL harness ready (--db-only). Snapshot: ${E2E_SNAPSHOT_PATH}"
  exit 0
fi

UI_PID_FILE="${CACHE_DIR}/ui.pid"
UI_LOG_FILE="${CACHE_DIR}/ui.log"
if [[ -f "${UI_PID_FILE}" ]]; then
  OLD_PID="$(cat "${UI_PID_FILE}")"
  if kill -0 "${OLD_PID}" 2>/dev/null; then
    kill "${OLD_PID}" 2>/dev/null || true
    sleep 1
  fi
  rm -f "${UI_PID_FILE}"
fi

if [[ ! -d "${REPO_ROOT}/ui/node_modules" ]]; then
  echo "[*] Installing UI dependencies (npm ci)..."
  npm --prefix "${REPO_ROOT}/ui" ci --no-audit --no-fund
fi

echo "[*] Starting SOCLens UI preview server on http://127.0.0.1:${E2E_UI_PORT}/?preview=1 ..."
nohup npm --prefix "${REPO_ROOT}/ui" run dev -- --host 127.0.0.1 --port "${E2E_UI_PORT}" >"${UI_LOG_FILE}" 2>&1 &
UI_PID=$!
echo "${UI_PID}" >"${UI_PID_FILE}"

READY=0
for _ in $(seq 1 40); do
  if curl -fsS "http://127.0.0.1:${E2E_UI_PORT}/" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.5
done

if [[ "${READY}" -ne 1 ]]; then
  echo "[-] UI preview server failed health check on port ${E2E_UI_PORT}. Log tail:" >&2
  tail -n 30 "${UI_LOG_FILE}" >&2 || true
  exit 1
fi

echo "[+] SOCLens E2E Demo Harness is READY"
echo "    PostgreSQL : 127.0.0.1:${E2E_PG_PORT}/${E2E_PG_DB} (schema: soclens_v4)"
echo "    UI Base URL: ${E2E_BASE_URL}"
echo "    Snapshot   : ${E2E_SNAPSHOT_PATH}"
echo "    UI PID     : ${UI_PID} (stop with ./scripts/e2e-demo/down.sh)"
