#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CACHE_DIR="${REPO_ROOT}/.soclens_cache/e2e-demo"
UI_PID_FILE="${CACHE_DIR}/ui.pid"

if [[ -f "${UI_PID_FILE}" ]]; then
  UI_PID="$(cat "${UI_PID_FILE}")"
  if kill -0 "${UI_PID}" 2>/dev/null; then
    echo "[*] Stopping UI preview server (PID ${UI_PID})..."
    kill "${UI_PID}" 2>/dev/null || true
  fi
  rm -f "${UI_PID_FILE}"
fi

echo "[*] Stopping and removing isolated soclens-postgres container..."
docker compose -f "${SCRIPT_DIR}/docker-compose.yml" down -v --remove-orphans
echo "[+] SOCLens E2E Demo Harness stopped cleanly."
