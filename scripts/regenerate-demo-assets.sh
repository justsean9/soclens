#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

SKIP_DB=0
E2E_UI_PORT="${E2E_UI_PORT:-1420}"
LOCAL_UI_PID=""
LOCAL_UI_LOG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-db) SKIP_DB=1; shift ;;
    -h|--help)
      cat <<'USAGE'
Usage: ./scripts/regenerate-demo-assets.sh [--skip-db]

Regenerates deterministic E2E screenshots in docs/screenshots/*.png.
By default, boots the full isolated PostgreSQL + UI harness via ./scripts/e2e-demo/up.sh.
Pass --skip-db to skip Docker/PostgreSQL and run against a local Vite UI preview server.
USAGE
      exit 0
      ;;
    *) echo "[-] Unknown flag: $1" >&2; exit 2 ;;
  esac
done

cleanup() {
  if [[ -n "${LOCAL_UI_PID}" ]] && kill -0 "${LOCAL_UI_PID}" 2>/dev/null; then
    kill "${LOCAL_UI_PID}" 2>/dev/null || true
  fi
  if [[ -n "${LOCAL_UI_LOG}" ]] && [[ -f "${LOCAL_UI_LOG}" ]]; then
    rm -f "${LOCAL_UI_LOG}"
  fi
  if [[ "${SKIP_DB}" -eq 0 ]]; then
    "${REPO_ROOT}/scripts/e2e-demo/down.sh"
  else
    "${REPO_ROOT}/scripts/e2e-demo/down.sh" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

if [[ "${SKIP_DB}" -eq 0 ]]; then
  echo "[*] Booting full E2E demo harness (PostgreSQL + seeded snapshot + UI)..."
  "${REPO_ROOT}/scripts/e2e-demo/up.sh"
else
  echo "[*] --skip-db enabled: starting local UI preview server on 127.0.0.1:${E2E_UI_PORT}..."
  if [[ ! -d "${REPO_ROOT}/ui/node_modules" ]]; then
    npm --prefix "${REPO_ROOT}/ui" ci --ignore-scripts --no-audit --no-fund
  fi
  npm --prefix "${REPO_ROOT}/ui" run build
  LOCAL_UI_LOG="$(mktemp -t soclens-e2e-ui.XXXXXX.log)"
  nohup npm --prefix "${REPO_ROOT}/ui" run dev -- --host 127.0.0.1 --port "${E2E_UI_PORT}" --strictPort >"${LOCAL_UI_LOG}" 2>&1 &
  LOCAL_UI_PID=$!

  READY=0
  for _ in $(seq 1 40); do
    if curl -fsS "http://127.0.0.1:${E2E_UI_PORT}/" >/dev/null 2>&1; then
      READY=1
      break
    fi
    sleep 0.5
  done
  if [[ "${READY}" -ne 1 ]]; then
    echo "[-] Local UI preview server failed to become ready on port ${E2E_UI_PORT}" >&2
    tail -n 30 "${LOCAL_UI_LOG}" >&2 || true
    exit 1
  fi
fi

if [[ ! -d "${REPO_ROOT}/e2e/node_modules" ]]; then
  echo "[*] Installing E2E dependencies..."
  npm --prefix "${REPO_ROOT}/e2e" ci --ignore-scripts --no-audit --no-fund
fi

echo "[*] Typechecking E2E suite..."
npm --prefix "${REPO_ROOT}/e2e" run typecheck

echo "[*] Capturing deterministic screenshots..."
E2E_BASE_URL="${E2E_BASE_URL:-http://127.0.0.1:${E2E_UI_PORT}/?preview=1}" \
  npm --prefix "${REPO_ROOT}/e2e" run capture

EXPECTED_PNGS=(
  "01_queue_closeout_dark.png"
  "02_ai_threat_hunt_dark.png"
  "03_knowledge_base_dark.png"
  "04_sigma_studio_dark.png"
  "05_admin_workbench_dark.png"
  "06_settings_connectors_pam_dark.png"
  "07_forensic_logs_dark.png"
  "08_theme_light_modern.png"
  "09_retro_win98.png"
  "10_retro_pipboy.png"
)

echo "[*] Verifying all 10 PNG screenshots exist and are > 20480 bytes..."
for png in "${EXPECTED_PNGS[@]}"; do
  target="${REPO_ROOT}/docs/screenshots/${png}"
  if [[ ! -f "${target}" ]]; then
    echo "[-] Missing screenshot: ${target}" >&2
    exit 1
  fi
  size="$(wc -c < "${target}" | tr -d '[:space:]')"
  if [[ "${size}" -le 20480 ]]; then
    echo "[-] Screenshot too small (${size} bytes <= 20480): ${target}" >&2
    exit 1
  fi
  echo "    [OK] ${png} (${size} bytes)"
done

echo "[+] All 10 demo screenshots regenerated and verified."
