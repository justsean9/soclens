#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

E2E_UI_PORT="${E2E_UI_PORT:-1420}"
LOCAL_UI_PID=""
LOCAL_UI_LOG=""

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  cat <<'USAGE'
Usage: ./scripts/regenerate-demo-assets.sh

Regenerates deterministic E2E screenshots in docs/screenshots/*.png against a local Vite UI preview server.
USAGE
  exit 0
fi

cleanup() {
  if [[ -n "${LOCAL_UI_PID}" ]] && kill -0 "${LOCAL_UI_PID}" 2>/dev/null; then
    kill "${LOCAL_UI_PID}" 2>/dev/null || true
  fi
  if [[ -n "${LOCAL_UI_LOG}" ]] && [[ -f "${LOCAL_UI_LOG}" ]]; then
    rm -f "${LOCAL_UI_LOG}"
  fi
}
trap cleanup EXIT

echo "[*] Starting local UI preview server on 127.0.0.1:${E2E_UI_PORT}..."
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

if [[ ! -d "${REPO_ROOT}/e2e/node_modules" ]]; then
  echo "[*] Installing E2E dependencies..."
  npm --prefix "${REPO_ROOT}/e2e" ci --ignore-scripts --no-audit --no-fund
fi

echo "[*] Typechecking E2E suite..."
npm --prefix "${REPO_ROOT}/e2e" run typecheck

echo "[*] Removing superseded screenshots in docs/screenshots/..."
rm -f "${REPO_ROOT}/docs/screenshots/"*.png

echo "[*] Capturing deterministic screenshots..."
E2E_BASE_URL="${E2E_BASE_URL:-http://127.0.0.1:${E2E_UI_PORT}/?preview=1}" \
  npm --prefix "${REPO_ROOT}/e2e" run capture

EXPECTED_PNGS=(
  "01_queue_closeout_dark.png"
  "01_queue_closeout_light.png"
  "02_ai_threat_hunt_dark.png"
  "03_swarm_board_dark.png"
  "04_knowledge_base_dark.png"
  "05_sigma_studio_dark.png"
  "06_osint_workbench_dark.png"
  "07_onboarding_wizard_dark.png"
  "08_settings_integrations_dark.png"
  "09_settings_ai_policy_dark.png"
  "10_settings_appearance_themes_dark.png"
  "11_settings_forensic_logs_dark.png"
)

echo "[*] Verifying all 12 PNG screenshots exist and are > 20480 bytes..."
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

echo "[+] All 12 demo screenshots regenerated and verified."
