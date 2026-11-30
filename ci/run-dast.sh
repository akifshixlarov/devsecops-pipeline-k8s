#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# ci/run-dast.sh — OWASP ZAP DAST Skan İcraedicisi
#
# Dəstəklənən rejim:
#   baseline : Passiv skan + spider (Pull Request və gündəlik CI üçün)
#   active   : Aktiv penetrasiya hücumları (manual / scheduled run üçün)
#
# Çıxış hesabatları:
#   reports/zap-report.json
#   reports/zap-report.html
#   reports/zap-report.xml
# ─────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORTS_DIR="${REPO_ROOT}/reports"
mkdir -p "${REPORTS_DIR}"
chmod 777 "${REPORTS_DIR}" 2>/dev/null || true

ZAP_IMAGE="${ZAP_IMAGE:-zaproxy/zap-stable:2.16.0}"
SCAN_MODE="${1:-baseline}"
DAST_NETWORK="${DAST_NETWORK:-capstone-dast-net}"
DAST_CONTAINER_NAME="${DAST_CONTAINER_NAME:-capstone-dast-target}"
DOCKERFILE_PATH="${DAST_DOCKERFILE:-${REPO_ROOT}/application/Dockerfile}"
CONFIG_FILE="${REPO_ROOT}/security/zap/zap-baseline.conf"

log() { printf '[run-dast] %s\n' "$*" >&2; }

if [ -z "${DAST_TARGET_URL:-}" ]; then
  APP_PORT="$(python3 "${REPO_ROOT}/ci/detect_dast_port.py" --dockerfile "${DOCKERFILE_PATH}")"
  DAST_TARGET_URL="http://${DAST_CONTAINER_NAME}:${APP_PORT}"
fi

NET_ARGS=()
if docker network inspect "${DAST_NETWORK}" >/dev/null 2>&1; then
  NET_ARGS=(--network "${DAST_NETWORK}")
else
  NET_ARGS=(--add-host="host.docker.internal:host-gateway")
fi

log "DAST skanı başladılır..."
log "Mode: ${SCAN_MODE}"
log "Target: ${DAST_TARGET_URL}"
log "Image: ${ZAP_IMAGE}"

# Təmizləmə
rm -f "${REPORTS_DIR}/zap-report.json" "${REPORTS_DIR}/zap-report.html" "${REPORTS_DIR}/zap-report.xml"

# ZAP CLI skriptini seç
ZAP_SCRIPT="zap-baseline.py"
EXTRA_OPTS=()

if [ "${SCAN_MODE}" = "active" ]; then
  ZAP_SCRIPT="zap-full-scan.py"
fi

# Konfiqurasiya faylı mövcuddursa mount et
CONFIG_MOUNT=()
if [ -f "${CONFIG_FILE}" ]; then
  CONFIG_MOUNT=(-v "${CONFIG_FILE}:/zap/wrk/zap-baseline.conf:ro")
  EXTRA_OPTS+=("-c" "zap-baseline.conf")
fi

log "Konteyner icra olunur..."
set +e
docker run --rm \
  "${NET_ARGS[@]}" \
  -v "${REPORTS_DIR}:/zap/wrk/:rw" \
  "${CONFIG_MOUNT[@]}" \
  "${ZAP_IMAGE}" \
  "${ZAP_SCRIPT}" \
  -t "${DAST_TARGET_URL}" \
  -J "zap-report.json" \
  -r "zap-report.html" \
  -x "zap-report.xml" \
  -m 2 \
  -I \
  "${EXTRA_OPTS[@]}" > "${REPORTS_DIR}/zap-scan.log" 2>&1
ZAP_EXIT_CODE=$?
set -e

log "ZAP icrası tamamlandı (Exit Code: ${ZAP_EXIT_CODE})"

if [ -f "${REPORTS_DIR}/zap-report.json" ]; then
  log "Hesabat uğurla generasiya edildi: ${REPORTS_DIR}/zap-report.json"
  exit 0
else
  log "XƏTA: ZAP hesabat faylı generasiya edilmədi!"
  if [ -f "${REPORTS_DIR}/zap-scan.log" ]; then
    tail -n 30 "${REPORTS_DIR}/zap-scan.log" >&2 || true
  fi
  exit 1
fi
