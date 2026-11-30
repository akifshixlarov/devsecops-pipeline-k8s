#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# ci/dast-app-manager.sh — DAST üçün təcrid olunmuş tətbiq idarəedicisi
#
# Docker konteyneri əsasında tətbiqi yalnız loopback (127.0.0.1) və izolə
# olunmuş Docker şəbəkəsi üzərində işə salır, dinləməni və readiness-i yoxlayır.
#
# Əmrlər:
#   start        : Konteyneri işə salır və readiness probe-u təsdiqləyir
#   health       : Port binding (127.0.0.1) və HTTP readiness-i yoxlayır
#   stop         : Konteyneri və müvəqqəti şəbəkəni təhlükəsiz silir
#   resolve-port : Təyin ediləcək tətbiq portunu çap edir (fail-closed)
# ─────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTAINER_NAME="${DAST_CONTAINER_NAME:-capstone-dast-target}"
IMAGE_NAME="${DAST_IMAGE_NAME:-capstone-local:test}"
DOCKERFILE_PATH="${DAST_DOCKERFILE:-${REPO_ROOT}/application/Dockerfile}"
HOST="${DAST_HOST:-127.0.0.1}"
NETWORK_NAME="${DAST_NETWORK:-capstone-dast-net}"
EXPLICIT_HEALTH_PATH="${DAST_HEALTH_PATH:-${HEALTH_ENDPOINT:-}}"

log() { printf '[dast-app] %s\n' "$*" >&2; }

# Təhlükəsizlik tələbi: DAST hədəfi heç vaxt 0.0.0.0 üzərində yayımlanmamalıdır.
validate_host_loopback() {
  case "${HOST}" in
    127.0.0.1|localhost) ;;
    *)
      log "XƏTA: DAST_HOST yalnız loopback (127.0.0.1) ola bilər. Verilən: '${HOST}'"
      return 1
      ;;
  esac
}

resolve_app_port() {
  python3 "${REPO_ROOT}/ci/detect_dast_port.py" --dockerfile "${DOCKERFILE_PATH}"
}

start() {
  validate_host_loopback

  local app_port
  app_port="$(resolve_app_port)"
  local host_port="${DAST_HOST_PORT:-${app_port}}"

  stop >/dev/null 2>&1 || true

  # İzolə edilmiş Docker şəbəkəsi (ZAP konteynerinin 0.0.0.0 olmadan qoşulması üçün)
  if ! docker network inspect "${NETWORK_NAME}" >/dev/null 2>&1; then
    docker network create "${NETWORK_NAME}" >/dev/null
  fi

  log "Tətbiq konteyneri işə salınır: ${IMAGE_NAME} -> http://127.0.0.1:${host_port} (container port: ${app_port}, network: ${NETWORK_NAME})..."

  docker run -d \
    --name "${CONTAINER_NAME}" \
    --network "${NETWORK_NAME}" \
    -p "127.0.0.1:${host_port}:${app_port}" \
    -e NODE_ENV=test \
    -e PORT="${app_port}" \
    "${IMAGE_NAME}" >/dev/null

  health "${app_port}" "${host_port}"
}

verify_loopback_binding() {
  local app_port="$1"
  local host_port="$2"
  local binding
  binding="$(docker port "${CONTAINER_NAME}" "${app_port}/tcp" 2>/dev/null || true)"

  if [ -z "${binding}" ]; then
    log "XƏTA: Konteyner portu (${app_port}/tcp) publish edilməyib."
    return 1
  fi

  # 0.0.0.0 və ya [::] binding-ini qəti rədd et
  if printf '%s\n' "${binding}" | grep -qE '(^0\.0\.0\.0:|^\[\:\:\]:)'; then
    log "XƏTA: Konteyner təhlükəli şəkildə bütün interfeyslərdə (0.0.0.0) yayımlanıb: ${binding}"
    return 1
  fi

  if ! printf '%s\n' "${binding}" | grep -qE "^127\.0\.0\.1:${host_port}$"; then
    log "XƏTA: Gözlənilən loopback binding '127.0.0.1:${host_port}' tapılmadı. Mövcud: ${binding}"
    return 1
  fi
}

probe_endpoint() {
  local url="$1"
  local allow_redirect="${2:-false}"
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "${url}" 2>/dev/null || echo "000")"
  if [[ "${code}" =~ ^2[0-9]{2}$ ]]; then
    echo "${code}"
    return 0
  fi
  if [ "${allow_redirect}" = "true" ] && [[ "${code}" =~ ^3[0-9]{2}$ ]]; then
    echo "${code}"
    return 0
  fi
  return 1
}

health() {
  validate_host_loopback

  local app_port="${1:-}"
  if [ -z "${app_port}" ]; then
    app_port="$(resolve_app_port)"
  fi
  local host_port="${2:-${DAST_HOST_PORT:-${app_port}}}"
  local target_url="http://127.0.0.1:${host_port}"

  verify_loopback_binding "${app_port}" "${host_port}"

  local candidates=()
  if [ -n "${EXPLICIT_HEALTH_PATH}" ]; then
    # Açıq təyin edilmiş yolun başında '/' olmasını təmin et
    case "${EXPLICIT_HEALTH_PATH}" in
      /*) candidates=("${EXPLICIT_HEALTH_PATH}") ;;
      *)  candidates=("/${EXPLICIT_HEALTH_PATH}") ;;
    esac
    log "Tətbiqin sağlamlığı yoxlanılır (açıq yol: ${target_url}${candidates[0]})..."
  else
    candidates=("/health" "/healthz" "/livez" "/readyz" "/")
    log "Tətbiqin DAST readiness yoxlaması başladılır (${target_url}, namizədlər: ${candidates[*]})..."
  fi

  local max_retries=30
  local count=0

  while [ "${count}" -lt "${max_retries}" ]; do
    local running
    running="$(docker inspect -f '{{.State.Running}}' "${CONTAINER_NAME}" 2>/dev/null || echo "false")"
    if [ "${running}" != "true" ]; then
      log "XƏTA: Tətbiq konteyneri gözlənilmədən dayandı!"
      docker logs --tail 30 "${CONTAINER_NAME}" >&2 || true
      stop
      return 1
    fi

    for path in "${candidates[@]}"; do
      local allow_redir="false"
      [ "${path}" = "/" ] && allow_redir="true"
      local code
      if code="$(probe_endpoint "${target_url}${path}" "${allow_redir}")"; then
        log "Readiness təsdiqləndi: ${path} -> HTTP ${code} (${target_url})"
        if [ "${path}" = "/" ] && [ -z "${EXPLICIT_HEALTH_PATH}" ]; then
          log "QEYD: '/' cavabı yalnız lokal DAST readiness üçündür; Kubernetes probe-ları üçün istifadə edilmir."
        fi
        return 0
      fi
    done

    count=$((count + 1))
    sleep 1
  done

  log "XƏTA: Tətbiq ${max_retries} saniyə ərzində heç bir readiness endpoint-ində (${candidates[*]}) cavab vermədi!"
  log "Konteyner loqları:"
  docker logs --tail 30 "${CONTAINER_NAME}" >&2 || true
  stop
  return 1
}

stop() {
  log "Tətbiq konteyneri dayandırılır və silinir..."
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  if docker network inspect "${NETWORK_NAME}" >/dev/null 2>&1; then
    docker network rm "${NETWORK_NAME}" >/dev/null 2>&1 || true
  fi
  log "Konteyner dayandırıldı."
}

case "${1:-}" in
  start)        start ;;
  health)       health ;;
  stop)         stop ;;
  resolve-port) resolve_app_port ;;
  *)
    echo "İstifadə: $0 {start|health|stop|resolve-port}" >&2
    exit 1
    ;;
esac
