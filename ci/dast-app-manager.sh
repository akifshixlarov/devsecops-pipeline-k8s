#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# ci/dast-app-manager.sh — DAST üçün təcrid olunmuş tətbiq idarəedicisi
#
# Docker konteyneri əsasında tətbiqi işə salır və dayandırır:
#   start  : `capstone-local:test` imicini təcrid olunmuş şəkildə işə salır və health yoxlayır
#   health : Tətbiqin cavab verdiyini (/health və /) yoxlayır
#   stop   : Konteyneri tam və təhlükəsiz dayandırır və silir
# ─────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTAINER_NAME="capstone-dast-target"
IMAGE_NAME="${DAST_IMAGE_NAME:-capstone-local:test}"
PORT="${DAST_PORT:-3000}"
HOST="${DAST_HOST:-127.0.0.1}"
TARGET_URL="http://${HOST}:${PORT}"
NETWORK_NAME="${DAST_NETWORK:-bridge}"

log() { printf '[dast-app] %s\n' "$*" >&2; }

start() {
  stop >/dev/null 2>&1 || true

  log "Tətbiq konteyneri işə salınır: ${IMAGE_NAME} -> ${TARGET_URL}..."
  
  docker run -d \
    --name "${CONTAINER_NAME}" \
    --network "${NETWORK_NAME}" \
    -p "${PORT}:3000" \
    -e NODE_ENV=test \
    -e PORT=3000 \
    "${IMAGE_NAME}" >/dev/null

  health
}

health() {
  log "Tətbiqin sağlamlığı yoxlanılır (${TARGET_URL}/health)..."
  local max_retries=30
  local count=0

  until curl -sSf "${TARGET_URL}/health" >/dev/null 2>&1; do
    count=$((count + 1))
    if [ "${count}" -ge "${max_retries}" ]; then
      log "XƏTA: Tətbiq ${max_retries} saniyə ərzində cavab vermədi!"
      log "Konteyner loqları:"
      docker logs --tail 30 "${CONTAINER_NAME}" >&2 || true
      stop
      return 1
    fi
    sleep 1
  done

  log "Sağlamlıq təsdiqləndi! HTTP 200 OK (${TARGET_URL})"
  return 0
}

stop() {
  log "Tətbiq konteyneri dayandırılır və silinir..."
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  log "Konteyner dayandırıldı."
}

case "${1:-}" in
  start)  start ;;
  health) health ;;
  stop)   stop ;;
  *)
    echo "İstifadə: $0 {start|health|stop}"
    exit 1
    ;;
esac
