#!/usr/bin/env bash
# ci/providers/azure/registry-promote-lock.sh — ACR promote & immutability lock hook.
# Modes:
#   --promote : Server-side promote from quarantine digest to release repo
#   --lock    : Lock manifest & tag (write-enabled=false, delete-enabled=false)
#   (default) : Both promote and lock
set -Eeuo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MODE="${1:-both}"

case "${MODE}" in
  --promote)
    exec bash "${REPO_ROOT}/ci/acr-promote.sh"
    ;;
  --lock)
    exec bash "${REPO_ROOT}/ci/acr-lock.sh"
    ;;
  both)
    bash "${REPO_ROOT}/ci/acr-promote.sh"
    bash "${REPO_ROOT}/ci/acr-lock.sh"
    ;;
  *)
    echo "İstifadə: $0 [--promote|--lock|both]" >&2
    exit 2
    ;;
esac
