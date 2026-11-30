#!/usr/bin/env bash
# ci/providers/azure/cluster-login.sh — AKS Entra ID credential acquisition hook.
set -Eeuo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
exec bash "${REPO_ROOT}/ci/aks-login.sh" "$@"
