#!/usr/bin/env bash
# ci/providers/azure/login.sh — Entra ID OIDC authentication provider hook.
set -Eeuo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
exec bash "${REPO_ROOT}/ci/azure-login.sh" "$@"
