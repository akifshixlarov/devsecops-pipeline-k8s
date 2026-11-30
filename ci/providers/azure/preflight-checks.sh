#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# ci/providers/azure/preflight-checks.sh — Strictly Read-Only Azure Checks
#
# Never creates, mutates, or deletes Azure/ACR/AKS resources.
# Never prints secrets, tokens, or credentials.
# ─────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail

MODE="${1:-local}"
ACR_NAME="${ACR_NAME:-}"
AKS_CLUSTER_NAME="${AKS_CLUSTER_NAME:-}"
AKS_RESOURCE_GROUP="${AKS_RESOURCE_GROUP:-}"

# Read-only check helper (returns 0=PASS, 1=FAIL, 2=WARN/NOT_VERIFIED)
if ! command -v az >/dev/null 2>&1; then
  if [ "${MODE}" = "ci" ]; then
    echo "FAIL|Azure CLI (az) tapılmadı|GitHub ubuntu-24.04 runner istifadə edin və ya Azure CLI quraşdırın"
    exit 1
  else
    echo "WARN|Azure CLI (az) lokal mühitdə quraşdırılmayıb (CI-da NOT VERIFIED)|Lokal yoxlama üçün: curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash"
    exit 0
  fi
fi

# Check Azure session (read-only)
if ! az account show --output none 2>/dev/null; then
  if [ "${MODE}" = "ci" ]; then
    echo "FAIL|Azure OIDC sessiyası aktiv deyil|Workflow-da 'permissions: id-token: write' və ci/providers/azure/login.sh işlədin"
    exit 1
  else
    echo "WARN|Azure CLI sessiyası lokal aktiv deyil (live cloud check NOT VERIFIED)|Lokal test üçün: az login"
    exit 0
  fi
fi

# Read-only ACR reachability
if [ -n "${ACR_NAME}" ]; then
  if az acr show --name "${ACR_NAME}" --query "loginServer" -o tsv >/dev/null 2>&1; then
    echo "PASS|ACR (${ACR_NAME}.azurecr.io) əlçatandır (read-only)|—"
  else
    echo "FAIL|ACR '${ACR_NAME}' əlçatan deyil|ACR adını yoxlayın və service principal-a AcrPush + ACR Image Lock Manager verin"
    exit 1
  fi
fi

# Read-only AKS reachability
if [ -n "${AKS_CLUSTER_NAME}" ] && [ -n "${AKS_RESOURCE_GROUP}" ]; then
  if az aks show --resource-group "${AKS_RESOURCE_GROUP}" --name "${AKS_CLUSTER_NAME}" --query "provisioningState" -o tsv >/dev/null 2>&1; then
    echo "PASS|AKS (${AKS_CLUSTER_NAME}) əlçatandır (read-only)|—"
  else
    echo "FAIL|AKS '${AKS_CLUSTER_NAME}' (RG: '${AKS_RESOURCE_GROUP}') əlçatan deyil|Cluster/RG adını və AKS Cluster User Role icazəsini yoxlayın"
    exit 1
  fi
fi

exit 0
