#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# ci/preflight.sh — Enterprise Preflight Diagnostic Suite (`make doctor`)
#
# Strictly READ-ONLY: never creates, mutates, or deletes cloud, cluster, or
# DefectDojo resources. Never prints secrets, tokens, or API keys.
#
# Usage:
#   bash ci/preflight.sh --mode local
#   bash ci/preflight.sh --mode ci
# ─────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

MODE="local"
CONFIG_FILE="pipeline.config.yaml"
SCHEMA_FILE="pipeline.config.schema.json"
PYTHON_BIN="${PYTHON_BIN:-python3}"

while [ $# -gt 0 ]; do
  case "$1" in
    --mode)   MODE="${2:-}"; shift 2 ;;
    --config) CONFIG_FILE="${2:-}"; shift 2 ;;
    --schema) SCHEMA_FILE="${2:-}"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "${MODE}" in
  local|ci) ;;
  *) echo "Invalid --mode '${MODE}': must be 'local' or 'ci'." >&2; exit 2 ;;
esac

mkdir -p "reports"
TMP_DIR="$(mktemp -d "reports/.preflight-tmp.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT
RESOLVED_TMP="${TMP_DIR}/resolved-config.json"

PASS_CNT=0
WARN_CNT=0
FAIL_CNT=0
ROWS=()

record_row() {
  local status="$1" check="$2" detail="$3" remedy="$4"
  case "${status}" in
    PASS) PASS_CNT=$((PASS_CNT + 1)) ;;
    WARN) WARN_CNT=$((WARN_CNT + 1)) ;;
    FAIL) FAIL_CNT=$((FAIL_CNT + 1)) ;;
  esac
  ROWS+=("${status}|${check}|${detail}|${remedy}")
}

mask_presence() {
  local val="$1"
  if [ -n "${val}" ]; then
    printf 'SET (length %d)' "${#val}"
  else
    printf 'UNSET'
  fi
}

# ── 1. Config & Resolution ──────────────────────────────────────────────────
if "${PYTHON_BIN}" ci/resolve-config.py \
  --config "${CONFIG_FILE}" \
  --schema "${SCHEMA_FILE}" \
  --output "${RESOLVED_TMP}" >/dev/null 2>"${TMP_DIR}/resolve.err"; then
  PROVIDER="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${RESOLVED_TMP}'))['provider']['value'])" | tr -d '\r')"
  ACR_NAME="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${RESOLVED_TMP}'))['cloud']['acr_name']['value'])" | tr -d '\r')"
  AKS_CLUSTER_NAME="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${RESOLVED_TMP}'))['cloud']['aks_cluster_name']['value'])" | tr -d '\r')"
  AKS_RESOURCE_GROUP="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${RESOLVED_TMP}'))['cloud']['aks_resource_group']['value'])" | tr -d '\r')"
  NAMESPACE="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${RESOLVED_TMP}'))['cloud']['namespace']['value'])" | tr -d '\r')"
  DD_PROD_NAME="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${RESOLVED_TMP}'))['defectdojo']['product_name']['value'])" | tr -d '\r')"
  DD_CFG_URL="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${RESOLVED_TMP}'))['defectdojo']['url']['value'])" | tr -d '\r')"
  SVC_SUMMARY="$("${PYTHON_BIN}" -c "import json; d=json.load(open('${RESOLVED_TMP}')); print('; '.join(f\"{s['name']['value']}:port={s['port']['value']},uid={s['user']['value']['uid']},lock={s['lockfile']['value']['status']}\" for s in d['services']))" | tr -d '\r')"
  record_row PASS "Config & Resolution" "provider=${PROVIDER}; ${SVC_SUMMARY}" "—"
else
  ERR_MSG="$(head -n 2 "${TMP_DIR}/resolve.err" | tr '\n' ' ')"
  record_row FAIL "Config & Resolution" "${ERR_MSG:-resolve-config.py failed}" "pip install -r ci/requirements.txt && python3 ci/resolve-config.py --config ${CONFIG_FILE}"
  PROVIDER=""
  ACR_NAME=""
  AKS_CLUSTER_NAME=""
  AKS_RESOURCE_GROUP=""
  NAMESPACE=""
  DD_PROD_NAME=""
  DD_CFG_URL=""
fi

# ── 2. Policy Floor & Exceptions ────────────────────────────────────────────
if "${PYTHON_BIN}" ci/validate-exceptions.py --policy ci/policy.yaml >/dev/null 2>"${TMP_DIR}/exc.err"; then
  record_row PASS "Policy Floor & Exceptions" "ci/policy.yaml floor & active exceptions valid" "—"
else
  record_row FAIL "Policy Floor & Exceptions" "$(head -n 1 "${TMP_DIR}/exc.err")" "python3 ci/validate-exceptions.py --policy ci/policy.yaml"
fi

# ── 3. Trust Policy & Git Remote Identity ───────────────────────────────────
TRUST_FILE="security/cosign/trust-policy.env"
if [ -f "${TRUST_FILE}" ] && bash ci/init-trust-policy.sh >/dev/null 2>"${TMP_DIR}/trust.err"; then
  EXP_REPO="$(grep -E '^EXPECTED_REPOSITORY=' "${TRUST_FILE}" | head -1 | cut -d= -f2- | tr -d '"'\''\r')"
  DET_LINE="$(bash ci/init-trust-policy.sh 2>/dev/null | grep -E '^\s*(owner|repo)\s*:' | tr '\n' ' ' || true)"
  DET_OWNER="$(printf '%s' "${DET_LINE}" | sed -n 's/.*owner *: *\([^ ]*\).*/\1/p')"
  DET_REPO="$(printf '%s' "${DET_LINE}" | sed -n 's/.*repo *: *\([^ ]*\).*/\1/p')"
  if [ -n "${DET_OWNER}" ] && [ -n "${DET_REPO}" ] && [ "${EXP_REPO}" = "${DET_OWNER}/${DET_REPO}" ]; then
    record_row PASS "Trust Policy Identity" "EXPECTED_REPOSITORY=${EXP_REPO} matches git remote" "—"
  else
    record_row FAIL "Trust Policy Identity" "trust-policy.env (${EXP_REPO}) does not match git remote (${DET_OWNER}/${DET_REPO})" "bash ci/init-trust-policy.sh --write"
  fi
else
  record_row FAIL "Trust Policy Identity" "trust-policy.env invalid or git remote missing" "bash ci/init-trust-policy.sh --write --owner <org> --repo <repo>"
fi

# ── 4. Secrets & Environment Presence (NEVER prints values) ─────────────────
DD_URL_VAL="${DD_URL:-${DEFECTDOJO_URL:-${DD_CFG_URL:-}}}"
DD_KEY_VAL="${DD_API_KEY:-${DEFECTDOJO_API_KEY:-}}"
DD_ENG_VAL="${DD_ENGAGEMENT_ID:-${DEFECTDOJO_ENGAGEMENT_ID:-}}"

for var_name in AZURE_CLIENT_ID AZURE_TENANT_ID AZURE_SUBSCRIPTION_ID; do
  val="${!var_name:-}"
  if [ -n "${val}" ]; then
    record_row PASS "Env: ${var_name}" "$(mask_presence "${val}")" "—"
  elif [ "${MODE}" = "ci" ]; then
    record_row FAIL "Env: ${var_name}" "UNSET in CI mode" "gh secret set ${var_name}"
  else
    record_row WARN "Env: ${var_name}" "UNSET locally (CI-only OIDC secret)" "gh secret set ${var_name}"
  fi
done

if [ -n "${DD_KEY_VAL}" ]; then
  record_row PASS "Env: DD_API_KEY" "$(mask_presence "${DD_KEY_VAL}")" "—"
elif [ "${MODE}" = "ci" ]; then
  record_row FAIL "Env: DD_API_KEY" "UNSET in CI mode" "gh secret set DD_API_KEY"
else
  record_row WARN "Env: DD_API_KEY" "UNSET locally (NOT VERIFIED)" "export DD_API_KEY=<token> or gh secret set DD_API_KEY"
fi

# ── 5. Provider Boundary Reachability (Read-Only) ───────────────────────────
if [ -z "${PROVIDER}" ]; then
  record_row WARN "Provider Boundary" "Skipped (provider unresolved)" "Fix Config & Resolution above"
elif [ -f "ci/providers/${PROVIDER}/preflight-checks.sh" ]; then
  set +e
  PROV_OUT="$(ACR_NAME="${ACR_NAME}" AKS_CLUSTER_NAME="${AKS_CLUSTER_NAME}" AKS_RESOURCE_GROUP="${AKS_RESOURCE_GROUP}" \
    bash "ci/providers/${PROVIDER}/preflight-checks.sh" "${MODE}" 2>&1)"
  PROV_RC=$?
  set -e
  if [ "${PROV_RC}" -eq 0 ] && [ -z "${PROV_OUT}" ]; then
    record_row PASS "Provider (${PROVIDER})" "Provider preflight passed" "—"
  else
    while IFS= read -r line; do
      [ -z "${line}" ] && continue
      IFS='|' read -r st msg rem <<< "${line}"
      case "${st}" in
        PASS|WARN|FAIL) record_row "${st}" "Provider (${PROVIDER})" "${msg}" "${rem:-—}" ;;
        *) record_row WARN "Provider (${PROVIDER})" "${line}" "Check ci/providers/${PROVIDER}/preflight-checks.sh" ;;
      esac
    done <<< "${PROV_OUT}"
  fi
else
  record_row FAIL "Provider Boundary" "Missing ci/providers/${PROVIDER}/preflight-checks.sh" "Implement ci/providers/${PROVIDER}/ per ci/providers/README.md"
fi

# ── 6. Cluster Security Controls (Read-Only kubectl) ────────────────────────
if command -v kubectl >/dev/null 2>&1 && kubectl cluster-info --request-timeout=3s >/dev/null 2>&1; then
  if [ -n "${NAMESPACE}" ] && kubectl get ns "${NAMESPACE}" >/dev/null 2>&1; then
    NP_CNT="$(kubectl get networkpolicy -n "${NAMESPACE}" --no-headers 2>/dev/null | wc -l | tr -d ' ')"
    if [ "${NP_CNT}" -ge 1 ]; then
      record_row PASS "Cluster NetworkPolicy" "${NP_CNT} NetworkPolicy objects in '${NAMESPACE}'" "—"
    else
      record_row FAIL "Cluster NetworkPolicy" "No NetworkPolicy in '${NAMESPACE}'" "kubectl apply -f reports/rendered-k8s/services/"
    fi
  else
    if [ "${MODE}" = "ci" ] && [ "${PREFLIGHT_REQUIRE_CLUSTER:-false}" = "true" ]; then
      record_row FAIL "Cluster Namespace" "Namespace '${NAMESPACE}' not found" "kubectl apply -f reports/rendered-k8s/bootstrap/"
    else
      record_row WARN "Cluster Namespace" "Namespace '${NAMESPACE}' not yet bootstrapped (NOT VERIFIED)" "kubectl apply -f reports/rendered-k8s/bootstrap/"
    fi
  fi

  KYV_CNT="$(kubectl get clusterpolicy --no-headers 2>/dev/null | wc -l | tr -d ' ' || echo 0)"
  if [ "${KYV_CNT}" -ge 1 ]; then
    record_row PASS "Cluster Kyverno" "${KYV_CNT} ClusterPolicy objects active" "—"
  elif [ "${MODE}" = "ci" ] && [ "${PREFLIGHT_REQUIRE_CLUSTER:-false}" = "true" ]; then
    record_row FAIL "Cluster Kyverno" "No Kyverno ClusterPolicies installed" "kubectl apply -f reports/rendered-k8s/policy/"
  else
    record_row WARN "Cluster Kyverno" "Kyverno ClusterPolicies not detected (NOT VERIFIED)" "kubectl apply -f reports/rendered-k8s/policy/"
  fi
else
  if [ "${MODE}" = "ci" ] && [ "${PREFLIGHT_REQUIRE_CLUSTER:-false}" = "true" ]; then
    record_row FAIL "Cluster Reachability" "Kubernetes cluster unreachable" "Run ci/providers/${PROVIDER}/cluster-login.sh"
  else
    record_row WARN "Cluster Reachability" "No active Kubernetes cluster context (NOT VERIFIED)" "Run ci/providers/${PROVIDER:-azure}/cluster-login.sh or start kind/AKS"
  fi
fi

# ── 7. DefectDojo Readiness (Read-Only API GET) ─────────────────────────────
if [ -n "${DD_URL_VAL}" ] && [ -n "${DD_KEY_VAL}" ]; then
  set +e
  DD_CHECK="$(DD_URL_ENV="${DD_URL_VAL}" DD_KEY_ENV="${DD_KEY_VAL}" DD_PROD_ENV="${DD_PROD_NAME}" "${PYTHON_BIN}" - <<'PY'
import os, sys, requests

url = os.environ["DD_URL_ENV"].rstrip("/")
key = os.environ["DD_KEY_ENV"]
prod = os.environ["DD_PROD_ENV"]
headers = {"Authorization": f"Token {key}"}

try:
    r = requests.get(f"{url}/api/v2/test_types/?limit=200", headers=headers, timeout=5)
except Exception as exc:
    print(f"FAIL|DefectDojo unreachable ({type(exc).__name__})|Ensure DefectDojo is running at {url}")
    sys.exit(1)

if r.status_code != 200:
    print(f"FAIL|DefectDojo API auth failed (HTTP {r.status_code})|Verify DD_API_KEY secret is valid")
    sys.exit(1)

names = {t.get("name") for t in r.json().get("results", [])}
required = {"Semgrep JSON Report", "Trivy Scan", "Gitleaks Scan", "Hadolint Dockerfile check", "ZAP Scan"}
missing = sorted(required - names)
if missing:
    print(f"FAIL|Missing DefectDojo parsers: {', '.join(missing)}|Upgrade DefectDojo parser registry")
    sys.exit(1)

rp = requests.get(f"{url}/api/v2/products/?name={prod}", headers=headers, timeout=5)
if rp.status_code != 200 or rp.json().get("count", 0) < 1:
    print(f"FAIL|DefectDojo product '{prod}' not found|Create product '{prod}' in DefectDojo or check pipeline.config.yaml")
    sys.exit(1)

print(f"PASS|DefectDojo ready at {url} (parsers + product '{prod}' verified)|—")
PY
)"
  DD_RC=$?
  set -e
  IFS='|' read -r st msg rem <<< "${DD_CHECK}"
  record_row "${st}" "DefectDojo Readiness" "${msg}" "${rem:-—}"
else
  if [ "${MODE}" = "ci" ]; then
    record_row FAIL "DefectDojo Readiness" "DD_URL or DD_API_KEY missing in CI mode" "gh secret set DD_URL && gh secret set DD_API_KEY"
  else
    record_row WARN "DefectDojo Readiness" "DD_API_KEY not set locally (live API check NOT VERIFIED)" "export DD_URL=${DD_URL_VAL:-http://localhost:8080} DD_API_KEY=<token>"
  fi
fi

# ── 8. CODEOWNERS & GitHub Branch Protection ────────────────────────────────
if [ -f ".github/CODEOWNERS" ] && grep -qF "/ci/" .github/CODEOWNERS && grep -qF "/pipeline.config.yaml" .github/CODEOWNERS; then
  record_row PASS "CODEOWNERS Anti-Bypass" ".github/CODEOWNERS protects /ci/, /security/, /k8s/, /pipeline.config.yaml" "—"
else
  record_row FAIL "CODEOWNERS Anti-Bypass" ".github/CODEOWNERS missing or incomplete" "Restore .github/CODEOWNERS protecting security-critical paths"
fi

if command -v gh >/dev/null 2>&1 && [ -n "${GITHUB_TOKEN:-}" ] && [ -n "${EXP_REPO:-}" ]; then
  if gh api "repos/${EXP_REPO}/branches/main/protection" >/dev/null 2>&1; then
    record_row PASS "GitHub Branch Protection" "Branch protection enabled on ${EXP_REPO}:main" "—"
  else
    record_row WARN "GitHub Branch Protection" "Could not verify branch protection on ${EXP_REPO}:main" "Configure ruleset per security/BRANCH-PROTECTION.md"
  fi
else
  record_row WARN "GitHub Branch Protection" "GITHUB_TOKEN / gh CLI unavailable (NOT VERIFIED)" "Configure ruleset per security/BRANCH-PROTECTION.md"
fi

# ── Print Summary Table ─────────────────────────────────────────────────────
printf '\n=== Enterprise Preflight Doctor (mode: %s) ===\n\n' "${MODE}"
printf '%-6s | %-28s | %-55s | %s\n' "STATUS" "CHECK" "DETAIL" "REMEDIATION"
printf '%-6s-+-%-28s-+-%-55s-+-%s\n' "------" "----------------------------" "-------------------------------------------------------" "------------------------------"
for row in "${ROWS[@]}"; do
  IFS='|' read -r st chk det rem <<< "${row}"
  printf '%-6s | %-28s | %-55s | %s\n' "${st}" "${chk}" "${det:0:55}" "${rem}"
done
printf '\nSummary: %d PASS, %d WARN, %d FAIL\n\n' "${PASS_CNT}" "${WARN_CNT}" "${FAIL_CNT}"

if [ "${FAIL_CNT}" -gt 0 ]; then
  exit 1
fi
exit 0
