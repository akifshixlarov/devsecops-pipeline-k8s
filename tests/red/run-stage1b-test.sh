#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# tests/red/run-stage1b-test.sh — Stage 1B Fail-Closed, Policy Floor & Anti-Bypass Tests
# ─────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

GRN=$'\033[32m'; RED=$'\033[31m'; BLD=$'\033[1m'; RST=$'\033[0m'
PASS=0; FAIL=0
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

record() {
  if [ "$1" = "PASS" ]; then
    echo "  ${GRN}${BLD}✓ $2${RST}"
    PASS=$((PASS+1))
  else
    echo "  ${RED}${BLD}✗ $2${RST}  ${3:-}"
    FAIL=$((FAIL+1))
  fi
}

echo ""
echo "${BLD}═══ Stage 1B — Fail-Closed, Policy Floor & Anti-Bypass Tests ═══${RST}"
echo ""

# ── 1. Fail-Closed Scanner / Report Verification ─────────────────────────────
echo "${BLD}[1] Fail-Closed Enforcement (No Fabricated Empty Reports)${RST}"

# Verify no fabricated empty report fallbacks remain in workflows
if grep -rnE "test -[fs].*\|\|\s*echo\s+['\"](\[\]|\{)" .github/workflows-disabled/ >/dev/null 2>&1; then
  record FAIL "No fabricated empty report fallbacks in workflows" "found fallback echo"
else
  record PASS "No fabricated empty report fallbacks remain in .github/workflows-disabled/"
fi

# Missing report must FAIL (exit 2)
set +e
python3 ci/severity_gate.py --report "${TMP}/nonexistent.json" --format semgrep --scanner semgrep >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -eq 2 ] && record PASS "Missing scanner report fails closed (exit 2)" \
                  || record FAIL "Missing scanner report" "expected exit 2, got ${rc}"

# Empty/corrupt report must FAIL (exit 2)
: > "${TMP}/empty.json"
set +e
python3 ci/severity_gate.py --report "${TMP}/empty.json" --format zap --scanner zap >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -eq 2 ] && record PASS "0-byte scanner report fails closed (exit 2)" \
                  || record FAIL "0-byte scanner report" "expected exit 2, got ${rc}"

# ── 2. Policy Floor & Exception Validator ────────────────────────────────────
echo ""
echo "${BLD}[2] Policy Floor & Exception Validator (ci/validate-exceptions.py)${RST}"

python3 ci/validate-exceptions.py --policy ci/policy.yaml --today 2026-11-30 >/dev/null 2>&1 \
  && record PASS "Baseline ci/policy.yaml passes validation (exit 0)" \
  || record FAIL "Baseline ci/policy.yaml validation"

# Valid exception (<= 90 days)
cat > "${TMP}/policy-valid.yaml" <<'EOF'
version: 1
default:
  critical: { action: block }
  high:     { action: block }
policy_floor:
  fail_on_severities: [critical, high]
  max_exception_days: 90
exceptions:
  - id: EXC-2026-001
    scanner: trivy-sca
    rule_or_finding: CVE-2026-12345
    justification: Vendor patch scheduled for next sprint release
    approver: secops-lead
    expires_at: "2027-01-15"
EOF
python3 ci/validate-exceptions.py --policy "${TMP}/policy-valid.yaml" --today 2026-11-30 >/dev/null 2>&1 \
  && record PASS "Valid time-bounded exception (<= 90 days) passes (exit 0)" \
  || record FAIL "Valid time-bounded exception"

# Expired exception -> FAIL
sed 's/2027-01-15/2026-11-29/' "${TMP}/policy-valid.yaml" > "${TMP}/policy-expired.yaml"
set +e
python3 ci/validate-exceptions.py --policy "${TMP}/policy-expired.yaml" --today 2026-11-30 >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -eq 1 ] && record PASS "Expired exception rejected (exit 1)" \
                  || record FAIL "Expired exception" "expected exit 1, got ${rc}"

# > 90 days exception -> FAIL
sed 's/2027-01-15/2027-03-15/' "${TMP}/policy-valid.yaml" > "${TMP}/policy-over90.yaml"
set +e
python3 ci/validate-exceptions.py --policy "${TMP}/policy-over90.yaml" --today 2026-11-30 >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -eq 1 ] && record PASS "Exception > 90 days rejected (exit 1)" \
                  || record FAIL "Exception > 90 days" "expected exit 1, got ${rc}"

# Missing approver -> FAIL
grep -v "approver:" "${TMP}/policy-valid.yaml" > "${TMP}/policy-no-approver.yaml"
set +e
python3 ci/validate-exceptions.py --policy "${TMP}/policy-no-approver.yaml" --today 2026-11-30 >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -eq 1 ] && record PASS "Missing approver rejected (exit 1)" \
                  || record FAIL "Missing approver" "expected exit 1, got ${rc}"

# Wildcard rule_or_finding -> FAIL
sed 's/CVE-2026-12345/CVE-*/' "${TMP}/policy-valid.yaml" > "${TMP}/policy-wildcard.yaml"
set +e
python3 ci/validate-exceptions.py --policy "${TMP}/policy-wildcard.yaml" --today 2026-11-30 >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -eq 1 ] && record PASS "Wildcard rule_or_finding ('CVE-*') rejected (exit 1)" \
                  || record FAIL "Wildcard rule_or_finding" "expected exit 1, got ${rc}"

# Weakened policy floor -> FAIL
cat > "${TMP}/policy-weak.yaml" <<'EOF'
version: 1
default:
  critical: { action: block }
  high:     { action: warn }
policy_floor:
  fail_on_severities: [critical, high]
  max_exception_days: 90
exceptions: []
EOF
set +e
python3 ci/validate-exceptions.py --policy "${TMP}/policy-weak.yaml" --today 2026-11-30 >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -eq 1 ] && record PASS "Weakened policy floor (high: warn) rejected (exit 1)" \
                  || record FAIL "Weakened policy floor" "expected exit 1, got ${rc}"

# ── 3. Container USER (UID/GID) Inspection ───────────────────────────────────
echo ""
echo "${BLD}[3] Container USER Inspection (ci/inspect-image-user.py)${RST}"

python3 ci/inspect-image-user.py --dockerfile application/Dockerfile --json >/dev/null 2>&1 \
  && record PASS "application/Dockerfile numeric USER 65532:65532 passes (exit 0)" \
  || record FAIL "application/Dockerfile USER check"

cat > "${TMP}/Dockerfile.10001" <<'EOF'
FROM alpine:3.20
USER 10001:10001
EOF
python3 ci/inspect-image-user.py --dockerfile "${TMP}/Dockerfile.10001" >/dev/null 2>&1 \
  && record PASS "Numeric non-root USER 10001:10001 passes (exit 0)" \
  || record FAIL "Numeric non-root USER 10001"

for bad_case in "missing:" "root:USER root" "zero:USER 0" "symbolic:USER appuser"; do
  label="${bad_case%%:*}"
  directive="${bad_case#*:}"
  cat > "${TMP}/Dockerfile.${label}" <<EOF
FROM alpine:3.20
${directive}
EOF
  set +e
  python3 ci/inspect-image-user.py --dockerfile "${TMP}/Dockerfile.${label}" >/dev/null 2>&1
  rc=$?; set -e
  [ "${rc}" -eq 1 ] && record PASS "Rejected invalid USER case (${label}) with exit 1" \
                    || record FAIL "Invalid USER case (${label})" "expected exit 1, got ${rc}"
done

# ── 4. Anti-Bypass & Syntax Checks ───────────────────────────────────────────
echo ""
echo "${BLD}[4] Anti-Bypass & Syntax Validation${RST}"

for p in "/.github/" "/ci/" "/security/" "/k8s/" "/pipeline.config.yaml"; do
  if grep -qF "${p}" .github/CODEOWNERS; then
    record PASS "CODEOWNERS protects ${p}"
  else
    record FAIL "CODEOWNERS missing ${p}"
  fi
done

[ -f security/BRANCH-PROTECTION.md ] \
  && record PASS "security/BRANCH-PROTECTION.md exists" \
  || record FAIL "security/BRANCH-PROTECTION.md missing"

python3 - <<'PY' && record PASS "All YAML files valid" || record FAIL "YAML validation"
import yaml
for path in [
    "ci/policy.yaml",
    ".github/workflows-disabled/security.yml",
    ".github/workflows-disabled/build.yml",
    ".github/workflows-disabled/dast.yml",
    ".github/workflows-disabled/deploy.yml",
]:
    with open(path, encoding="utf-8") as fh:
        yaml.safe_load(fh)
PY

bash -n tests/red/run-stage1b-test.sh ci/dast-app-manager.sh ci/run-dast.sh ci/init-trust-policy.sh \
  && record PASS "Shell syntax check (bash -n) passed" \
  || record FAIL "Shell syntax check"

python3 -m py_compile ci/validate-exceptions.py ci/inspect-image-user.py ci/detect_dast_port.py ci/defectdojo_upload.py ci/severity_gate.py \
  && record PASS "Python syntax check (py_compile) passed" \
  || record FAIL "Python syntax check"

echo ""
echo "${BLD}════════════════════════════════════════════════════════════════${RST}"
echo "Nəticə: ${PASS} keçdi, ${FAIL} uğursuz oldu."
echo "RESULT pass=${PASS} fail=${FAIL} skip=0"
[ "${FAIL}" -eq 0 ] && exit 0 || exit 1
