#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# tests/red/run-stage1a-test.sh — Stage 1A Portability & Security Tests
#
# Yoxlayır:
#   1. DAST port təyini (EXPOSE, /tcp, multi-stage, UDP ignore, explicit override)
#   2. DAST port fail-closed halları (missing EXPOSE, multiple ports, $PORT)
#   3. Loopback-only (127.0.0.1) DAST host binding & 0.0.0.0 rəddi
#   4. DAST readiness probe (/healthz, /, və cavab verməyən hədəfdə fail)
#   5. Trust policy remote deteksiyası (HTTPS, SSH, explicit override, missing remote, wildcard rəddi)
# ─────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

GRN=$'\033[32m'; RED=$'\033[31m'; BLD=$'\033[1m'; RST=$'\033[0m'
PASS=0; FAIL=0; SKIP=0
TMP="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP}"
}
trap cleanup EXIT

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
echo "${BLD}═══ Stage 1A — Portability & Baseline Stabilization Tests ═══${RST}"
echo ""

# ── 1. Dockerfile EXPOSE Port Detection ──────────────────────────────────────
echo "${BLD}[1] Dockerfile EXPOSE Port Detection (valid + fail-closed cases)${RST}"

cat > "${TMP}/Dockerfile.single" <<'EOF'
FROM python:3.12-slim
EXPOSE 8080
EOF
p="$(python3 ci/detect_dast_port.py --dockerfile "${TMP}/Dockerfile.single")"
[ "${p}" = "8080" ] && record PASS "Single EXPOSE 8080 -> 8080" \
                    || record FAIL "Single EXPOSE 8080" "got '${p}'"

cat > "${TMP}/Dockerfile.tcp" <<'EOF'
FROM golang:1.22
EXPOSE 9090/tcp
EXPOSE 9091/udp
EOF
p="$(python3 ci/detect_dast_port.py --dockerfile "${TMP}/Dockerfile.tcp")"
[ "${p}" = "9090" ] && record PASS "TCP suffix + UDP ignored -> 9090" \
                    || record FAIL "TCP suffix + UDP ignored" "got '${p}'"

cat > "${TMP}/Dockerfile.multistage" <<'EOF'
FROM node:20 AS builde
EXPOSE 9999
FROM gcr.io/distroless/nodejs20-debian12:nonroot AS runtime
EXPOSE 5000
EOF
p="$(python3 ci/detect_dast_port.py --dockerfile "${TMP}/Dockerfile.multistage")"
[ "${p}" = "5000" ] && record PASS "Multi-stage uses final stage EXPOSE -> 5000" \
                    || record FAIL "Multi-stage EXPOSE" "got '${p}'"

# Explicit override must win over ambiguous/different Dockerfile
cat > "${TMP}/Dockerfile.multiport" <<'EOF'
FROM nginx:alpine
EXPOSE 80 443
EOF
p="$(DAST_APP_PORT=8443 python3 ci/detect_dast_port.py --dockerfile "${TMP}/Dockerfile.multiport")"
[ "${p}" = "8443" ] && record PASS "Explicit DAST_APP_PORT=8443 overrides multiport Dockerfile" \
                    || record FAIL "Explicit port override" "got '${p}'"

# Ambiguous multiport must FAIL
set +e
python3 ci/detect_dast_port.py --dockerfile "${TMP}/Dockerfile.multiport" >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -ne 0 ] && record PASS "Ambiguous multiple EXPOSE (80, 443) rejected (exit ${rc})" \
                  || record FAIL "Ambiguous multiple EXPOSE" "expected non-zero exit"

# Variable EXPOSE $PORT must FAIL
cat > "${TMP}/Dockerfile.var" <<'EOF'
FROM node:20
EXPOSE $PORT
EOF
set +e
python3 ci/detect_dast_port.py --dockerfile "${TMP}/Dockerfile.var" >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -ne 0 ] && record PASS "Unresolved EXPOSE \$PORT rejected (exit ${rc})" \
                  || record FAIL "Unresolved EXPOSE \$PORT" "expected non-zero exit"

# Missing EXPOSE must FAIL (never silently assume 3000)
cat > "${TMP}/Dockerfile.missing" <<'EOF'
FROM alpine:3.20
CMD ["sleep", "10"]
EOF
set +e
python3 ci/detect_dast_port.py --dockerfile "${TMP}/Dockerfile.missing" >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -ne 0 ] && record PASS "Missing EXPOSE rejected — no silent 3000 fallback (exit ${rc})" \
                  || record FAIL "Missing EXPOSE" "expected non-zero exit"

# ── 2. Loopback-only DAST Binding & Readiness Probing ────────────────────────
echo ""
echo "${BLD}[2] Loopback-only DAST Binding & Readiness Probing${RST}"

# Reject 0.0.0.0 host explicitly
set +e
DAST_HOST="0.0.0.0" bash ci/dast-app-manager.sh start >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -ne 0 ] && record PASS "DAST_HOST=0.0.0.0 explicitly rejected (exit ${rc})" \
                  || record FAIL "DAST_HOST=0.0.0.0 rejected" "expected non-zero exit"

# Verify live container binds strictly to 127.0.0.1 and not 0.0.0.0
if docker image inspect capstone-local:test >/dev/null 2>&1; then
  bash ci/dast-app-manager.sh start >/dev/null 2>&1
  binding="$(docker port capstone-dast-target 3000/tcp 2>/dev/null || true)"
  bash ci/dast-app-manager.sh stop >/dev/null 2>&1
  if [ "${binding}" = "127.0.0.1:3000" ]; then
    record PASS "Live DAST container bound strictly to 127.0.0.1:3000 (not 0.0.0.0)"
  else
    record FAIL "Live DAST loopback binding" "got '${binding}'"
  fi
else
  echo "  (capstone-local:test image yoxdur — live container binding testi atlandı)"
  SKIP=$((SKIP+1))
fi

# Verify missing readiness endpoint fails cleanly
set +e
DAST_HEALTH_PATH="/nonexistent-readiness-endpoint" bash ci/dast-app-manager.sh start >/dev/null 2>&1
rc=$?; set -e
bash ci/dast-app-manager.sh stop >/dev/null 2>&1 || true
[ "${rc}" -ne 0 ] && record PASS "Missing readiness endpoint fails cleanly (exit ${rc})" \
                  || record FAIL "Missing readiness endpoint" "expected non-zero exit"

# ── 3. Trust Policy Git Remote Detection ─────────────────────────────────────
echo ""
echo "${BLD}[3] Trust Policy Identity Detection (HTTPS, SSH, Override, Missing, Wildcard)${RST}"

# Helper temp git repo for remote parsing tests
mk_test_repo() {
  local dir="$1"
  mkdir -p "${dir}/ci" "${dir}/security/cosign"
  cp "${REPO_ROOT}/ci/init-trust-policy.sh" "${dir}/ci/init-trust-policy.sh"
  cp "${REPO_ROOT}/security/cosign/trust-policy.env" "${dir}/security/cosign/trust-policy.env"
  git -C "${dir}" init -q
}

# 3A: HTTPS remote
R_HTTPS="${TMP}/repo-https"
mk_test_repo "${R_HTTPS}"
git -C "${R_HTTPS}" remote add origin "https://github.com/acme-corp/secure-payments.git"
out="$(cd "${R_HTTPS}" && bash ci/init-trust-policy.sh)"
if printf '%s' "${out}" | grep -q "https://github.com/acme-corp/secure-payments/.github/workflows/build.yml@refs/heads/main"; then
  record PASS "HTTPS remote parsed -> acme-corp/secure-payments"
else
  record FAIL "HTTPS remote parsing" "unexpected output"
fi

# 3B: SSH remote
R_SSH="${TMP}/repo-ssh"
mk_test_repo "${R_SSH}"
git -C "${R_SSH}" remote add origin "git@github.com:globex-io/platform-api.git"
out="$(cd "${R_SSH}" && bash ci/init-trust-policy.sh)"
if printf '%s' "${out}" | grep -q "https://github.com/globex-io/platform-api/.github/workflows/build.yml@refs/heads/main"; then
  record PASS "SSH remote parsed -> globex-io/platform-api"
else
  record FAIL "SSH remote parsing" "unexpected output"
fi

# 3C: Explicit --owner and --repo override
out="$(cd "${R_SSH}" && bash ci/init-trust-policy.sh --owner custom-org --repo custom-svc)"
if printf '%s' "${out}" | grep -q "https://github.com/custom-org/custom-svc/.github/workflows/build.yml@refs/heads/main"; then
  record PASS "Explicit --owner/--repo overrides Git remote"
else
  record FAIL "Explicit --owner/--repo override" "unexpected output"
fi

# 3D: Missing Git remote must FAIL (never fall back to akifshixlarov)
R_NONE="${TMP}/repo-none"
mk_test_repo "${R_NONE}"
set +e
out_none="$(cd "${R_NONE}" && bash ci/init-trust-policy.sh 2>&1)"
rc=$?; set -e
if [ "${rc}" -ne 0 ] && ! printf '%s' "${out_none}" | grep -q "akifshixlarov"; then
  record PASS "Missing Git remote fails with actionable error (no personal fallback)"
else
  record FAIL "Missing Git remote handling" "rc=${rc}"
fi

# 3E: Wildcard identity must FAIL
set +e
(cd "${R_HTTPS}" && bash ci/init-trust-policy.sh --owner "*" --repo "app") >/dev/null 2>&1
rc=$?; set -e
[ "${rc}" -ne 0 ] && record PASS "Wildcard Cosign owner '*' rejected (exit ${rc})" \
                  || record FAIL "Wildcard Cosign owner rejected" "expected non-zero exit"

# ── 4. Syntax Checks ─────────────────────────────────────────────────────────
echo ""
echo "${BLD}[4] Shell & Python Syntax Checks${RST}"
bash -n ci/dast-app-manager.sh ci/run-dast.sh ci/init-trust-policy.sh tests/red/run-dast-test.sh tests/red/run-stage1a-test.sh \
  && record PASS "Shell syntax check (bash -n) passed" \
  || record FAIL "Shell syntax check"

python3 -m py_compile ci/detect_dast_port.py ci/defectdojo_upload.py ci/severity_gate.py \
  && record PASS "Python syntax check (py_compile) passed" \
  || record FAIL "Python syntax check"

echo ""
echo "${BLD}════════════════════════════════════════════════════════════════${RST}"
echo "Nəticə: ${PASS} keçdi, ${FAIL} uğursuz oldu, ${SKIP} atlandı."
echo "RESULT pass=${PASS} fail=${FAIL} skip=${SKIP}"
[ "${FAIL}" -eq 0 ] && exit 0 || exit 1
