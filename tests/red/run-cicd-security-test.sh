#!/usr/bin/env bash
# Gate 4B — CI/CD Supply Chain Security (zizmor) RED/GREEN test (offline).
set -Eeuo pipefail
export PATH="${HOME}/.local/bin:${PATH}"
REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "${REPO_ROOT}"

GRN=$'\033[32m'; RED=$'\033[31m'; BLD=$'\033[1m'; RST=$'\033[0m'
PASS=0; FAIL=0; SKIP=0
TMP="$(mktemp -d)"; trap 'rm -rf "${TMP}"' EXIT

record() {
  if [ "$1" = "PASS" ]; then echo "  ${GRN}${BLD}✓ $2${RST}"; PASS=$((PASS+1))
  else echo "  ${RED}${BLD}✗ $2${RST}  ${3:-}"; FAIL=$((FAIL+1)); fi
}

echo ""
echo "${BLD}═══ Gate 4B — CI/CD Security (zizmor) RED/GREEN Test ═══${RST}"
echo ""

if ! command -v zizmor >/dev/null 2>&1; then
  echo "  (zizmor yoxdur — atlanir: bash ci/install-scanners.sh zizmor)"
  SKIP=$((SKIP+1))
  echo "RESULT pass=${PASS} fail=${FAIL} skip=${SKIP}"
  exit 0
fi

# ── GREEN: Hardened pinned workflow ──────────────────────────────────────────
mkdir -p "${TMP}/green/.github/workflows"
cat > "${TMP}/green/.github/workflows/ci.yml" <<'YAML'
name: Clean CI
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
YAML
zizmor --offline --format sarif "${TMP}/green/.github/workflows/ci.yml" > "${TMP}/g.sarif" 2>/dev/null || true
set +e
python3 ci/severity_gate.py --report "${TMP}/g.sarif" --format sarif --scanner zizmor >/dev/null 2>&1
rc=$?; set -e
[ "$rc" -eq 0 ] && record PASS "hardened pinned workflow PASS (exit 0)" \
                || record FAIL "hardened pinned workflow PASS" "exit ${rc}"

# ── RED: Unpinned action + write-all permissions ─────────────────────────────
mkdir -p "${TMP}/red/.github/workflows"
cat > "${TMP}/red/.github/workflows/bad.yml" <<'YAML'
name: Vulnerable CI
on:
  pull_request_target: {}
permissions: write-all
jobs:
  pwn:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.title }}"
YAML
zizmor --offline --format sarif "${TMP}/red/.github/workflows/bad.yml" > "${TMP}/r.sarif" 2>/dev/null || true
set +e
python3 ci/severity_gate.py --report "${TMP}/r.sarif" --format sarif --scanner zizmor >/dev/null 2>&1
rc=$?; set -e
[ "$rc" -eq 1 ] && record PASS "vulnerable workflow BLOKLANDI (exit 1)" \
                || record FAIL "vulnerable workflow BLOKLANDI" "exit ${rc}"

echo ""
echo "  PASS: ${PASS}   FAIL: ${FAIL}   SKIP: ${SKIP}"
echo "RESULT pass=${PASS} fail=${FAIL} skip=${SKIP}"
[ "${FAIL}" -eq 0 ] && exit 0 || exit 1
