#!/usr/bin/env bash
# ═════════════════════════════════════════════════════════════════════════════
# tests/test_verify_all_gates.sh — Negative Controls for tests/verify-all-gates.sh
#
# Proves the master verification runner cannot lie:
#   1. A deliberately failing dummy suite -> runner reports FAIL and exits != 0
#   2. A dummy suite printing "skipped" and exiting 0 -> runner reports SKIPPED
#   3. A suite requiring a missing tool -> runner reports SKIPPED (and != 0 under --strict)
#   4. A suite leaving a stray untracked file -> runner hygiene check fails (!= 0)
# ═════════════════════════════════════════════════════════════════════════════
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

TMP="$(mktemp -d)"
STRAY_FILE="${REPO_ROOT}/.verify_runner_negative_control_stray.tmp"
cleanup() {
  rm -f "${STRAY_FILE}"
  rm -rf "${TMP}"
}
trap cleanup EXIT

PASS=0; FAIL=0
ok()   { echo "  ✓ $1"; PASS=$((PASS+1)); }
bad()  { echo "  ✗ $1 ($2)"; FAIL=$((FAIL+1)); }

echo ""
echo "═══ Negative Controls for tests/verify-all-gates.sh ═══"

# 1. Deliberately failing dummy suite
cat > "${TMP}/m1.tsv" <<'EOF'
dummy_fail|Dummy Gate|L0|0|bash|10|0|false
EOF
set +e
bash tests/verify-all-gates.sh --manifest "${TMP}/m1.tsv" --evidence-dir "${TMP}/ev1" >/dev/null 2>&1
rc=$?; set -e
if [ "${rc}" -ne 0 ] && grep -q '"state": "FAIL"' "${TMP}/ev1/results.json"; then
  ok "1. Failing dummy suite -> FAIL & non-zero exit (${rc})"
else
  bad "1. Failing dummy suite" "rc=${rc}"
fi

# 2. Hidden skip (prints "skipped" and exits 0) -> must be SKIPPED, not PASS
cat > "${TMP}/m2.tsv" <<'EOF'
dummy_hidden_skip|Dummy Gate|L0|0|bash|10|0|echo "some check skipped"
EOF
set +e
bash tests/verify-all-gates.sh --manifest "${TMP}/m2.tsv" --evidence-dir "${TMP}/ev2" >/dev/null 2>&1
rc=$?; set -e
if [ "${rc}" -eq 0 ] && grep -q '"state": "SKIPPED"' "${TMP}/ev2/results.json" && ! grep -q '"state": "PASS"' "${TMP}/ev2/results.json"; then
  ok "2. Hidden skip (exit 0 + 'skipped' text) -> reported SKIPPED, not PASS"
else
  bad "2. Hidden skip detection" "rc=${rc}"
fi

# 3. Missing required tool -> reported SKIPPED, and non-zero with --strict
cat > "${TMP}/m3.tsv" <<'EOF'
dummy_missing_tool|Dummy Gate|L0|0|nonexistent_scanner_xyz_999|10|0|true
EOF
set +e
bash tests/verify-all-gates.sh --manifest "${TMP}/m3.tsv" --evidence-dir "${TMP}/ev3" --strict >/dev/null 2>&1
rc=$?; set -e
if [ "${rc}" -ne 0 ] && grep -q '"state": "SKIPPED"' "${TMP}/ev3/results.json"; then
  ok "3. Missing tool -> reported SKIPPED & --strict exits non-zero (${rc})"
else
  bad "3. Missing tool handling" "rc=${rc}"
fi

# 4. Stray file left behind -> hygiene check catches it and exits non-zero
cat > "${TMP}/m4.tsv" <<EOF
dummy_stray|Dummy Gate|L0|0|bash|10|0|touch "${STRAY_FILE}"
EOF
set +e
bash tests/verify-all-gates.sh --manifest "${TMP}/m4.tsv" --evidence-dir "${TMP}/ev4" >/dev/null 2>&1
rc=$?; set -e
rm -f "${STRAY_FILE}"
if [ "${rc}" -ne 0 ] && grep -q 'hygiene=FAIL' "${TMP}/ev4/hygiene.txt"; then
  ok "4. Stray file left behind -> hygiene check FAIL & non-zero exit (${rc})"
else
  bad "4. Stray file hygiene check" "rc=${rc}"
fi

echo ""
echo "Negative Controls: ${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ] && exit 0 || exit 1
