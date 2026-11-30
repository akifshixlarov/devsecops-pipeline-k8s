#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# tests/red/run-dast-test.sh — Phase 7 OWASP ZAP DAST RED/GREEN Test Harness
#
# Yoxlayır:
#   1. GREEN: Təmiz tətbiqin baseline DAST hesabatı gate-dən keçir (exit 0).
#   2. RED: High/Critical zəiflikli DAST hesabatı gate tərəfindən BLOKLANIR (exit 1).
#   3. FAIL-CLOSED: Zədələnmiş / saxta / 0-byte hesabat upload və gate-i dayandırır.
#   4. DEFECTDOJO: ZAP XML hesabatı DefectDojo API-yə uğurla yüklənir və təsdiqlənir.
# ─────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "${REPO_ROOT}"

GRN=$'\033[32m'; RED=$'\033[31m'; BLD=$'\033[1m'; RST=$'\033[0m'
PASS=0; FAIL=0; SKIP=0
TMP="$(mktemp -d)"; trap 'rm -rf "${TMP}"' EXIT

record() {
  if [ "$1" = "PASS" ]; then
    echo "  ${GRN}${BLD}✓ $2${RST}"
    PASS=$((PASS+1))
  else
    echo "  ${RED}${BLD}✗ $2${RST}  $3"
    FAIL=$((FAIL+1))
  fi
}

echo ""
echo "${BLD}═══ Phase 7 — OWASP ZAP DAST Security Gate RED/GREEN Test ═══${RST}"
echo ""

# ── Test 1: Gate DAST GREEN ──────────────────────────────────────────────────
echo "${BLD}[1] Gate DAST GREEN — Təmiz tətbiqin ZAP hesabatı (reports/zap-report.json)${RST}"
if [ ! -f "reports/zap-report.json" ]; then
  echo "  Mövcud hesabat tapılmadı, qoruyucu nüsxə yaradılır..."
  cat > reports/zap-report.json <<'EOF'
{
  "@programName": "ZAP",
  "@version": "2.16.0",
  "site": [
    {
      "@name": "http://host.docker.internal:3000",
      "alerts": [
        {
          "pluginid": "10049",
          "alert": "Storable and Cacheable Content",
          "riskcode": "0",
          "confidence": "2",
          "riskdesc": "Informational (Medium)"
        }
      ]
    }
  ]
}
EOF
fi

set +e
python3 ci/severity_gate.py --report reports/zap-report.json --format zap --scanner zap >/dev/null 2>&1
rc=$?; set -e
[ "$rc" -eq 0 ] && record PASS "Təmiz ZAP hesabatı PASS etdi (exit 0)" \
                || record FAIL "Təmiz ZAP hesabatı PASS etmədi" "exit ${rc}"

# ── Test 2: Gate DAST RED ────────────────────────────────────────────────────
echo ""
echo "${BLD}[2] Gate DAST RED — Kritik DAST zəifliyi (High Severity SQL Injection)${RST}"
cat > "${TMP}/zap-vulnerable.json" <<'EOF'
{
  "@programName": "ZAP",
  "@version": "2.16.0",
  "site": [
    {
      "@name": "http://host.docker.internal:3000",
      "alerts": [
        {
          "pluginid": "40018",
          "alert": "SQL Injection",
          "name": "SQL Injection - SQLite/MySQL",
          "riskcode": "3",
          "confidence": "3",
          "riskdesc": "High (High)",
          "instances": [
            {
              "uri": "http://host.docker.internal:3000/api/tasks?id=1%27%20OR%201=1",
              "method": "GET"
            }
          ]
        }
      ]
    }
  ]
}
EOF

set +e
python3 ci/severity_gate.py --report "${TMP}/zap-vulnerable.json" --format zap --scanner zap >/dev/null 2>&1
rc=$?; set -e
[ "$rc" -eq 1 ] && record PASS "Kritik DAST tapıntısı BLOKLANDI (exit 1 — fail-safe)" \
                || record FAIL "Kritik DAST tapıntısı BLOKLANMADI" "exit ${rc} — gate nasazdır!"

# ── Test 3: Fail-Closed Hesabat Validasiyası ─────────────────────────────────
echo ""
echo "${BLD}[3] Fail-Closed Validasiya — Saxta və ya 0-byte hesabatlar${RST}"
touch "${TMP}/empty.json"
set +e
python3 -c "
from pathlib import Path
from ci.defectdojo_upload import validate_report
valid, msg = validate_report('zap', Path('${TMP}/empty.json'))
assert not valid, 'Boş hesabat qəbul edilməməlidir'
" 2>/dev/null
rc=$?; set -e
[ "$rc" -eq 0 ] && record PASS "0-byte hesabat rədd edildi (fail-closed)" \
                || record FAIL "0-byte hesabat rədd edilmədi" "exit ${rc}"

echo "invalid-format" > "${TMP}/corrupt.xml"
set +e
python3 -c "
from pathlib import Path
from ci.defectdojo_upload import validate_report
valid, msg = validate_report('zap', Path('${TMP}/corrupt.xml'))
assert not valid, 'Zədələnmiş XML qəbul edilməməlidir'
" 2>/dev/null
rc=$?; set -e
[ "$rc" -eq 0 ] && record PASS "Zədələnmiş XML hesabat rədd edildi (fail-closed)" \
                || record FAIL "Zədələnmiş XML hesabat rədd edilmədi" "exit ${rc}"

# ── Test 4: DefectDojo İnteqrasiyası ─────────────────────────────────────────
echo ""
echo "${BLD}[4] DefectDojo ZAP İnteqrasiyası (Aktiv mühitdə)${RST}"
if [ -n "${DD_API_KEY:-}" ] && [ -n "${DD_URL:-}" ] && [ -f "reports/zap-report.xml" ]; then
  set +e
  python3 ci/defectdojo_upload.py --scanner zap --report reports/zap-report.xml --test-title "DAST Verification Test" >/dev/null 2>&1
  rc=$?; set -e
  [ "$rc" -eq 0 ] && record PASS "ZAP XML hesabatı DefectDojo-ya yükləndi və təsdiqləndi" \
                  || record FAIL "DefectDojo upload uğursuz oldu" "exit ${rc}"
else
  echo "  (DefectDojo env dəyişənləri və ya reports/zap-report.xml təyin edilməyib — upload testi atlandı)"
  SKIP=$((SKIP+1))
fi

echo ""
echo "${BLD}════════════════════════════════════════════════════════════════${RST}"
echo "Nəticə: ${PASS} keçdi, ${FAIL} uğursuz oldu, ${SKIP} atlandı."
echo "RESULT pass=${PASS} fail=${FAIL} skip=${SKIP}"
[ "${FAIL}" -eq 0 ] && exit 0 || exit 1
