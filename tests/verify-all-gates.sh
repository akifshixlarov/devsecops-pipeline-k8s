#!/usr/bin/env bash
# ═════════════════════════════════════════════════════════════════════════════
# tests/verify-all-gates.sh — Phase 9 Master Verification Runner (WSL / Bash)
#
# Runs all local verification suites in deterministic order with per-suite
# timeouts, strict 4-state classification (PASS / FAIL / SKIPPED / MOCK),
# hidden-skip detection, tool version capture, and git hygiene checks.
#
# Usage:
#   bash tests/verify-all-gates.sh [--tier 0|1] [--strict]
#                                  [--manifest <tsv>] [--evidence-dir <dir>]
#
# Tiers:
#   --tier 0 : Offline only (no network, no cluster, no cloud)
#   --tier 1 : Local (default; may use local rule/DB caches, no cloud/DefectDojo/cluster)
# ═════════════════════════════════════════════════════════════════════════════
set -Eeuo pipefail

export PATH="${HOME}/.local/bin:${PATH}:${HOME}/.local/share/capstone-scanners-venv/bin"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

TIER=1
STRICT=0
MANIFEST_FILE=""
EVIDENCE_BASE=""

MANIFEST_IS_CUSTOM=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --tier)
      TIER="${2:?--tier requires 0 or 1}"
      shift 2
      ;;
    --strict)
      STRICT=1
      shift
      ;;
    --manifest)
      MANIFEST_FILE="${2:?--manifest requires a file path}"
      MANIFEST_IS_CUSTOM=1
      shift 2
      ;;
    --evidence-dir)
      EVIDENCE_BASE="${2:?--evidence-dir requires a directory}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ "${TIER}" != "0" ] && [ "${TIER}" != "1" ]; then
  echo "Invalid --tier '${TIER}' (must be 0 or 1)" >&2
  exit 2
fi

UTC_TS="$(date -u +%Y%m%dT%H%M%SZ)"
if [ -z "${EVIDENCE_BASE}" ]; then
  OUT_DIR="${REPO_ROOT}/evidence/verification/${UTC_TS}"
else
  OUT_DIR="${EVIDENCE_BASE}"
fi
LOG_DIR="${OUT_DIR}/logs"
mkdir -p "${LOG_DIR}"

COMMIT_HASH="$(git rev-parse --short HEAD 2>/dev/null || echo 'unknown')"

# ── 1. Hygiene snapshot (BEFORE) ─────────────────────────────────────────────
BEFORE_STATUS="$(git status --porcelain)"
BEFORE_STATUS_HASH="$(printf '%s' "${BEFORE_STATUS}" | sha256sum | awk '{print $1}')"
BEFORE_DIFF_HASH="$(git diff | sha256sum | awk '{print $1}')"

# ── 2. Capture tool versions ─────────────────────────────────────────────────
{
  echo "commit=${COMMIT_HASH}"
  echo "utc_timestamp=${UTC_TS}"
  echo "tier=${TIER}"
  for tool in python3 git docker semgrep trivy gitleaks hadolint cosign zizmor kubeconform; do
    if command -v "${tool}" >/dev/null 2>&1; then
      if [ "${tool}" = "cosign" ]; then
        ver="$("${tool}" version 2>&1 | grep -E 'GitVersion|v[0-9]' | head -n 1 | tr -d '\r' || echo 'installed')"
      else
        ver="$("${tool}" --version 2>&1 | grep -v '^$' | head -n 1 | tr -d '\r' || echo 'installed')"
      fi
      echo "${tool}=${ver:-installed}"
    else
      echo "${tool}=MISSING"
    fi
  done
} > "${OUT_DIR}/tool-versions.txt"

# ── 3. Suite manifest ────────────────────────────────────────────────────────
# Format: id|gate|proof_level|tier_min|req_tools|timeout_s|expect_mock|cmd
DEFAULT_MANIFEST="${OUT_DIR}/manifest.tsv"
if [ -z "${MANIFEST_FILE}" ]; then
  cat > "${DEFAULT_MANIFEST}" <<'EOF'
stage1a|Gate 7/7B (Pre-DAST & Trust Policy)|L1|0|python3,git|90|0|bash tests/red/run-stage1a-test.sh
stage1b|Policy Floor & Anti-Bypass|L1|0|python3,git|90|0|bash tests/red/run-stage1b-test.sh
stage2|Config Engine (Stage 2)|L1|0|python3|60|0|python3 tests/test_resolve_config.py
stage3|Gate 1/2 Runner (Stage 3)|L1|0|python3|60|1|python3 tests/test_stage3_scanning.py
stage4|Gate 8 Manifests & Hardening|L1|0|python3|60|0|python3 tests/test_stage4_manifests.py
stage5|Preflight Doctor (Stage 5)|L1|0|python3|90|1|python3 tests/test_stage5_preflight.py
stage6|Gate 1/2 Multi-Lang (Stage 6)|L1|1|python3,semgrep|180|0|python3 tests/test_stage6_multilang.py
stage8_unit|Gate 10 Runtime Policy & Correlation|L1|0|python3|60|0|python3 tests/test_stage8_runtime.py
gate1_sast_red|Gate 1 — SAST (Semgrep RED)|L1|0|semgrep,python3|60|0|bash tests/red/run-red-test.sh sast
gate3_precommit|Gate 3 (Pre-Commit Gitleaks)|L1|0|gitleaks,git|60|0|bash tests/red/run-precommit-test.sh
gate4_k8s|Gate 4 — IaC & Hardening|L1|0|trivy,python3|90|0|bash tests/red/run-k8s-test.sh
gate4b_zizmor|Gate 4B — CI/CD Security (zizmor)|L1|0|zizmor,python3|60|0|bash tests/red/run-cicd-security-test.sh
gate6_image|Gate 6A/6C — Image & Layer Secret|L1|0|hadolint,python3|60|0|bash tests/red/run-image-test.sh
gate7_dast|Gate 7 — DAST (ZAP Gate)|L1|0|python3|60|1|bash tests/red/run-dast-test.sh
gate7b_supply|Gate 7/7B — Supply Chain (Cosign)|L1|0|cosign,python3|60|0|bash tests/red/run-supply-chain-test.sh
structure|Repo Structure Check|L0|0|git|30|0|bash tests/verify-structure.sh
phase4_files|Phase 4 File Check|L0|0|git|30|0|bash tests/check-phase4.sh
EOF
  MANIFEST_FILE="${DEFAULT_MANIFEST}"
fi

# ── 4. Execute suites deterministically ──────────────────────────────────────
RAW_RESULTS="${OUT_DIR}/raw-results.tsv"
: > "${RAW_RESULTS}"

while IFS='|' read -r sid gate plevel tier_min req_tools timeout_s expect_mock cmd <&3; do
  [ -z "${sid}" ] && continue
  case "${sid}" in \#*) continue ;; esac

  log_file="${LOG_DIR}/${sid}.log"
  state=""
  reason=""
  rc=0
  dur_s=0
  pass_cnt=0
  fail_cnt=0
  skip_cnt=0

  # Check tier eligibility
  if [ "${TIER}" -lt "${tier_min}" ]; then
    state="SKIPPED"
    reason="Skipped under --tier ${TIER} (requires tier >= ${tier_min})"
    printf 'SKIPPED under --tier %s\n' "${TIER}" > "${log_file}"
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
      "${sid}" "${gate}" "${plevel}" "${state}" "${rc}" "${dur_s}" \
      "${pass_cnt}" "${fail_cnt}" "${skip_cnt}" "${reason}" >> "${RAW_RESULTS}"
    continue
  fi

  # Check required tools before running
  missing_tools=""
  if [ -n "${req_tools}" ] && [ "${req_tools}" != "-" ]; then
    IFS=',' read -ra tool_arr <<< "${req_tools}"
    for t in "${tool_arr[@]}"; do
      if ! command -v "${t}" >/dev/null 2>&1; then
        missing_tools="${missing_tools:+${missing_tools}, }${t}"
      fi
    done
  fi

  if [ -n "${missing_tools}" ]; then
    state="SKIPPED"
    reason="Missing required tool(s): ${missing_tools}"
    printf 'SKIPPED: %s\n' "${reason}" > "${log_file}"
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
      "${sid}" "${gate}" "${plevel}" "${state}" "127" "${dur_s}" \
      "${pass_cnt}" "${fail_cnt}" "${skip_cnt}" "${reason}" >> "${RAW_RESULTS}"
    continue
  fi

  # Execute with timeout and real exit code capture
  t0="$(date +%s)"
  rc=0
  timeout "${timeout_s}" bash -c "${cmd}" </dev/null >"${log_file}" 2>&1 || rc=$?
  t1="$(date +%s)"
  dur_s="$((t1 - t0))"

  # Parse RESULT pass=N fail=N skip=N if present
  if grep -qE '^RESULT pass=[0-9]+ fail=[0-9]+ skip=[0-9]+' "${log_file}"; then
    rline="$(grep -E '^RESULT pass=[0-9]+ fail=[0-9]+ skip=[0-9]+' "${log_file}" | tail -n 1)"
    pass_cnt="$(printf '%s' "${rline}" | sed -E 's/.*pass=([0-9]+).*/\1/')"
    fail_cnt="$(printf '%s' "${rline}" | sed -E 's/.*fail=([0-9]+).*/\1/')"
    skip_cnt="$(printf '%s' "${rline}" | sed -E 's/.*skip=([0-9]+).*/\1/')"
  elif grep -qE '^Ran [0-9]+ tests? in ' "${log_file}"; then
    pass_cnt="$(grep -E '^Ran [0-9]+ tests? in ' "${log_file}" | tail -n 1 | sed -E 's/^Ran ([0-9]+) tests?.*/\1/')"
    if [ "${rc}" -ne 0 ]; then
      fail_cnt=1
      pass_cnt=0
    fi
  fi

  # Detect hidden skips even if exit code was 0
  hidden_skip=0
  if [ "${skip_cnt}" -gt 0 ]; then
    hidden_skip=1
  elif grep -qiE '(atlanir|atlandı|atlanır|skipped)' "${log_file}"; then
    hidden_skip=1
    if [ "${skip_cnt}" -eq 0 ]; then
      skip_cnt=1
    fi
  fi

  if [ "${rc}" -eq 124 ]; then
    state="FAIL"
    reason="Timed out after ${timeout_s}s"
  elif [ "${rc}" -ne 0 ] || [ "${fail_cnt}" -gt 0 ]; then
    state="FAIL"
    reason="Exited with code ${rc} (fail=${fail_cnt})"
  elif [ "${expect_mock}" -eq 1 ]; then
    state="MOCK"
    reason="Verified using mock/stub scanner reports or offline cloud stubs"
  elif [ "${hidden_skip}" -eq 1 ]; then
    state="SKIPPED"
    reason="Partial run: ${skip_cnt} sub-check(s) skipped (e.g. missing optional binary/env)"
  else
    state="PASS"
    reason="All checks passed"
  fi

  printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
    "${sid}" "${gate}" "${plevel}" "${state}" "${rc}" "${dur_s}" \
    "${pass_cnt}" "${fail_cnt}" "${skip_cnt}" "${reason}" >> "${RAW_RESULTS}"
done 3< "${MANIFEST_FILE}"

# ── 5. Hygiene snapshot (AFTER) ──────────────────────────────────────────────
AFTER_STATUS="$(git status --porcelain)"
AFTER_STATUS_HASH="$(printf '%s' "${AFTER_STATUS}" | sha256sum | awk '{print $1}')"
AFTER_DIFF_HASH="$(git diff | sha256sum | awk '{print $1}')"

HYGIENE="PASS"
if [ "${BEFORE_STATUS_HASH}" != "${AFTER_STATUS_HASH}" ] || [ "${BEFORE_DIFF_HASH}" != "${AFTER_DIFF_HASH}" ]; then
  HYGIENE="FAIL"
fi

{
  echo "hygiene=${HYGIENE}"
  echo "before_status_sha256=${BEFORE_STATUS_HASH}"
  echo "after_status_sha256=${AFTER_STATUS_HASH}"
  echo "before_diff_sha256=${BEFORE_DIFF_HASH}"
  echo "after_diff_sha256=${AFTER_DIFF_HASH}"
} > "${OUT_DIR}/hygiene.txt"

# ── 6. Generate results.json and summary.md ──────────────────────────────────
python3 - <<PY
import json, pathlib

out_dir = pathlib.Path("${OUT_DIR}")
raw_lines = pathlib.Path("${RAW_RESULTS}").read_text(encoding="utf-8").splitlines()
suites = []
counts = {"PASS": 0, "FAIL": 0, "SKIPPED": 0, "MOCK": 0}
for line in raw_lines:
    if not line.strip():
        continue
    sid, gate, plevel, state, rc, dur, p, f, s, reason = line.split("|", 9)
    counts[state] = counts.get(state, 0) + 1
    suites.append({
        "id": sid,
        "gate": gate,
        "proof_level": plevel,
        "state": state,
        "exit_code": int(rc),
        "duration_s": int(dur),
        "pass": int(p),
        "fail": int(f),
        "skip": int(s),
        "reason": reason,
        "log": f"logs/{sid}.log",
    })

payload = {
    "commit": "${COMMIT_HASH}",
    "utc_timestamp": "${UTC_TS}",
    "tier": int("${TIER}"),
    "strict": bool(int("${STRICT}")),
    "hygiene": {
        "status": "${HYGIENE}",
        "before_status_sha256": "${BEFORE_STATUS_HASH}",
        "after_status_sha256": "${AFTER_STATUS_HASH}",
        "before_diff_sha256": "${BEFORE_DIFF_HASH}",
        "after_diff_sha256": "${AFTER_DIFF_HASH}",
    },
    "totals": counts,
    "suites": suites,
}
(out_dir / "results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

md = [
    f"# Verification Summary ({payload['utc_timestamp']})",
    "",
    f"- **Commit:** \`{payload['commit']}\`",
    f"- **Tier:** \`{payload['tier']}\` | **Strict:** \`{payload['strict']}\`",
    f"- **Hygiene:** **{payload['hygiene']['status']}**",
    f"- **Totals:** PASS={counts['PASS']}, FAIL={counts['FAIL']}, SKIPPED={counts['SKIPPED']}, MOCK={counts['MOCK']}",
    "",
    "| Suite | Gate | Proof | State | Exit | Duration | Detail |",
    "|---|---|---|---|---:|---:|---|",
]
for s in suites:
    md.append(
        f"| \`{s['id']}\` | {s['gate']} | {s['proof_level']} | **{s['state']}** | {s['exit_code']} | {s['duration_s']}s | {s['reason']} |"
    )
(out_dir / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
PY

if [ "${MANIFEST_IS_CUSTOM}" -eq 0 ] && [ -f "${REPO_ROOT}/tests/generate_proof_matrix.py" ]; then
  python3 "${REPO_ROOT}/tests/generate_proof_matrix.py" \
    --results "${OUT_DIR}/results.json" \
    --versions "${OUT_DIR}/tool-versions.txt" \
    --output "${REPO_ROOT}/docs/red-green-proof-matrix.md"
fi

# ── 7. Terminal Audit Summary ────────────────────────────────────────────────
echo ""
echo "═══════════════════════════════════════════════════════════════════════════"
echo " PHASE 9 VERIFICATION AUDIT SUMMARY (Tier ${TIER}, Commit ${COMMIT_HASH})"
echo "═══════════════════════════════════════════════════════════════════════════"
cat "${OUT_DIR}/summary.md"
echo "───────────────────────────────────────────────────────────────────────────"
echo "Evidence directory : ${OUT_DIR}"
echo "Git hygiene        : ${HYGIENE} (status_sha256: ${BEFORE_STATUS_HASH} -> ${AFTER_STATUS_HASH})"
echo "                   : (diff_sha256:   ${BEFORE_DIFF_HASH} -> ${AFTER_DIFF_HASH})"

FAIL_TOTAL="$(grep -c '|FAIL|' "${RAW_RESULTS}" || true)"
SKIP_TOTAL="$(grep -c '|SKIPPED|' "${RAW_RESULTS}" || true)"

if [ "${SKIP_TOTAL}" -gt 0 ]; then
  echo ""
  echo "⚠️  WARNING: Coverage is PARTIAL (${SKIP_TOTAL} suite(s) SKIPPED). See reasons above."
fi

if [ "${HYGIENE}" != "PASS" ]; then
  echo "❌ HYGIENE FAILURE: Repository working tree changed during verification!" >&2
  exit 1
fi

if [ "${FAIL_TOTAL}" -gt 0 ]; then
  echo "❌ VERIFICATION FAILED: ${FAIL_TOTAL} suite(s) reported FAIL." >&2
  exit 1
fi

if [ "${STRICT}" -eq 1 ] && [ "${SKIP_TOTAL}" -gt 0 ]; then
  echo "❌ STRICT MODE FAILURE: ${SKIP_TOTAL} suite(s) reported SKIPPED." >&2
  exit 1
fi

exit 0
