#!/usr/bin/env bash
# ═════════════════════════════════════════════════════════════════════════════
# bootstrap.sh — Turnkey Enterprise Onboarding Helper (Stage 7)
#
# Initializes local developer and pipeline workspace:
#   1. Copies pipeline.config.example.yaml -> pipeline.config.yaml (if not present)
#   2. Initializes security/cosign/trust-policy.env from Git remote
#   3. Installs local Git pre-commit hooks (.githooks/pre-commit)
#   4. Executes local preflight verification (make doctor)
# ═════════════════════════════════════════════════════════════════════════════
set -Eeuo pipefail

GRN=$'\033[32m'; RED=$'\033[31m'; YLW=$'\033[33m'; BLD=$'\033[1m'; RST=$'\033[0m'

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

echo "${BLD}════════════════════════════════════════════════════════════════${RST}"
echo "${BLD}  DevSecOps Pipeline — Enterprise Product Bootstrap (make init)${RST}"
echo "${BLD}════════════════════════════════════════════════════════════════${RST}"
echo ""

# 1. Central Configuration Setup
echo "${BLD}[1/5] Central Configuration Engine...${RST}"
if [ ! -f "pipeline.config.yaml" ]; then
  if [ -f "pipeline.config.example.yaml" ]; then
    cp pipeline.config.example.yaml pipeline.config.yaml
    echo "  ${GRN}✓ Copied pipeline.config.example.yaml -> pipeline.config.yaml${RST}"
  else
    echo "  ${RED}✗ pipeline.config.example.yaml not found!${RST}" >&2
    exit 1
  fi
else
  echo "  ${GRN}✓ pipeline.config.yaml already exists.${RST}"
fi

# 2. Cosign OIDC Trust Policy Initialization
echo ""
echo "${BLD}[2/5] Cosign OIDC Trust Policy...${RST}"
if [ -f "ci/init-trust-policy.sh" ]; then
  set +e
  bash ci/init-trust-policy.sh --write
  TRUST_RC=$?
  set -e
  if [ "${TRUST_RC}" -eq 0 ]; then
    echo "  ${GRN}✓ Trust policy synchronized with Git remote.${RST}"
  else
    echo "  ${YLW}⚠ Git remote not detected. Using existing trust policy template.${RST}"
  fi
fi

# 3. Pre-commit Security Hooks Setup
echo ""
echo "${BLD}[3/5] Installing Pre-commit Security Hooks...${RST}"
if [ -f "ci/setup-hooks.sh" ]; then
  bash ci/setup-hooks.sh
else
  git config core.hooksPath .githooks
  chmod +x .githooks/pre-commit 2>/dev/null || true
  echo "  ${GRN}✓ core.hooksPath set to .githooks${RST}"
fi

# 4. Multi-Language Dependabot Synchronization
echo ""
echo "${BLD}[4/5] Multi-Language Dependabot Synchronization...${RST}"
if [ -f "ci/sync-dependabot.py" ]; then
  python3 ci/sync-dependabot.py --config pipeline.config.yaml --dependabot .github/dependabot.yml
  echo "  ${GRN}✓ Synchronized .github/dependabot.yml for configured services${RST}"
fi

# 5. Verification Check
echo ""
echo "${BLD}[5/5] Running Initial Preflight Verification...${RST}"
if [ -f "ci/preflight.sh" ]; then
  bash ci/preflight.sh --mode local || true
fi

echo ""
echo "${GRN}${BLD}════════════════════════════════════════════════════════════════${RST}"
echo "${GRN}${BLD}  Enterprise Bootstrap Complete!${RST}"
echo "${GRN}${BLD}════════════════════════════════════════════════════════════════${RST}"
echo "Next Steps:"
echo "  1. Drop your application into 'application/' and customize 'pipeline.config.yaml'"
echo "  2. Run 'make resolve' to test configuration resolution"
echo "  3. Run 'make doctor' to verify all toolchains and policy rules"
echo ""
