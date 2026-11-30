#!/usr/bin/env bash
# ci/providers/azure/registry-push-quarantine.sh — ACR quarantine login & push hook.
set -Eeuo pipefail

fail() { printf '::error::%s\n' "$*" >&2; exit 1; }

: "${ACR_NAME:?ACR_NAME təyin edilməyib}"
: "${IMAGE_REPO:?IMAGE_REPO təyin edilməyib}"
: "${IMAGE_TAG:?IMAGE_TAG təyin edilməyib}"

LOGIN_SERVER="${ACR_NAME}.azurecr.io"
QUARANTINE_TARGET="${LOGIN_SERVER}/${IMAGE_REPO}-quarantine:${IMAGE_TAG}"

az acr login --name "${ACR_NAME}" --output none \
  || fail "az acr login uğursuz — ACR_NAME və AcrPush rolunu yoxlayın."

if [ -n "${LOCAL_IMAGE:-}" ]; then
  docker tag "${LOCAL_IMAGE}" "${QUARANTINE_TARGET}"
  docker push "${QUARANTINE_TARGET}"
  DIGEST="$(docker inspect --format='{{index .RepoDigests 0}}' "${QUARANTINE_TARGET}" | awk -F@ '{print $2}')"
  [ -n "${DIGEST}" ] || fail "Quarantine digest alınmadı: ${QUARANTINE_TARGET}"
  printf '%s@%s\n' "${LOGIN_SERVER}/${IMAGE_REPO}-quarantine" "${DIGEST}"
else
  echo "ACR login uğurlu: ${QUARANTINE_TARGET} (buildx push üçün hazırdır)."
fi
