#!/usr/bin/env bash
# ponytail: one-shot sed for Garage S3 URL in OPA bundle config
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
[[ -f "${ROOT}/.env" ]] && set -a && source "${ROOT}/.env" && set +a
: "${GARAGE_S3_ENDPOINT:?Set GARAGE_S3_ENDPOINT in deploy/truenas/.env}"
: "${BUNDLE_BUCKET:?Set BUNDLE_BUCKET in deploy/truenas/.env}"
sed -e "s|GARAGE_S3_ENDPOINT|${GARAGE_S3_ENDPOINT}|g" \
    -e "s|BUNDLE_BUCKET|${BUNDLE_BUCKET}|g" \
    "${ROOT}/opa-config.yaml.template" > "${ROOT}/opa-config.rendered.yaml"
echo "Wrote ${ROOT}/opa-config.rendered.yaml"
