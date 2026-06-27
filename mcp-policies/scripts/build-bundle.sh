#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OPA_VERSION="${OPA_VERSION:-v1.17.1}"
OUTPUT="${1:-bundle.tar.gz}"

if ! command -v opa >/dev/null 2>&1; then
  echo "opa not found; install ${OPA_VERSION} or set PATH" >&2
  exit 1
fi

opa fmt -w policies/
opa check --strict policies/
opa test policies/ tests/ -v

# Tenant-data overlay: durable group GUIDs live in an OPA bundle data document
# (data.mcp.auth.config.group_rbac), not committed to git. Include the overlay
# dir only when it holds a real data.json/data.yaml so the CI path stays
# GUID-free (policy-only build) when no operator has populated it.
# ponytail: auto-detects ./tenant-data; override with TENANT_DATA_DIR. The
# overlay path drops -b and loads dirs together because mixing bundle mode (-b)
# with a second root trips OPA's "overlapped roots" merge check.
TENANT_DATA_DIR="${TENANT_DATA_DIR:-tenant-data}"
if [[ -d "$TENANT_DATA_DIR" ]] && find "$TENANT_DATA_DIR" \( -name data.json -o -name data.yaml \) -print -quit | grep -q .; then
  echo "Including tenant-data overlay from $TENANT_DATA_DIR"
  opa build policies/ "$TENANT_DATA_DIR" -o "$OUTPUT" --entrypoint mcp/auth/decision
else
  opa build -b policies/ -o "$OUTPUT" --entrypoint mcp/auth/decision
fi
echo "Built $OUTPUT"
