#!/usr/bin/env bash
# Entra OIDC smoke test for Agentic Sentry gateway.
#
# Prerequisites:
#   - Stack running with OIDC_PROVIDERS=azure, AZURE_TENANT_ID, AZURE_CLIENT_ID
#   - ENTRA_ACCESS_TOKEN set to a valid Entra access token for the gateway API
#
# Obtain a token (pick one):
#   Device code / Azure CLI (delegated, after app + group setup):
#     az login --tenant "$AZURE_TENANT_ID"
#     az account get-access-token --resource "api://$AZURE_CLIENT_ID" --query accessToken -o tsv
#   Auth code / device code from your MCP client app registration (see docs/entra-testing.md)
#
# Usage:
#   ENTRA_ACCESS_TOKEN=<jwt> ./scripts/smoke-entra.sh
#   SMOKE_ENTRA_OPA=1 ENTRA_ACCESS_TOKEN=<jwt> ./scripts/smoke-entra.sh   # also curl OPA with azure input
#
set -euo pipefail

GATEWAY_URL="${GATEWAY_URL:-http://127.0.0.1:8080}"
OPA_URL="${OPA_URL:-http://127.0.0.1:8181}"
TOKEN="${ENTRA_ACCESS_TOKEN:-}"

if [[ -z "$TOKEN" ]]; then
	cat >&2 <<'EOF'
smoke-entra: ENTRA_ACCESS_TOKEN is required.

Set a valid Entra access token for the gateway app, then re-run:
  export ENTRA_ACCESS_TOKEN=$(az account get-access-token --resource "api://<AZURE_CLIENT_ID>" --query accessToken -o tsv)
  ./scripts/smoke-entra.sh

Gateway must be started with OIDC_PROVIDERS=azure and AZURE_TENANT_ID / AZURE_CLIENT_ID set.
See docs/entra-testing.md for Phase A (no groups in token) and Phase B (group RBAC) checklists.
EOF
	exit 1
fi

INIT_BODY='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke-entra","version":"1"}}}'

echo "== Gateway health =="
curl -sf "${GATEWAY_URL}/health"
echo

echo "== Gateway 401 without token =="
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: application/json" \
	-d "$INIT_BODY" "${GATEWAY_URL}/mcp")
[[ "$code" == "401" ]] || { echo "expected HTTP 401 without Bearer, got $code"; exit 1; }

echo "== Gateway initialize with Entra Bearer =="
SESSION=$(curl -si -X POST -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
	-d "$INIT_BODY" "${GATEWAY_URL}/mcp" | tr -d '\r' | grep -i '^mcp-session-id:' | head -1 | cut -d' ' -f2-)
[[ -n "$SESSION" ]] || { echo "missing MCP-Session-Id after initialize"; exit 1; }

echo "== Gateway tools/call allowed but no backend (github) =="
NO_BACKEND=$(curl -sf -X POST -H "Authorization: Bearer ${TOKEN}" -H "MCP-Session-Id: ${SESSION}" \
	-H "Content-Type: application/json" \
	-d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"github.list_pull_requests","arguments":{}}}' \
	"${GATEWAY_URL}/mcp")
echo "$NO_BACKEND" | grep -q 'no backend configured' || {
	echo "expected no-backend error; got: $NO_BACKEND"
	exit 1
}

echo "== Gateway tools/call allowed and proxied (resource_discovery) =="
ALLOW_RPC=$(curl -sf -X POST -H "Authorization: Bearer ${TOKEN}" -H "MCP-Session-Id: ${SESSION}" \
	-H "Content-Type: application/json" \
	-d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"resource_discovery.search","arguments":{"query":"agent"}}}' \
	"${GATEWAY_URL}/mcp")
echo "$ALLOW_RPC" | grep -q '"result"' || {
	echo "expected proxied result; got: $ALLOW_RPC"
	exit 1
}

echo "== Gateway tools/call denied (github.create_pull_request) =="
DENY_RPC=$(curl -sf -X POST -H "Authorization: Bearer ${TOKEN}" -H "MCP-Session-Id: ${SESSION}" \
	-H "Content-Type: application/json" \
	-d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"github.create_pull_request","arguments":{}}}' \
	"${GATEWAY_URL}/mcp")
echo "$DENY_RPC" | grep -q '"error"' || { echo "expected rpc error for create_pull_request"; exit 1; }

if [[ "${SMOKE_ENTRA_OPA:-}" == "1" ]]; then
	echo "== OPA health =="
	curl -sf "${OPA_URL}/health" | head -c 200
	echo

	echo "== OPA azure provider input (Phase A — no groups, baseline only) =="
	ALLOW=$(curl -sf -X POST -H "Content-Type: application/json" -d '{
	  "input": {
	    "server_name": "github",
	    "tool_name": "list_pull_requests",
	    "arguments": {},
	    "provider": "azure",
	    "subject_id": "smoke-subject"
	  }
	}' "${OPA_URL}/v1/data/mcp/auth/decision")
	echo "$ALLOW" | grep -q '"allow":true' || { echo "expected baseline allow without groups"; exit 1; }

	echo "== OPA azure provider input (Phase B — groups present, empty policy sets fail closed) =="
	DENY=$(curl -sf -X POST -H "Content-Type: application/json" -d '{
	  "input": {
	    "server_name": "resource_discovery",
	    "tool_name": "search",
	    "arguments": {},
	    "provider": "azure",
	    "groups": ["00000000-0000-0000-0000-000000000001"]
	  }
	}' "${OPA_URL}/v1/data/mcp/auth/decision")
	echo "$DENY" | grep -q '"allow":false' || { echo "expected deny when groups present but reader_groups empty"; exit 1; }
fi

echo "== smoke-entra passed =="
