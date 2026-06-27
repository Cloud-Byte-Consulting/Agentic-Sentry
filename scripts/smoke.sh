#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OPA_URL="${OPA_URL:-http://127.0.0.1:8181}"
GATEWAY_URL="${GATEWAY_URL:-http://127.0.0.1:8080}"
TOKEN="${GATEWAY_API_TOKEN:-dev-token-change-me}"

echo "== OPA health =="
curl -sf "${OPA_URL}/health" | head -c 200
echo

echo "== OPA deny create_pull_request =="
DENY=$(curl -sf -X POST -H "Content-Type: application/json" -d '{
  "input": {"server_name": "github", "tool_name": "create_pull_request", "arguments": {}}
}' "${OPA_URL}/v1/data/mcp/auth/decision")
echo "$DENY" | grep -q '"allow":false' || { echo "expected deny"; exit 1; }

echo "== OPA allow list_pull_requests =="
ALLOW=$(curl -sf -X POST -H "Content-Type: application/json" -d '{
  "input": {"server_name": "github", "tool_name": "list_pull_requests", "arguments": {}}
}' "${OPA_URL}/v1/data/mcp/auth/decision")
echo "$ALLOW" | grep -q '"allow":true' || { echo "expected allow"; exit 1; }

echo "== Gateway health =="
curl -sf "${GATEWAY_URL}/health"

mcp_session_id() {
  tr -d '\r' | grep -i '^mcp-session-id:' | head -1 | cut -d' ' -f2-
}

echo "== Gateway tools/call denied =="
SESSION=$(curl -si -X POST -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' \
  "${GATEWAY_URL}/mcp" | mcp_session_id)
[[ -n "$SESSION" ]] || { echo "missing session id"; exit 1; }

DENY_RPC=$(curl -sf -X POST -H "Authorization: Bearer ${TOKEN}" -H "MCP-Session-Id: ${SESSION}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"github.create_pull_request","arguments":{}}}' \
  "${GATEWAY_URL}/mcp")
echo "$DENY_RPC" | grep -q '"error"' || { echo "expected rpc error"; exit 1; }

echo "== Gateway tools/call allowed but no backend (github) =="
NO_BACKEND=$(curl -sf -X POST -H "Authorization: Bearer ${TOKEN}" -H "MCP-Session-Id: ${SESSION}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"github.list_pull_requests","arguments":{}}}' \
  "${GATEWAY_URL}/mcp")
echo "$NO_BACKEND" | grep -q 'no backend configured' || { echo "expected no-backend error: $NO_BACKEND"; exit 1; }

echo "== Gateway tools/call allowed and proxied (resource_discovery) =="
ALLOW_RPC=$(curl -sf -X POST -H "Authorization: Bearer ${TOKEN}" -H "MCP-Session-Id: ${SESSION}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"resource_discovery.search","arguments":{"query":"agent"}}}' \
  "${GATEWAY_URL}/mcp")
echo "$ALLOW_RPC" | grep -q '"result"' || { echo "expected proxied result: $ALLOW_RPC"; exit 1; }

echo "== Discovery health =="
curl -sf "${DISCOVERY_URL:-http://127.0.0.1:3009}/healthz"

echo "== OPA allow resource_discovery.search =="
ARD_ALLOW=$(curl -sf -X POST -H "Content-Type: application/json" -d '{
  "input": {"server_name": "resource_discovery", "tool_name": "search", "arguments": {}}
}' "${OPA_URL}/v1/data/mcp/auth/decision")
echo "$ARD_ALLOW" | grep -q '"allow":true' || { echo "expected ARD search allow"; exit 1; }

echo "== smoke passed =="
