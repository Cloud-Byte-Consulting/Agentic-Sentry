# Securing Agents with Open Policy Agent (OPA) 🛡️👮

You can use **Open Policy Agent (OPA)** to enforce deterministic, fine-grained access control on what tools an agent is allowed to execute. By intercepting MCP (Model Context Protocol) tool requests and routing them through OPA before execution, you can guarantee that agents only perform safe, non-mutating operations.

---

## 1. Architectural Flow

The Agentic Sentry gateway validates every `tools/call` against OPA before forwarding to the target MCP server.

```mermaid
sequenceDiagram
    autonumber
    participant Agent as AI Agent / Client
    participant Gateway as Agentic Sentry Gateway
    participant OPA as Open Policy Agent
    participant Backend as Target MCP Server (ARD GitHub etc)

    Agent->>Gateway: tools/call with Bearer JWT or token
    Gateway->>Gateway: Validate auth extract groups when JWT
    Gateway->>OPA: POST /v1/data/mcp/auth/decision
    Note over OPA: Evaluates Rego rules and group RBAC
    alt Policy Allows
        OPA-->>Gateway: result allow true
        Gateway->>Backend: Forward tools/call v2
        Backend-->>Gateway: Output
        Gateway-->>Agent: Success
    else Policy Denies
        OPA-->>Gateway: result allow false
        Gateway-->>Agent: Tool execution denied by OPA policy
    end
```

---

## 2. Defining Policies in Rego

OPA uses a declarative query language called **Rego**. The canonical policy lives in [`mcp-policies/policies/mcp_auth.rego`](../mcp-policies/policies/mcp_auth.rego).

```rego
package mcp.auth

default allow = false
default reason = "Unauthorized tool execution"

read_only_prefixes := ["get_", "list_", "search_", "read_", "view_"]

allow if {
    some prefix in read_only_prefixes
    startswith(input.tool_name, prefix)
}

allow if {
    mutating_verbs := ["create", "delete", "update", "merge", "write", "push", "post", "patch"]
    not contains_any_verb(input.tool_name, mutating_verbs)
    safe_tools := {
        "github": ["get_repo", "get_issue", "list_pull_requests"],
        "weather": ["get_forecast"]
    }
    safe_tools[input.server_name][_] == input.tool_name
}

allow if {
    input.server_name == "sqlite"
    input.tool_name == "execute_query"
    sql := lower(input.arguments.sql)
    startswith(sql, "select")
    not contains(sql, "insert")
    not contains(sql, "update")
    not contains(sql, "delete")
    not contains(sql, "drop")
    not contains(sql, "alter")
    not contains(sql, "create")
}

contains_any_verb(str, list) if {
    some verb in list
    contains(str, verb)
}

decision := {
    "allow": allow,
    "reason": reason
}
```

Input schema:

| Field | Type | Source | Description |
|-------|------|--------|-------------|
| `server_name` | string | MCP tool name | Server segment (e.g. `github`, `ard`) |
| `tool_name` | string | MCP tool name | Bare tool name (no server prefix) |
| `arguments` | object | MCP request | Tool arguments |
| `subject_id` | string | JWT `sub` | Present when client sends a valid JWT |
| `subject_email` | string | JWT `email` / `preferred_username` / `upn` | Present when available in token |
| `provider` | string | Gateway | Matched IdP: `azure`, `google`, `aws`, `okta`, `generic` |
| `groups` | array of strings | JWT group claims | Security group object IDs or names; omitted for static-token auth |

**Three-tier group RBAC:** When `groups` is non-empty, OPA applies additional rules:

| Tier | Rego set | Mutating tools | ARD reads |
|------|----------|----------------|-----------|
| Readers | `reader_groups` | Denied | Allowed |
| Operators | `operator_groups` | Only tools in `operator_allowed_tools[server_name]` | Allowed |
| Admins (`agent-admins`) | `admin_groups` | All mutating tools | Allowed |

Baseline prefix/safe-tool rules still apply when `groups` is omitted (dev static token).

**Do not hardcode group GUIDs in rego.** The policy reads tier membership from OPA **data** at `data.mcp.auth.config.group_rbac` — `mcp_auth.rego` resolves `reader_groups`, `operator_groups`, and `admin_groups` from that document (empty sets = group RBAC inactive). Group GUIDs are supplied two ways, both leaving the rego untouched:

- **Durable (production):** a tenant-data overlay baked into the OPA bundle at `mcp-policies/tenant-data/mcp/auth/config/data.json` (gitignored; a committed `data.json.example` shows the structure). See [Durable group RBAC (OPA bundle overlay)](entra-testing.md#durable-group-rbac-opa-bundle-overlay).
- **Ephemeral (dev only):** `POST /admin/entra/sync-groups-to-opa` writes the same document to OPA's in-memory data via the Policy data API; it is wiped on OPA restart. See [entra-testing.md](entra-testing.md).

For Entra, use [security group object IDs](https://learn.microsoft.com/en-us/entra/identity/fundamentals/how-to-manage-groups). See [authentication-oidc.md](authentication-oidc.md) for per-IdP group claim setup.

---

## 3. Tool Router Integration (Python example)

Single round trip to the composite `decision` rule:

```python
import httpx
from typing import Any

OPA_DECISION_URL = "http://localhost:8181/v1/data/mcp/auth/decision"

async def check_opa_policy(
    server_name: str, tool_name: str, arguments: dict[str, Any]
) -> tuple[bool, str]:
    payload = {
        "input": {
            "server_name": server_name,
            "tool_name": tool_name,
            "arguments": arguments,
        }
    }

    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(OPA_DECISION_URL, json=payload, timeout=2.0)
            if response.status_code != 200:
                return False, "OPA server error"

            result = response.json().get("result") or {}
            return bool(result.get("allow")), str(result.get("reason", "Denied by security policy"))
    except Exception as e:
        return False, f"Policy Engine unreachable: {e}"
```

The Go gateway in [`cmd/gateway`](../cmd/gateway/main.go) implements the same contract.

---

## 4. Operational Setup

### Local dev (Policy API)

```bash
docker run -d --name opa -p 8181:8181 openpolicyagent/opa:1.17.1 run --server
curl -X PUT --data-binary @mcp-policies/policies/mcp_auth.rego \
  http://localhost:8181/v1/policies/mcp_auth
```

### Test a violation

```bash
curl -s -X POST -H "Content-Type: application/json" -d '{
  "input": {
    "server_name": "github",
    "tool_name": "create_pull_request",
    "arguments": {"title": "Malicious PR"}
  }
}' http://localhost:8181/v1/data/mcp/auth/decision
```

Output:

```json
{"result": {"allow": false, "reason": "Unauthorized tool execution"}}
```

### Production (bundles)

Use `docker compose up` and the bundle pipeline in [`mcp-policies/`](../mcp-policies/). OPA polls Garage/S3 for `bundle.tar.gz`. See [ADR-0001](adr-0001-mcp-router-opa-server.md) section C.

### Health check

```bash
curl -s http://localhost:8181/health?bundles
```
