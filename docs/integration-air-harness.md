# Integration: `air` harness ↔ Agentic Sentry

**Status: Proposed.** This documents how Agentic Sentry composes with the
[`air`](../../agentic-harness/) agent-harness stack. Today there is **no code
wiring** between the two — the connection is the OPA pattern Sentry implements
plus two integration seams described here. Nothing in this doc is scaffolded.

Sentry is the **policy/enforcement boundary** the `air` stack names as a core
concept ("the rules that define what the agent may do") but does not itself
implement. The `air` stack owns *who runs and what's available* (orchestration,
discovery, config); Sentry owns *what's allowed* (the OIDC + OPA chokepoint
every `tools/call` passes through).

---

## Request path (runtime)

```mermaid
flowchart TB
    IDP["Azure Entra / OIDC IdP<br/>JWT incl. groups claim"]
    RR["copilot-role-router<br/>CO + roles"]
    AGENT["AI Agent<br/>(Claude / Copilot / Cursor)"]

    subgraph SENTRY["Agentic Sentry"]
        GW["Gateway Go :8080<br/>Streamable HTTP /mcp"]
        OPA["OPA :8181"]
        GW -->|"POST /decision"| OPA
        OPA -->|"allow / deny"| GW
    end

    MCP["Protected MCP servers / APIs"]

    IDP -. issues JWT .-> AGENT
    RR -->|drives| AGENT
    AGENT -->|"1· tools/call + JWT"| GW
    GW -->|"2· forward only on allow"| MCP
```

1. `copilot-role-router` drives an agent; the agent issues a `tools/call` over
   Streamable HTTP to the Sentry gateway, carrying its OIDC JWT (Entra `groups`
   claim included).
2. The gateway calls OPA `POST /decision` with `{subject_id, subject_email,
   groups, server_name, tool_name}`; OPA evaluates Rego + the tenant-data
   group-RBAC overlay and returns allow/deny.
3. Only on **allow** does the gateway forward to the real MCP server. Deny is
   dropped at the boundary — the agent never reaches the tool.

---

## Integration seams (the work)

### Seam ① — config injection via `air bootstrap`

`air bootstrap --harness <set>` writes each editor's MCP config. To route
air-orchestrated agents through Sentry, it should write the **Sentry gateway
URL** as the MCP endpoint instead of pointing agents directly at MCP servers.
This single change funnels all orchestrated tool calls through the authz
boundary.

- **Owner:** `air` CLI (`air agents link` / `air bootstrap`).
- **Sentry side:** publish a stable gateway base URL + the auth mode
  (OIDC vs. static bearer) the agent config should use.

### Seam ② — discovery registration via ARD

The gateway publishes its endpoint into the Agentic-Resource-Discovery catalog
(`/.well-known/ai-catalog.json`) so agents *find* the protected endpoint by
search rather than hardcoding it. Sentry's
[hosting runbook](hosting-truenas-gitea.md) already names "ARD discovery," so
this seam is half-specified.

- **Owner:** Sentry deployment (register on startup / via hosting scripts).
- **air side:** ARD `/search` returns the Sentry endpoint; `copilot-role-router`
  resolves it at task time.

---

## What is explicitly out of scope here

- The policy bundle supply chain (Rego → Garage S3 → OPA hot-swap) is unchanged;
  see [entra-testing.md](entra-testing.md) and
  [adr-0002-kubernetes-deployment.md](adr-0002-kubernetes-deployment.md).
- LLM-traffic optimization (Cachy) and cost observability (token-dashboard) are
  orthogonal to the authz path and are not wired by either seam.

---

## Acceptance criteria for "wired"

1. `air bootstrap --harness claude` produces an MCP config whose endpoint is the
   Sentry gateway, with the correct auth mode.
2. A `tools/call` from that agent is visible in the gateway's decision log and
   is allow/deny-gated by OPA.
3. The gateway endpoint is resolvable via ARD `/search` without hardcoding.
