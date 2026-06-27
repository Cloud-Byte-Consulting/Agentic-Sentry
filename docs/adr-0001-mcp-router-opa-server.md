# ADR-0001: Standalone OPA Server with Cloud-Agnostic Bundle Distribution for MCP Tool Routing

- **Status:** Accepted
- **Date:** 2026-06-21
- **Deciders:** Developer, Product Architect
- **Consulted / Informed:** Security Team, Platform Team, AI Engineering Team
- **Tags:** security, platform, cloud, deployment, gateway, mcp, opa
- **Extended by:** [ADR-0002](adr-0002-kubernetes-deployment.md) (Kubernetes deployment — adds a production/scale path; does not supersede)

---

## Context

We need to authorize MCP tool calls (such as GitHub, database, and system operations) dynamically to protect host infrastructure and APIs from malicious or hallucinated agent modifications.

To achieve this, we must enforce three strict design principles:

1. **Separation of Concerns:** The lifecycle, access controls, and versioning of the security policies (Rego files) must be independent of the gateway routing code (Go API).
2. **Zero-Downtime Policy Updates:** Security teams must be able to deploy, update, or revoke tool access policies (ACLs) in seconds without restarting the gateway API service.
3. **Cloud-Agnostic Design:** The distribution network for these policies must run seamlessly on any cloud environment (AWS, GCP, or Azure) without introducing platform-specific dependencies.

---

## Decision

We will deploy a **Standalone OPA Server** alongside our Gateway API Router and use **OPA's native Bundle API** to pull policy bundles dynamically from a **Cloud-Agnostic Blob Storage** service.

**v1 transport:** [Streamable HTTP](#a-mcp-transport-stdio-proxy-vs-streamable-http) only — a shared remote gateway. Stdio proxy is deferred to a future release.

**v1 gateway language:** Go (see [docs/architecture.md](architecture.md)).

**Policy layout:** Monorepo subdirectory [`mcp-policies/`](../mcp-policies/) (may be split to a separate git repository later).

```mermaid
sequenceDiagram
    autonumber
    participant CI as Policy CI/CD (Gitea/GitHub)
    participant Storage as Object Storage (Garage/S3/GCS)
    participant OPA as Standalone OPA Server
    participant Gateway as Gateway API Router
    participant Agent as AI Agent

    CI->>Storage: 1. Push compiled bundle.tar.gz (Versioned ACLs)
    Storage-->>OPA: 2. Periodic poll / download new bundle
    Note over OPA: Hot-swaps policy in-memory

    Agent->>Gateway: 3. Call tool (tools/call)
    Gateway->>OPA: 4. POST /v1/data/mcp/auth/decision
    OPA-->>Gateway: 5. {"result": {"allow": false, "reason": "..."}}
    Gateway-->>Agent: 6. Error: Action Blocked by OPA policy
```

### Implementation Details

1. **The Policy Registry:** Security policies live in `mcp-policies/`. On commit, CI runs `opa test`, builds `bundle.tar.gz`, and uploads to object storage (Garage for Gitea/on-prem, S3 for GitHub).
2. **The Cloud Object Storage:** Standard S3-compatible endpoints (AWS S3, Garage, GCS, Azure Blob). OPA receives read-only credentials.
3. **The OPA Server Daemon:** Standalone OPA sidecar polls object storage every 10–30 seconds and hot-swaps bundles in memory. Pin **OPA v1.17.1**.
4. **The Gateway API Router:** Go Streamable HTTP gateway at `POST /mcp`. Authorization via single OPA call to `POST /v1/data/mcp/auth/decision` before forwarding `tools/call`.

---

## A. MCP Transport: Stdio Proxy vs Streamable HTTP

> **Terminology note:** MCP spec 2025-11-25 defines two standard transports: **stdio** and **Streamable HTTP**. The older standalone **HTTP+SSE** transport (2024-11-05) is **deprecated**; Streamable HTTP replaces it and may optionally use SSE within a single MCP endpoint.

### Stdio Proxy

Agentic Sentry runs as a subprocess. The IDE/client writes JSON-RPC to stdin; the gateway reads MCP messages, checks OPA on `tools/call`, and forwards allowed calls to backend MCP servers.

| Pros | Cons |
|------|------|
| Native transport for Cursor, Claude Desktop, and most MCP clients today | One gateway process per client session (1:1 subprocess model) |
| No HTTP server, TLS, or DNS rebinding surface locally | Cannot share one gateway across a team without per-machine install |
| Lowest latency (pipes, no network stack) | Gateway must spawn and lifecycle-manage backend MCP child processes |
| Simplest local dev: drop-in replacement in `mcp.json` | No horizontal scaling or load balancing |
| Matches MCP spec recommendation: clients SHOULD support stdio | Centralized audit logging requires forwarding logs off-box |

**Best for:** Local IDE integration, per-developer policy enforcement.

### Streamable HTTP Gateway

Agentic Sentry runs as an independent HTTP service exposing a single MCP endpoint (`POST` + optional `GET` for SSE stream). Multiple agent clients connect over the network.

| Pros | Cons |
|------|------|
| Multiple concurrent clients on one gateway instance | Requires HTTP server, auth, session management (`MCP-Session-Id`) |
| Shared team-wide policy enforcement point | Must validate `Origin` header, bind localhost in dev, implement auth |
| Fits K8s/cloud deployment and ADR sidecar model | More operational complexity than stdio |
| Natural TLS termination, API keys, rate limiting at HTTP layer | Not all MCP clients support remote HTTP yet (stdio is default) |
| Centralized audit logging and metrics | Higher latency than stdio (network hop) |

**Best for:** Production shared gateway, multi-tenant enforcement, remote agents.

### Deprecated HTTP+SSE (do not build new)

Legacy transport used separate SSE + POST endpoints. New implementations use **Streamable HTTP** only.

### Decision: Streamable HTTP for v1

**v1 implements Streamable HTTP only.** Stdio proxy may be added later for IDE drop-in compatibility.

Implications for v1:

- Gateway exposes single MCP endpoint (`POST /mcp`; JSON response mode in v1)
- Must implement `Origin` validation, localhost binding in dev, and bearer token auth
- Must handle `MCP-Session-Id` session management per spec
- Clients connect via HTTP URL in MCP config
- OPA sidecar + bundle polling model fits naturally

#### v1 MCP scope

- **Policy-check:** `tools/call` only (deny by default; forward on allow)
- **Passthrough:** `tools/list`, `initialize`, `resources/*`, `prompts/*` without OPA check
- **Input to OPA:** `server_name` + bare `tool_name` + `arguments`

---

## Gateway authentication (OIDC)

The gateway validates **authentication** before any MCP handler runs. **Authorization** of tool calls remains OPA's job.

| Layer | Responsibility |
|-------|----------------|
| Gateway | OIDC JWT validation (`iss`, `aud`, `exp`, JWKS) or static `GATEWAY_API_TOKEN` when OIDC unset |
| OPA | Tool allow/deny on `tools/call`; optional `subject_id` / `subject_email` from JWT for future RBAC |

Providers (priority order via `OIDC_PROVIDERS`): Azure Entra ID, Google, AWS Cognito User Pool OIDC, generic OIDC discovery, Okta. See [authentication-oidc.md](authentication-oidc.md).

---

## B. Canonical OPA API Contract

Resolved from [OPA Data API](https://github.com/open-policy-agent/opa/blob/main/docs/docs/rest-api.md).

### Gateway authorization call (single round trip)

```http
POST /v1/data/mcp/auth/decision HTTP/1.1
Host: localhost:8181
Content-Type: application/json

{
  "input": {
    "server_name": "github",
    "tool_name": "create_pull_request",
    "arguments": {"title": "test"},
    "subject_id": "00u1...",
    "subject_email": "agent@example.com"
  }
}
```

`subject_id` and `subject_email` are optional — set when the client presents a valid OIDC JWT.

**Response (allow):**

```json
{
  "result": {
    "allow": true,
    "reason": "Approved"
  }
}
```

**Response (deny):**

```json
{
  "result": {
    "allow": false,
    "reason": "Unauthorized tool execution"
  }
}
```

### Rego package (composite `decision` rule)

```rego
package mcp.auth

default allow = false
default reason = "Unauthorized tool execution"

# ... allow rules ...

decision := {
    "allow": allow,
    "reason": reason
}
```

### Why not `/allow` + `/reason` (two calls)?

`POST /v1/data/mcp/auth/allow` returns `{"result": true}` or `{}` on deny with no reason. The composite `decision` rule returns both fields in one call (~2–10ms saved per tool check on localhost).

### OPA health and bundle status

```http
GET /health?bundles HTTP/1.1
```

Returns 200 when OPA is healthy and all configured bundles are activated.

### Dev vs production policy loading

| Environment | Method |
|-------------|--------|
| Local dev | `curl -X PUT --data-binary @mcp_auth.rego http://localhost:8181/v1/policies/mcp_auth` |
| Production | OPA bundle polling from object storage (REST Policy API blocked when bundles active) |

---

## C. Policy CI/CD Pipeline (Gitea + GitHub)

Policies live in [`mcp-policies/`](../mcp-policies/). Dual CI targets the same workflow steps; only storage upload credentials and runner labels differ.

### Repository layout

```
# CI workflows live once at the repo root (filtered to mcp-policies/** paths);
# the GitHub/Gitea runners both build the bundle from mcp-policies/.
.github/workflows/policy-ci.yml
.gitea/workflows/policy-ci.yml
mcp-policies/
├── policies/
│   └── mcp_auth.rego
├── tests/
│   └── mcp_auth_test.rego
├── scripts/
│   ├── build-bundle.sh
│   └── upload-bundle.sh
└── README.md
```

### Pipeline stages

```mermaid
flowchart LR
    subgraph trigger [Trigger]
        Push[Push to main]
        PR[Pull request]
    end

    subgraph validate [Validate]
        Fmt[opa fmt --fail]
        Check[opa check]
        Test[opa test -v]
    end

    subgraph build [Build]
        Bundle[opa build bundle.tar.gz]
    end

    subgraph publish [Publish on main only]
        Versioned["upload bundles/mcp-auth/SHA/bundle.tar.gz"]
        Latest["upload bundles/mcp-auth/latest/bundle.tar.gz"]
    end

    Push --> Fmt --> Check --> Test --> Bundle
    Bundle --> Versioned --> Latest
    PR --> Fmt --> Check --> Test
```

| Step | Command |
|------|---------|
| Format | `opa fmt -d --fail policies/` |
| Compile check | `opa check --strict policies/` |
| Unit tests | `opa test policies/ tests/ -v --coverage` |
| Build bundle | `opa build -b policies/ -o bundle.tar.gz --entrypoint mcp/auth/decision` |

### Platform differences

| Concern | GitHub | Gitea (self-hosted) |
|---------|--------|---------------------|
| Workflow path | `.github/workflows/` | `.gitea/workflows/` |
| Runner | `ubuntu-latest` | `runs-on: self-hosted` |
| Storage upload | `aws s3 cp` | `aws s3 cp --endpoint-url` (Garage) via `scripts/upload-bundle.sh` |

### OPA sidecar bundle config

See [`deploy/opa-config.yaml`](../deploy/opa-config.yaml). OPA polls `bundles/mcp-auth/latest/bundle.tar.gz` every 10–30 seconds.

### Rollback procedure

1. CI uploads immutable artifacts at `bundles/mcp-auth/<git-sha>/bundle.tar.gz`
2. Rollback: copy a known-good SHA artifact over `latest/`
3. OPA hot-swaps within 10–30s — no gateway restart

---

## Consequences

**Positive**

* **Decoupled Lifecycles:** Security teams edit Rego independently of gateway code.
* **Instant Policy Rollouts:** Updates take effect in seconds without restarts.
* **Cloud Portability:** Bundle API works identically on S3, Garage, GCS, Azure Blob.
* **Pre-Launch Verification:** Policies are unit-tested in CI before reaching storage.

**Negative / costs**

* **Infrastructure Complexity:** OPA daemon + object storage alongside the gateway.
* **Network Overhead:** 1–5ms HTTP round-trip per tool check (mitigated by localhost sidecar).

**Neutral / follow-ups**

* See [docs/production.md](production.md) for bundle signing, OPA TLS, agent auth, and observability.
* See [docs/authentication-oidc.md](authentication-oidc.md) for IdP setup.

---

## Alternatives considered

| Option | Summary | Why not chosen |
| :--- | :--- | :--- |
| **Embedded Wasm / Go OPA Library** | Compiling policies into the gateway binary. | Violates separation of concerns; policy changes require gateway redeploy. |
| **Local Disk Mount File-Watchers** | Gateway loads policies from a mounted volume. | Fragile in multi-instance, multi-cloud deployments. |
| **Stdio proxy for v1** | Drop-in IDE subprocess model. | Deferred; v1 targets shared remote gateway via Streamable HTTP. |

---

## References

- [OPA Bundle API Documentation](https://www.openpolicyagent.org/docs/latest/configuration/#bundles)
- [OPA REST API (Data API)](https://github.com/open-policy-agent/opa/blob/main/docs/docs/rest-api.md)
- [OPA Bundles Management](https://github.com/open-policy-agent/opa/blob/main/docs/docs/management-bundles/index.md)
- [MCP Transports (2025-11-25)](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- [Securing Agents with OPA](agent_security_opa.md)
- [Production Operations](production.md)
- [ADR-0002: Kubernetes Deployment](adr-0002-kubernetes-deployment.md) — extends this ADR with a production/scale k8s path
