# Architecture

## Overview

Agentic Sentry is a **Go** Streamable HTTP MCP gateway with an **OPA sidecar** for policy enforcement, **Garage** for OPA bundle storage, and an **ARD** (Agentic Resource Discovery) backend for catalog search.

```mermaid
flowchart TB
    subgraph policyCI [Policy CI]
        Gitea[Gitea Actions]
        ActRunner[act_runner]
        Gitea -->|"push main"| ActRunner
        ActRunner -->|"opa test + build"| BundleArtifact[bundle.tar.gz]
    end

    BundleArtifact -->|"aws s3 cp"| Garage[(Garage S3 :3900)]
    Garage -->|"poll 10-30s"| OPA[OPA :8181]

    Agent[AI Agent client] <-->|"Streamable HTTP POST /mcp"| Gateway[Gateway Go :8080]
    Gateway -->|"POST /decision"| OPA
    OPA -->|"allow / deny"| Gateway
    Gateway -.->|"v2: proxy tools/call"| ARD[ARD Discovery :3009/mcp]
```

## Why Go

- Strong MCP SDK ecosystem and HTTP server performance
- Single static binary for container deployment
- Matches OPA's primary integration language for future embedded optimizations

## Repository layout

| Path | Purpose |
|------|---------|
| `cmd/gateway/` | Streamable HTTP MCP gateway |
| `internal/auth/` | OIDC JWT validation (multi-provider) |
| `mcp-policies/` | Rego policies, tests, CI workflows |
| `deploy/` | OPA config, Garage, ARD discovery stub, Docker Compose |
| `Dockerfile` | Gateway image (Go binary); see [container-images.md](container-images.md) |
| `scripts/` | Smoke tests |

Policies are a **monorepo subdirectory** for now; may split to `mcp-policies` git repo later per ADR-0001.

## v1 scope

- Transport: Streamable HTTP (`POST /mcp`, JSON response mode)
- OPA check: `tools/call` only
- Auth: OIDC JWT at gateway (`OIDC_PROVIDERS`) or static bearer (`GATEWAY_API_TOKEN`) — see [authentication-oidc.md](authentication-oidc.md)
- Backend MCP proxy: stub (returns policy result; full ARD proxy in v2 via `ARD_MCP_URL`)

## Trust boundary

```mermaid
sequenceDiagram
    participant Agent
    participant Gateway
    participant OPA
    participant Tool as Tool execution

    Agent->>Gateway: Bearer JWT
    Gateway->>Gateway: Validate iss, aud, exp, JWKS
    Gateway->>Gateway: Extract subject_id and groups
    Gateway->>OPA: Authorization input
    OPA-->>Gateway: allow or deny
    alt allowed
        Gateway->>Tool: Forward tools/call
    else denied
        Gateway-->>Agent: JSON-RPC error
    end
```

The gateway is the **authentication** trust boundary; OPA is **authorization** on `tools/call`. JWT identity claims (`sub`, email) and `groups` are passed to OPA. Three-tier group RBAC (reader/operator/admin) keys off the `groups` claim; group object IDs are loaded from OPA **data** (`data.mcp.auth.config.group_rbac`) via the bundle tenant-data overlay — never hardcoded in rego. See [authentication-oidc.md](authentication-oidc.md) for claim mapping, [azure-rbac-plan.md](azure-rbac-plan.md) for the rollout plan, and [entra-testing.md](entra-testing.md) for the admin bootstrap API (`POST /admin/entra/bootstrap`, `POST /admin/entra/sync-groups-to-opa`) and the durable overlay runbook.

## Four-service topology (TrueNAS)

| Service | Role |
|---------|------|
| **Gateway** | MCP entry point; OPA gate on `tools/call` |
| **OPA** | Policy engine; polls bundles from Garage S3 |
| **Garage** | S3-compatible object store for `bundle.tar.gz` |
| **Discovery (ARD)** | Agentic Resource Discovery MCP/HTTP backend |

See [hosting-truenas-gitea.md](hosting-truenas-gitea.md) for deployment steps.

## Deployment options

| Path | Target | Reference |
|------|--------|-----------|
| Docker Compose / TrueNAS | Homelab, dev, single host | [ADR-0001](adr-0001-mcp-router-opa-server.md), [hosting-truenas-gitea.md](hosting-truenas-gitea.md) |
| Kubernetes (OPA sidecar, Kustomize) | Production / scale | [ADR-0002](adr-0002-kubernetes-deployment.md), [deployment-prerequisites.md](deployment-prerequisites.md) |

ADR-0002 **extends** ADR-0001 (same gateway, OPA bundle model, Garage/S3, and OIDC); the Compose path remains supported. Tooling, cluster requirements, and the four sample build→push→deploy pipelines (Gitea / GitHub / Azure DevOps / GitLab) are in [deployment-prerequisites.md](deployment-prerequisites.md).

See [deployment-prerequisites.md](deployment-prerequisites.md) for cluster/registry/CI setup before enabling the sample deploy pipelines.
