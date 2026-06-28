# Agentic Sentry 🛡️🚪

**Agentic Sentry** is a secure MCP (Model Context Protocol) gateway that enforces tool-call authorization via **Open Policy Agent (OPA)**. v1 uses **Streamable HTTP** with **OIDC JWT** or static bearer token auth.

## Part of the Governed Agentic Platform

Agentic Sentry is the **MCP policy gateway** of the Open Engine platform — OIDC + OPA on every `tools/call`, with a tri-state decision: allow / deny / require_approval. It enforces the **same `mcp_auth.rego` bundle** that governs the native plane, so MCP and native tool calls share one policy.

* Start with [the platform getting-started guide](https://github.com/Cloud-Byte-Consulting/agentic-harness/blob/main/GETTING_STARTED.md).
* [omnigent](https://github.com/Cloud-Byte-Consulting/omnigent) — the engine; its `opa_delegate` queries the same `mcp_auth.rego` bundle on the native enforcement plane.
* [agentic-harness](https://github.com/Cloud-Byte-Consulting/agentic-harness) — the hub; `experiments/cl09-real-policy` proves this gateway's real policy through agentgateway extAuthz → OPA.

---

## Key Resources

* [Authentication (OIDC)](docs/authentication-oidc.md) — Azure Entra, Google, Cognito, Okta, generic OIDC
* [Azure RBAC rollout plan](docs/azure-rbac-plan.md) — Entra groups, three-tier RBAC, scoped operator workflows
* [Entra testing guide](docs/entra-testing.md) — Phase A/B smoke checks, admin bootstrap API, durable group-RBAC overlay runbook
* [Architecture](docs/architecture.md) — Go gateway, monorepo layout, v1 scope
* [Securing Agents with OPA](docs/agent_security_opa.md) — Rego policies and OPA integration
* [ADR-0001: Standalone OPA Server Gateway](docs/adr-0001-mcp-router-opa-server.md) — Accepted architecture decision
* [ADR-0002: Kubernetes Deployment](docs/adr-0002-kubernetes-deployment.md) — Proposed; extends ADR-0001 with a k8s production/scale path
* [Deployment prerequisites](docs/deployment-prerequisites.md) — Tooling, cluster requirements, secrets/vars, and the four sample build→push→deploy pipelines
* [Production Operations](docs/production.md) — Auth, TLS, observability, rollback
* [Container images](docs/container-images.md) — Build, tag, push gateway and discovery images
* [TrueNAS + Gitea hosting](docs/hosting-truenas-gitea.md) — Tailscale, act_runner, Garage bundles, ARD discovery
* [mcp-policies/](mcp-policies/) — Rego policies, tests, and CI/CD workflows

---

## Architecture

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

    Agent[AI Agent] <-->|"Streamable HTTP POST /mcp"| Gateway[Gateway Go :8080]
    Gateway -->|"POST /decision"| OPA
    OPA -->|"allow / deny"| Gateway
    Gateway -->|"proxy tools/call on allow"| ARD[ARD Discovery :3009/mcp]
```

> **Guard ownership:** Sentry/OPA authorizes tool calls **before** execution. The role-router output-guard redacts tool **results** after execution. They do not overlap — do not build a third reconciler.

---

## Quick Start

### Prerequisites

- Go 1.22+
- Docker & Docker Compose
- OPA v1.17.1 (optional, for local policy tests)

### Run the stack

```bash
docker compose up --build
```

### Load policy (dev)

```bash
curl -X PUT --data-binary @mcp-policies/policies/mcp_auth.rego \
  http://localhost:8181/v1/policies/mcp_auth
```

### Run policy tests

```bash
cd mcp-policies && opa test policies/ tests/ -v
```

### Smoke test

```bash
chmod +x scripts/smoke.sh
GATEWAY_API_TOKEN=dev-token-change-me ./scripts/smoke.sh
```

### Build gateway locally

```bash
GATEWAY_API_TOKEN=dev-token-change-me go run ./cmd/gateway
```

Clients connect to `http://127.0.0.1:8080/mcp` with `Authorization: Bearer <token>` (static dev token or OIDC JWT — see [authentication-oidc.md](docs/authentication-oidc.md)).

---

## Project Status

v1 delivers: Streamable HTTP gateway, OPA sidecar integration, policy bundle CI scaffolding, and Docker Compose reference deployment. Backend MCP proxy and SSE streaming are planned for v2.
