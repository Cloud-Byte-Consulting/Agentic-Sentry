# Hosting on TrueNAS Scale + Gitea + OPA

Step-by-step guide for running **Agentic Sentry** (MCP gateway + OPA gatekeeper + ARD discovery + Garage bundles) on a TrueNAS Scale host reachable over **Tailscale**, with policy bundles published from **Gitea Actions** to **Garage** via `aws s3 cp`.

> For the **Kubernetes** production/scale path (ADR-0002) — required tooling, cluster prerequisites, secrets/vars, and the four sample build→push→deploy pipelines — see [deployment-prerequisites.md](deployment-prerequisites.md).

---

## Architecture

```mermaid
flowchart TB
    subgraph giteaStack [Gitea on TrueNAS]
        Gitea[Gitea policy CI]
        ActRunner[act_runner]
        Gitea -->|"push main"| ActRunner
        Gitea -->|"git clone"| ActRunner
        ActRunner -->|"opa test + build"| BundleArtifact[bundle.tar.gz]
    end

    BundleArtifact -->|"aws s3 cp"| Garage[(Garage :3900 agentic-sentry-policies)]
    Garage -->|"poll 10-30s"| OPA[OPA :8181 internal default-deny]

    subgraph tailnet [Tailscale clients]
        MCPAgents[MCP agents]
    end

    MCPAgents -->|"Bearer JWT or token POST /mcp"| Gateway[Gateway :8080 public]
    Gateway --> OPA
    Gateway -.->|"v2: proxy allowed tools/call"| ARD[ARD Discovery :3009/mcp]
```

| Component | Role | Exposed on tailnet? |
|-----------|------|---------------------|
| **Gateway** | Streamable HTTP MCP; checks OPA on every `tools/call` | **Yes** — `:8080` (or your port) |
| **OPA** | Policy engine; polls bundle from Garage S3 | **No** — Docker internal network only |
| **Garage** | S3-compatible store for `bundle.tar.gz` | **Yes** — `:3900` for CI upload; restrict with Tailscale ACLs |
| **Discovery (ARD)** | Agentic Resource Discovery MCP backend | **Optional** — `:3009` if agents hit it directly; gateway proxies in v2 |
| **Gitea** | Git + Actions; builds and uploads policies | **Yes** — your existing `:30008` |

---

## Repository layout: Agentic-Sentry vs Agentic-Resource-Discovery

This workspace is **Agentic-Sentry**: the Go gateway, OPA policies (`mcp-policies/`), Garage/ARD deployment, and discovery stub.

**Agentic-Resource-Discovery** (Gitea) is the separate MCP backend implementing [ARD spec v0.9](https://github.com/ards-project/ard-spec). The gateway v1 stub does not proxy yet ([architecture.md](architecture.md)); v2 forwards allowed `tools/call` to `ARD_MCP_URL`.

| Repo | Push what | When |
|------|-----------|------|
| **Agentic-Sentry** (this repo) | Gateway, `mcp-policies/`, `deploy/truenas/` | Now — required for OPA gatekeeper |
| **Agentic-Resource-Discovery** | ARD discovery MCP server | When ready — replace `deploy/discovery` stub |

Example remotes:

```bash
git remote add gitea-sentry \
  http://truenas-scale-1.tail5a208d.ts.net:30008/Cloud-Byte-Consulting/Agentic-Sentry.git

git clone http://truenas-scale-1.tail5a208d.ts.net:30008/Cloud-Byte-Consulting/Agentic-Resource-Discovery.git
```

---

## 1. Prerequisites on TrueNAS Scale

- Tailscale app or subnet router so clients reach `truenas-scale-1.tail5a208d.ts.net`
- Docker available (TrueNAS **Apps** custom compose, or SSH + `docker compose`)
- **Gitea** with **Actions** enabled
- **act_runner** registered to your Gitea instance ([Gitea docs](https://docs.gitea.com/usage/actions/act-runner))
- **Garage** — bundled via `bundled-garage` compose profile or external instance ([Garage docs](https://garagehq.deuxfleurs.fr/))

---

## 2. Garage bucket and credentials

Garage exposes an S3-compatible API on port **3900** by default.

With the `bundled-garage` profile, `--single-node --default-bucket` creates the bucket and default key from env vars. For manual setup:

```bash
docker compose -f deploy/truenas/docker-compose.yml --profile bundled-garage exec garage \
  /garage bucket create agentic-sentry-policies

docker compose -f deploy/truenas/docker-compose.yml --profile bundled-garage exec garage \
  /garage key create gitea-ci

docker compose -f deploy/truenas/docker-compose.yml --profile bundled-garage exec garage \
  /garage key create opa-reader

# Grant write to CI key, read-only to OPA key
docker compose -f deploy/truenas/docker-compose.yml --profile bundled-garage exec garage \
  /garage bucket allow --read --write agentic-sentry-policies --key gitea-ci

docker compose -f deploy/truenas/docker-compose.yml --profile bundled-garage exec garage \
  /garage bucket allow --read agentic-sentry-policies --key opa-reader
```

| Key | Purpose | Permissions |
|-----|---------|-------------|
| `gitea-ci` | Gitea Actions upload | read/write on `agentic-sentry-policies/bundles/*` |
| `opa-reader` | OPA bundle polling | read-only on `agentic-sentry-policies/bundles/*` |

Bundle paths after CI:

```
agentic-sentry-policies/bundles/mcp-auth/<git-sha>/bundle.tar.gz
agentic-sentry-policies/bundles/mcp-auth/latest/bundle.tar.gz
```

S3 endpoint for CI and OPA:

| Context | URL |
|---------|-----|
| Gitea CI (tailnet) | `http://truenas-scale-1.tail5a208d.ts.net:3900` |
| OPA (Docker internal) | `http://garage:3900` |

Upload from CI uses `aws s3 cp --endpoint-url`:

```bash
export AWS_ACCESS_KEY_ID=...
export AWS_SECRET_ACCESS_KEY=...
export AWS_ENDPOINT_URL=http://truenas-scale-1.tail5a208d.ts.net:3900
export AWS_REGION=garage
aws s3 cp bundle.tar.gz s3://agentic-sentry-policies/bundles/mcp-auth/latest/bundle.tar.gz
```

---

## 3. Gitea Actions (act_runner)

Workflow: [`.gitea/workflows/policy-ci.yml`](../.gitea/workflows/policy-ci.yml) at **repository root** (Gitea only loads root `.gitea/workflows/`, not `mcp-policies/.gitea/`).

### Register runner

On a host that can reach Gitea and Garage (TrueNAS VM, same tailnet):

```bash
act_runner register --instance http://truenas-scale-1.tail5a208d.ts.net:30008 --labels self-hosted
act_runner daemon
```

Use label `self-hosted` (matches `runs-on` in the workflow).

### Repository variables (Settings → Actions → Variables)

| Variable | Example |
|----------|---------|
| `BUNDLE_PUBLISH` | `true` (opt-in flag — **omit/leave unset to validate only**) |
| `GARAGE_S3_PUBLIC_URL` | `http://truenas-scale-1.tail5a208d.ts.net:3900` |
| `BUNDLE_BUCKET` | `agentic-sentry-policies` |

### Repository secrets

| Secret | Value |
|--------|-------|
| `GARAGE_ACCESS_KEY` | `gitea-ci` access key |
| `GARAGE_SECRET_KEY` | `gitea-ci` secret key |

**Publishing is opt-in.** The cloud-CLI install and bundle upload steps run only when the
repo Actions variable `BUNDLE_PUBLISH` is `true`. Without it, a push to `main` touching
`mcp-policies/**` or `.gitea/workflows/**` runs `opa fmt` → `opa check` → `opa test` →
`opa build` and stops green —
no storage credentials required. This is why CI passes on a fresh repo before Garage is wired up.

To **enable** publishing: set `BUNDLE_PUBLISH=true` and provide the backend secrets/vars below
(`GARAGE_S3_PUBLIC_URL` or `AWS_ENDPOINT_URL`, `GARAGE_ACCESS_KEY`/`GARAGE_SECRET_KEY` →
`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`, `BUNDLE_BUCKET`; azure/gcp equivalents for those
backends). When enabled the upload step also sets `BUNDLE_UPLOAD_OPTIONAL=true`, so a still-missing
credential is reported as a clean skip rather than a hard failure; drop that env to make
misconfiguration fail loudly. The runner image ships none of the cloud CLIs, so the publish path
first installs **aws**, **az**, and **gcloud** (latest); for Garage only `aws` is exercised
(`STORAGE_BACKEND=garage`). Each upload writes both `<sha>/` and `latest/`.

`scripts/upload-bundle.sh` is cloud-agnostic via `STORAGE_BACKEND` (`garage` default, or `aws`/`azure`/`gcp`):

| Backend | Env vars |
|---------|----------|
| `garage`/`aws` | `BUNDLE_BUCKET`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_ENDPOINT_URL` (Garage), `AWS_REGION` |
| `azure` | `AZURE_STORAGE_ACCOUNT`, `AZURE_STORAGE_CONTAINER`, `AZURE_STORAGE_CONNECTION_STRING` or `AZURE_STORAGE_SAS` |
| `gcp` | `BUNDLE_BUCKET` (gs://) with gcloud ADC |

---

## 4. Deploy gateway + OPA + ARD discovery on TrueNAS

Build on the host (`--build`) or pull pre-built images from Gitea/GHCR/Docker Hub — see [container-images.md](container-images.md).

```bash
cd /path/to/Agentic-Sentry
cp deploy/truenas/.env.example deploy/truenas/.env
# Edit: GATEWAY_API_TOKEN and/or OIDC_* (see docs/authentication-oidc.md), GARAGE_*, OPA_AWS_*, ARD_MCP_URL

chmod +x deploy/truenas/render-opa-config.sh
./deploy/truenas/render-opa-config.sh

docker compose -f deploy/truenas/docker-compose.yml \
  --env-file deploy/truenas/.env \
  --profile bundled-garage up -d --build
```

Set `GARAGE_S3_ENDPOINT=garage:3900` in `.env` when using bundled Garage. Point Gitea CI at `GARAGE_S3_PUBLIC_URL` on the tailnet.

### Replace discovery stub with ARD implementation

When [Agentic-Resource-Discovery](http://truenas-scale-1.tail5a208d.ts.net:30008/Cloud-Byte-Consulting/Agentic-Resource-Discovery.git) is ready, build or pull the image and set `DISCOVERY_IMAGE` in `deploy/truenas/.env`. Full build/tag/push steps: [container-images.md](container-images.md) and [`deploy/discovery/README.md`](../deploy/discovery/README.md).

### Verify

```bash
# Gateway (tailnet)
curl -s "http://${TAILNET_HOST}:8080/health"

# ARD discovery stub (tailnet)
curl -s "http://${TAILNET_HOST}:3009/health"

# OPA bundles (from TrueNAS host, not exposed externally)
docker compose -f deploy/truenas/docker-compose.yml exec opa \
  wget -qO- 'http://127.0.0.1:8181/health?bundles'

# End-to-end policy
GATEWAY_URL="http://${TAILNET_HOST}:8080" \
GATEWAY_API_TOKEN="<your-token>" \
  ./scripts/smoke.sh
```

---

## 5. Tailscale access patterns

| Service | Bind address | Client access |
|---------|--------------|---------------|
| Gateway | `0.0.0.0:8080` in container | `http://truenas-scale-1.tail5a208d.ts.net:8080/mcp` |
| OPA | internal Docker network only | Not reachable from tailnet (by design) |
| Garage | `:3900` publish | CI + OPA poll; lock down with Tailscale ACLs |
| Discovery | `:3009` publish | ARD MCP/HTTP; optional direct access |
| Gitea | `:30008` | Git push + Actions |

**Authentication**

- Production: configure `OIDC_PROVIDERS` and IdP env vars ([authentication-oidc.md](authentication-oidc.md)).
- Dev / bootstrap: `Authorization: Bearer <GATEWAY_API_TOKEN>` or OIDC JWT.
- Optional `X-API-Key` header for static token.
- Set `GATEWAY_ALLOWED_ORIGINS` if browser-based MCP clients send an `Origin` header.

**Tailscale ACL sketch** (allow team tags to gateway + Garage, deny public):

```json
"acls": [
  { "action": "accept", "src": ["group:admins"], "dst": ["truenas-scale-1:8080", "truenas-scale-1:3900", "truenas-scale-1:30008"] }
]
```

Use MagicDNS names or tailnet IPs consistently in `GARAGE_S3_PUBLIC_URL`.

---

## 6. How OPA gates MCP tool calls

Only **`tools/call`** is authorized. `initialize`, `tools/list`, and (future) `resources/*` pass through without OPA ([ADR-0001](adr-0001-mcp-router-opa-server.md)).

Flow:

1. Agent sends JSON-RPC `tools/call` with tool name `resource_discovery.search` (or `server.tool` format).
2. Gateway splits `server_name` / `tool_name` and POSTs to OPA:

   ```http
   POST http://opa:8181/v1/data/mcp/auth/decision
   {"input": {"server_name": "resource_discovery", "tool_name": "search", "arguments": {...}, "subject_id": "...", "subject_email": "..."}}
   ```

3. OPA evaluates Rego in [`mcp-policies/policies/mcp_auth.rego`](../mcp-policies/policies/mcp_auth.rego) (loaded from Garage bundle).
4. If `allow: false` → gateway returns JSON-RPC error; if `allow: true` → v1 returns stub success; v2 forwards to ARD discovery backend.

**ARD rules:** read-only discovery (`search`, `list_agents`, `get_catalog`, etc.) on server `resource_discovery` or `ard` are allow-listed; mutating tools (`register_*`, `publish_*`, `index_*`) are denied unless you add rules.

Example denied call from an agent:

```bash
curl -s -X POST "http://${TAILNET_HOST}:8080/mcp" \
  -H "Authorization: Bearer ${GATEWAY_API_TOKEN}" \
  -H "MCP-Session-Id: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"resource_discovery.publish_manifest","arguments":{}}}'
```

---

## 7. Policy updates and rollback

1. Edit Rego → push to `main` → Gitea CI uploads new bundle to `latest/`.
2. OPA polls every 10–30s and hot-swaps; **no gateway restart**.
3. Rollback: copy a known-good SHA bundle over `latest/` in Garage ([ADR-0001 section C](adr-0001-mcp-router-opa-server.md)).

---

## 8. MCP client configuration

Point Streamable HTTP clients at the gateway (not OPA, not Garage):

```json
{
  "mcpServers": {
    "agentic-sentry": {
      "url": "http://truenas-scale-1.tail5a208d.ts.net:8080/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_OIDC_ACCESS_TOKEN_OR_GATEWAY_API_TOKEN"
      }
    }
  }
}
```

When **Agentic-Resource-Discovery** is deployed, the gateway will proxy to it; agents still use this single URL.

---

## Open questions

1. **Repo naming:** Keep **Agentic-Sentry** for this gateway repo; **Agentic-Resource-Discovery** for the ARD backend.
2. **Garage location:** Bundled sidecar vs external cluster — affects `GARAGE_S3_PUBLIC_URL` for CI and `GARAGE_S3_ENDPOINT` for OPA.
3. **ARD tool catalog:** Share exact MCP tool names when the backend is defined; extend Rego allow/deny lists accordingly.
4. **Gateway port:** `:8080` assumed; change `GATEWAY_PORT` if it conflicts with TrueNAS services.

See also: [container-images.md](container-images.md), [production.md](production.md), [ADR-0001](adr-0001-mcp-router-opa-server.md).
