# Container Images

Build, tag, and publish Docker images for Agentic Sentry. Policy bundles are separate — see [hosting-truenas-gitea.md](hosting-truenas-gitea.md) and [production.md](production.md).

---

## Image inventory

| Image | Built here? | Dockerfile / source | Compose service | Default tag |
|-------|-------------|----------------------|-----------------|-------------|
| **Gateway** | Yes | repo root [`Dockerfile`](../Dockerfile) | `gateway` | *(compose project prefix, e.g. `agentic-sentry-gateway`)* |
| **Discovery stub** | Yes | [`deploy/discovery/Dockerfile`](../deploy/discovery/Dockerfile) | `discovery` | `agentic-sentry-discovery-stub` |
| **ARD discovery** | Separate repo | [Agentic-Resource-Discovery](http://truenas-scale-1.tail5a208d.ts.net:30008/Cloud-Byte-Consulting/Agentic-Resource-Discovery.git) | `discovery` | `agentic-resource-discovery` (your choice) |
| **OPA** | No — pull | — | `opa` | `openpolicyagent/opa:1.17.1` |
| **Garage** | No — pull | — | `garage` | `dxflrs/garage:v2.2.0` |

Neither Dockerfile defines `ARG` build args. The gateway image is a static Go binary on Alpine; the discovery stub is Caddy plus a health-only [`Caddyfile`](../deploy/discovery/Caddyfile).

```mermaid
flowchart LR
    subgraph build [You build]
        GW[agentic-sentry-gateway]
        DISC[discovery stub or ARD]
    end
    subgraph pull [Pull upstream]
        OPA[openpolicyagent/opa]
        GAR[dxflrs/garage]
    end
    REG[(Registry optional)]
    GW --> REG
    DISC --> REG
    REG --> TRUENAS[TrueNAS compose up]
    build --> TRUENAS
    pull --> TRUENAS
```

---

## Build locally

From the **repository root**.

### Gateway

```bash
docker build -t agentic-sentry-gateway:latest -f Dockerfile .
```

### Discovery stub (until ARD is ready)

```bash
docker build -t agentic-sentry-discovery-stub:latest \
  -f deploy/discovery/Dockerfile deploy/discovery
```

### Via Compose (dev stack)

Builds `gateway` and `discovery`; pulls `opa` and `garage`:

```bash
docker compose build gateway discovery
docker compose up -d
```

### Via Compose (TrueNAS / production layout)

```bash
docker compose -f deploy/truenas/docker-compose.yml \
  --env-file deploy/truenas/.env \
  build gateway discovery
```

TrueNAS compose paths: gateway context is repo root (`../..` from `deploy/truenas/`); discovery context is `deploy/discovery` (`../discovery`).

### Replace stub with ARD (external repo)

```bash
git clone http://truenas-scale-1.tail5a208d.ts.net:30008/Cloud-Byte-Consulting/Agentic-Resource-Discovery.git
docker build -t agentic-resource-discovery:latest ./Agentic-Resource-Discovery
```

See [`deploy/discovery/README.md`](../deploy/discovery/README.md).

---

## Tagging

Use explicit tags before pushing — avoid relying on Compose’s auto-generated `{project}_{service}` names.

| Tag pattern | When |
|-------------|------|
| `:latest` | Dev / single-host rebuild |
| `:<git-short-sha>` | Traceability (`git rev-parse --short HEAD`) |
| `:v1.0.0` | Release semver |

Example with git SHA:

```bash
SHA=$(git rev-parse --short HEAD)
docker build -t agentic-sentry-gateway:${SHA} -f Dockerfile .
docker tag agentic-sentry-gateway:${SHA} agentic-sentry-gateway:latest
```

---

## Push to a registry

Log in once per registry (`docker login …`). Examples use placeholder `REGISTRY` and `OWNER` — substitute your host, org, and username. Do not commit registry passwords or tokens.

### Generic OCI registry

```bash
export REGISTRY=registry.example.com
export OWNER=myorg

docker tag agentic-sentry-gateway:latest ${REGISTRY}/${OWNER}/agentic-sentry-gateway:latest
docker push ${REGISTRY}/${OWNER}/agentic-sentry-gateway:latest

docker tag agentic-sentry-discovery-stub:latest ${REGISTRY}/${OWNER}/agentic-sentry-discovery-stub:latest
docker push ${REGISTRY}/${OWNER}/agentic-sentry-discovery-stub:latest
```

### Docker Hub

```bash
export DOCKER_USER=myusername

docker tag agentic-sentry-gateway:latest docker.io/${DOCKER_USER}/agentic-sentry-gateway:latest
docker push docker.io/${DOCKER_USER}/agentic-sentry-gateway:latest
```

### GitHub Container Registry (GHCR)

```bash
export GHCR_OWNER=cloud-byte-consulting   # GitHub org or user (lowercase)

echo "$GITHUB_TOKEN" | docker login ghcr.io -u USERNAME --password-stdin

docker tag agentic-sentry-gateway:latest ghcr.io/${GHCR_OWNER}/agentic-sentry-gateway:latest
docker push ghcr.io/${GHCR_OWNER}/agentic-sentry-gateway:latest
```

Use a PAT with `write:packages`. Match visibility (public/private) to your deployment hosts.

### Gitea container registry (TrueNAS)

Gitea exposes an OCI registry on the same host as Git. Package names are usually **lowercase** (`cloud-byte-consulting/agentic-sentry-gateway`).

```bash
export GITEA_HOST=truenas-scale-1.tail5a208d.ts.net:30008
export GITEA_OWNER=cloud-byte-consulting

docker login ${GITEA_HOST} -u YOUR_GITEA_USER -p YOUR_GITEA_TOKEN

docker tag agentic-sentry-gateway:latest \
  ${GITEA_HOST}/${GITEA_OWNER}/agentic-sentry-gateway:latest
docker push ${GITEA_HOST}/${GITEA_OWNER}/agentic-sentry-gateway:latest
```

Enable **Packages** for the org/user in Gitea if pushes are rejected.

---

## Deploy from a registry (TrueNAS path)

Two patterns fit the existing [TrueNAS + Gitea guide](hosting-truenas-gitea.md):

### A. Build on the host (default today)

Clone the repo on TrueNAS, configure `deploy/truenas/.env`, render OPA config, then:

```bash
./deploy/truenas/render-opa-config.sh
docker compose -f deploy/truenas/docker-compose.yml \
  --env-file deploy/truenas/.env \
  --profile bundled-garage up -d --build
```

No registry required. OPA and Garage images are pulled from Docker Hub; gateway and discovery are built locally.

### B. Pull pre-built images

**Discovery** — set in `deploy/truenas/.env`:

```bash
DISCOVERY_IMAGE=truenas-scale-1.tail5a208d.ts.net:30008/cloud-byte-consulting/agentic-sentry-discovery-stub:latest
# or, when ARD is ready:
# DISCOVERY_IMAGE=agentic-resource-discovery:latest
```

Compose uses `DISCOVERY_IMAGE` when present; `--build` is optional if the tag already exists locally (`docker compose pull discovery`).

**Gateway** — compose always declares a `build:` block and has no `GATEWAY_IMAGE` env var yet. Options:

1. Keep `--build` on the host (simplest).
2. Pull and retag to match what compose will produce, then `up` without `--build` if the local tag satisfies the implicit image name.
3. Add an `image:` line to compose (small follow-up) and set `GATEWAY_IMAGE` like discovery.

After pull on the TrueNAS host:

```bash
docker pull ${GITEA_HOST}/${GITEA_OWNER}/agentic-sentry-gateway:latest
# tag locally if needed, then redeploy without --build
docker compose -f deploy/truenas/docker-compose.yml \
  --env-file deploy/truenas/.env up -d
```

Policy bundles still flow **Gitea Actions → Garage → OPA**; image registry and bundle storage are independent.

---

## CI today

| Workflow | Publishes |
|----------|-----------|
| [`.gitea/workflows/policy-ci.yml`](../.gitea/workflows/policy-ci.yml) | OPA policy **bundles** to Garage/S3 (opt-in via `BUNDLE_PUBLISH=true`) |
| [`.github/workflows/policy-ci.yml`](../.github/workflows/policy-ci.yml) | Same bundle validation/upload pattern for GitHub |

**Container build + Kubernetes deploy (opt-in `DEPLOY_ENABLED=true` on main / `v*` tags):**

| Pipeline | File |
|----------|------|
| Gitea Actions | [`.gitea/workflows/deploy.yml`](../.gitea/workflows/deploy.yml) |
| GitHub Actions | [`.github/workflows/deploy.yml`](../.github/workflows/deploy.yml) |
| Azure DevOps | [`azure-pipelines.yml`](../azure-pipelines.yml) |
| GitLab CI | [`.gitlab-ci.yml`](../.gitlab-ci.yml) |

Shared deploy logic: [`scripts/k8s-deploy.sh`](../scripts/k8s-deploy.sh). Prerequisites, secrets, and cluster setup: [deployment-prerequisites.md](deployment-prerequisites.md). **Note:** `deploy/k8s/` manifests are not scaffolded yet (ADR-0002 Proposed); enable deploy only after overlays exist.

## Quick reference

| Goal | Command |
|------|---------|
| Dev stack | `docker compose up --build` |
| Build gateway only | `docker build -t agentic-sentry-gateway:latest -f Dockerfile .` |
| Build discovery stub | `docker build -t agentic-sentry-discovery-stub:latest -f deploy/discovery/Dockerfile deploy/discovery` |
| TrueNAS prod | `docker compose -f deploy/truenas/docker-compose.yml --env-file deploy/truenas/.env up -d --build` |
| Override discovery image | `DISCOVERY_IMAGE=…` in `deploy/truenas/.env` |

See also: [architecture.md](architecture.md), [hosting-truenas-gitea.md](hosting-truenas-gitea.md), [production.md](production.md).
