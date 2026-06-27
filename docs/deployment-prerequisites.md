# Deployment Prerequisites

What you need to build, push, and deploy **Agentic Sentry** to Kubernetes per
[ADR-0002](adr-0002-kubernetes-deployment.md). Image build/push details live in
[container-images.md](container-images.md); the Compose/TrueNAS path is in
[hosting-truenas-gitea.md](hosting-truenas-gitea.md) and does **not** need most of this.

> **Status:** the Kubernetes manifests (`deploy/k8s/base` + `overlays/`) are a
> **follow-up** — ADR-0002 is *Proposed* and the tree is intentionally not scaffolded
> yet. The sample pipelines below reference `kubectl apply -k deploy/k8s/overlays/<env>`
> and **fail loudly** (`scripts/k8s-deploy.sh`) if that overlay is missing, so the
> deploy step cannot silently pass before the manifests exist.

---

## 1. Local / CI tooling

| Tool | Why | Notes |
|------|-----|-------|
| **docker + buildx** (or **podman**) | Build the two images | Buildx for multi-arch/cache; podman build works too |
| **kubectl** | Apply manifests, rollout status | `kubectl apply -k` runs Kustomize |
| **kustomize** | `kustomize edit set image` to pin tags | Built into `kubectl` as `-k`; the standalone binary is only needed for `kustomize edit` (the pipelines install it) |
| **opa** CLI (v1.17.1) | Policy bundle work | Only for `mcp-policies/` — see [production.md](production.md) |
| **Helm** | *Not used* | ADR-0002 chose Kustomize; listed only to say you do **not** need it |

A working **kubeconfig** pointing at the target cluster (or an in-cluster
ServiceAccount for CI) is required for any deploy.

---

## 2. Registry access

You build and push two images (see [container-images.md](container-images.md)):

- `agentic-sentry-gateway` — root [`Dockerfile`](../Dockerfile)
- `agentic-sentry-discovery-stub` — [`deploy/discovery/Dockerfile`](../deploy/discovery/Dockerfile)

You need push credentials for **one** registry (Docker Hub / GHCR / Gitea OCI /
generic) and the cluster needs pull access (an `imagePullSecret` for private
registries). Kubernetes pulls from the registry — it never builds on the node.

---

## 3. Cluster prerequisites

| Requirement | Why | Reference |
|-------------|-----|-----------|
| **Ingress controller** (ingress-nginx, Traefik, or Gateway API) | Public entry to the gateway `Service` | ADR-0002 §D |
| **TLS cert source** (cert-manager, or platform LB cert) | Terminate TLS at Ingress | ADR-0002 §D |
| **CNI that enforces NetworkPolicy** (Cilium, Calico, …) | Default-deny + the gateway/OPA egress rules are structural, not advisory | ADR-0002 §D |
| **metrics-server** | `HorizontalPodAutoscaler` on gateway CPU | ADR-0002 §D |
| **Bundle store**: a `StorageClass` for the Garage `PVC` **or** external/managed **S3** creds | OPA polls `bundles/mcp-auth/latest` | ADR-0002 §B |
| Dedicated **`agentic-sentry` namespace** | Isolation, quotas, RBAC, NetworkPolicy scope | ADR-0002 §D |

Garage (not MinIO) is the self-hosted object store; in cloud, prefer managed S3
and optionally drop the static bucket `Secret` for IRSA / Workload Identity
([ADR-0002 §B](adr-0002-kubernetes-deployment.md)).

---

## 4. Required secrets and config

Carried over from ADR-0001 — only the *location* changes (`ConfigMap` for
non-secret, `Secret` for the rest). Full OIDC matrix: [authentication-oidc.md](authentication-oidc.md).

**Non-secret (`ConfigMap`):** `GATEWAY_ADDR`, `OPA_URL`
(`http://127.0.0.1:8181/...` — the sidecar), `ARD_MCP_URL`, `OIDC_PROVIDERS`,
`GATEWAY_ALLOWED_ORIGINS`.

**Secret (`Secret`):**

| Secret | For |
|--------|-----|
| `GATEWAY_API_TOKEN` | Static bearer / dev fallback |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` | Entra provider |
| `GOOGLE_CLIENT_ID` | Google provider |
| `AWS_OIDC_ISSUER`, `AWS_OIDC_CLIENT_ID` | AWS Cognito provider |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID` (`OIDC_GROUPS_CLAIM`, `OIDC_JWKS_URL`) | Generic OIDC |
| `OKTA_DOMAIN`, `OKTA_CLIENT_ID` (`OKTA_AUTH_SERVER`) | Okta provider |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | OPA read-only bundle bucket creds (or IRSA/Workload Identity instead) |

Set only the providers listed in `OIDC_PROVIDERS`. A starter env list is in
[`deploy/.env.example`](../deploy/.env.example).

---

## 5. Network egress

The cluster must allow egress for:

- **OPA → bundle store** (Garage `Service` DNS, or the external S3/Blob/GCS endpoint).
- **Gateway → IdP JWKS** — every configured provider's well-known JWKS over HTTPS
  (`login.microsoftonline.com`, `accounts.google.com`, `cognito-idp.<region>.amazonaws.com`,
  your generic issuer, `<domain>.okta.com`). With a default-deny NetworkPolicy you must
  add these egress allows or JWT validation fails.

---

## 6. Sample CI/CD pipelines

Four equivalent pipelines build both images → push → `kubectl apply -k`. They share
the **same logical stages and the same variable/secret names** and call one shared
deploy step, [`scripts/k8s-deploy.sh`](../scripts/k8s-deploy.sh).

| System | File | Build engine |
|--------|------|--------------|
| Gitea Actions | [`.gitea/workflows/deploy.yml`](../.gitea/workflows/deploy.yml) | `docker build` |
| GitHub Actions | [`.github/workflows/deploy.yml`](../.github/workflows/deploy.yml) | `docker/build-push-action` (buildx) |
| Azure DevOps | [`azure-pipelines.yml`](../azure-pipelines.yml) | `Docker@2` |
| GitLab CI | [`.gitlab-ci.yml`](../.gitlab-ci.yml) | Kaniko (push) + `docker build` (validate) |

### Common variable / secret model

Non-secret **variables** (Gitea/GitHub repo *Variables*, Azure *variable group*,
GitLab *CI/CD variables*):

| Name | Meaning |
|------|---------|
| `DEPLOY_ENABLED` | Opt-in flag — must equal `true` to push/deploy (mirrors `BUNDLE_PUBLISH`) |
| `DEPLOY_ENV` | Kustomize overlay name under `deploy/k8s/overlays/` (e.g. `dev`, `prod`) |
| `REGISTRY` | Registry host (e.g. `ghcr.io`, `registry.example.com`) |
| `REGISTRY_OWNER` | Registry namespace/owner |

**Secrets** (masked):

| Name | Meaning |
|------|---------|
| `REGISTRY_USERNAME` | Registry login user |
| `REGISTRY_PASSWORD` | Registry token/password |
| `KUBECONFIG_DATA` | **base64-encoded** kubeconfig for the target cluster |

Sensible defaults reduce what you set per system: GitHub defaults `REGISTRY`→`ghcr.io`,
`REGISTRY_OWNER`→the repo owner, and falls back to the built-in `GITHUB_TOKEN`; GitLab
defaults to its built-in Container Registry (`CI_REGISTRY*`); Azure DevOps uses a Docker
**service connection** named `agentic-sentry-registry` and a variable group named
`agentic-sentry-deploy`.

### Behavior and gating

- **Build always runs** (PRs included) to validate both Dockerfiles — no credentials needed.
- **Push + deploy are opt-in and branch/tag-gated:** they run only when
  `DEPLOY_ENABLED == true` **and** the ref is the default branch (`main`) or a `v*` tag.
- **Tags:** every push tags `:<short-sha>` + `:latest`; a `v*` tag push also pushes that semver tag.
- **Deploy** pins the freshly pushed `:<short-sha>` into the overlay via
  `kustomize edit set image`, runs `kubectl apply -k deploy/k8s/overlays/<env>`, then waits
  on `rollout status deployment/gateway`. If the overlay does not exist yet, the step
  **errors out** (it never reports a false success).

### Enabling each

1. Build the `deploy/k8s/base` + `overlays/<env>` Kustomize tree (the ADR-0002 follow-up).
2. Set `DEPLOY_ENABLED=true` and the variables/secrets above in your CI system.
3. Protect `main` / the `v*` tag (and the environment) so only trusted refs can deploy.
4. No real credentials, endpoints, or tokens live in these files — everything is a placeholder reference.

---

See also: [container-images.md](container-images.md),
[ADR-0002](adr-0002-kubernetes-deployment.md), [production.md](production.md),
[authentication-oidc.md](authentication-oidc.md).
