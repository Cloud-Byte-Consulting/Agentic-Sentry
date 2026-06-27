# ADR-0002: Kubernetes Deployment for the MCP Gateway and OPA Gatekeeper

- **Status:** Proposed
- **Date:** 2026-06-22
- **Deciders:** Developer, Product Architect
- **Consulted / Informed:** Security Team, Platform Team, AI Engineering Team
- **Tags:** security, platform, cloud, deployment, kubernetes, gateway, mcp, opa
- **Extends:** [ADR-0001](adr-0001-mcp-router-opa-server.md) (does not supersede)

---

## Context

[ADR-0001](adr-0001-mcp-router-opa-server.md) chose a standalone OPA server with cloud-agnostic bundle distribution, a Go Streamable HTTP gateway, and Garage/S3 bundle storage. The reference deployment is Docker Compose on a single TrueNAS host ([hosting-truenas-gitea.md](hosting-truenas-gitea.md)).

That single-host path is fine for a homelab but does not give us horizontal scaling, rolling updates, self-healing, or per-tenant isolation. We want a **production / scale** deployment target while keeping every decision from ADR-0001 intact: same Streamable HTTP gateway, same OPA bundle-polling model, same multi-provider OIDC, same Garage-or-S3 bundle storage.

Constraints carried forward from ADR-0001:

1. **Separation of concerns** — policy lifecycle stays independent of gateway code; OPA still pulls bundles, no rebuild on policy change.
2. **Zero-downtime policy updates** — OPA hot-swaps bundles in seconds; this must survive pod scaling.
3. **Cloud-agnostic** — manifests must run on any conformant cluster (AKS, EKS, GKE, k3s, Talos) with no platform-specific hard dependency.

---

## Decision

We will support a **Kubernetes deployment** that **extends, not replaces**, the Compose/TrueNAS path. The compose stack remains the supported homelab/dev option; Kubernetes is the production/scale option.

Mapping of the four existing services to k8s primitives:

| Service | k8s primitive | Notes |
|---------|---------------|-------|
| **Gateway** (Go, `:8080`) | `Deployment` + `Service` (ClusterIP) + `Ingress`/Gateway API | Stateless; scale with `replicas` + `HPA`. Public entry point. |
| **OPA** (`:8181`) | **Sidecar container in the gateway Pod** (recommended) | Keeps the localhost call from ADR-0001 (`OPA_URL=http://127.0.0.1:8181/...`); no extra hop, no internal Service to lock down. |
| **Garage** (`:3900`) | `StatefulSet` + headless `Service` + `PVC` — **or external S3** | Recommend **external managed S3** in cloud; Garage `StatefulSet` for self-hosted clusters. |
| **Discovery / ARD** (`:3009`) | `Deployment` + `Service` (ClusterIP) | v1 stub; gateway proxies in v2 via `ARD_MCP_URL=http://discovery:3009/mcp`. |

Configuration carries over unchanged: non-secret env (`GATEWAY_ADDR`, `OPA_URL`, `ARD_MCP_URL`, `OIDC_PROVIDERS`) via `ConfigMap`; secrets (`GATEWAY_API_TOKEN`, OIDC client IDs/tenant, OPA bucket credentials) via `Secret`; OPA's `opa-config.yaml` mounted from a `ConfigMap`.

**Tooling decision: Kustomize** (raw manifests + overlays), not Helm. See [section C](#c-packaging-kustomize-vs-helm-vs-raw).

```mermaid
flowchart TB
    Agent[AI Agent client]

    subgraph cluster [Kubernetes cluster]
        direction TB
        Ing[Ingress / Gateway API<br/>TLS termination]

        subgraph nsGw [namespace: agentic-sentry]
            subgraph gwpod [Gateway Pod]
                GW[gateway :8080]
                OPA[opa sidecar :8181<br/>127.0.0.1 only]
                GW <-->|"localhost POST /decision"| OPA
            end
            GWSvc[Service gateway ClusterIP]
            DiscSvc[Service discovery ClusterIP]
            Disc[discovery :3009]
            CM[ConfigMap<br/>opa-config + env]
            Sec[Secret<br/>OIDC + token + bucket creds]
            DiscSvc --> Disc
        end
    end

    Store[(Garage StatefulSet<br/>or external S3<br/>bundles/mcp-auth/latest)]
    CI[Policy CI/CD<br/>Gitea/GitHub Actions]

    Agent -->|"HTTPS Streamable HTTP POST /mcp + Bearer JWT"| Ing
    Ing --> GWSvc --> GW
    GW -.->|"v2 proxy allowed tools/call"| DiscSvc
    CM -.-> gwpod
    Sec -.-> gwpod
    CI -->|"push bundle.tar.gz"| Store
    Store -->|"poll 10-30s read-only"| OPA
```

Request / auth / decision flow (unchanged from ADR-0001, now over Ingress):

```mermaid
sequenceDiagram
    autonumber
    participant Agent as AI Agent
    participant Ing as Ingress (TLS)
    participant GW as Gateway (Pod)
    participant OPA as OPA sidecar (127.0.0.1:8181)
    participant Store as Garage / S3

    Note over OPA,Store: OPA polls bundle every 10-30s, hot-swaps in memory
    Agent->>Ing: HTTPS POST /mcp (Bearer JWT)
    Ing->>GW: forward (TLS terminated)
    GW->>GW: Validate JWT (iss, aud, exp, JWKS); map provider; extract groups
    GW->>OPA: POST /v1/data/mcp/auth/decision (localhost)
    OPA-->>GW: {"result": {"allow": false, "reason": "..."}}
    GW-->>Agent: JSON-RPC error (or v2 proxy on allow)
```

---

## A. OPA placement: sidecar (recommended) vs standalone Deployment

**Recommendation: OPA as a sidecar container in the gateway Pod.**

| | Sidecar (recommended) | Standalone Deployment |
|--|------------------------|------------------------|
| Latency | localhost, ~1ms (matches ADR-0001) | extra network hop + Service routing |
| Exposure | Bound `127.0.0.1:8181`, never leaves the Pod — no `Service` to firewall | Needs a ClusterIP Service + strict `NetworkPolicy` to allow only gateway |
| Scaling | OPA scales 1:1 with gateway replicas (each replica self-sufficient) | OPA scales independently (wasteful for a stateless decision cache) |
| Bundle polling | Each replica polls Garage/S3 independently; identical bundle, eventually consistent within 10–30s | One bundle fetch shared, but a single point of failure for all gateways |
| Failure blast radius | Per-pod | Cluster-wide if the OPA Deployment degrades |

The sidecar preserves ADR-0001's "localhost sidecar" assumption verbatim — `OPA_URL` stays `http://127.0.0.1:8181/v1/data/mcp/auth/decision`. The only cost is N independent bundle polls instead of one; at 10–30s intervals against an object store this is negligible.

Use a standalone OPA Deployment only if you later need a central decision-log fan-out or a very large bundle you do not want fetched per-replica — at which point a `NetworkPolicy` restricting OPA ingress to gateway pods is mandatory.

---

## B. Bundle distribution in Kubernetes

Unchanged from ADR-0001: OPA polls `bundles/mcp-auth/latest/bundle.tar.gz` from Garage/S3 every 10–30s and hot-swaps in memory. CI/CD ([ADR-0001 section C](adr-0001-mcp-router-opa-server.md)) is identical — Gitea/GitHub Actions still publish to the same bucket.

- **OPA config** (`deploy/opa-config.yaml`, see [the file](../deploy/opa-config.yaml)) is mounted as a `ConfigMap`; only the `services[].url` endpoint changes (in-cluster Garage Service DNS, or the external S3 endpoint).
- **Read-only credentials** for the bucket come from a `Secret` (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`), matching the `opa-reader` key pattern in [hosting-truenas-gitea.md](hosting-truenas-gitea.md).
- **Cloud identity (optional):** when the bucket is a cloud object store, prefer **IRSA** (EKS), **Workload Identity** (GKE), or **Workload Identity / Managed Identity** (AKS) over long-lived keys — bind a ServiceAccount to a read-only role on `bundles/mcp-auth/*` and drop the static `Secret`. This is the only place cloud-specific config appears, and it is optional.
- **Bundle signing:** when enabled per [production.md](production.md) (`opa build --signing-key`), the verification key/keyring goes in a `Secret` and `bundles.signing` is set in the mounted OPA config. No k8s-specific change beyond secret mounting.

Rollback is unchanged: copy a known-good `<git-sha>/bundle.tar.gz` over `latest/`; every OPA sidecar hot-swaps within 10–30s with **no pod restart**.

---

## C. Packaging: Kustomize vs Helm vs raw

**Recommendation: Kustomize** — a `base/` of plain manifests plus `overlays/` per environment (dev, prod, cloud-with-IRSA).

| Option | Verdict |
|--------|---------|
| **Kustomize** (chosen) | Built into `kubectl` (`-k`), no templating language, no extra runtime dependency. Overlays cover the only real variation: image tags, replica counts, Ingress host/TLS, and bucket endpoint/credentials. Lazy and boring — fits ADR-0001's cloud-agnostic, minimal-dependency stance. |
| **Helm** | Powerful but adds a templating engine, a values schema, and release-state management we do not need for four services. Reconsider only if we publish a reusable chart for third parties. |
| **Raw manifests (no overlay tool)** | Fine for one environment, but copy-paste drift across dev/prod is exactly what Kustomize overlays prevent. |

We do **not** scaffold a chart or full manifest tree in this ADR (ponytail: build it when first deployed). Illustrative snippets only.

Minimal gateway Pod with OPA sidecar (illustrative):

```yaml
apiVersion: apps/v1
kind: Deployment
metadata: { name: gateway, namespace: agentic-sentry }
spec:
  replicas: 2
  selector: { matchLabels: { app: gateway } }
  template:
    metadata: { labels: { app: gateway } }
    spec:
      containers:
        - name: gateway
          image: REGISTRY/OWNER/agentic-sentry-gateway:<tag>   # see container-images.md
          ports: [{ containerPort: 8080 }]
          envFrom:
            - configMapRef: { name: gateway-config }
            - secretRef: { name: gateway-oidc }     # OIDC_* + GATEWAY_API_TOKEN
          env:
            - { name: OPA_URL, value: "http://127.0.0.1:8181/v1/data/mcp/auth/decision" }
          readinessProbe: { httpGet: { path: /health, port: 8080 } }
          livenessProbe:  { httpGet: { path: /health, port: 8080 } }
          resources:
            requests: { cpu: 50m, memory: 64Mi }
            limits:   { cpu: 500m, memory: 256Mi }
        - name: opa
          image: openpolicyagent/opa:1.17.1
          args: ["run","--server","--addr=127.0.0.1:8181","--config-file=/config/opa-config.yaml"]
          envFrom: [{ secretRef: { name: opa-bucket-creds } }]   # or IRSA/Workload Identity
          volumeMounts: [{ name: opa-config, mountPath: /config, readOnly: true }]
          readinessProbe: { httpGet: { path: "/health?bundles", port: 8181 } }
          resources:
            requests: { cpu: 25m, memory: 32Mi }
            limits:   { cpu: 250m, memory: 128Mi }
      volumes:
        - { name: opa-config, configMap: { name: opa-config } }
```

Note OPA binds `127.0.0.1:8181` — only the gateway container in the same Pod can reach it. The OPA readiness probe uses `/health?bundles` so a replica is only marked Ready once its bundle is activated (matches [production.md](production.md) health table).

---

## D. Networking, isolation, and exposure

| Concern | Decision |
|---------|----------|
| **Public entry** | `Ingress` (or Gateway API `HTTPRoute`) → gateway `Service` (ClusterIP). Only the gateway is internet/tailnet-facing. |
| **TLS** | Terminate at Ingress (cert-manager or platform LB cert). Gateway keeps validating `Origin`/bearer per ADR-0001; mTLS at ingress is the v2 option from [production.md](production.md). |
| **OPA exposure** | Sidecar on `127.0.0.1` — no Service, never routable. (Standalone variant requires the NetworkPolicy below.) |
| **Namespace** | Dedicated `agentic-sentry` namespace for isolation, quotas, and RBAC scoping. |
| **NetworkPolicy** | Default-deny ingress in the namespace; allow Ingress controller → gateway `:8080`, and gateway → discovery `:3009`. Egress allow gateway/OPA → Garage/S3 and gateway → IdP JWKS endpoints. |
| **Probes** | Gateway `GET /health`; OPA `GET /health?bundles` (readiness gates on bundle activation). |
| **Resources** | Requests/limits as in section C; tune `HorizontalPodAutoscaler` on gateway CPU (OPA scales with it as a sidecar). |

Failure mode is unchanged: if the OPA sidecar is unreachable, the gateway **default-denies** all `tools/call` ([production.md](production.md)).

---

## E. OIDC integration (unchanged)

Authentication is **identical** to ADR-0001 / [authentication-oidc.md](authentication-oidc.md): the gateway validates `Authorization: Bearer <jwt>` against the providers in `OIDC_PROVIDERS` (Azure Entra, Google, AWS Cognito, generic OIDC, Okta), matching `iss` → provider, enforcing `aud`/`exp`/JWKS, and forwarding `subject_*` + `groups` to OPA.

Kubernetes only changes *where the config lives*:

- `OIDC_PROVIDERS` and other non-secret toggles → `ConfigMap`.
- `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `GOOGLE_CLIENT_ID`, `AWS_OIDC_ISSUER`/`AWS_OIDC_CLIENT_ID`, `OIDC_ISSUER`/`OIDC_CLIENT_ID`, `OKTA_*`, and `GATEWAY_API_TOKEN` → `Secret`.

**No IdP-specific Kubernetes coupling is required.** The gateway calls the IdP's public JWKS over HTTPS regardless of where it runs; the only cluster egress requirement is reaching those well-known endpoints (allow in NetworkPolicy egress). Cloud Workload Identity / IRSA is used *only* for pulling bundles from cloud buckets (section B), never for end-user/agent OIDC.

---

## F. Images

Kubernetes pulls from a **registry** — it does not build on the node. This is the pull-based pattern already documented in [container-images.md](container-images.md):

| Image | Source |
|-------|--------|
| Gateway | Build + push `agentic-sentry-gateway` to your registry (GHCR / Gitea / Docker Hub). |
| Discovery | `agentic-sentry-discovery-stub`, or the real `agentic-resource-discovery` image. |
| OPA | `openpolicyagent/opa:1.17.1` (pinned, pulled). |
| Garage | `dxflrs/garage:v2.2.0` (only if running Garage in-cluster). |

Set `image:` to fully-qualified, **immutable tags** (`:<git-sha>` or semver, not `:latest`) so rollouts are reproducible. Add an `imagePullSecret` for private registries. The "build on host" Compose option in [container-images.md](container-images.md) does not apply to k8s.

---

## G. Entra bootstrap and bundle-publish Jobs (Proposed)

**Status: future / not scaffolded.** This maps the durable group-RBAC flow ([entra-testing.md → Durable group RBAC](entra-testing.md#durable-group-rbac-opa-bundle-overlay)) onto Kubernetes. On Compose/TrueNAS an operator runs the admin API call + `build-bundle.sh` + `upload-bundle.sh` by hand; in a cluster the same steps become two `Job`s so there is no long-lived admin Graph surface and no manual host shell.

The Entra group object IDs are tenant data, not policy, so they ride the **bundle overlay** (`data.mcp.auth.config.group_rbac`) — never baked into the gateway image or rego. Two Jobs, run in order (or chained):

| Job | Does | Equivalent Compose step |
|-----|------|--------------------------|
| **entra-bootstrap** | Calls `POST /admin/entra/bootstrap` then `POST /admin/entra/sync-groups-to-opa` (or runs a future `cmd/bootstrap`); writes the `overlay` JSON to a shared `ConfigMap`/volume | admin API curls → `data.json` |
| **bundle-publish** | Reads the overlay, runs `build-bundle.sh` + `upload-bundle.sh` to Garage/S3 | `build-bundle.sh` + `upload-bundle.sh` |

OPA sidecars then poll the bucket and hot-swap the new GUIDs (section B) with **no pod restart**. Disable bootstrap afterward by removing `ENTRA_BOOTSTRAP_ENABLED` from the gateway `ConfigMap` (and the bootstrap `Secret`), so the admin Graph credentials are not resident in steady state.

Illustrative bundle-publish Job (placeholders only — no real GUIDs, no manifest tree committed):

```yaml
apiVersion: batch/v1
kind: Job
metadata: { name: bundle-publish, namespace: agentic-sentry }
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: publish
          image: REGISTRY/OWNER/agentic-sentry-policy-tools:<tag>   # opa + aws CLI + scripts
          command: ["/bin/sh","-c"]
          args:
            - >-
              cp /overlay/data.json mcp-policies/tenant-data/mcp/auth/config/data.json &&
              ./mcp-policies/scripts/build-bundle.sh &&
              STORAGE_BACKEND=garage ./mcp-policies/scripts/upload-bundle.sh
          envFrom: [{ secretRef: { name: opa-bucket-creds } }]      # or IRSA/Workload Identity
          volumeMounts: [{ name: overlay, mountPath: /overlay, readOnly: true }]
      volumes:
        - { name: overlay, configMap: { name: group-rbac-overlay } }   # written by entra-bootstrap Job
```

The overlay `ConfigMap` holds only group object IDs (not secrets), but treat it as tenant-scoped: keep it in the `agentic-sentry` namespace and out of git, mirroring the gitignored `data.json` on the Compose path. Build the actual `Job` manifests as part of the Kustomize follow-up (Consequences below); they are not scaffolded here.

---

## Consequences

**Positive**

- **Horizontal scale + self-healing:** gateway `Deployment` + `HPA`; failed pods rescheduled.
- **Zero-downtime everything:** rolling image updates for the gateway *and* OPA bundle hot-swap (ADR-0001) both survive.
- **Stronger isolation:** namespace + NetworkPolicy enforce the "OPA internal-only, gateway public" boundary structurally, not by convention.
- **No new architecture:** same gateway, OPA, Garage/S3, OIDC, and CI/CD — only the runtime substrate changed.
- **Cloud-agnostic:** Kustomize base runs anywhere; cloud specifics (IRSA/Workload Identity, LB cert) live in optional overlays.

**Negative / costs**

- **Operational complexity:** a cluster, Ingress controller, and (optionally) cert-manager to run versus a single `docker compose up`.
- **Per-replica bundle polls:** sidecar model means each gateway replica polls the bucket (negligible at 10–30s, but N× the requests).
- **Stateful Garage in-cluster** needs a `StatefulSet` + PVC + backups; prefer external/managed S3 in cloud to avoid this.

**Neutral / follow-ups**

- Build the actual Kustomize `base/` + `overlays/` when first deploying (not scaffolded here).
- Decision logging / metrics fan-out may later justify the standalone-OPA variant (section A).
- mTLS gateway→backend and Ingress mTLS remain v2 ([production.md](production.md)).

---

## Alternatives considered

| Option | Summary | Why not chosen |
| :--- | :--- | :--- |
| **Helm chart** | Templated, versioned releases. | Adds a templating engine + release state for four services; Kustomize overlays cover the real variation with zero extra dependency. Revisit if distributing a chart externally. |
| **Raw manifests, no overlay tool** | Hand-maintained YAML per env. | Copy-paste drift across dev/prod; Kustomize overlays solve this for free. |
| **Standalone OPA Deployment** | Central OPA Service, gateways call over the network. | Extra hop + a Service to firewall via NetworkPolicy, and a cluster-wide failure point; sidecar keeps ADR-0001's localhost model. Kept as a documented escape hatch. |
| **Stay on Compose only** | No k8s. | Fine for homelab (and still supported), but no scaling, self-healing, or structural isolation for production. |
| **In-cluster Garage as the only option** | Run Garage `StatefulSet` everywhere. | Adds stateful ops + backups; external managed S3 is simpler in cloud. Garage stays available for self-hosted clusters. |

---

## Migration from Compose / TrueNAS

The two paths share artifacts, so migration is mostly repackaging config, not rewriting it:

1. **Images:** push gateway + discovery to a registry ([container-images.md](container-images.md)); switch from `build:` to `image:` with immutable tags.
2. **Config → ConfigMap/Secret:** the `deploy/truenas/.env` values map 1:1 to a `ConfigMap` (non-secret) + `Secret` (OIDC/token/bucket creds). `opa-config.yaml` becomes a `ConfigMap` mount; only the bundle-store endpoint changes.
3. **Storage:** point OPA at either an in-cluster Garage `StatefulSet` Service or external S3; the bucket layout (`agentic-sentry-policies/bundles/mcp-auth/...`) and CI/CD are unchanged.
4. **Exposure:** replace the host port publish with an `Ingress`/Gateway API route + TLS; keep OPA off the network via the sidecar.
5. **Cutover:** run both in parallel, repoint MCP clients' `url` from the TrueNAS host to the Ingress hostname. Compose remains valid for homelab/dev — this ADR does not retire it.

---

## References

- [ADR-0001: Standalone OPA Server with Cloud-Agnostic Bundle Distribution](adr-0001-mcp-router-opa-server.md) — extended by this ADR
- [Architecture](architecture.md)
- [Authentication (OIDC)](authentication-oidc.md)
- [Production Operations](production.md) — bundle signing, OPA security, health, mTLS
- [Container images](container-images.md) — registry-based image sourcing
- [TrueNAS + Gitea hosting](hosting-truenas-gitea.md) — the Compose path this extends
- [Kustomize (kubectl built-in)](https://kubectl.docs.kubernetes.io/references/kustomize/)
- [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [OPA Bundle API](https://www.openpolicyagent.org/docs/latest/configuration/#bundles)
