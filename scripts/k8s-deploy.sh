#!/usr/bin/env sh
# Shared Kubernetes deploy step for the four sample CI/CD pipelines
# (Gitea Actions / GitHub Actions / Azure DevOps / GitLab CI). Pins the freshly
# pushed image tags into the Kustomize overlay, applies it, and waits for the
# gateway rollout. Keeping this in one script keeps all four pipelines identical.
#
# Prereqs, secret/var reference, and the full pipeline matrix:
#   docs/deployment-prerequisites.md
# Image names + tagging conventions:
#   docs/container-images.md
# k8s design (OPA sidecar, Kustomize base+overlays, namespace, probes):
#   docs/adr-0002-kubernetes-deployment.md
#
# Required env:
#   REGISTRY        registry host (e.g. ghcr.io, registry.example.com)
#   REGISTRY_OWNER  registry namespace/owner (e.g. cloud-byte-consulting)
#   SHA             image tag to roll out (commit short SHA, matches the push step)
# Optional env:
#   DEPLOY_ENV      Kustomize overlay under deploy/k8s/overlays/ (default: dev)
#   NAMESPACE       namespace for rollout status (default: agentic-sentry)
#   KUBECONFIG_DATA base64-encoded kubeconfig; written to a temp file when set
#                   (omit when the runner already has an in-cluster/ambient kubeconfig)
set -eu

: "${REGISTRY:?set REGISTRY (see docs/deployment-prerequisites.md)}"
: "${REGISTRY_OWNER:?set REGISTRY_OWNER (see docs/deployment-prerequisites.md)}"
: "${SHA:?set SHA — the image tag to deploy}"
DEPLOY_ENV="${DEPLOY_ENV:-dev}"
NAMESPACE="${NAMESPACE:-agentic-sentry}"
overlay="deploy/k8s/overlays/${DEPLOY_ENV}"

# Fail loudly if the manifests are not scaffolded yet — ADR-0002 is Proposed and
# deploy/k8s/ is an intentional follow-up, so a missing overlay must NOT pass silently.
if [ ! -d "$overlay" ]; then
  echo "ERROR: Kustomize overlay '$overlay' not found." >&2
  echo "       Kubernetes manifests are a follow-up to ADR-0002 (Proposed) and are" >&2
  echo "       not scaffolded yet. Create deploy/k8s/{base,overlays/${DEPLOY_ENV}}" >&2
  echo "       before enabling deploy. See docs/deployment-prerequisites.md." >&2
  exit 1
fi

if [ -n "${KUBECONFIG_DATA:-}" ]; then
  KUBECONFIG="$(mktemp)"
  echo "$KUBECONFIG_DATA" | base64 -d > "$KUBECONFIG"
  export KUBECONFIG
fi

gateway_img="${REGISTRY}/${REGISTRY_OWNER}/agentic-sentry-gateway:${SHA}"
discovery_img="${REGISTRY}/${REGISTRY_OWNER}/agentic-sentry-discovery-stub:${SHA}"

# Pin the immutable, freshly pushed tags (ADR-0002: never deploy :latest), then apply.
( cd "$overlay" && kustomize edit set image \
    "agentic-sentry-gateway=${gateway_img}" \
    "agentic-sentry-discovery-stub=${discovery_img}" )

kubectl apply -k "$overlay"
kubectl -n "$NAMESPACE" rollout status deployment/gateway --timeout=180s
