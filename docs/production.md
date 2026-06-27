# Production Operations

Follow-up concerns for Agentic Sentry beyond the local reference deployment.

Container build, registry push, and pull-based deploy: [container-images.md](container-images.md).

---

## Agent-to-Gateway Authentication

Streamable HTTP v1 requires authentication on every MCP request.

| Method | v1 | Notes |
|--------|-----|-------|
| OIDC JWT (Bearer) | **Yes** | `OIDC_PROVIDERS` + per-provider env — [authentication-oidc.md](authentication-oidc.md) |
| Static bearer token | Dev / fallback | `GATEWAY_API_TOKEN` when OIDC unset, or alongside OIDC for local dev |
| API key header | Optional | `X-API-Key` as alias for static token |
| mTLS | v2 | Terminate at ingress/load balancer |

Default-deny: unauthenticated or invalid JWT requests receive HTTP 401 when OIDC is enabled.

---

## OPA Server Security

| Concern | Dev (v1) | Production |
|---------|----------|------------|
| Gateway → OPA | localhost sidecar, no TLS | mTLS or network policy restricting to gateway pod |
| OPA → bundle storage | Garage with read-only credentials | S3 IAM read-only on `bundles/mcp-auth/*` |
| OPA API exposure | Bind `127.0.0.1:8181` | Never expose OPA port publicly |

Failure mode: gateway **default-denies** all `tools/call` when OPA is unreachable.

---

## Bundle Signing

| Phase | Status |
|-------|--------|
| Dev / MVP | **Deferred** — unsigned bundles from CI |
| Production | Enable `opa build --signing-key` in CI; configure `bundles.signing` in OPA |

Rollback without signing: copy a known-good versioned artifact over `latest/` (see ADR-0001 section C).

---

## Observability

### Health endpoints

| Service | Endpoint | Healthy when |
|---------|----------|--------------|
| Gateway | `GET /health` | Process up |
| OPA | `GET /health?bundles` | OPA up and bundles activated |

### Audit log schema (recommended JSON line per `tools/call`)

```json
{
  "timestamp": "2026-06-22T00:00:00Z",
  "request_id": "uuid",
  "session_id": "mcp-session-id",
  "server_name": "github",
  "tool_name": "create_pull_request",
  "allow": false,
  "reason": "Unauthorized tool execution",
  "client_ip": "10.0.0.1",
  "duration_ms": 4
}
```

### Metrics (v2)

- `sentry_opa_decision_total{allow="true|false"}`
- `sentry_opa_decision_duration_seconds`
- `sentry_mcp_requests_total{method="tools/call"}`

### Alerting

- OPA `/health?bundles` returns 500 for > 2 minutes
- Gateway deny rate spike (> baseline)
- Bundle poll failures in OPA status API

---

## Cloud Storage Reference Pair

`scripts/upload-bundle.sh` is cloud-agnostic (ADR-0001) via `STORAGE_BACKEND`:

| `STORAGE_BACKEND` | Storage | Tool | Key env vars |
|-------------------|---------|------|--------------|
| `garage` | Garage (S3-compatible, on-prem) | `aws s3 cp --endpoint-url` | `BUNDLE_BUCKET`, `AWS_ENDPOINT_URL`, `AWS_REGION=garage` |
| `aws` | AWS S3 | `aws s3 cp` | `BUNDLE_BUCKET`, `AWS_REGION` |
| `azure` | Azure Blob | `az storage blob upload` | `AZURE_STORAGE_ACCOUNT`, `AZURE_STORAGE_CONTAINER`, `AZURE_STORAGE_CONNECTION_STRING` or `AZURE_STORAGE_SAS` |
| `gcp` | Google Cloud Storage | `gcloud storage cp` | `BUNDLE_BUCKET` (gs://), gcloud ADC |

The Gitea runner installs all three CLIs (aws/az/gcloud); at deploy time only the
configured backend's CLI and credentials are needed. GitHub-hosted runners already
have aws-cli. See [`mcp-policies/scripts/upload-bundle.sh`](../mcp-policies/scripts/upload-bundle.sh).

**Publishing is opt-in.** CI uploads a bundle only when the repo Actions variable
`BUNDLE_PUBLISH=true` and the backend credentials are set; otherwise it validates policies
and stops green. The upload step runs with `BUNDLE_UPLOAD_OPTIONAL=true`, so a missing
credential is a clean skip (exit 0) rather than a failed job — drop that env to make an
intentional, misconfigured upload fail loudly instead.
