# MCP Policy Bundle

Rego policies for Agentic Sentry, built and published as OPA bundles.

## Layout

- `policies/mcp_auth.rego` — authorization rules (`mcp.auth` package)
- `tests/mcp_auth_test.rego` — `opa test` regression suite

## Local development

```bash
# Install OPA v1.17.1, then:
./scripts/build-bundle.sh
```

## CI/CD

| Platform | Workflow | Storage |
|----------|----------|---------|
| GitHub | `.github/workflows/policy-ci.yml` | AWS S3 (`aws s3 cp`) |
| Gitea | `.gitea/workflows/policy-ci.yml` | Garage (`aws s3 cp --endpoint-url`) |

On push to `main`, CI uploads:

- `bundles/mcp-auth/<sha>/bundle.tar.gz` (immutable)
- `bundles/mcp-auth/latest/bundle.tar.gz` (pointer)

## Secrets

**GitHub:** `BUNDLE_UPLOAD_AWS_KEY_ID`, `BUNDLE_UPLOAD_AWS_SECRET`; vars `BUNDLE_BUCKET`, `BUNDLE_AWS_REGION`

**Gitea:** `GARAGE_ACCESS_KEY`, `GARAGE_SECRET_KEY`; vars `GARAGE_S3_PUBLIC_URL`, `BUNDLE_BUCKET`

See [ADR-0001](../docs/adr-0001-mcp-router-opa-server.md) section C.
