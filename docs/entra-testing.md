# Entra OIDC testing guide

Minimal paths to validate Microsoft Entra authentication and three-tier group RBAC without over-engineering local setup. Full rollout steps live in [azure-rbac-plan.md](azure-rbac-plan.md); gateway env reference in [authentication-oidc.md](authentication-oidc.md).

---

## Branch / PR context

Entra testability work ships on **`feat/entra-testable`**, branched from **`release-candidate/agent-admins-three-tier-rbac-8078`** so the PR includes three-tier RBAC (not yet on `main`) plus smoke script, docs, and tests.

---

## Gateway env (compose or local)

```bash
OIDC_PROVIDERS=azure
AZURE_TENANT_ID=<tenant-guid>
AZURE_CLIENT_ID=<gateway-app-client-id>
# No AZURE_AUDIENCE — gateway enforces aud as client ID and api://<client-id>
# Do not set GATEWAY_ALLOW_STATIC_TOKEN in production Entra mode
```

Copy from [deploy/.env.example](../deploy/.env.example) or [deploy/truenas/.env.example](../deploy/truenas/.env.example).

---

## Phase A — JWT auth, group RBAC inactive

Use this before Entra security groups and OPA `*_groups` GUIDs are wired.

**When it applies:** JWT has **no** `groups` claim (or claim is empty). OPA `group_rbac_active` is false — baseline tool rules only (same as static-token mode for tool allow/deny, but JWT is still required at the gateway).

| Step | Action |
|------|--------|
| 1 | App registration with `AZURE_CLIENT_ID` / `AZURE_TENANT_ID`; expose API scope if using delegated tokens |
| 2 | Start stack with `OIDC_PROVIDERS=azure` (see `docker-compose.yml`) |
| 3 | Obtain access token (see below) → `export ENTRA_ACCESS_TOKEN=...` |
| 4 | Run `./scripts/smoke-entra.sh` |
| 5 | Optional OPA-only checks: `SMOKE_ENTRA_OPA=1 ./scripts/smoke-entra.sh` |

**Expected**

| Check | Result |
|-------|--------|
| `POST /mcp` without Bearer | HTTP 401 |
| Initialize + `tools/call` list tool | Allow (baseline) |
| `tools/call` mutating tool (e.g. `create_pull_request`) | Deny (baseline safety) |
| OPA input without `groups` | Baseline allow/deny only |

---

## Phase B — Group RBAC with real Entra GUIDs

Use after [Phase 1–4 in azure-rbac-plan.md](azure-rbac-plan.md): security groups created, groups claim configured, group object IDs in OPA policy.

**When it applies:** JWT includes **non-empty** `groups` (Entra security group object IDs). OPA `group_rbac_active` is true.

| Step | Action |
|------|--------|
| 1 | Complete Phase A smoke (gateway accepts token) |
| 2 | Run API bootstrap (`POST /admin/entra/bootstrap` with `sync_opa: true`) or set group GUIDs via `POST /admin/entra/sync-groups-to-opa` — see [API bootstrap](#api-bootstrap-entra--opa) |
| 3 | Persist group GUIDs durably via the bundle overlay (see [Durable group RBAC](#durable-group-rbac-opa-bundle-overlay)); the `sync-groups-to-opa` PUT is dev-only/ephemeral. Group GUIDs live in OPA **data**, never in rego |
| 4 | Assign test user to `agent-readers`, `agent-operators`, or `agent-admins` in Entra |
| 5 | Decode token at [jwt.ms](https://jwt.ms) — confirm `groups` contains expected GUIDs |
| 6 | Re-run `./scripts/smoke-entra.sh` and verify tier-specific allow/deny per [azure-rbac-plan Phase 5](azure-rbac-plan.md#phase-5--verify) |

**Fail-closed cases (by design)**

| Condition | Behavior |
|-----------|----------|
| JWT has `groups`, policy `*_groups` sets are **empty** | Group-gated reads (e.g. ARD `search`) **deny** — missing membership |
| Entra **group overage** (`_claim_names.groups`) | Gateway sends sentinel `_overage` → no RBAC match → **fail closed** |
| Operator + tool not in `operator_allowed_tools` | Deny — `Tool not in operator workflow allowlist` |

Do **not** hardcode GUIDs in the rego. Use Phase A for auth-only testing; use Phase B only with real Entra object IDs. Group GUIDs are loaded from OPA **data** (`data.mcp.auth.config.group_rbac`) — durably via the gitignored [bundle overlay](#durable-group-rbac-opa-bundle-overlay), or ephemerally via the dev data API ([API bootstrap](#api-bootstrap-entra--opa)) — and are never committed to git.

---

## API bootstrap (Entra + OPA)

Automates the [CLI bootstrap](#cli-bootstrap-app-registration) steps via gateway admin endpoints. Requires a **separate Entra app registration** (bootstrap app) with **Application** permissions and **admin consent**:

| Permission | Purpose |
|------------|---------|
| `Application.ReadWrite.All` | Create/update gateway app registration, API scope, groups claim |
| `Group.ReadWrite.All` | Create `agent-readers`, `agent-operators`, `agent-admins` |
| `AppRoleAssignment.ReadWrite.All` | Assign groups to gateway enterprise app |

Enable on the gateway:

```bash
ENTRA_BOOTSTRAP_ENABLED=true
AZURE_TENANT_ID=<tenant-guid>
AZURE_BOOTSTRAP_CLIENT_ID=<bootstrap-app-client-id>
AZURE_BOOTSTRAP_CLIENT_SECRET=<secret>
GATEWAY_ADMIN_TOKEN=<strong-random-token>   # or GATEWAY_API_TOKEN
OPA_BASE_URL=http://opa:8181                # default
# Optional: target existing gateway app instead of create-by-name
# AZURE_CLIENT_ID=<gateway-app-client-id>
```

All admin routes require `Authorization: Bearer <GATEWAY_ADMIN_TOKEN>` (or `GATEWAY_API_TOKEN` when admin token unset).

### `POST /admin/entra/bootstrap`

Idempotent: creates or updates gateway app registration (`mcp.access` scope, groups claim), security groups, and enterprise app group assignments. Returns group object IDs.

```bash
curl -sS -X POST "http://127.0.0.1:8080/admin/entra/bootstrap" \
  -H "Authorization: Bearer ${GATEWAY_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"sync_opa": true}'
```

Response (example):

```json
{
  "gateway_app_id": "...",
  "gateway_object_id": "...",
  "service_principal_id": "...",
  "groups": {
    "reader_groups": "...",
    "operator_groups": "...",
    "admin_groups": "..."
  },
  "created_app": false
}
```

Set `AZURE_CLIENT_ID` in gateway env to the returned `gateway_app_id` and restart if you created a new app.

With `"sync_opa": true`, group GUIDs are written to OPA at `data.mcp.auth.config.group_rbac` (policy reads them dynamically — no rego edit or bundle rebuild for tenant GUIDs).

### `POST /admin/entra/sync-groups-to-opa`

Push group object IDs into OPA without re-running full bootstrap. Default: lookup groups by display name in Entra.

```bash
curl -sS -X POST "http://127.0.0.1:8080/admin/entra/sync-groups-to-opa" \
  -H "Authorization: Bearer ${GATEWAY_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"from_entra": true}'
```

Or supply GUIDs explicitly:

```json
{
  "groups": {
    "reader_groups": "<guid>",
    "operator_groups": "<guid>",
    "admin_groups": "<guid>"
  }
}
```

**OPA data note (dev only / ephemeral):** the `PUT /v1/data` that `sync-groups-to-opa` performs writes to OPA's **in-memory** `data.mcp.auth.config` document. It is wiped on OPA restart. Use it for fast local iteration; for anything durable use the bundle overlay below.

The response includes an `overlay` field — the exact JSON document to persist in the bundle:

```json
{
  "synced": true,
  "groups": { "reader_groups": "<guid>", "operator_groups": "<guid>", "admin_groups": "<guid>" },
  "overlay": { "group_rbac": { "reader_groups": ["<guid>"], "operator_groups": ["<guid>"], "admin_groups": ["<guid>"] } }
}
```

---

## Durable group RBAC (OPA bundle overlay)

Group GUIDs must survive OPA restarts, so they live in the **OPA bundle** as a tenant-data overlay, not only the ephemeral data API. The policy reads them from `data.mcp.auth.config.group_rbac` either way, so no rego edit is needed.

**Overlay convention:** `mcp-policies/tenant-data/mcp/auth/config/data.json` (the directory path maps to the data tree). The real file is **gitignored** so tenant GUIDs never land in git; a committed [`data.json.example`](../mcp-policies/tenant-data/mcp/auth/config/data.json.example) shows the structure with placeholder GUIDs.

```mermaid
flowchart LR
    Portal[Manual portal prereqs<br/>bootstrap Graph app + consent] --> Boot[POST /admin/entra/sync-groups-to-opa<br/>from_entra true]
    Boot -->|jq .overlay| Overlay[tenant-data/.../data.json]
    Overlay --> Build[build-bundle.sh<br/>opa build with overlay]
    Build --> Upload[upload-bundle.sh<br/>STORAGE_BACKEND garage]
    Upload --> Garage[(Garage S3)]
    Garage -->|poll 10-30s hot-swap| OPA[OPA :8181]
    OPA --> Verify[smoke-entra.sh verify]
    Verify --> Disable[ENTRA_BOOTSTRAP_ENABLED=false]
```

### Operator runbook (TrueNAS, durable)

**Prereqs (manual — portal or separate tooling):**

- Register the **bootstrap Graph app** and grant admin consent for its Application permissions (see [API bootstrap](#api-bootstrap-entra--opa))
- Entra ID **P1** for app-assigned groups (same as CLI path)
- Gateway running with `ENTRA_BOOTSTRAP_ENABLED=true` and `GATEWAY_ADMIN_TOKEN` set
- Optional: separate MCP **client** app + admin consent for delegated `mcp.access` (see CLI section)

**Steps:**

```bash
# 1) Create/repair the Entra app, groups, and assignments (idempotent)
curl -sS -X POST "http://127.0.0.1:8080/admin/entra/bootstrap" \
  -H "Authorization: Bearer ${GATEWAY_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" -d '{}' | jq .
# (set AZURE_CLIENT_ID to the returned gateway_app_id + restart if a new app was created)

# 2) Resolve group GUIDs from Entra and write the durable overlay document
curl -sS -X POST "http://127.0.0.1:8080/admin/entra/sync-groups-to-opa" \
  -H "Authorization: Bearer ${GATEWAY_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" -d '{"from_entra": true}' \
  | jq .overlay > mcp-policies/tenant-data/mcp/auth/config/data.json

# 3) Build the bundle WITH the overlay (auto-detected when the dir has a data.json)
cd mcp-policies && ./scripts/build-bundle.sh

# 4) Upload to Garage (or any STORAGE_BACKEND); OPA polls and hot-reloads
STORAGE_BACKEND=garage ./scripts/upload-bundle.sh

# 5) Assign test users to security groups in Entra, then verify
ENTRA_ACCESS_TOKEN=<jwt> ./scripts/smoke-entra.sh

# 6) Disable bootstrap once durable RBAC is verified (removes the admin Graph surface)
#    set ENTRA_BOOTSTRAP_ENABLED=false in the gateway env and restart
```

`build-bundle.sh` auto-detects `tenant-data/` (override with `TENANT_DATA_DIR`). When the overlay dir has no `data.json` — e.g. CI — it falls back to the policy-only build (`opa build -b policies/`) and stays GUID-free. OPA's bundle plugin polls object storage and hot-reloads, so a re-uploaded bundle propagates the new GUIDs without restarting the gateway.

> Step 1 can be skipped if the Entra app/groups already exist; step 2 alone re-resolves GUIDs and re-emits the overlay. Re-run steps 2–4 whenever group object IDs change.

**Future (k8s):** the bootstrap call and bundle publish become two Jobs. See [ADR-0002 → Bootstrap and bundle-publish Jobs](adr-0002-kubernetes-deployment.md#g-entra-bootstrap-and-bundle-publish-jobs-proposed) (Proposed; no manifests scaffolded yet).

---

## CLI bootstrap (app registration)

Portal steps are in [azure-rbac-plan.md Phase 2](azure-rbac-plan.md#phase-2--app-registration-gateway-api). Use this when you prefer `az` over the Entra blade.

**Prerequisites**

- `az login --tenant "$AZURE_TENANT_ID"` (or set tenant after login)
- Signed-in identity with **Application Administrator** or **Cloud Application Administrator**
- **Entra ID P1** (or higher) if you configure app-assigned groups (Phase B below)

```bash
# --- vars (homelab placeholders) ---
export AZURE_TENANT_ID="<tenant-guid>"          # az account show --query tenantId -o tsv
export APP_NAME="Agentic Sentry Gateway"
export MCP_SCOPE="mcp.access"

az login --tenant "$AZURE_TENANT_ID"

# --- 1) Gateway API app (resource server) ---
GATEWAY_APP_ID=$(az ad app create \
  --display-name "$APP_NAME" \
  --sign-in-audience AzureADMyOrg \
  --query appId -o tsv)
export AZURE_CLIENT_ID="$GATEWAY_APP_ID"
GATEWAY_OBJECT_ID=$(az ad app show --id "$GATEWAY_APP_ID" --query id -o tsv)

az ad app update --id "$GATEWAY_APP_ID" --identifier-uris "api://${GATEWAY_APP_ID}"

SCOPE_ID=$(uuidgen)
az rest --method PATCH \
  --uri "https://graph.microsoft.com/v1.0/applications/${GATEWAY_OBJECT_ID}" \
  --headers "Content-Type=application/json" \
  --body "{
    \"api\": {
      \"requestedAccessTokenVersion\": 2,
      \"oauth2PermissionScopes\": [{
        \"adminConsentDescription\": \"Access Agentic Sentry MCP gateway\",
        \"adminConsentDisplayName\": \"Access Agentic Sentry MCP gateway\",
        \"id\": \"${SCOPE_ID}\",
        \"isEnabled\": true,
        \"type\": \"User\",
        \"userConsentDescription\": \"Access Agentic Sentry MCP gateway on your behalf\",
        \"userConsentDisplayName\": \"Access Agentic Sentry MCP gateway\",
        \"value\": \"${MCP_SCOPE}\"
      }]
    }
  }"

az ad sp create --id "$GATEWAY_APP_ID" 2>/dev/null || true
GATEWAY_SP_ID=$(az ad sp show --id "$GATEWAY_APP_ID" --query id -o tsv)

echo "OIDC_PROVIDERS=azure"
echo "AZURE_TENANT_ID=$AZURE_TENANT_ID"
echo "AZURE_CLIENT_ID=$AZURE_CLIENT_ID"
```

**Phase B (optional) — groups claim + enterprise assignments**

Requires Entra ID P1 for assigning security groups to the enterprise app.

```bash
# Groups claim: only groups assigned to this app (matches portal "ApplicationGroup")
az rest --method PATCH \
  --uri "https://graph.microsoft.com/v1.0/applications/${GATEWAY_OBJECT_ID}" \
  --headers "Content-Type=application/json" \
  --body '{"groupMembershipClaims":"ApplicationGroup","optionalClaims":{"accessToken":[{"name":"groups","essential":false}],"idToken":[{"name":"groups","essential":false}]}}'

# az ad group create always creates a security group (mailEnabled=false, securityEnabled=true).
READERS_ID=$(az ad group create --display-name agent-readers --mail-nickname agent-readers --query id -o tsv)
OPERATORS_ID=$(az ad group create --display-name agent-operators --mail-nickname agent-operators --query id -o tsv)
ADMINS_ID=$(az ad group create --display-name agent-admins --mail-nickname agent-admins --query id -o tsv)

az rest --method PATCH \
  --uri "https://graph.microsoft.com/v1.0/servicePrincipals/${GATEWAY_SP_ID}" \
  --headers "Content-Type=application/json" \
  --body '{"appRoleAssignmentRequired": true}'
```

Assign each security group to the gateway enterprise app (default app role):

```bash
for G in "$READERS_ID" "$OPERATORS_ID" "$ADMINS_ID"; do
  az rest --method POST \
    --uri "https://graph.microsoft.com/v1.0/servicePrincipals/${GATEWAY_SP_ID}/appRoleAssignedTo" \
    --headers "Content-Type=application/json" \
    --body "{\"principalId\":\"${G}\",\"resourceId\":\"${GATEWAY_SP_ID}\",\"appRoleId\":\"00000000-0000-0000-0000-000000000000\"}"
done
```

```fish
for G in $READERS_ID $OPERATORS_ID $ADMINS_ID
  az rest --method POST \
    --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$GATEWAY_SP_ID/appRoleAssignedTo" \
    --headers "Content-Type=application/json" \
    --body "{\"principalId\":\"$G\",\"resourceId\":\"$GATEWAY_SP_ID\",\"appRoleId\":\"00000000-0000-0000-0000-000000000000\"}"
end
```

```bash
# These GUIDs go in the OPA bundle overlay (NOT in rego). Persist them durably via
# mcp-policies/tenant-data/mcp/auth/config/data.json — see "Durable group RBAC" above.
echo "reader_groups: $READERS_ID"
echo "operator_groups: $OPERATORS_ID"
echo "admin_groups: $ADMINS_ID"
```

**Optional — separate MCP client app (delegated `mcp.access` + admin consent)**

Skip for Phase A if you obtain tokens with `az account get-access-token` below.

```bash
CLIENT_APP_ID=$(az ad app create \
  --display-name "Agentic Sentry MCP Client" \
  --sign-in-audience AzureADMyOrg \
  --query appId -o tsv)

SCOPE_ID=$(az ad app show --id "$GATEWAY_APP_ID" \
  --query "api.oauth2PermissionScopes[?value=='${MCP_SCOPE}'].id | [0]" -o tsv)

az ad app permission add \
  --id "$CLIENT_APP_ID" \
  --api "$GATEWAY_APP_ID" \
  --api-permissions "${SCOPE_ID}=Scope"

az ad app permission admin-consent --id "$CLIENT_APP_ID"
echo "MCP client app (client) ID: $CLIENT_APP_ID"
```

Gateway accepts `aud` as `AZURE_CLIENT_ID` or `api://<AZURE_CLIENT_ID>` ([internal/auth/config.go](../internal/auth/config.go)).

---

## Obtain `ENTRA_ACCESS_TOKEN`

**Azure CLI (quick delegated token)**

```bash
az login --tenant "$AZURE_TENANT_ID"
export ENTRA_ACCESS_TOKEN=$(az account get-access-token \
  --resource "api://$AZURE_CLIENT_ID" --query accessToken -o tsv)
```

If your app uses bare client ID as audience, try `--resource "$AZURE_CLIENT_ID"` instead.

**Device / auth code** — configure a client app with permission to the gateway API scope; use your MCP client’s OAuth flow. See [OAuth 2.0 device code](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-device-code) and [auth code flow](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow).

---

## Smoke scripts

| Script | Auth | Purpose |
|--------|------|---------|
| `./scripts/smoke.sh` | Static `GATEWAY_API_TOKEN` | Baseline stack (no OIDC) |
| `./scripts/smoke-entra.sh` | `ENTRA_ACCESS_TOKEN` | Entra JWT path + optional OPA azure input |

```bash
# Entra (requires running gateway with OIDC_PROVIDERS=azure)
ENTRA_ACCESS_TOKEN=<jwt> ./scripts/smoke-entra.sh
SMOKE_ENTRA_OPA=1 ENTRA_ACCESS_TOKEN=<jwt> ./scripts/smoke-entra.sh
```

---

## Related

- [authentication-oidc.md](authentication-oidc.md) — claim mapping and env vars
- [azure-rbac-plan.md](azure-rbac-plan.md) — production rollout
- [agent_security_opa.md](agent_security_opa.md) — OPA input schema
